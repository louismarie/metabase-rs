use crate::alerts::utc_datetime_from_unix;
use crate::catalog::Catalog;
use crate::dialect::Dialect;
use crate::engine::SqliteEngine;
use crate::error::QueryError;
use crate::lineage::build_lineage_graph;
use crate::postgres_driver::PostgresDriver;
use crate::types::{CompiledSql, SqlValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Default dedicated PostgreSQL schema isolating materialized model views & summary tables from base tables.
pub const DEFAULT_PERSIST_SCHEMA: &str = "metabase_cache";

fn default_storage_kind() -> String {
    "materialized_view".to_string()
}

fn default_refresh_count() -> i64 {
    1
}

/// Catalog metadata for a persisted/materialized Metabase Saved Model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedModelRecord {
    pub card_id: i64,
    pub database_id: i64,
    pub schema_name: String,
    pub view_name: String,
    pub state: String,
    pub definition_sql: String,
    pub underlying_tables: Vec<String>,
    pub output_columns: Vec<String>,
    pub row_count: i64,
    pub persisted_at: i64,
    pub refreshed_at: i64,
    pub last_error: Option<String>,
    #[serde(default = "default_storage_kind")]
    pub storage_kind: String,
    #[serde(default = "default_refresh_count")]
    pub refresh_count: i64,
    #[serde(default)]
    pub duration_ms: i64,
}

/// Options controlling `POST /api/model/{id}/materialize` (and `materialize_model_*`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaterializeModelOptions {
    #[serde(default)]
    pub target_schema: Option<String>,
    #[serde(default)]
    pub target_table: Option<String>,
    /// `"table"` (default for `/materialize`, atomic transactional swap) or `"materialized_view"`.
    #[serde(default)]
    pub storage_kind: Option<String>,
    /// If `true`, recompile the model definition from the latest saved card before swapping.
    #[serde(default = "default_true")]
    pub recompute_definition: bool,
}

fn default_true() -> bool {
    true
}

/// Full operational report returned when materializing or refreshing a governed Saved Model,
/// including freshness timestamps, atomic swap status, and lineage tracking.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaterializedModelReport {
    pub record: PersistedModelRecord,
    pub qualified_target: String,
    pub storage_kind: String,
    pub atomic_swap: bool,
    pub refresh_count: i64,
    pub freshness_lag_secs: i64,
    pub persisted_at_iso: String,
    pub refreshed_at_iso: String,
    pub duration_ms: u64,
    pub lineage_upstream_tables: Vec<String>,
    pub lineage_downstream_assets: Vec<String>,
}

/// Format a Unix epoch second timestamp as a deterministic UTC ISO-8601 string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_iso8601(unix_secs: i64) -> String {
    let dt = utc_datetime_from_unix(unix_secs.max(0));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Validate a target persistence schema name (`[a-z_][a-z0-9_]{0,62}`), blocking system schemas.
pub fn validate_persist_schema(schema: &str) -> Result<String, QueryError> {
    let trimmed = schema.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(QueryError::InvalidMbql(
            "persistence schema name must be 1..=63 characters".into(),
        ));
    }
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return Err(QueryError::InvalidMbql(
            "persistence schema name cannot be empty".into(),
        ));
    };
    if !(first.is_ascii_lowercase() || first == b'_')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(QueryError::InvalidMbql(format!(
            "invalid persistence schema name '{schema}': must match [a-z_][a-z0-9_]*"
        )));
    }
    if trimmed.starts_with("pg_") || trimmed == "information_schema" {
        return Err(QueryError::Forbidden(format!(
            "cannot materialize models into reserved system schema '{trimmed}'"
        )));
    }
    Ok(trimmed)
}

/// Validate an explicit materialized summary table name (`[a-z_][a-z0-9_]{0,62}`), blocking
/// PostgreSQL/SQLite reserved prefixes and SQL injection payloads.
pub fn validate_persist_table_name(name: &str) -> Result<String, QueryError> {
    if name.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "materialized target table name cannot contain NUL bytes".into(),
        ));
    }
    let trimmed = name.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(QueryError::InvalidMbql(
            "materialized target table name must be 1..=63 characters".into(),
        ));
    }
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return Err(QueryError::InvalidMbql(
            "materialized target table name cannot be empty".into(),
        ));
    };
    if !(first.is_ascii_lowercase() || first == b'_')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(QueryError::InvalidMbql(format!(
            "invalid materialized target table name '{name}': must match [a-z_][a-z0-9_]*"
        )));
    }
    if trimmed.starts_with("pg_") || trimmed.starts_with("sqlite_") {
        return Err(QueryError::Forbidden(format!(
            "cannot materialize model into reserved system table name '{trimmed}'"
        )));
    }
    Ok(trimmed)
}

fn normalize_storage_kind(raw: Option<&str>, default_kind: &str) -> Result<String, QueryError> {
    let val = raw
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_kind.to_string());
    match val.as_str() {
        "table" | "summary_table" => Ok("table".to_string()),
        "materialized_view" | "matview" | "view" => Ok("materialized_view".to_string()),
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported materialization storage_kind '{other}': expected 'table' or 'materialized_view'"
        ))),
    }
}

fn staging_table_name_for(target: &str) -> String {
    let prefix = "__mb_stage_";
    let mut full = format!("{prefix}{target}");
    if full.len() > 63 {
        full.truncate(63);
        while full.ends_with('_') && full.len() > prefix.len() {
            full.pop();
        }
    }
    full
}

/// Compute a deterministic, identifier-safe materialized view / table name for a Saved Model.
pub fn persisted_view_name_for_model(card_id: i64, name: &str, dialect: Dialect) -> String {
    let prefix = match dialect {
        Dialect::Sqlite => format!("__mb_cache_model_{card_id}_"),
        Dialect::Postgres
        | Dialect::Mysql
        | Dialect::ClickHouse
        | Dialect::Snowflake
        | Dialect::BigQuery => format!("model_{card_id}_"),
    };
    let mut slug = String::with_capacity(name.len());
    let mut prev_us = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !slug.is_empty() {
            slug.push('_');
            prev_us = true;
        }
    }
    let clean_slug = slug.trim_matches('_');
    let suffix = if clean_slug.is_empty() {
        "view"
    } else {
        clean_slug
    };
    let mut full = format!("{prefix}{suffix}");
    if full.len() > 63 {
        full.truncate(63);
        while full.ends_with('_') && full.len() > prefix.len() {
            full.pop();
        }
    }
    full
}

/// Safely format a typed `SqlValue` as a SQL literal for DDL statements (`CREATE MATERIALIZED VIEW`
/// / `CREATE TABLE ... AS SELECT`) which do not accept wire bind parameters.
pub fn format_sql_literal(val: &SqlValue, dialect: Dialect) -> Result<String, QueryError> {
    match val {
        SqlValue::Null => Ok("NULL".to_string()),
        SqlValue::Bool(b) => match dialect {
            Dialect::Postgres | Dialect::ClickHouse | Dialect::Snowflake | Dialect::BigQuery => {
                Ok(if *b { "TRUE" } else { "FALSE" }.to_string())
            }
            Dialect::Sqlite | Dialect::Mysql => Ok(if *b { "1" } else { "0" }.to_string()),
        },
        SqlValue::Int(i) => Ok(i.to_string()),
        SqlValue::Float(f) => {
            if !f.is_finite() {
                return Err(QueryError::InvalidMbql(
                    "non-finite float literal cannot be persisted in DDL".into(),
                ));
            }
            let s = f.to_string();
            if s.contains('.') || s.contains('e') || s.contains('E') {
                Ok(s)
            } else {
                Ok(format!("{s}.0"))
            }
        }
        SqlValue::Text(s) => {
            if s.contains('\0') {
                return Err(QueryError::InvalidMbql(
                    "NUL byte is not allowed in persisted model literal".into(),
                ));
            }
            let escaped = match dialect {
                Dialect::BigQuery => s.replace('\\', "\\\\").replace('\'', "\\'"),
                Dialect::Snowflake => s.replace('\\', "\\\\").replace('\'', "''"),
                _ => s.replace('\'', "''"),
            };
            Ok(format!("'{escaped}'"))
        }
    }
}

/// Replace positional SQL bind placeholders (`$1..$N` for PostgreSQL or `?` for SQLite/MySQL)
/// outside string literals, quoted identifiers, and SQL comments with strictly escaped typed
/// SQL literals so a parameterized model query can be materialized via `CREATE MATERIALIZED VIEW`
/// or `CREATE TABLE ... AS SELECT`.
pub fn inline_sql_literals_for_ddl(compiled: &CompiledSql) -> Result<String, QueryError> {
    if compiled.params.is_empty() {
        return Ok(compiled.sql.trim().trim_end_matches(';').trim().to_string());
    }

    let sql = compiled.sql.trim().trim_end_matches(';').trim();
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(sql.len() + compiled.params.len() * 12);
    let mut i = 0usize;
    let mut qmark_idx = 0usize;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };

        // Preserve single-quoted string literals verbatim.
        if b == b'\'' {
            out.push('\'');
            i += 1;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                out.push(char::from(c));
                if c == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        out.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Preserve double-quoted or backtick-quoted identifiers verbatim.
        if b == b'"' || b == b'`' {
            let quote = b;
            let start_pos = i;
            i += 1;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                if compiled.dialect == Dialect::BigQuery && quote == b'`' && c == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if c == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(seg) = sql.get(start_pos..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Preserve `-- ...` line comments verbatim.
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                out.push(char::from(c));
                i += 1;
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }

        // Preserve `/* ... */` block comments verbatim.
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push_str("/*");
            i += 2;
            while i < len {
                if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                    out.push_str("*/");
                    i += 2;
                    break;
                }
                if let Some(&c) = bytes.get(i) {
                    out.push(char::from(c));
                }
                i += 1;
            }
            continue;
        }

        match compiled.dialect {
            Dialect::Postgres => {
                if b == b'$' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    let start = i + 1;
                    let mut end = start;
                    while end < len && bytes.get(end).is_some_and(u8::is_ascii_digit) {
                        end += 1;
                    }
                    let num_str = sql.get(start..end).unwrap_or("");
                    let idx_1 = num_str.parse::<usize>().map_err(|_| {
                        QueryError::InvalidMbql(format!("invalid placeholder '${num_str}'"))
                    })?;
                    let param = idx_1
                        .checked_sub(1)
                        .and_then(|idx| compiled.params.get(idx))
                        .ok_or_else(|| {
                            QueryError::InvalidMbql(format!(
                                "placeholder '${idx_1}' out of bounds for {} parameters",
                                compiled.params.len()
                            ))
                        })?;
                    out.push_str(&format_sql_literal(param, Dialect::Postgres)?);
                    i = end;
                    continue;
                }
            }
            Dialect::Sqlite | Dialect::Mysql => {
                if b == b'?' {
                    let param = compiled.params.get(qmark_idx).ok_or_else(|| {
                        QueryError::InvalidMbql(format!(
                            "placeholder #{} out of bounds for {} parameters",
                            qmark_idx + 1,
                            compiled.params.len()
                        ))
                    })?;
                    qmark_idx += 1;
                    out.push_str(&format_sql_literal(param, compiled.dialect)?);
                    i += 1;
                    continue;
                }
            }
            Dialect::ClickHouse => {
                if b == b'{' && bytes.get(i + 1) == Some(&b'p') {
                    if let Some(close_rel) = sql.get(i..).and_then(|s| s.find('}')) {
                        let inner = sql.get(i + 2..i + close_rel).unwrap_or("");
                        if let Some((num_str, _ty)) = inner.split_once(':') {
                            if let Ok(idx_1) = num_str.parse::<usize>() {
                                let param = idx_1
                                    .checked_sub(1)
                                    .and_then(|idx| compiled.params.get(idx))
                                    .ok_or_else(|| {
                                        QueryError::InvalidMbql(format!(
                                            "placeholder '{{p{idx_1}:...}}' out of bounds for {} parameters",
                                            compiled.params.len()
                                        ))
                                    })?;
                                out.push_str(&format_sql_literal(param, Dialect::ClickHouse)?);
                                i += close_rel + 1;
                                continue;
                            }
                        }
                    }
                }
            }
            Dialect::Snowflake | Dialect::BigQuery => {
                let sigil = if compiled.dialect == Dialect::Snowflake {
                    b':'
                } else {
                    b'@'
                };
                let prev_is_colon = i > 0 && bytes.get(i - 1) == Some(&b':');
                if b == sigil
                    && !prev_is_colon
                    && bytes.get(i + 1) == Some(&b'p')
                    && bytes.get(i + 2).is_some_and(u8::is_ascii_digit)
                {
                    let start = i + 2;
                    let mut end = start;
                    while end < len && bytes.get(end).is_some_and(u8::is_ascii_digit) {
                        end += 1;
                    }
                    let next_is_ident = bytes
                        .get(end)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
                    if !next_is_ident {
                        let num_str = sql.get(start..end).unwrap_or("");
                        let idx_1 = num_str.parse::<usize>().map_err(|_| {
                            QueryError::InvalidMbql(format!("invalid placeholder 'p{num_str}'"))
                        })?;
                        let param = idx_1
                            .checked_sub(1)
                            .and_then(|idx| compiled.params.get(idx))
                            .ok_or_else(|| {
                                QueryError::InvalidMbql(format!(
                                    "placeholder '{}p{idx_1}' out of bounds for {} parameters",
                                    char::from(sigil),
                                    compiled.params.len()
                                ))
                            })?;
                        out.push_str(&format_sql_literal(param, compiled.dialect)?);
                        i = end;
                        continue;
                    }
                }
            }
        }

        // Preserve UTF-8 multi-byte characters accurately.
        let ch = sql
            .get(i..)
            .and_then(|s| s.chars().next())
            .unwrap_or(char::from(b));
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

/// Build a `MaterializedModelReport` enriching a `PersistedModelRecord` with ISO-8601 freshness
/// timestamps, freshness lag, and catalog lineage downstream blast-radius tracking.
pub fn build_materialized_model_report(
    catalog: &Catalog,
    record: PersistedModelRecord,
    dialect: Dialect,
    atomic_swap: bool,
    duration_ms: u64,
) -> MaterializedModelReport {
    let qualified_target = match dialect {
        Dialect::Sqlite => dialect.quote_ident(&record.view_name),
        _ => format!(
            "{}.{}",
            dialect.quote_ident(&record.schema_name),
            dialect.quote_ident(&record.view_name)
        ),
    };
    let now = now_unix_secs();
    let freshness_lag_secs = now.saturating_sub(record.refreshed_at).max(0);
    let persisted_at_iso = format_unix_iso8601(record.persisted_at);
    let refreshed_at_iso = format_unix_iso8601(record.refreshed_at);

    let lineage_downstream_assets = build_lineage_graph(catalog, None)
        .ok()
        .map(|g| g.downstream_of(&format!("model:{}", record.card_id)))
        .unwrap_or_default();

    let storage_kind = record.storage_kind.clone();
    let refresh_count = record.refresh_count;
    let lineage_upstream_tables = record.underlying_tables.clone();

    MaterializedModelReport {
        record,
        qualified_target,
        storage_kind,
        atomic_swap,
        refresh_count,
        freshness_lag_secs,
        persisted_at_iso,
        refreshed_at_iso,
        duration_ms,
        lineage_upstream_tables,
        lineage_downstream_assets,
    }
}

/// Materialize a governed Saved Model (`is_model = true`) into a PostgreSQL summary table (default)
/// or materialized view inside an atomic transaction (`BEGIN; CREATE TABLE staging AS ...;
/// DROP TABLE target; ALTER TABLE staging RENAME TO target; COMMIT;`), recording freshness
/// timestamps, refresh count, and lineage metadata in the catalog.
pub fn materialize_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
    options: &MaterializeModelOptions,
) -> Result<MaterializedModelReport, QueryError> {
    let t0 = Instant::now();
    let existing = catalog.get_persisted_model(card_id).ok();
    let storage_kind = normalize_storage_kind(options.storage_kind.as_deref(), "table")?;
    let schema = validate_persist_schema(
        options
            .target_schema
            .as_deref()
            .or_else(|| existing.as_ref().map(|e| e.schema_name.as_str()))
            .unwrap_or(DEFAULT_PERSIST_SCHEMA),
    )?;
    let (card, compiled, underlying_tables) =
        catalog.prepare_model_for_persistence(card_id, Dialect::Postgres)?;
    let view_name = match options.target_table.as_deref() {
        Some(custom) if !custom.trim().is_empty() => validate_persist_table_name(custom)?,
        _ => match existing.as_ref() {
            Some(e) if !e.view_name.is_empty() => validate_persist_table_name(&e.view_name)?,
            _ => persisted_view_name_for_model(card.id, &card.name, Dialect::Postgres),
        },
    };
    let definition_sql = inline_sql_literals_for_ddl(&compiled)?;

    let q_schema = Dialect::Postgres.quote_ident(&schema);
    let q_view = Dialect::Postgres.quote_ident(&view_name);
    let qualified = format!("{q_schema}.{q_view}");

    let atomic_swap = storage_kind == "table";
    if storage_kind == "table" {
        let staging_name = staging_table_name_for(&view_name);
        let q_staging = Dialect::Postgres.quote_ident(&staging_name);
        let qualified_staging = format!("{q_schema}.{q_staging}");
        let ddl = format!(
            "BEGIN;\n\
             CREATE SCHEMA IF NOT EXISTS {q_schema};\n\
             DROP TABLE IF EXISTS {qualified_staging} CASCADE;\n\
             CREATE TABLE {qualified_staging} AS {definition_sql};\n\
             DROP MATERIALIZED VIEW IF EXISTS {qualified} CASCADE;\n\
             DROP TABLE IF EXISTS {qualified} CASCADE;\n\
             ALTER TABLE {qualified_staging} RENAME TO {q_view};\n\
             COMMIT;"
        );
        driver.execute_batch(&ddl)?;
    } else {
        let ddl = format!(
            "BEGIN;\n\
             CREATE SCHEMA IF NOT EXISTS {q_schema};\n\
             DROP TABLE IF EXISTS {qualified} CASCADE;\n\
             DROP MATERIALIZED VIEW IF EXISTS {qualified} CASCADE;\n\
             CREATE MATERIALIZED VIEW {qualified} AS {definition_sql};\n\
             COMMIT;"
        );
        driver.execute_batch(&ddl)?;
    }

    let output_columns = driver.list_relation_columns(&schema, &view_name)?;
    let row_count = driver.count_relation_rows(&schema, &view_name)?;
    let duration_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let next_refresh_count = existing
        .as_ref()
        .map(|e| e.refresh_count.saturating_add(1))
        .unwrap_or(1);

    let record = catalog.save_persisted_model_with_meta(
        card.id,
        card.database_id,
        &schema,
        &view_name,
        "persisted",
        &definition_sql,
        &underlying_tables,
        &output_columns,
        row_count,
        None,
        &storage_kind,
        next_refresh_count,
        i64::try_from(duration_ms).unwrap_or(i64::MAX),
    )?;

    Ok(build_materialized_model_report(
        catalog,
        record,
        Dialect::Postgres,
        atomic_swap,
        duration_ms,
    ))
}

/// Materialize a governed Saved Model (`is_model = true`) into a SQLite summary table inside an
/// atomic `BEGIN IMMEDIATE ... RENAME TO ... COMMIT` swap transaction with freshness & lineage
/// metadata tracking.
pub fn materialize_model_sqlite(
    catalog: &Catalog,
    engine: &SqliteEngine,
    card_id: i64,
    options: &MaterializeModelOptions,
) -> Result<MaterializedModelReport, QueryError> {
    let t0 = Instant::now();
    let existing = catalog.get_persisted_model(card_id).ok();
    let _storage_kind = normalize_storage_kind(options.storage_kind.as_deref(), "table")?;
    let (card, compiled, underlying_tables) =
        catalog.prepare_model_for_persistence(card_id, Dialect::Sqlite)?;
    let view_name = match options.target_table.as_deref() {
        Some(custom) if !custom.trim().is_empty() => validate_persist_table_name(custom)?,
        _ => match existing.as_ref() {
            Some(e) if !e.view_name.is_empty() => validate_persist_table_name(&e.view_name)?,
            _ => persisted_view_name_for_model(card.id, &card.name, Dialect::Sqlite),
        },
    };
    let definition_sql = inline_sql_literals_for_ddl(&compiled)?;

    let staging_name = staging_table_name_for(&view_name);
    let q_staging = Dialect::Sqlite.quote_ident(&staging_name);
    let q_view = Dialect::Sqlite.quote_ident(&view_name);
    let ddl = format!(
        "BEGIN IMMEDIATE;\n\
         DROP TABLE IF EXISTS {q_staging};\n\
         CREATE TABLE {q_staging} AS {definition_sql};\n\
         DROP TABLE IF EXISTS {q_view};\n\
         ALTER TABLE {q_staging} RENAME TO {q_view};\n\
         COMMIT;"
    );
    engine.execute_batch(&ddl)?;

    let output_columns = list_sqlite_table_columns(engine, &view_name)?;
    let row_count = count_sqlite_table_rows(engine, &view_name)?;
    let duration_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let next_refresh_count = existing
        .as_ref()
        .map(|e| e.refresh_count.saturating_add(1))
        .unwrap_or(1);

    let record = catalog.save_persisted_model_with_meta(
        card.id,
        card.database_id,
        "main",
        &view_name,
        "persisted",
        &definition_sql,
        &underlying_tables,
        &output_columns,
        row_count,
        None,
        "table",
        next_refresh_count,
        i64::try_from(duration_ms).unwrap_or(i64::MAX),
    )?;

    Ok(build_materialized_model_report(
        catalog,
        record,
        Dialect::Sqlite,
        true,
        duration_ms,
    ))
}

/// Materialize a Saved Model (`is_model = true`) into a dedicated schema-isolated PostgreSQL
/// `MATERIALIZED VIEW` and record its lineage/column metadata in the catalog.
pub fn persist_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
    schema_override: Option<&str>,
) -> Result<PersistedModelRecord, QueryError> {
    let t0 = Instant::now();
    let schema = validate_persist_schema(schema_override.unwrap_or(DEFAULT_PERSIST_SCHEMA))?;
    let (card, compiled, underlying_tables) =
        catalog.prepare_model_for_persistence(card_id, Dialect::Postgres)?;
    let view_name = persisted_view_name_for_model(card.id, &card.name, Dialect::Postgres);
    let definition_sql = inline_sql_literals_for_ddl(&compiled)?;

    let q_schema = Dialect::Postgres.quote_ident(&schema);
    let q_view = Dialect::Postgres.quote_ident(&view_name);
    let qualified = format!("{q_schema}.{q_view}");

    let ddl = format!(
        "CREATE SCHEMA IF NOT EXISTS {q_schema};\n\
         DROP TABLE IF EXISTS {qualified} CASCADE;\n\
         DROP MATERIALIZED VIEW IF EXISTS {qualified} CASCADE;\n\
         CREATE MATERIALIZED VIEW {qualified} AS {definition_sql};"
    );
    driver.execute_batch(&ddl)?;

    let output_columns = driver.list_relation_columns(&schema, &view_name)?;
    let row_count = driver.count_relation_rows(&schema, &view_name)?;
    let duration_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(i64::MAX);

    catalog.save_persisted_model_with_meta(
        card.id,
        card.database_id,
        &schema,
        &view_name,
        "persisted",
        &definition_sql,
        &underlying_tables,
        &output_columns,
        row_count,
        None,
        "materialized_view",
        1,
        duration_ms,
    )
}

/// Refresh an existing PostgreSQL persisted Saved Model (`REFRESH MATERIALIZED VIEW` for
/// materialized views, or atomic transactional staging-table swap for materialized summary tables)
/// and update its catalog row count, refresh count, and freshness timestamp.
pub fn refresh_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
) -> Result<PersistedModelRecord, QueryError> {
    let t0 = Instant::now();
    let existing = catalog.get_persisted_model(card_id)?;
    let schema = validate_persist_schema(&existing.schema_name)?;
    let view_name = validate_persist_table_name(&existing.view_name)?;
    let q_schema = Dialect::Postgres.quote_ident(&schema);
    let q_view = Dialect::Postgres.quote_ident(&view_name);
    let qualified = format!("{q_schema}.{q_view}");

    if existing.storage_kind == "table" {
        let staging_name = staging_table_name_for(&view_name);
        let q_staging = Dialect::Postgres.quote_ident(&staging_name);
        let qualified_staging = format!("{q_schema}.{q_staging}");
        let ddl = format!(
            "BEGIN;\n\
             DROP TABLE IF EXISTS {qualified_staging} CASCADE;\n\
             CREATE TABLE {qualified_staging} AS {};\n\
             DROP TABLE IF EXISTS {qualified} CASCADE;\n\
             ALTER TABLE {qualified_staging} RENAME TO {q_view};\n\
             COMMIT;",
            existing.definition_sql
        );
        driver.execute_batch(&ddl)?;
    } else {
        driver.execute_batch(&format!("REFRESH MATERIALIZED VIEW {qualified};"))?;
    }

    let output_columns = driver.list_relation_columns(&schema, &view_name)?;
    let row_count = driver.count_relation_rows(&schema, &view_name)?;
    let duration_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(i64::MAX);

    catalog.update_persisted_model_refresh_with_duration(
        card_id,
        &output_columns,
        row_count,
        None,
        duration_ms,
    )
}

/// Drop a persisted PostgreSQL `MATERIALIZED VIEW` or materialized summary table and remove its
/// catalog entry.
pub fn unpersist_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
) -> Result<(), QueryError> {
    let existing = catalog.get_persisted_model(card_id)?;
    let schema = validate_persist_schema(&existing.schema_name)?;
    let view_name = validate_persist_table_name(&existing.view_name)?;
    let q_schema = Dialect::Postgres.quote_ident(&schema);
    let q_view = Dialect::Postgres.quote_ident(&view_name);
    if existing.storage_kind == "table" {
        driver.execute_batch(&format!(
            "DROP TABLE IF EXISTS {q_schema}.{q_view} CASCADE;"
        ))?;
    } else {
        driver.execute_batch(&format!(
            "DROP MATERIALIZED VIEW IF EXISTS {q_schema}.{q_view} CASCADE;"
        ))?;
    }
    catalog.delete_persisted_model(card_id)
}

/// Materialize a Saved Model (`is_model = true`) into a dedicated cache table in SQLite and
/// record its metadata in the catalog (for offline/SQLite deployments).
pub fn persist_model_sqlite(
    catalog: &Catalog,
    engine: &SqliteEngine,
    card_id: i64,
) -> Result<PersistedModelRecord, QueryError> {
    let t0 = Instant::now();
    let (card, compiled, underlying_tables) =
        catalog.prepare_model_for_persistence(card_id, Dialect::Sqlite)?;
    let view_name = persisted_view_name_for_model(card.id, &card.name, Dialect::Sqlite);
    let definition_sql = inline_sql_literals_for_ddl(&compiled)?;

    let q_view = Dialect::Sqlite.quote_ident(&view_name);
    let ddl = format!(
        "DROP TABLE IF EXISTS {q_view};\n\
         CREATE TABLE {q_view} AS {definition_sql};"
    );
    engine.execute_batch(&ddl)?;

    let output_columns = list_sqlite_table_columns(engine, &view_name)?;
    let row_count = count_sqlite_table_rows(engine, &view_name)?;
    let duration_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(i64::MAX);

    catalog.save_persisted_model_with_meta(
        card.id,
        card.database_id,
        "main",
        &view_name,
        "persisted",
        &definition_sql,
        &underlying_tables,
        &output_columns,
        row_count,
        None,
        "table",
        1,
        duration_ms,
    )
}

/// Refresh an existing SQLite materialized model cache table atomically inside a transaction
/// using a staging table swap (`CREATE TABLE staging ...; DROP TABLE target; ALTER TABLE staging RENAME TO target`).
pub fn refresh_model_sqlite(
    catalog: &Catalog,
    engine: &SqliteEngine,
    card_id: i64,
) -> Result<PersistedModelRecord, QueryError> {
    let t0 = Instant::now();
    let existing = catalog.get_persisted_model(card_id)?;
    let view_name = validate_persist_table_name(&existing.view_name)?;
    let staging_name = staging_table_name_for(&view_name);
    let q_staging = Dialect::Sqlite.quote_ident(&staging_name);
    let q_view = Dialect::Sqlite.quote_ident(&view_name);
    let ddl = format!(
        "BEGIN IMMEDIATE;\n\
         DROP TABLE IF EXISTS {q_staging};\n\
         CREATE TABLE {q_staging} AS {};\n\
         DROP TABLE IF EXISTS {q_view};\n\
         ALTER TABLE {q_staging} RENAME TO {q_view};\n\
         COMMIT;",
        existing.definition_sql
    );
    engine.execute_batch(&ddl)?;

    let output_columns = list_sqlite_table_columns(engine, &view_name)?;
    let row_count = count_sqlite_table_rows(engine, &view_name)?;
    let duration_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(i64::MAX);
    catalog.update_persisted_model_refresh_with_duration(
        card_id,
        &output_columns,
        row_count,
        None,
        duration_ms,
    )
}

/// Drop a persisted SQLite model table and remove its catalog record.
pub fn unpersist_model_sqlite(
    catalog: &Catalog,
    engine: &SqliteEngine,
    card_id: i64,
) -> Result<(), QueryError> {
    let existing = catalog.get_persisted_model(card_id)?;
    let q_view = Dialect::Sqlite.quote_ident(&existing.view_name);
    engine.execute_batch(&format!("DROP TABLE IF EXISTS {q_view};"))?;
    catalog.delete_persisted_model(card_id)
}

fn list_sqlite_table_columns(
    engine: &SqliteEngine,
    table_name: &str,
) -> Result<Vec<String>, QueryError> {
    let q_tbl = Dialect::Sqlite.quote_ident(table_name);
    let mut stmt = engine
        .connection()
        .prepare(&format!("PRAGMA table_info({q_tbl})"))
        .map_err(|e| QueryError::Database(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| QueryError::Database(e.to_string()))?;
    let mut cols = Vec::new();
    for r in rows {
        cols.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
    }
    Ok(cols)
}

fn count_sqlite_table_rows(engine: &SqliteEngine, table_name: &str) -> Result<i64, QueryError> {
    let q_tbl = Dialect::Sqlite.quote_ident(table_name);
    engine
        .connection()
        .query_row(&format!("SELECT COUNT(*) FROM {q_tbl}"), [], |r| r.get(0))
        .map_err(|e| QueryError::Database(e.to_string()))
}

/// Check whether a persisted model exposes every column required to apply all active row-level
/// sandboxes directly on top of the materialized view (if not, the query planner safely falls
/// back to compiling the live sandboxed CTE so zero cross-tenant leakage can ever occur).
pub fn persisted_view_supports_sandboxes(
    output_columns: &[String],
    sandboxes: &[crate::sandbox::ActiveSandbox],
) -> bool {
    if sandboxes.is_empty() {
        return true;
    }
    let cols_lower: BTreeSet<String> = output_columns
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect();
    sandboxes
        .iter()
        .all(|sb| cols_lower.contains(&sb.column_name.trim().to_ascii_lowercase()))
}
