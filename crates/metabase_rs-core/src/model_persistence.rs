use crate::catalog::Catalog;
use crate::dialect::Dialect;
use crate::engine::SqliteEngine;
use crate::error::QueryError;
use crate::postgres_driver::PostgresDriver;
use crate::types::{CompiledSql, SqlValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Default dedicated PostgreSQL schema isolating materialized model views from base tables.
pub const DEFAULT_PERSIST_SCHEMA: &str = "metabase_cache";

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
/// SQL literals so a parameterized model query can be materialized via `CREATE MATERIALIZED VIEW`.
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

/// Materialize a Saved Model (`is_model = true`) into a dedicated schema-isolated PostgreSQL
/// `MATERIALIZED VIEW` and record its lineage/column metadata in the catalog.
pub fn persist_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
    schema_override: Option<&str>,
) -> Result<PersistedModelRecord, QueryError> {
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
         DROP MATERIALIZED VIEW IF EXISTS {qualified} CASCADE;\n\
         CREATE MATERIALIZED VIEW {qualified} AS {definition_sql};"
    );
    driver.execute_batch(&ddl)?;

    let output_columns = driver.list_relation_columns(&schema, &view_name)?;
    let row_count = driver.count_relation_rows(&schema, &view_name)?;

    catalog.save_persisted_model(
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
    )
}

/// Refresh an existing PostgreSQL `MATERIALIZED VIEW` backing a persisted Saved Model via
/// `REFRESH MATERIALIZED VIEW` and update its catalog row count & timestamp.
pub fn refresh_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
) -> Result<PersistedModelRecord, QueryError> {
    let existing = catalog.get_persisted_model(card_id)?;
    let schema = validate_persist_schema(&existing.schema_name)?;
    let q_schema = Dialect::Postgres.quote_ident(&schema);
    let q_view = Dialect::Postgres.quote_ident(&existing.view_name);
    let qualified = format!("{q_schema}.{q_view}");

    driver.execute_batch(&format!("REFRESH MATERIALIZED VIEW {qualified};"))?;
    let output_columns = driver.list_relation_columns(&schema, &existing.view_name)?;
    let row_count = driver.count_relation_rows(&schema, &existing.view_name)?;

    catalog.update_persisted_model_refresh(card_id, &output_columns, row_count, None)
}

/// Drop a persisted PostgreSQL `MATERIALIZED VIEW` and remove its catalog entry.
pub fn unpersist_model_postgres(
    catalog: &Catalog,
    driver: &PostgresDriver,
    card_id: i64,
) -> Result<(), QueryError> {
    let existing = catalog.get_persisted_model(card_id)?;
    let schema = validate_persist_schema(&existing.schema_name)?;
    let q_schema = Dialect::Postgres.quote_ident(&schema);
    let q_view = Dialect::Postgres.quote_ident(&existing.view_name);
    driver.execute_batch(&format!(
        "DROP MATERIALIZED VIEW IF EXISTS {q_schema}.{q_view} CASCADE;"
    ))?;
    catalog.delete_persisted_model(card_id)
}

/// Materialize a Saved Model (`is_model = true`) into a dedicated cache table in SQLite and
/// record its metadata in the catalog (for offline/SQLite deployments).
pub fn persist_model_sqlite(
    catalog: &Catalog,
    engine: &SqliteEngine,
    card_id: i64,
) -> Result<PersistedModelRecord, QueryError> {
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

    catalog.save_persisted_model(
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
    )
}

/// Refresh an existing SQLite materialized model cache table atomically inside a transaction.
pub fn refresh_model_sqlite(
    catalog: &Catalog,
    engine: &SqliteEngine,
    card_id: i64,
) -> Result<PersistedModelRecord, QueryError> {
    let existing = catalog.get_persisted_model(card_id)?;
    let q_view = Dialect::Sqlite.quote_ident(&existing.view_name);
    let ddl = format!(
        "BEGIN IMMEDIATE;\n\
         DROP TABLE IF EXISTS {q_view};\n\
         CREATE TABLE {q_view} AS {};\n\
         COMMIT;",
        existing.definition_sql
    );
    engine.execute_batch(&ddl)?;

    let output_columns = list_sqlite_table_columns(engine, &existing.view_name)?;
    let row_count = count_sqlite_table_rows(engine, &existing.view_name)?;
    catalog.update_persisted_model_refresh(card_id, &output_columns, row_count, None)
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
