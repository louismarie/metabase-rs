use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::types::{CompiledSql, SqlValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Supported dynamic SQL column-level PII masking & redaction strategies.
///
/// Ordered from least restrictive to most restrictive so multi-group conflict resolution
/// deterministically enforces the strictest policy (`RedactNull > Sha256Hash > Last4 > EmailMask`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskingStrategy {
    EmailMask,
    Last4,
    Sha256Hash,
    RedactNull,
}

impl MaskingStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmailMask => "email_mask",
            Self::Last4 => "last4",
            Self::Sha256Hash => "sha256_hash",
            Self::RedactNull => "redact_null",
        }
    }

    pub fn from_str_strategy(raw: &str) -> Result<Self, QueryError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "email_mask" | "email-mask" | "email" => Ok(Self::EmailMask),
            "last4" | "last_4" | "last-4" => Ok(Self::Last4),
            "sha256_hash" | "sha256-hash" | "sha256" => Ok(Self::Sha256Hash),
            "redact_null" | "redact-null" | "null" | "redact" => Ok(Self::RedactNull),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported masking strategy '{other}': expected email_mask, last4, sha256_hash, or redact_null"
            ))),
        }
    }
}

/// Persistent per-group column-level PII masking policy configured on `(database_id, table_name, column_name)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ColumnMaskingPolicy {
    pub group_id: i64,
    pub database_id: i64,
    pub table_name: String,
    pub column_name: String,
    pub strategy: MaskingStrategy,
    #[serde(default)]
    pub salt: Option<String>,
}

/// Resolved active column mask enforced for a concrete user's query execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveColumnMask {
    pub table_name: String,
    pub column_name: String,
    pub strategy: MaskingStrategy,
    #[serde(default)]
    pub salt: Option<String>,
}

/// Deterministic prefix used for masked physical table CTEs in MBQL compilation.
pub const MASKED_CTE_PREFIX: &str = "__mb_masked_";

/// Return the deterministic CTE name for a masked physical table.
pub fn masked_cte_name(table_name: &str) -> String {
    format!("{MASKED_CTE_PREFIX}{table_name}")
}

/// Compile a single column reference into a parameterized SQL masking expression for the target
/// dialect, pushing all bound parameter literals into `params` in exact left-to-right order.
///
/// `param_offset` is added to 1-based PostgreSQL `$N` placeholder indices so this function works
/// both standalone and embedded inside multi-CTE queries.
pub fn compile_masked_column_expr(
    col_sql: &str,
    strategy: MaskingStrategy,
    salt: Option<&str>,
    dialect: Dialect,
    params: &mut Vec<SqlValue>,
    param_offset: usize,
) -> String {
    let mut bind = |val: SqlValue| -> String {
        let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &val);
        params.push(val);
        ph
    };

    match strategy {
        MaskingStrategy::EmailMask => match dialect {
            Dialect::Postgres => {
                let at_ph = bind(SqlValue::Text("@".to_string()));
                let stars_ph = bind(SqlValue::Text("***".to_string()));
                format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     WHEN STRPOS(CAST({col_sql} AS TEXT), CAST({at_ph} AS TEXT)) > 1 THEN \
                     CONCAT(LEFT(CAST({col_sql} AS TEXT), 1), CAST({stars_ph} AS TEXT), SUBSTRING(CAST({col_sql} AS TEXT) FROM STRPOS(CAST({col_sql} AS TEXT), CAST({at_ph} AS TEXT)))) \
                     WHEN LENGTH(CAST({col_sql} AS TEXT)) > 0 THEN \
                     CONCAT(LEFT(CAST({col_sql} AS TEXT), 1), CAST({stars_ph} AS TEXT)) \
                     ELSE CAST({stars_ph} AS TEXT) END"
                )
            }
            Dialect::Sqlite => {
                let at_1 = bind(SqlValue::Text("@".to_string()));
                let stars_1 = bind(SqlValue::Text("***".to_string()));
                let at_2 = bind(SqlValue::Text("@".to_string()));
                let stars_2 = bind(SqlValue::Text("***".to_string()));
                let stars_3 = bind(SqlValue::Text("***".to_string()));
                format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     WHEN INSTR(CAST({col_sql} AS TEXT), {at_1}) > 1 THEN \
                     SUBSTR(CAST({col_sql} AS TEXT), 1, 1) || {stars_1} || SUBSTR(CAST({col_sql} AS TEXT), INSTR(CAST({col_sql} AS TEXT), {at_2})) \
                     WHEN LENGTH(CAST({col_sql} AS TEXT)) > 0 THEN \
                     SUBSTR(CAST({col_sql} AS TEXT), 1, 1) || {stars_2} \
                     ELSE {stars_3} END"
                )
            }
            Dialect::Mysql => {
                let at_1 = bind(SqlValue::Text("@".to_string()));
                let stars_1 = bind(SqlValue::Text("***".to_string()));
                let at_2 = bind(SqlValue::Text("@".to_string()));
                let stars_2 = bind(SqlValue::Text("***".to_string()));
                let stars_3 = bind(SqlValue::Text("***".to_string()));
                format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     WHEN LOCATE({at_1}, CAST({col_sql} AS CHAR)) > 1 THEN \
                     CONCAT(LEFT(CAST({col_sql} AS CHAR), 1), {stars_1}, SUBSTRING(CAST({col_sql} AS CHAR), LOCATE({at_2}, CAST({col_sql} AS CHAR)))) \
                     WHEN CHAR_LENGTH(CAST({col_sql} AS CHAR)) > 0 THEN \
                     CONCAT(LEFT(CAST({col_sql} AS CHAR), 1), {stars_2}) \
                     ELSE {stars_3} END"
                )
            }
            Dialect::ClickHouse => {
                let at_1 = bind(SqlValue::Text("@".to_string()));
                let stars_1 = bind(SqlValue::Text("***".to_string()));
                let at_2 = bind(SqlValue::Text("@".to_string()));
                let stars_2 = bind(SqlValue::Text("***".to_string()));
                let stars_3 = bind(SqlValue::Text("***".to_string()));
                format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     WHEN position(toString({col_sql}), {at_1}) > 1 THEN \
                     concat(substring(toString({col_sql}), 1, 1), {stars_1}, substring(toString({col_sql}), position(toString({col_sql}), {at_2}))) \
                     WHEN length(toString({col_sql})) > 0 THEN \
                     concat(substring(toString({col_sql}), 1, 1), {stars_2}) \
                     ELSE {stars_3} END"
                )
            }
            Dialect::Snowflake => {
                let at_ph = bind(SqlValue::Text("@".to_string()));
                let stars_ph = bind(SqlValue::Text("***".to_string()));
                format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     WHEN POSITION({at_ph}, CAST({col_sql} AS VARCHAR)) > 1 THEN \
                     CONCAT(LEFT(CAST({col_sql} AS VARCHAR), 1), {stars_ph}, SUBSTRING(CAST({col_sql} AS VARCHAR), POSITION({at_ph}, CAST({col_sql} AS VARCHAR)))) \
                     WHEN LENGTH(CAST({col_sql} AS VARCHAR)) > 0 THEN \
                     CONCAT(LEFT(CAST({col_sql} AS VARCHAR), 1), {stars_ph}) \
                     ELSE {stars_ph} END"
                )
            }
            Dialect::BigQuery => {
                let at_ph = bind(SqlValue::Text("@".to_string()));
                let stars_ph = bind(SqlValue::Text("***".to_string()));
                format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     WHEN STRPOS(CAST({col_sql} AS STRING), {at_ph}) > 1 THEN \
                     CONCAT(SUBSTR(CAST({col_sql} AS STRING), 1, 1), {stars_ph}, SUBSTR(CAST({col_sql} AS STRING), STRPOS(CAST({col_sql} AS STRING), {at_ph}))) \
                     WHEN LENGTH(CAST({col_sql} AS STRING)) > 0 THEN \
                     CONCAT(SUBSTR(CAST({col_sql} AS STRING), 1, 1), {stars_ph}) \
                     ELSE {stars_ph} END"
                )
            }
        },
        MaskingStrategy::Last4 => {
            let prefix_ph = bind(SqlValue::Text("****".to_string()));
            match dialect {
                Dialect::Postgres => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE CONCAT(CAST({prefix_ph} AS TEXT), RIGHT(CAST({col_sql} AS TEXT), 4)) END"
                ),
                Dialect::Sqlite => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE {prefix_ph} || SUBSTR(CAST({col_sql} AS TEXT), -4) END"
                ),
                Dialect::Mysql => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE CONCAT({prefix_ph}, RIGHT(CAST({col_sql} AS CHAR), 4)) END"
                ),
                Dialect::ClickHouse => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE concat({prefix_ph}, right(toString({col_sql}), 4)) END"
                ),
                Dialect::Snowflake => format!(
                    "IFF({col_sql} IS NULL, NULL, CONCAT({prefix_ph}, RIGHT(CAST({col_sql} AS VARCHAR), 4)))"
                ),
                Dialect::BigQuery => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE CONCAT({prefix_ph}, RIGHT(CAST({col_sql} AS STRING), 4)) END"
                ),
            }
        }
        MaskingStrategy::Sha256Hash => {
            let salt_ph = bind(SqlValue::Text(salt.unwrap_or("").to_string()));
            match dialect {
                Dialect::Postgres => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE encode(sha256(convert_to(CONCAT(CAST({salt_ph} AS TEXT), CAST({col_sql} AS TEXT)), 'UTF8')), 'hex') END"
                ),
                Dialect::Sqlite => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE SHA256_HEX({salt_ph} || CAST({col_sql} AS TEXT)) END"
                ),
                Dialect::Mysql => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE SHA2(CONCAT({salt_ph}, CAST({col_sql} AS CHAR)), 256) END"
                ),
                Dialect::ClickHouse => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE lower(hex(SHA256(concat({salt_ph}, toString({col_sql}))))) END"
                ),
                Dialect::Snowflake => format!(
                    "IFF({col_sql} IS NULL, NULL, SHA2(CONCAT({salt_ph}, CAST({col_sql} AS VARCHAR)), 256))"
                ),
                Dialect::BigQuery => format!(
                    "CASE WHEN {col_sql} IS NULL THEN NULL \
                     ELSE TO_HEX(SHA256(CONCAT({salt_ph}, CAST({col_sql} AS STRING)))) END"
                ),
            }
        }
        MaskingStrategy::RedactNull => match dialect {
            Dialect::Postgres | Dialect::Sqlite => "CAST(NULL AS TEXT)".to_string(),
            Dialect::Mysql => "CAST(NULL AS CHAR)".to_string(),
            Dialect::ClickHouse => "CAST(NULL AS Nullable(String))".to_string(),
            Dialect::Snowflake => "CAST(NULL AS VARCHAR)".to_string(),
            Dialect::BigQuery => "CAST(NULL AS STRING)".to_string(),
        },
    }
}

/// Build a masked source CTE (`SELECT ... FROM <source_relation>`) for a single physical table,
/// applying active masks to matching columns while leaving unmasked columns untouched.
pub fn build_masked_table_select(
    source_relation_sql: &str,
    columns: &[String],
    table_masks: &BTreeMap<String, ActiveColumnMask>,
    dialect: Dialect,
    params: &mut Vec<SqlValue>,
    param_offset: usize,
) -> Result<String, QueryError> {
    if columns.is_empty() {
        return Err(QueryError::InvalidMbql(format!(
            "cannot apply column masking to table {source_relation_sql} without introspected columns"
        )));
    }

    let mut select_items = Vec::with_capacity(columns.len());
    for col in columns {
        let qcol = dialect.quote_ident(col);
        if let Some(mask) = table_masks.get(&col.to_ascii_lowercase()) {
            let expr = compile_masked_column_expr(
                &qcol,
                mask.strategy,
                mask.salt.as_deref(),
                dialect,
                params,
                param_offset,
            );
            select_items.push(format!("{expr} AS {qcol}"));
        } else {
            select_items.push(qcol);
        }
    }

    Ok(format!(
        "SELECT {} FROM {source_relation_sql}",
        select_items.join(", ")
    ))
}

/// Merge multiple group masking policies on the same `(table, column)` using strictness precedence
/// (`RedactNull > Sha256Hash > Last4 > EmailMask`). Output is deterministically sorted.
pub fn resolve_strictest_masks(policies: &[ColumnMaskingPolicy]) -> Vec<ActiveColumnMask> {
    let mut merged: BTreeMap<(String, String), ActiveColumnMask> = BTreeMap::new();
    for p in policies {
        let key = (
            p.table_name.trim().to_ascii_lowercase(),
            p.column_name.trim().to_ascii_lowercase(),
        );
        let candidate = ActiveColumnMask {
            table_name: p.table_name.trim().to_string(),
            column_name: p.column_name.trim().to_string(),
            strategy: p.strategy,
            salt: p.salt.clone(),
        };
        match merged.get(&key) {
            Some(existing) if existing.strategy > candidate.strategy => {}
            Some(existing)
                if existing.strategy == candidate.strategy
                    && existing.salt.as_deref().unwrap_or("")
                        <= candidate.salt.as_deref().unwrap_or("") => {}
            _ => {
                merged.insert(key, candidate);
            }
        }
    }
    merged.into_values().collect()
}

/// Group active column masks by lowercase table name -> (lowercase column name -> `ActiveColumnMask`).
pub fn group_masks_by_table(
    masks: &[ActiveColumnMask],
) -> BTreeMap<String, BTreeMap<String, ActiveColumnMask>> {
    let mut by_table: BTreeMap<String, BTreeMap<String, ActiveColumnMask>> = BTreeMap::new();
    for m in masks {
        let tbl_key = m.table_name.trim().to_ascii_lowercase();
        let col_key = m.column_name.trim().to_ascii_lowercase();
        let entry = by_table.entry(tbl_key).or_default();
        match entry.get(&col_key) {
            Some(existing) if existing.strategy > m.strategy => {}
            _ => {
                entry.insert(col_key, m.clone());
            }
        }
    }
    by_table
}

/// Detect whether a native SQL query tries to bypass a masking CTE by explicitly referencing
/// a masked table with a schema prefix (e.g. `public.customers` or `main.customers`).
pub fn check_native_mask_schema_bypass(
    sql: &str,
    masks: &[ActiveColumnMask],
) -> Result<(), QueryError> {
    if masks.is_empty() {
        return Ok(());
    }
    let masked_tables: BTreeSet<String> = masks
        .iter()
        .map(|m| m.table_name.trim().to_ascii_lowercase())
        .collect();
    let lower = sql.to_ascii_lowercase();
    for tbl in &masked_tables {
        for schema in ["public", "main", "pg_catalog"] {
            let plain = format!("{schema}.{tbl}");
            let quoted_both = format!("\"{schema}\".\"{tbl}\"");
            let quoted_tbl = format!("{schema}.\"{tbl}\"");
            let quoted_sch = format!("\"{schema}\".{tbl}");
            if lower.contains(&plain)
                || lower.contains(&quoted_both)
                || lower.contains(&quoted_tbl)
                || lower.contains(&quoted_sch)
            {
                return Err(QueryError::Forbidden(format!(
                    "explicit schema-qualified reference to masked table '{schema}.{tbl}' is forbidden by PII masking policy"
                )));
            }
        }
    }
    Ok(())
}

/// Prepend schema-qualified shadowing CTEs (`WITH "customers" AS (SELECT ... FROM "public"."customers")`)
/// to a native SQL query so masked columns are transformed directly inside the database engine
/// before the native SQL query executes.
///
/// Note: returns `(cte_prefix_sql, cte_params)` where `cte_params` occupy positions `1..=cte_params.len()`,
/// allowing callers to compile the native SQL at `param_offset = cte_params.len()` and merge cleanly.
pub fn build_native_masking_ctes(
    masks: &[ActiveColumnMask],
    table_columns: &BTreeMap<String, Vec<String>>,
    table_schemas: &BTreeMap<String, Option<String>>,
    dialect: Dialect,
    param_offset: usize,
) -> Result<(Vec<String>, Vec<SqlValue>), QueryError> {
    if masks.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let grouped = group_masks_by_table(masks);
    let mut ctes = Vec::with_capacity(grouped.len());
    let mut params = Vec::new();

    for (tbl_lower, col_masks) in &grouped {
        let Some(cols) = table_columns.get(tbl_lower) else {
            return Err(QueryError::Forbidden(format!(
                "cannot enforce PII masking policy on unintrospected table '{tbl_lower}'; run schema sync first"
            )));
        };
        let canonical_table = col_masks
            .values()
            .next()
            .map(|m| m.table_name.as_str())
            .unwrap_or(tbl_lower.as_str());
        let schema_name = table_schemas
            .get(tbl_lower)
            .and_then(|s| s.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(match dialect {
                Dialect::Postgres => "public",
                Dialect::Sqlite => "main",
                Dialect::Mysql | Dialect::BigQuery => "",
                Dialect::ClickHouse => "default",
                Dialect::Snowflake => "PUBLIC",
            });
        let source_rel = if schema_name.is_empty() {
            dialect.quote_ident(canonical_table)
        } else {
            format!(
                "{}.{}",
                dialect.quote_ident(schema_name),
                dialect.quote_ident(canonical_table)
            )
        };
        let cte_select = build_masked_table_select(
            &source_rel,
            cols,
            col_masks,
            dialect,
            &mut params,
            param_offset,
        )?;
        ctes.push(format!(
            "{} AS ({cte_select})",
            dialect.quote_ident(canonical_table)
        ));
    }

    Ok((ctes, params))
}

/// Attach pre-built masking CTEs (`ctes`, `cte_params`) to a compiled native SQL statement whose
/// placeholders were already compiled starting at `param_offset = cte_params.len()`.
pub fn attach_masking_ctes_to_native_sql(
    ctes: &[String],
    cte_params: Vec<SqlValue>,
    native_compiled: CompiledSql,
) -> CompiledSql {
    if ctes.is_empty() {
        return native_compiled;
    }
    let trimmed = native_compiled.sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    let combined_sql = if upper.starts_with("WITH RECURSIVE ") {
        let rest = trimmed.get(15..).unwrap_or(trimmed).trim_start();
        format!("WITH RECURSIVE {}, {rest}", ctes.join(", "))
    } else if upper.starts_with("WITH ") {
        let rest = trimmed.get(5..).unwrap_or(trimmed).trim_start();
        format!("WITH {}, {rest}", ctes.join(", "))
    } else {
        format!("WITH {} {trimmed}", ctes.join(", "))
    };
    let mut combined_params = cte_params;
    combined_params.extend(native_compiled.params);
    CompiledSql {
        dialect: native_compiled.dialect,
        sql: combined_sql,
        params: combined_params,
    }
}

/// Produce a deterministic cache-key suffix representing all active PII masking policies so
/// masked users NEVER share cached query results with unmasked users (or differently masked groups).
pub fn masking_cache_fingerprint(masks: &[ActiveColumnMask]) -> String {
    if masks.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = masks
        .iter()
        .map(|m| {
            let salt_part = m.salt.as_deref().unwrap_or("");
            format!(
                "{}.{}={}[{}]",
                m.table_name.to_ascii_lowercase(),
                m.column_name.to_ascii_lowercase(),
                m.strategy.as_str(),
                salt_part
            )
        })
        .collect();
    parts.sort();
    format!("|mask:{}", parts.join(";"))
}

/// Apply a `MaskingStrategy` in pure Rust (used for deterministic verification and unit testing).
pub fn mask_value_in_rust(
    val: Option<&str>,
    strategy: MaskingStrategy,
    salt: Option<&str>,
) -> Option<String> {
    let raw = val?;
    match strategy {
        MaskingStrategy::EmailMask => {
            if let Some(at_pos) = raw.find('@') {
                if at_pos >= 1 {
                    let first = raw.chars().next().unwrap_or('*');
                    let domain = raw.get(at_pos..).unwrap_or("");
                    return Some(format!("{first}***{domain}"));
                }
            }
            if let Some(first) = raw.chars().next() {
                Some(format!("{first}***"))
            } else {
                Some("***".to_string())
            }
        }
        MaskingStrategy::Last4 => {
            let chars: Vec<char> = raw.chars().collect();
            let start = chars.len().saturating_sub(4);
            let tail: String = chars.get(start..).unwrap_or(&[]).iter().collect();
            Some(format!("****{tail}"))
        }
        MaskingStrategy::Sha256Hash => {
            let prefixed = format!("{}{raw}", salt.unwrap_or(""));
            let digest = crate::security::sha256(prefixed.as_bytes());
            Some(crate::security::hex_encode(&digest))
        }
        MaskingStrategy::RedactNull => None,
    }
}
