use crate::catalog::{Catalog, UserRecord};
use crate::dialect::Dialect;
use crate::engine::{DatasetColumn, DatasetResponse, QueryDriver, SqliteEngine};
use crate::error::QueryError;
use crate::mbql::compile_mbql;
use crate::security::{hex_encode, sha256};
use crate::types::CompiledSql;
use rusqlite::params_from_iter;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Default safety cap per federated side to prevent unbounded memory materialization.
pub const DEFAULT_FEDERATED_MAX_ROWS: usize = 50_000;

/// One authorized source leg (left or right) of a cross-database federated query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedSourceSpec {
    pub database: i64,
    #[serde(default)]
    pub alias: Option<String>,
    pub query: Value,
}

/// Join definition combining the materialized left and right federated result sets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederatedJoinSpec {
    #[serde(default = "default_join_strategy")]
    pub strategy: String,
    pub left_column: String,
    pub right_column: String,
}

fn default_join_strategy() -> String {
    "left-join".to_string()
}

/// Complete request payload for `POST /api/dataset/federated`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedQueryRequest {
    pub left: FederatedSourceSpec,
    pub right: FederatedSourceSpec,
    pub join: FederatedJoinSpec,
    #[serde(default)]
    pub select: Option<Vec<String>>,
    #[serde(default)]
    pub filter: Option<Value>,
    #[serde(default)]
    pub aggregation: Option<Vec<Value>>,
    #[serde(default)]
    pub breakout: Option<Vec<Value>>,
    #[serde(default, rename = "order-by")]
    pub order_by: Option<Vec<Value>>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub max_rows_per_side: Option<usize>,
}

/// Unified response returned by `execute_federated_query` and `POST /api/dataset/federated`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedDatasetResponse {
    pub data: crate::engine::DatasetData,
    pub row_count: usize,
    pub status: String,
    pub running_time: u64,
    pub left_database_id: i64,
    pub right_database_id: i64,
    pub left_row_count: usize,
    pub right_row_count: usize,
    pub left_sql: String,
    pub right_sql: String,
    pub federated_sql: String,
    pub left_sandboxes_applied: usize,
    pub right_sandboxes_applied: usize,
    pub left_masks_applied: usize,
    pub right_masks_applied: usize,
    pub cache_key: String,
}

fn validate_fed_ident(name: &str, label: &str) -> Result<String, QueryError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidMbql(format!("{label} cannot be empty")));
    }
    if trimmed.len() > 63 || trimmed.contains('\0') {
        return Err(QueryError::InvalidMbql(format!(
            "invalid {label} '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

fn join_strategy_sql(strategy: &str) -> Result<&'static str, QueryError> {
    match strategy.trim().to_ascii_lowercase().as_str() {
        "inner" | "inner-join" => Ok("INNER JOIN"),
        "left" | "left-join" | "left-outer-join" => Ok("LEFT JOIN"),
        "right" | "right-join" | "right-outer-join" => Ok("RIGHT JOIN"),
        "full" | "full-join" | "full-outer-join" => Ok("FULL OUTER JOIN"),
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported federated join strategy '{other}': expected inner-join, left-join, right-join, or full-join"
        ))),
    }
}

fn sqlite_column_type_from_metabase(base_type: &str) -> &'static str {
    match base_type {
        "type/Integer" | "type/BigInteger" | "type/Boolean" => "INTEGER",
        "type/Float" | "type/Decimal" => "REAL",
        _ => "TEXT",
    }
}

fn json_value_to_rusqlite(val: &Value) -> rusqlite::types::Value {
    match val {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                rusqlite::types::Value::Integer(i)
            } else if let Some(f) = n.as_f64() {
                rusqlite::types::Value::Real(f)
            } else {
                rusqlite::types::Value::Text(n.to_string())
            }
        }
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        other => rusqlite::types::Value::Text(other.to_string()),
    }
}

fn materialize_dataset_into_sqlite(
    engine: &SqliteEngine,
    table_name: &str,
    dataset: &DatasetResponse,
    max_rows: usize,
) -> Result<Vec<String>, QueryError> {
    if dataset.data.rows.len() > max_rows {
        return Err(QueryError::PayloadTooLarge(format!(
            "federated side '{table_name}' returned {} rows, exceeding cap of {max_rows}",
            dataset.data.rows.len()
        )));
    }
    if dataset.data.cols.is_empty() {
        return Err(QueryError::InvalidMbql(format!(
            "federated side '{table_name}' returned zero columns"
        )));
    }

    // Deduplicate any duplicate column names deterministically.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut col_names: Vec<String> = Vec::with_capacity(dataset.data.cols.len());
    let mut col_defs: Vec<String> = Vec::with_capacity(dataset.data.cols.len());

    for (idx, col) in dataset.data.cols.iter().enumerate() {
        let base = if col.name.trim().is_empty() {
            format!("col_{idx}")
        } else {
            col.name.trim().to_string()
        };
        let mut unique = base.clone();
        let mut suffix = 2usize;
        while !seen.insert(unique.to_ascii_lowercase()) {
            unique = format!("{base}_{suffix}");
            suffix += 1;
        }
        let sql_ty = sqlite_column_type_from_metabase(&col.base_type);
        col_defs.push(format!("{} {sql_ty}", Dialect::Sqlite.quote_ident(&unique)));
        col_names.push(unique);
    }

    let q_tbl = Dialect::Sqlite.quote_ident(table_name);
    let create_sql = format!("CREATE TABLE {q_tbl} ({});", col_defs.join(", "));
    engine.execute_batch(&create_sql)?;

    if !dataset.data.rows.is_empty() {
        let placeholders: Vec<&str> = vec!["?"; col_names.len()];
        let quoted_cols: Vec<String> = col_names
            .iter()
            .map(|c| Dialect::Sqlite.quote_ident(c))
            .collect();
        let insert_sql = format!(
            "INSERT INTO {q_tbl} ({}) VALUES ({})",
            quoted_cols.join(", "),
            placeholders.join(", ")
        );
        engine.execute_batch("BEGIN IMMEDIATE;")?;
        let insert_res: Result<(), QueryError> = (|| {
            let mut stmt = engine
                .connection()
                .prepare(&insert_sql)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for row in &dataset.data.rows {
                let mut bound = Vec::with_capacity(col_names.len());
                for i in 0..col_names.len() {
                    let v = row.get(i).unwrap_or(&Value::Null);
                    bound.push(json_value_to_rusqlite(v));
                }
                stmt.execute(params_from_iter(bound.iter()))
                    .map_err(|e| QueryError::Database(e.to_string()))?;
            }
            Ok(())
        })();
        if let Err(err) = insert_res {
            let _ = engine.execute_batch("ROLLBACK;");
            return Err(err);
        }
        engine.execute_batch("COMMIT;")?;
    }

    Ok(col_names)
}

fn find_column_ci(cols: &[String], requested: &str) -> Option<String> {
    cols.iter()
        .find(|c| c.eq_ignore_ascii_case(requested.trim()))
        .cloned()
}

/// Build the projection list of the joined CTE (`SELECT ... FROM "left" JOIN "right" ON ...`).
fn build_joined_projection(
    left_alias: &str,
    right_alias: &str,
    left_cols: &[String],
    right_cols: &[String],
    explicit_select: Option<&[String]>,
) -> Result<(Vec<String>, BTreeMap<String, String>), QueryError> {
    let ql = Dialect::Sqlite.quote_ident(left_alias);
    let qr = Dialect::Sqlite.quote_ident(right_alias);
    let mut items = Vec::new();
    let mut output_col_map: BTreeMap<String, String> = BTreeMap::new();
    let mut used_out_names: BTreeSet<String> = BTreeSet::new();

    if let Some(selected) = explicit_select {
        if selected.is_empty() {
            return Err(QueryError::InvalidMbql(
                "federated 'select' array cannot be empty".into(),
            ));
        }
        for spec in selected {
            let trimmed = spec.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((prefix, col_part)) = trimmed.split_once('.') {
                if prefix.eq_ignore_ascii_case(left_alias) {
                    let actual = find_column_ci(left_cols, col_part).ok_or_else(|| {
                        QueryError::InvalidMbql(format!(
                            "column '{col_part}' not found on left federated side '{left_alias}'"
                        ))
                    })?;
                    let mut out_name = actual.clone();
                    if !used_out_names.insert(out_name.to_ascii_lowercase()) {
                        out_name = format!("{left_alias}.{actual}");
                        used_out_names.insert(out_name.to_ascii_lowercase());
                    }
                    let qa = Dialect::Sqlite.quote_ident(&actual);
                    let qo = Dialect::Sqlite.quote_ident(&out_name);
                    items.push(format!("{ql}.{qa} AS {qo}"));
                    output_col_map.insert(out_name.to_ascii_lowercase(), out_name);
                } else if prefix.eq_ignore_ascii_case(right_alias) {
                    let actual = find_column_ci(right_cols, col_part).ok_or_else(|| {
                        QueryError::InvalidMbql(format!(
                            "column '{col_part}' not found on right federated side '{right_alias}'"
                        ))
                    })?;
                    let mut out_name = actual.clone();
                    if !used_out_names.insert(out_name.to_ascii_lowercase()) {
                        out_name = format!("{right_alias}.{actual}");
                        used_out_names.insert(out_name.to_ascii_lowercase());
                    }
                    let qa = Dialect::Sqlite.quote_ident(&actual);
                    let qo = Dialect::Sqlite.quote_ident(&out_name);
                    items.push(format!("{qr}.{qa} AS {qo}"));
                    output_col_map.insert(out_name.to_ascii_lowercase(), out_name);
                } else {
                    return Err(QueryError::InvalidMbql(format!(
                        "unknown federated side alias '{prefix}' in select '{trimmed}'"
                    )));
                }
            } else if let Some(actual) = find_column_ci(left_cols, trimmed) {
                let mut out_name = actual.clone();
                if !used_out_names.insert(out_name.to_ascii_lowercase()) {
                    out_name = format!("{left_alias}.{actual}");
                    used_out_names.insert(out_name.to_ascii_lowercase());
                }
                let qa = Dialect::Sqlite.quote_ident(&actual);
                let qo = Dialect::Sqlite.quote_ident(&out_name);
                items.push(format!("{ql}.{qa} AS {qo}"));
                output_col_map.insert(out_name.to_ascii_lowercase(), out_name);
            } else if let Some(actual) = find_column_ci(right_cols, trimmed) {
                let mut out_name = actual.clone();
                if !used_out_names.insert(out_name.to_ascii_lowercase()) {
                    out_name = format!("{right_alias}.{actual}");
                    used_out_names.insert(out_name.to_ascii_lowercase());
                }
                let qa = Dialect::Sqlite.quote_ident(&actual);
                let qo = Dialect::Sqlite.quote_ident(&out_name);
                items.push(format!("{qr}.{qa} AS {qo}"));
                output_col_map.insert(out_name.to_ascii_lowercase(), out_name);
            } else {
                return Err(QueryError::InvalidMbql(format!(
                    "column '{trimmed}' not found in either federated source"
                )));
            }
        }
    } else {
        for col in left_cols {
            let out_name = col.clone();
            used_out_names.insert(out_name.to_ascii_lowercase());
            let qc = Dialect::Sqlite.quote_ident(col);
            items.push(format!("{ql}.{qc} AS {qc}"));
            output_col_map.insert(out_name.to_ascii_lowercase(), out_name);
        }
        for col in right_cols {
            let mut out_name = col.clone();
            if !used_out_names.insert(out_name.to_ascii_lowercase()) {
                out_name = format!("{right_alias}.{col}");
                used_out_names.insert(out_name.to_ascii_lowercase());
            }
            let qc = Dialect::Sqlite.quote_ident(col);
            let qo = Dialect::Sqlite.quote_ident(&out_name);
            items.push(format!("{qr}.{qc} AS {qo}"));
            output_col_map.insert(out_name.to_ascii_lowercase(), out_name);
        }
    }

    Ok((items, output_col_map))
}

/// Build a deterministic cache key for a federated query combining both sides' authorized
/// tenant/sandbox/masking cache keys and the join/post-join specification.
pub fn build_federated_cache_key(
    left_cache_key: &str,
    right_cache_key: &str,
    req: &FederatedQueryRequest,
) -> String {
    let spec_json = serde_json::to_string(&json!({
        "join": req.join,
        "select": req.select,
        "filter": req.filter,
        "aggregation": req.aggregation,
        "breakout": req.breakout,
        "order_by": req.order_by,
        "limit": req.limit,
    }))
    .unwrap_or_default();
    let material = format!("fed|L:{left_cache_key}|R:{right_cache_key}|spec:{spec_json}");
    let digest = hex_encode(&sha256(material.as_bytes()));
    format!(
        "fed:db{}:db{}|{digest}",
        req.left.database, req.right.database
    )
}

/// Execute a cross-database federated join (e.g., Live PostgreSQL 16 fact table + Uploaded
/// CSV/SQLite reference lookup table) while strictly enforcing RBAC, row/field sandboxing,
/// and dynamic column-level PII masking on BOTH databases independently.
pub fn execute_federated_query(
    catalog: &Catalog,
    user: Option<&UserRecord>,
    req: &FederatedQueryRequest,
    left_driver: &dyn QueryDriver,
    right_driver: &dyn QueryDriver,
) -> Result<FederatedDatasetResponse, QueryError> {
    let start = std::time::Instant::now();
    let left_alias = validate_fed_ident(
        req.left.alias.as_deref().unwrap_or("left_src"),
        "left alias",
    )?;
    let right_alias = validate_fed_ident(
        req.right.alias.as_deref().unwrap_or("right_src"),
        "right alias",
    )?;
    if left_alias.eq_ignore_ascii_case(&right_alias) {
        return Err(QueryError::InvalidMbql(format!(
            "federated left and right aliases must be distinct (both are '{left_alias}')"
        )));
    }
    let join_sql_kw = join_strategy_sql(&req.join.strategy)?;
    let left_join_col_req = validate_fed_ident(&req.join.left_column, "join.left_column")?;
    let right_join_col_req = validate_fed_ident(&req.join.right_column, "join.right_column")?;

    // 1. Authorize, sandbox, PII-mask, and execute LEFT side against its native driver.
    let left_prepared = catalog.authorize_and_prepare_query(
        user,
        req.left.database,
        &req.left.query,
        left_driver.dialect(),
    )?;
    let left_result = left_driver.execute_compiled(&left_prepared.compiled)?;

    // 2. Authorize, sandbox, PII-mask, and execute RIGHT side against its native driver.
    let right_prepared = catalog.authorize_and_prepare_query(
        user,
        req.right.database,
        &req.right.query,
        right_driver.dialect(),
    )?;
    let right_result = right_driver.execute_compiled(&right_prepared.compiled)?;

    let cache_key =
        build_federated_cache_key(&left_prepared.cache_key, &right_prepared.cache_key, req);

    // 3. Materialize both already-authorized, sandboxed, and masked datasets into an ephemeral
    //    in-memory SQLite federation engine.
    let max_rows = req
        .max_rows_per_side
        .unwrap_or(DEFAULT_FEDERATED_MAX_ROWS)
        .clamp(1, DEFAULT_FEDERATED_MAX_ROWS);
    let fed_engine = SqliteEngine::in_memory()?;
    let left_cols =
        materialize_dataset_into_sqlite(&fed_engine, &left_alias, &left_result, max_rows)?;
    let right_cols =
        materialize_dataset_into_sqlite(&fed_engine, &right_alias, &right_result, max_rows)?;

    let left_join_col = find_column_ci(&left_cols, &left_join_col_req).ok_or_else(|| {
        QueryError::InvalidMbql(format!(
            "join column '{left_join_col_req}' not present in authorized left result columns {left_cols:?}"
        ))
    })?;
    let right_join_col = find_column_ci(&right_cols, &right_join_col_req).ok_or_else(|| {
        QueryError::InvalidMbql(format!(
            "join column '{right_join_col_req}' not present in authorized right result columns {right_cols:?}"
        ))
    })?;

    let (proj_items, _out_map) = build_joined_projection(
        &left_alias,
        &right_alias,
        &left_cols,
        &right_cols,
        req.select.as_deref(),
    )?;

    let ql = Dialect::Sqlite.quote_ident(&left_alias);
    let qr = Dialect::Sqlite.quote_ident(&right_alias);
    let qlc = Dialect::Sqlite.quote_ident(&left_join_col);
    let qrc = Dialect::Sqlite.quote_ident(&right_join_col);

    let joined_cte_sql = format!(
        "SELECT {} FROM {ql} {join_sql_kw} {qr} ON {ql}.{qlc} = {qr}.{qrc}",
        proj_items.join(", ")
    );

    // 4. Compile optional post-join MBQL (`filter`, `aggregation`, `breakout`, `order-by`, `limit`)
    //    over the joined CTE so all filter literals remain strictly parameterized.
    let mut post_query = serde_json::Map::new();
    post_query.insert(
        "source-table".to_string(),
        Value::String("__mb_fed_joined".to_string()),
    );
    if let Some(f) = &req.filter {
        if !f.is_null() {
            post_query.insert("filter".to_string(), f.clone());
        }
    }
    if let Some(aggs) = &req.aggregation {
        if !aggs.is_empty() {
            post_query.insert("aggregation".to_string(), Value::Array(aggs.clone()));
        }
    }
    if let Some(bo) = &req.breakout {
        if !bo.is_empty() {
            post_query.insert("breakout".to_string(), Value::Array(bo.clone()));
        }
    }
    if let Some(ob) = &req.order_by {
        if !ob.is_empty() {
            post_query.insert("order-by".to_string(), Value::Array(ob.clone()));
        }
    }
    if let Some(lim) = req.limit {
        post_query.insert("limit".to_string(), json!(lim));
    }

    let post_compiled = compile_mbql(
        &json!({"query": Value::Object(post_query)}),
        Dialect::Sqlite,
    )?;
    let final_sql = format!(
        "WITH \"__mb_fed_joined\" AS ({joined_cte_sql}) {}",
        post_compiled.sql
    );
    let compiled_fed = CompiledSql {
        dialect: Dialect::Sqlite,
        sql: final_sql.clone(),
        params: post_compiled.params,
    };

    let mut fed_dataset = fed_engine.execute_compiled(&compiled_fed)?;
    // Preserve accurate source metadata on returned columns.
    for col in &mut fed_dataset.data.cols {
        if col.source == "native" {
            col.source = "federated".to_string();
        }
    }

    let running_time = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(FederatedDatasetResponse {
        data: fed_dataset.data,
        row_count: fed_dataset.row_count,
        status: "completed".to_string(),
        running_time,
        left_database_id: req.left.database,
        right_database_id: req.right.database,
        left_row_count: left_result.row_count,
        right_row_count: right_result.row_count,
        left_sql: left_prepared.compiled.sql,
        right_sql: right_prepared.compiled.sql,
        federated_sql: final_sql,
        left_sandboxes_applied: left_prepared.sandboxes.len(),
        right_sandboxes_applied: right_prepared.sandboxes.len(),
        left_masks_applied: left_prepared.masks.len(),
        right_masks_applied: right_prepared.masks.len(),
        cache_key,
    })
}

/// Convert a `FederatedDatasetResponse` into a standard `DatasetResponse` for CSV/JSON/XLSX exports.
pub fn federated_to_dataset_response(fed: &FederatedDatasetResponse) -> DatasetResponse {
    DatasetResponse {
        data: fed.data.clone(),
        row_count: fed.row_count,
        status: fed.status.clone(),
        running_time: fed.running_time,
    }
}

/// Inspect available output column names from a `DatasetColumn` slice (deterministic helper).
pub fn column_names(cols: &[DatasetColumn]) -> Vec<String> {
    cols.iter().map(|c| c.name.clone()).collect()
}
