use crate::error::QueryError;
use crate::types::{CompiledSql, SqlValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Row-level and optional field-level sandbox policy configured for a permission group on a table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TableSandboxPolicy {
    pub group_id: i64,
    pub database_id: i64,
    pub table_name: String,
    pub column_name: String,
    pub attribute_key: String,
    #[serde(default)]
    pub allowed_fields: Option<Vec<String>>,
}

/// Concrete resolved sandbox predicate bound to a specific user's attribute value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActiveSandbox {
    pub table_name: String,
    pub column_name: String,
    pub attribute_value: SqlValue,
    pub allowed_fields: Option<Vec<String>>,
}

/// Parse a string attribute value into the most natural `SqlValue` (integer if exact integer,
/// boolean if exact `"true"`/`"false"`, otherwise text).
pub fn parse_attribute_sql_value(raw: &str) -> SqlValue {
    let trimmed = raw.trim();
    if let Ok(i) = trimmed.parse::<i64>() {
        // Preserve leading-zero identifiers like "007" as text.
        if i.to_string() == trimmed {
            return SqlValue::Int(i);
        }
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return SqlValue::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return SqlValue::Bool(false);
    }
    SqlValue::Text(raw.to_string())
}

/// Apply active row-level and field-level sandboxes to a resolved MBQL query JSON.
///
/// - Enforces field-level visibility (`allowed_fields`) by rejecting any reference to disallowed
///   columns and expanding implicit `SELECT *` into explicit allowed fields.
/// - Injects `["=", ["field", column_name], attribute_value]` into base queries, joined tables
///   (using `join-alias`), nested `source-query` blocks, and multi-stage `stages` pipelines.
pub fn apply_mbql_sandboxes(
    mbql: &Value,
    sandboxes: &[ActiveSandbox],
) -> Result<Value, QueryError> {
    if sandboxes.is_empty() {
        return Ok(mbql.clone());
    }

    let mut cloned = mbql.clone();
    if let Some(stages) = cloned.get_mut("stages").and_then(Value::as_array_mut) {
        for stage in stages.iter_mut() {
            if let Some(obj) = stage.as_object_mut() {
                apply_sandboxes_to_query_obj(obj, sandboxes, 0)?;
            }
        }
        return Ok(cloned);
    }

    if let Some(inner_stages) = cloned
        .get_mut("query")
        .and_then(Value::as_object_mut)
        .and_then(|q| q.get_mut("stages"))
        .and_then(Value::as_array_mut)
    {
        for stage in inner_stages.iter_mut() {
            if let Some(obj) = stage.as_object_mut() {
                apply_sandboxes_to_query_obj(obj, sandboxes, 0)?;
            }
        }
        return Ok(cloned);
    }

    if let Some(q) = cloned.get_mut("query").and_then(Value::as_object_mut) {
        apply_sandboxes_to_query_obj(q, sandboxes, 0)?;
        return Ok(cloned);
    }

    if let Some(obj) = cloned.as_object_mut() {
        if obj.contains_key("source-table") || obj.contains_key("source-query") {
            apply_sandboxes_to_query_obj(obj, sandboxes, 0)?;
        }
    }

    Ok(cloned)
}

fn apply_sandboxes_to_query_obj(
    q: &mut serde_json::Map<String, Value>,
    sandboxes: &[ActiveSandbox],
    depth: usize,
) -> Result<(), QueryError> {
    if depth >= 32 {
        return Err(QueryError::InvalidMbql(
            "maximum sandbox nesting depth exceeded".into(),
        ));
    }

    // Recurse into nested source-query first.
    if let Some(sq) = q.get_mut("source-query").and_then(Value::as_object_mut) {
        apply_sandboxes_to_query_obj(sq, sandboxes, depth + 1)?;
    }

    let mut predicates: Vec<Value> = Vec::new();
    let mut base_allowed_fields: Option<BTreeSet<String>> = None;
    let mut base_allowed_ordered: Option<Vec<String>> = None;

    // 1. Check base source-table.
    if let Some(base_table) = q.get("source-table").and_then(Value::as_str) {
        let base_lower = base_table.to_ascii_lowercase();
        for sb in sandboxes {
            if sb.table_name.eq_ignore_ascii_case(&base_lower) {
                predicates.push(json!([
                    "=",
                    ["field", sb.column_name],
                    sb.attribute_value.to_json()
                ]));
                if let Some(allowed) = &sb.allowed_fields {
                    let set: BTreeSet<String> = allowed
                        .iter()
                        .map(|f| f.trim().to_ascii_lowercase())
                        .collect();
                    base_allowed_fields = Some(match base_allowed_fields {
                        Some(existing) => existing.intersection(&set).cloned().collect(),
                        None => set,
                    });
                    if base_allowed_ordered.is_none() {
                        base_allowed_ordered = Some(allowed.clone());
                    }
                }
            }
        }
    }

    // 2. Check joined tables (and nested join source-queries).
    let mut join_allowed: Vec<(String, BTreeSet<String>)> = Vec::new();
    if let Some(joins) = q.get_mut("joins").and_then(Value::as_array_mut) {
        for join in joins.iter_mut() {
            if let Some(jobj) = join.as_object_mut() {
                if let Some(sq) = jobj.get_mut("source-query").and_then(Value::as_object_mut) {
                    apply_sandboxes_to_query_obj(sq, sandboxes, depth + 1)?;
                }
                if let Some(j_table) = jobj.get("source-table").and_then(Value::as_str) {
                    let alias = jobj
                        .get("alias")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(j_table)
                        .to_string();
                    for sb in sandboxes {
                        if sb.table_name.eq_ignore_ascii_case(j_table) {
                            predicates.push(json!([
                                "=",
                                ["field", sb.column_name, {"join-alias": alias}],
                                sb.attribute_value.to_json()
                            ]));
                            if let Some(allowed) = &sb.allowed_fields {
                                let set: BTreeSet<String> = allowed
                                    .iter()
                                    .map(|f| f.trim().to_ascii_lowercase())
                                    .collect();
                                join_allowed.push((alias.clone(), set));
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Enforce field-level visibility before injecting predicates.
    if base_allowed_fields.is_some() || !join_allowed.is_empty() {
        validate_mbql_field_visibility(q, base_allowed_fields.as_ref(), &join_allowed)?;

        // If the query had no explicit fields/aggregation/breakout (implicit SELECT *),
        // restrict SELECT explicitly to the allowed fields so hidden columns are never returned.
        let has_projection = q.contains_key("fields")
            || q.get("aggregation")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            || q.get("breakout")
                .and_then(Value::as_array)
                .is_some_and(|b| !b.is_empty());
        if !has_projection {
            if let Some(ordered) = base_allowed_ordered {
                let fields_arr: Vec<Value> = ordered
                    .into_iter()
                    .filter(|f| {
                        base_allowed_fields
                            .as_ref()
                            .is_none_or(|set| set.contains(&f.to_ascii_lowercase()))
                    })
                    .map(|f| json!(["field", f]))
                    .collect();
                if !fields_arr.is_empty() {
                    q.insert("fields".to_string(), Value::Array(fields_arr));
                }
            }
        }
    }

    // 4. Inject row-level predicates via `["and", existing, ...predicates]`.
    if !predicates.is_empty() {
        let mut combined: Vec<Value> = Vec::with_capacity(predicates.len() + 1);
        if let Some(existing) = q.get("filter") {
            if !existing.is_null() {
                combined.push(existing.clone());
            }
        }
        combined.extend(predicates);
        let new_filter = if combined.len() == 1 {
            combined.into_iter().next().unwrap_or(Value::Null)
        } else {
            let mut and_arr = Vec::with_capacity(combined.len() + 1);
            and_arr.push(Value::String("and".to_string()));
            and_arr.extend(combined);
            Value::Array(and_arr)
        };
        q.insert("filter".to_string(), new_filter);
    }

    Ok(())
}

fn validate_mbql_field_visibility(
    q: &serde_json::Map<String, Value>,
    base_allowed: Option<&BTreeSet<String>>,
    join_allowed: &[(String, BTreeSet<String>)],
) -> Result<(), QueryError> {
    for key in [
        "fields",
        "breakout",
        "aggregation",
        "filter",
        "having",
        "qualify",
        "order-by",
        "expressions",
    ] {
        if let Some(val) = q.get(key) {
            check_field_refs_in_value(val, base_allowed, join_allowed, 0)?;
        }
    }
    Ok(())
}

fn check_field_refs_in_value(
    node: &Value,
    base_allowed: Option<&BTreeSet<String>>,
    join_allowed: &[(String, BTreeSet<String>)],
    depth: usize,
) -> Result<(), QueryError> {
    if depth >= 32 {
        return Ok(());
    }
    match node {
        Value::Array(arr) => {
            if arr.first().and_then(Value::as_str) == Some("field") {
                if let Some(col_name) = arr.get(1).and_then(Value::as_str) {
                    let join_alias = arr
                        .get(2)
                        .and_then(Value::as_object)
                        .and_then(|o| o.get("join-alias"))
                        .and_then(Value::as_str);
                    let col_lower = col_name.to_ascii_lowercase();
                    if let Some(alias) = join_alias {
                        for (j_alias, allowed_set) in join_allowed {
                            if j_alias == alias && !allowed_set.contains(&col_lower) {
                                return Err(QueryError::Forbidden(format!(
                                    "field '{alias}.{col_name}' is restricted by field-level sandbox policy"
                                )));
                            }
                        }
                    } else if let Some(allowed_set) = base_allowed {
                        if !allowed_set.contains(&col_lower) {
                            return Err(QueryError::Forbidden(format!(
                                "field '{col_name}' is restricted by field-level sandbox policy"
                            )));
                        }
                    }
                }
            }
            for item in arr {
                check_field_refs_in_value(item, base_allowed, join_allowed, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_field_refs_in_value(v, base_allowed, join_allowed, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Wrap a compiled native SQL statement with parameterized row-level sandbox predicates
/// (and column-level field projection when `allowed_fields` is configured):
/// `SELECT <cols_or_*> FROM (<inner_sql>) AS "_mb_sandbox" WHERE "<col>" = $N`.
///
/// Works across PostgreSQL (`$N`), SQLite (`?`), and MySQL (`` `col` = ? ``) without ever
/// interpolating raw values into SQL.
pub fn wrap_native_sql_with_sandboxes(
    compiled: &CompiledSql,
    sandboxes: &[ActiveSandbox],
) -> CompiledSql {
    wrap_native_sql_with_sandboxes_offset(compiled, sandboxes, 0)
}

/// Like `wrap_native_sql_with_sandboxes`, shifting newly added PostgreSQL `$N` placeholders by
/// `param_offset` (used when embedding a sandboxed native model inside a multi-CTE query).
pub fn wrap_native_sql_with_sandboxes_offset(
    compiled: &CompiledSql,
    sandboxes: &[ActiveSandbox],
    param_offset: usize,
) -> CompiledSql {
    if sandboxes.is_empty() {
        return compiled.clone();
    }

    let inner = compiled.sql.trim().trim_end_matches(';').trim();
    let mut params = compiled.params.clone();
    let mut clauses = Vec::with_capacity(sandboxes.len());

    // Compute intersection of any configured `allowed_fields` whitelists.
    let mut allowed_set: Option<BTreeSet<String>> = None;
    let mut allowed_ordered: Option<Vec<String>> = None;

    // Deduplicate identical (column_name, value) predicates deterministically.
    let mut seen_cols: BTreeSet<String> = BTreeSet::new();
    for sb in sandboxes {
        if let Some(fields) = &sb.allowed_fields {
            let set: BTreeSet<String> = fields
                .iter()
                .map(|f| f.trim().to_ascii_lowercase())
                .collect();
            allowed_set = Some(match allowed_set {
                Some(existing) => existing.intersection(&set).cloned().collect(),
                None => set,
            });
            if allowed_ordered.is_none() {
                allowed_ordered = Some(fields.clone());
            }
        }
        let col_key = format!(
            "{}={}",
            sb.column_name.to_ascii_lowercase(),
            sb.attribute_value.to_json()
        );
        if !seen_cols.insert(col_key) {
            continue;
        }
        let ph = compiled
            .dialect
            .typed_placeholder(param_offset + params.len() + 1, &sb.attribute_value);
        params.push(sb.attribute_value.clone());
        let qcol = compiled.dialect.quote_ident(&sb.column_name);
        clauses.push(format!("{qcol} = {ph}"));
    }

    let is_select_star = {
        let upper = inner.to_ascii_uppercase();
        upper.starts_with("SELECT * ")
            || upper.starts_with("SELECT *\n")
            || upper.starts_with("SELECT *\t")
            || upper.starts_with("SELECT DISTINCT * ")
    };

    let projection = if is_select_star {
        match (allowed_ordered, allowed_set) {
            (Some(ordered), Some(set)) => {
                let cols: Vec<String> = ordered
                    .into_iter()
                    .filter(|f| set.contains(&f.trim().to_ascii_lowercase()))
                    .map(|f| compiled.dialect.quote_ident(f.trim()))
                    .collect();
                if cols.is_empty() {
                    "*".to_string()
                } else {
                    cols.join(", ")
                }
            }
            _ => "*".to_string(),
        }
    } else {
        "*".to_string()
    };

    let alias = compiled.dialect.quote_ident("_mb_sandbox");
    let wrapped_sql = format!(
        "SELECT {projection} FROM ({inner}) AS {alias} WHERE {}",
        clauses.join(" AND ")
    );

    CompiledSql {
        dialect: compiled.dialect,
        sql: wrapped_sql,
        params,
    }
}

/// Produce a deterministic cache-key suffix representing all active sandbox filters so different
/// tenants NEVER share cached query results.
pub fn sandbox_cache_fingerprint(sandboxes: &[ActiveSandbox]) -> String {
    if sandboxes.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = sandboxes
        .iter()
        .map(|s| {
            let fields_part = s
                .allowed_fields
                .as_ref()
                .map(|fs| fs.join(","))
                .unwrap_or_else(|| "*".to_string());
            format!(
                "{}.{}={}[{}]",
                s.table_name,
                s.column_name,
                s.attribute_value.to_json(),
                fields_part
            )
        })
        .collect();
    parts.sort();
    format!("|sb:{}", parts.join(";"))
}
