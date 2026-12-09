use crate::catalog::{Catalog, ParameterMapping, PermissionLevel, UserRecord};
use crate::embed::{
    embed_params_to_supplied_list, resolve_embed_params, verify_embed_token_for_card,
    verify_embed_token_for_dashboard, EmbedTokenClaims,
};
use crate::engine::{DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::mbql::apply_drill_through;
use crate::native::is_valid_iso_date_or_datetime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// A cross-filter selection triggered by clicking a bar/slice/row on a source dashcard,
/// propagating the selected value onto dashboard parameters and wired target cards.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrossFilterSelection {
    #[serde(default)]
    pub source_dashcard_id: Option<i64>,
    #[serde(default)]
    pub parameter_id: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub column: Option<String>,
    pub value: Value,
    /// Optional flag to avoid filtering the originating dashcard itself.
    #[serde(default)]
    pub exclude_source: bool,
}

/// Execution output for a single dashcard inside a multi-card dashboard execution call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashcardExecutionResult {
    pub dashcard_id: i64,
    pub card_id: i64,
    pub card_name: String,
    pub display: String,
    pub row: i64,
    pub col: i64,
    pub size_x: i64,
    pub size_y: i64,
    pub status: String,
    pub cache: String,
    pub sandboxed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset: Option<DatasetResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Complete response for `POST /api/dashboard/:id/execute` and `GET /api/embed/dashboard/:jwt`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashboardExecutionResponse {
    pub dashboard_id: i64,
    pub dashboard_name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub parameters: Vec<Value>,
    pub applied_parameters: BTreeMap<String, Value>,
    pub cards: Vec<DashcardExecutionResult>,
    pub card_count: usize,
    pub failed_count: usize,
    pub sandboxed: bool,
}

/// Complete response for `GET /api/embed/card/:jwt`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EmbeddedCardExecutionResponse {
    pub card_id: i64,
    pub card_name: String,
    pub display: String,
    pub applied_parameters: BTreeMap<String, Value>,
    pub sandboxed: bool,
    pub dataset: DatasetResponse,
}

#[derive(Debug, Clone)]
struct NormalizedParamDef {
    id: String,
    slug: Option<String>,
    name: Option<String>,
    param_type: Option<String>,
    default: Option<Value>,
}

fn parse_dashboard_param_defs(dashboard_params: &[Value]) -> Vec<NormalizedParamDef> {
    let mut defs = Vec::with_capacity(dashboard_params.len());
    for p in dashboard_params {
        let Some(obj) = p.as_object() else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| obj.get("slug").and_then(Value::as_str))
            .or_else(|| obj.get("name").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        defs.push(NormalizedParamDef {
            id,
            slug: obj
                .get("slug")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string()),
            name: obj
                .get("name")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string()),
            param_type: obj
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase()),
            default: obj.get("default").cloned().filter(|v| !v.is_null()),
        });
    }
    defs
}

fn find_param_def<'a>(
    defs: &'a [NormalizedParamDef],
    id_opt: Option<&str>,
    slug_opt: Option<&str>,
    name_opt: Option<&str>,
) -> Option<&'a NormalizedParamDef> {
    let keys: Vec<&str> = [id_opt, slug_opt, name_opt].into_iter().flatten().collect();
    for key in &keys {
        if let Some(d) = defs.iter().find(|d| {
            d.id == *key || d.slug.as_deref() == Some(*key) || d.name.as_deref() == Some(*key)
        }) {
            return Some(d);
        }
    }
    for key in &keys {
        let lower = key.to_ascii_lowercase();
        if let Some(d) = defs.iter().find(|d| {
            d.id.eq_ignore_ascii_case(&lower)
                || d.slug
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&lower))
                || d.name
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&lower))
        }) {
            return Some(d);
        }
    }
    None
}

fn find_mapping<'a>(
    mappings: &'a [ParameterMapping],
    keys: &[String],
) -> Option<&'a ParameterMapping> {
    for key in keys {
        if let Some(m) = mappings.iter().find(|m| m.parameter_id == *key) {
            return Some(m);
        }
    }
    for key in keys {
        if let Some(m) = mappings
            .iter()
            .find(|m| m.parameter_id.eq_ignore_ascii_case(key))
        {
            return Some(m);
        }
    }
    None
}

fn is_native_query_value(v: &Value) -> bool {
    v.as_object().is_some_and(|obj| {
        obj.get("type").and_then(Value::as_str) == Some("native")
            || obj.contains_key("native")
            || obj.contains_key("native_sql")
    })
}

fn native_query_references_tag(dataset_query: &Value, tag_name: &str) -> bool {
    let Some(obj) = dataset_query.as_object() else {
        return false;
    };
    if let Some(tags) = obj
        .get("native")
        .and_then(|n| n.get("template-tags"))
        .and_then(Value::as_object)
        .or_else(|| obj.get("template-tags").and_then(Value::as_object))
    {
        if tags.contains_key(tag_name) {
            return true;
        }
    }
    let sql = obj
        .get("native")
        .and_then(|n| n.get("query"))
        .and_then(Value::as_str)
        .or_else(|| obj.get("native_sql").and_then(Value::as_str))
        .unwrap_or("");
    let needle = format!("{{{{{tag_name}}}}}");
    sql.contains(&needle)
}

fn parse_tilde_range_bounds(s: &str) -> Option<(Option<String>, Option<String>)> {
    let (lhs, rhs) = s.split_once('~')?;
    let lo = lhs.trim();
    let hi = rhs.trim();
    let lo_opt = if lo.is_empty() {
        None
    } else if is_valid_iso_date_or_datetime(lo) {
        Some(lo.to_string())
    } else {
        return None;
    };
    let hi_opt = if hi.is_empty() {
        None
    } else if is_valid_iso_date_or_datetime(hi) {
        Some(hi.to_string())
    } else {
        return None;
    };
    if lo_opt.is_none() && hi_opt.is_none() {
        return None;
    }
    Some((lo_opt, hi_opt))
}

/// Convert a parameter value + optional Metabase parameter type into an MBQL filter clause
/// targeting `field_ref` (e.g., `["field", "order_date"]`).
pub fn build_mbql_filter_from_param(
    field_ref: &Value,
    param_type: Option<&str>,
    val: &Value,
) -> Option<Value> {
    if val.is_null() {
        return None;
    }
    let norm_type = param_type.map(|t| t.trim().to_ascii_lowercase());

    // Range object: {"start": ..., "end": ...} or {"from": ..., "to": ...} or {"min": ..., "max": ...}
    if let Some(obj) = val.as_object() {
        let start = obj
            .get("start")
            .or_else(|| obj.get("from"))
            .or_else(|| obj.get("min"))
            .filter(|v| !v.is_null());
        let end = obj
            .get("end")
            .or_else(|| obj.get("to"))
            .or_else(|| obj.get("max"))
            .filter(|v| !v.is_null());
        if start.is_some() || end.is_some() {
            return match (start, end) {
                (Some(lo), Some(hi)) => Some(json!(["between", field_ref, lo, hi])),
                (Some(lo), None) => Some(json!([">=", field_ref, lo])),
                (None, Some(hi)) => Some(json!(["<=", field_ref, hi])),
                (None, None) => None,
            };
        }
        if let Some(op) = obj.get("operator").and_then(Value::as_str) {
            match op.trim().to_ascii_lowercase().as_str() {
                "between" => {
                    if let Some(vals) = obj.get("values").and_then(Value::as_array) {
                        if let (Some(lo), Some(hi)) = (vals.first(), vals.get(1)) {
                            return Some(json!(["between", field_ref, lo, hi]));
                        }
                    }
                }
                "=" | "!=" | "<" | "<=" | ">" | ">=" | "contains" | "starts-with" | "ends-with" => {
                    if let Some(v) = obj.get("value") {
                        return Some(json!([op, field_ref, v]));
                    }
                }
                _ => {}
            }
        }
    }

    // Metabase date-range string shorthand: "2025-01-01~2025-02-28", "2025-01-01~", "~2025-02-28"
    if let Some(s) = val.as_str() {
        if let Some((lo_opt, hi_opt)) = parse_tilde_range_bounds(s) {
            return match (lo_opt, hi_opt) {
                (Some(lo), Some(hi)) => Some(json!(["between", field_ref, lo, hi])),
                (Some(lo), None) => Some(json!([">=", field_ref, lo])),
                (None, Some(hi)) => Some(json!(["<=", field_ref, hi])),
                (None, None) => None,
            };
        }
    }

    if let Some(pt) = norm_type.as_deref() {
        match pt {
            "string/contains" | "contains" => return Some(json!(["contains", field_ref, val])),
            "string/starts-with" | "starts-with" => {
                return Some(json!(["starts-with", field_ref, val]));
            }
            "string/ends-with" | "ends-with" => {
                return Some(json!(["ends-with", field_ref, val]));
            }
            "number/between" | "date/range" => {
                if let Some(arr) = val.as_array() {
                    if let (Some(lo), Some(hi)) = (arr.first(), arr.get(1)) {
                        return Some(json!(["between", field_ref, lo, hi]));
                    }
                }
            }
            "number/>=" | ">=" => return Some(json!([">=", field_ref, val])),
            "number/<=" | "<=" => return Some(json!(["<=", field_ref, val])),
            "number/!=" | "string/!=" | "!=" => return Some(json!(["!=", field_ref, val])),
            _ => {}
        }
    }

    if let Some(arr_vals) = val.as_array() {
        if arr_vals.is_empty() {
            return None;
        }
        let mut eq_clause = Vec::with_capacity(arr_vals.len() + 2);
        eq_clause.push(Value::String("=".to_string()));
        eq_clause.push(field_ref.clone());
        eq_clause.extend(arr_vals.iter().cloned());
        Some(Value::Array(eq_clause))
    } else {
        Some(json!(["=", field_ref, val]))
    }
}

/// Apply dashboard-level filter definitions, parameter mappings, and supplied parameter values
/// onto a heterogeneous card query (MBQL dimension targets, Native SQL `{{template_tag}}` scalar
/// variables, AND Native SQL Field Filter `["dimension", ["template-tag", ...]]` targets).
pub fn apply_parameters_with_defs(
    dataset_query: &Value,
    dashboard_params: &[Value],
    mappings: &[ParameterMapping],
    supplied_params: &[Value],
    fallback_unmapped_to_fields: bool,
) -> Result<Value, QueryError> {
    let defs = parse_dashboard_param_defs(dashboard_params);

    // Build effective parameter list: supplied params + any dashboard defaults not overridden.
    let mut effective_params: Vec<Value> = supplied_params.to_vec();
    for def in &defs {
        let Some(default_val) = &def.default else {
            continue;
        };
        let already_supplied = supplied_params.iter().any(|p| {
            let Some(o) = p.as_object() else {
                return false;
            };
            if o.get("value").is_none_or(Value::is_null) {
                return false;
            }
            let pid = o.get("id").and_then(Value::as_str);
            let pslug = o.get("slug").and_then(Value::as_str);
            let pname = o.get("name").and_then(Value::as_str);
            find_param_def(std::slice::from_ref(def), pid, pslug, pname).is_some()
        });
        if !already_supplied {
            let mut obj = serde_json::Map::new();
            obj.insert("id".to_string(), Value::String(def.id.clone()));
            if let Some(s) = &def.slug {
                obj.insert("slug".to_string(), Value::String(s.clone()));
            }
            if let Some(t) = &def.param_type {
                obj.insert("type".to_string(), Value::String(t.clone()));
            }
            obj.insert("value".to_string(), default_val.clone());
            effective_params.push(Value::Object(obj));
        }
    }

    if effective_params.is_empty() {
        return Ok(dataset_query.clone());
    }

    let is_native = is_native_query_value(dataset_query);
    let mut out = dataset_query.clone();
    let mut native_params: Vec<Value> = out
        .get("parameters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut mbql_filters: Vec<Value> = Vec::new();

    for supplied in &effective_params {
        let Some(param_obj) = supplied.as_object() else {
            continue;
        };
        let Some(val) = param_obj.get("value") else {
            continue;
        };
        if val.is_null() {
            continue;
        }

        let id_opt = param_obj.get("id").and_then(Value::as_str);
        let slug_opt = param_obj.get("slug").and_then(Value::as_str);
        let name_opt = param_obj.get("name").and_then(Value::as_str);
        let matched_def = find_param_def(&defs, id_opt, slug_opt, name_opt);

        let param_type = param_obj
            .get("type")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| matched_def.and_then(|d| d.param_type.clone()));

        let mut lookup_keys: Vec<String> = Vec::new();
        if let Some(d) = matched_def {
            lookup_keys.push(d.id.clone());
            if let Some(s) = &d.slug {
                lookup_keys.push(s.clone());
            }
            if let Some(n) = &d.name {
                lookup_keys.push(n.clone());
            }
        }
        for k in [id_opt, slug_opt, name_opt].into_iter().flatten() {
            if !lookup_keys.iter().any(|existing| existing == k) {
                lookup_keys.push(k.to_string());
            }
        }

        let resolved_target = param_obj
            .get("target")
            .cloned()
            .or_else(|| find_mapping(mappings, &lookup_keys).map(|m| m.target.clone()));

        let Some(target) = resolved_target else {
            if is_native {
                // Match directly by native template-tag name if present in SQL/template-tags.
                if let Some(tag_key) = lookup_keys
                    .iter()
                    .find(|k| native_query_references_tag(dataset_query, k))
                {
                    native_params.push(json!({
                        "name": tag_key,
                        "value": val
                    }));
                } else if param_obj.get("name").is_some() && !fallback_unmapped_to_fields {
                    native_params.push(supplied.clone());
                }
            } else if fallback_unmapped_to_fields {
                if let Some(col_name) = slug_opt.or(name_opt).or(id_opt) {
                    let field_ref = json!(["field", col_name]);
                    if let Some(clause) =
                        build_mbql_filter_from_param(&field_ref, param_type.as_deref(), val)
                    {
                        mbql_filters.push(clause);
                    }
                }
            }
            continue;
        };

        if let Some(target_arr) = target.as_array() {
            match target_arr.first().and_then(Value::as_str) {
                Some("variable") => {
                    native_params.push(json!({
                        "target": target,
                        "value": val
                    }));
                }
                Some("dimension") => {
                    // Distinguish Native SQL Field Filter `["dimension", ["template-tag", "tag"]]`
                    // from MBQL field dimension `["dimension", ["field", ...]]`.
                    let is_template_tag = target_arr
                        .get(1)
                        .and_then(Value::as_array)
                        .and_then(|inner| inner.first())
                        .and_then(Value::as_str)
                        == Some("template-tag");

                    if is_template_tag {
                        native_params.push(json!({
                            "target": target,
                            "value": val
                        }));
                    } else if let Some(field_ref) = target_arr.get(1) {
                        if let Some(clause) =
                            build_mbql_filter_from_param(field_ref, param_type.as_deref(), val)
                        {
                            mbql_filters.push(clause);
                        }
                    }
                }
                _ => {
                    native_params.push(json!({
                        "target": target,
                        "value": val
                    }));
                }
            }
        }
    }

    if !native_params.is_empty() {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("parameters".to_string(), Value::Array(native_params));
        }
    }

    if !mbql_filters.is_empty() {
        out = apply_drill_through(&out, &mbql_filters, None)?;
    }

    Ok(out)
}

/// Merge dashboard-level `parameters` array, optional key-value `params` map, and click-to-filter
/// `cross_filters` into a unified parameter list plus a deterministic summary map.
pub fn combine_dashboard_inputs(
    dashboard_params: &[Value],
    parameters: &[Value],
    params_map: Option<&BTreeMap<String, Value>>,
    cross_filters: &[CrossFilterSelection],
) -> (Vec<Value>, BTreeMap<String, Value>) {
    let defs = parse_dashboard_param_defs(dashboard_params);
    let mut combined: Vec<Value> = parameters.to_vec();
    let mut summary: BTreeMap<String, Value> = BTreeMap::new();

    for p in parameters {
        if let Some(o) = p.as_object() {
            if let Some(v) = o.get("value").filter(|v| !v.is_null()) {
                let key = o
                    .get("slug")
                    .or_else(|| o.get("id"))
                    .or_else(|| o.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("param");
                summary.insert(key.to_string(), v.clone());
            }
        }
    }

    if let Some(map) = params_map {
        for (k, v) in map {
            if v.is_null() {
                continue;
            }
            let def = find_param_def(&defs, Some(k), Some(k), Some(k));
            let mut obj = serde_json::Map::new();
            obj.insert(
                "id".to_string(),
                Value::String(def.map(|d| d.id.clone()).unwrap_or_else(|| k.clone())),
            );
            obj.insert("slug".to_string(), Value::String(k.clone()));
            obj.insert("name".to_string(), Value::String(k.clone()));
            if let Some(t) = def.and_then(|d| d.param_type.clone()) {
                obj.insert("type".to_string(), Value::String(t));
            }
            obj.insert("value".to_string(), v.clone());
            combined.push(Value::Object(obj));
            summary.insert(k.clone(), v.clone());
        }
    }

    for cf in cross_filters {
        if cf.value.is_null() {
            continue;
        }
        let def = find_param_def(
            &defs,
            cf.parameter_id.as_deref(),
            cf.slug.as_deref().or(cf.column.as_deref()),
            cf.column.as_deref(),
        );
        let key = def
            .map(|d| d.id.clone())
            .or_else(|| cf.parameter_id.clone())
            .or_else(|| cf.slug.clone())
            .or_else(|| cf.column.clone())
            .unwrap_or_default();
        if key.is_empty() {
            continue;
        }
        let mut obj = serde_json::Map::new();
        obj.insert("id".to_string(), Value::String(key.clone()));
        if let Some(s) = cf.slug.as_ref().or(cf.column.as_ref()) {
            obj.insert("slug".to_string(), Value::String(s.clone()));
            obj.insert("name".to_string(), Value::String(s.clone()));
        }
        if let Some(t) = def.and_then(|d| d.param_type.clone()) {
            obj.insert("type".to_string(), Value::String(t));
        }
        obj.insert("value".to_string(), cf.value.clone());
        if cf.exclude_source {
            if let Some(src) = cf.source_dashcard_id {
                obj.insert("_exclude_dashcard_id".to_string(), json!(src));
            }
        }
        combined.push(Value::Object(obj));
        summary.insert(
            cf.slug.clone().or_else(|| cf.column.clone()).unwrap_or(key),
            cf.value.clone(),
        );
    }

    (combined, summary)
}

/// Filter `combined_params` for a specific dashcard (honoring optional `exclude_source` cross-filter flag).
pub fn params_for_dashcard(combined_params: &[Value], dashcard_id: i64) -> Vec<Value> {
    combined_params
        .iter()
        .filter(|p| p.get("_exclude_dashcard_id").and_then(Value::as_i64) != Some(dashcard_id))
        .cloned()
        .collect()
}

/// Execute all dashcards of a saved dashboard against a single `QueryDriver` (SQLite or PostgreSQL 16)
/// with full dashboard filter wiring, cross-filtering, RBAC, and row/field sandboxing.
#[allow(clippy::too_many_arguments)]
pub fn execute_dashboard_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    user: Option<&UserRecord>,
    dashboard_id: i64,
    parameters: &[Value],
    params_map: Option<&BTreeMap<String, Value>>,
    cross_filters: &[CrossFilterSelection],
    fallback_unmapped_to_fields: bool,
) -> Result<DashboardExecutionResponse, QueryError> {
    let dash = catalog.get_dashboard(dashboard_id)?;
    catalog.authorize_collection_access(user, dash.collection_id, PermissionLevel::Read)?;

    let (combined_params, applied_summary) =
        combine_dashboard_inputs(&dash.parameters, parameters, params_map, cross_filters);

    let mut card_results = Vec::with_capacity(dash.dashcards.len());
    let mut failed_count = 0usize;
    let mut any_sandboxed = false;

    for dc in &dash.dashcards {
        let card = catalog.get_card(dc.card_id)?;
        let dc_params = params_for_dashcard(&combined_params, dc.id);

        if let Err(err) =
            catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
        {
            failed_count += 1;
            card_results.push(DashcardExecutionResult {
                dashcard_id: dc.id,
                card_id: card.id,
                card_name: card.name,
                display: card.display,
                row: dc.row,
                col: dc.col,
                size_x: dc.size_x,
                size_y: dc.size_y,
                status: "denied".to_string(),
                cache: "NONE".to_string(),
                sandboxed: false,
                dataset: None,
                error: Some(err.to_string()),
            });
            continue;
        }

        let effective_query = apply_parameters_with_defs(
            &card.dataset_query,
            &dash.parameters,
            &dc.parameter_mappings,
            &dc_params,
            fallback_unmapped_to_fields,
        )?;

        match catalog.authorize_and_prepare_query(
            user,
            card.database_id,
            &effective_query,
            driver.dialect(),
        ) {
            Ok(prepared) => {
                let is_sb = !prepared.sandboxes.is_empty();
                if is_sb {
                    any_sandboxed = true;
                }
                match driver.execute_compiled(&prepared.compiled) {
                    Ok(dataset) => {
                        card_results.push(DashcardExecutionResult {
                            dashcard_id: dc.id,
                            card_id: card.id,
                            card_name: card.name,
                            display: card.display,
                            row: dc.row,
                            col: dc.col,
                            size_x: dc.size_x,
                            size_y: dc.size_y,
                            status: "completed".to_string(),
                            cache: "MISS".to_string(),
                            sandboxed: is_sb,
                            dataset: Some(dataset),
                            error: None,
                        });
                    }
                    Err(err) => {
                        failed_count += 1;
                        card_results.push(DashcardExecutionResult {
                            dashcard_id: dc.id,
                            card_id: card.id,
                            card_name: card.name,
                            display: card.display,
                            row: dc.row,
                            col: dc.col,
                            size_x: dc.size_x,
                            size_y: dc.size_y,
                            status: "failed".to_string(),
                            cache: "NONE".to_string(),
                            sandboxed: is_sb,
                            dataset: None,
                            error: Some(err.to_string()),
                        });
                    }
                }
            }
            Err(err) => {
                failed_count += 1;
                card_results.push(DashcardExecutionResult {
                    dashcard_id: dc.id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    row: dc.row,
                    col: dc.col,
                    size_x: dc.size_x,
                    size_y: dc.size_y,
                    status: if matches!(err, QueryError::Forbidden(_)) {
                        "denied".to_string()
                    } else {
                        "failed".to_string()
                    },
                    cache: "NONE".to_string(),
                    sandboxed: false,
                    dataset: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let card_count = card_results.len();
    Ok(DashboardExecutionResponse {
        dashboard_id: dash.id,
        dashboard_name: dash.name,
        description: dash.description,
        parameters: dash.parameters,
        applied_parameters: applied_summary,
        cards: card_results,
        card_count,
        failed_count,
        sandboxed: any_sandboxed,
    })
}

/// Resolve the optional catalog `UserRecord` bound inside a verified embed JWT (or fallback user)
/// so embedded executions enforce underlying RBAC and row/field sandboxing.
pub fn resolve_embed_user(
    catalog: &Catalog,
    claims: &EmbedTokenClaims,
    caller_user: Option<&UserRecord>,
) -> Result<Option<UserRecord>, QueryError> {
    if let Some(uid) = claims.user_id {
        let u = catalog.get_user(uid)?;
        if !u.is_active {
            return Err(QueryError::Unauthorized(
                "embed token user account is disabled".to_string(),
            ));
        }
        return Ok(Some(u));
    }
    Ok(caller_user.cloned())
}

/// Verify an HS256 static embedding JWT for a dashboard, enforce locked parameter isolation
/// against `query_params`, resolve optional sandbox user context, and execute every dashcard live.
pub fn execute_embedded_dashboard_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    token: &str,
    secret: &str,
    now_unix: i64,
    query_params: &BTreeMap<String, String>,
    caller_user: Option<&UserRecord>,
) -> Result<DashboardExecutionResponse, QueryError> {
    let (dash_id, claims) = verify_embed_token_for_dashboard(token, secret, now_unix)?;
    let merged_params = resolve_embed_params(&claims.params, query_params)?;
    let effective_user = resolve_embed_user(catalog, &claims, caller_user)?;
    execute_dashboard_with_driver(
        catalog,
        driver,
        effective_user.as_ref(),
        dash_id,
        &[],
        Some(&merged_params),
        &[],
        true,
    )
}

/// Verify an HS256 static embedding JWT for a card, enforce locked parameter isolation against
/// `query_params`, resolve optional sandbox user context, and execute the card live.
pub fn execute_embedded_card_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    token: &str,
    secret: &str,
    now_unix: i64,
    query_params: &BTreeMap<String, String>,
    caller_user: Option<&UserRecord>,
) -> Result<EmbeddedCardExecutionResponse, QueryError> {
    let (card_id, claims) = verify_embed_token_for_card(token, secret, now_unix)?;
    let merged_params = resolve_embed_params(&claims.params, query_params)?;
    let effective_user = resolve_embed_user(catalog, &claims, caller_user)?;

    let card = catalog.get_card(card_id)?;
    catalog.authorize_collection_access(
        effective_user.as_ref(),
        card.collection_id,
        PermissionLevel::Read,
    )?;

    let supplied = embed_params_to_supplied_list(&merged_params);
    let effective_query =
        apply_parameters_with_defs(&card.dataset_query, &[], &[], &supplied, true)?;

    let prepared = catalog.authorize_and_prepare_query(
        effective_user.as_ref(),
        card.database_id,
        &effective_query,
        driver.dialect(),
    )?;
    let sandboxed = !prepared.sandboxes.is_empty();
    let dataset = driver.execute_compiled(&prepared.compiled)?;

    Ok(EmbeddedCardExecutionResponse {
        card_id: card.id,
        card_name: card.name,
        display: card.display,
        applied_parameters: merged_params,
        sandboxed,
        dataset,
    })
}
