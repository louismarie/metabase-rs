use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum recursion depth for nested segment/metric references (cycle & DoS protection).
pub const MAX_SEMANTIC_DEPTH: usize = 16;

/// Governed organization-wide reusable MBQL filter predicate (e.g. `"Active Enterprise Customers"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SegmentRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub database_id: i64,
    pub table_name: String,
    /// Normalized Metabase-compatible definition object: `{"filter": [...]}`.
    pub definition: Value,
    pub archived: bool,
    pub creator_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Input payload for `POST /api/segment`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateSegmentInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub database_id: Option<i64>,
    #[serde(default)]
    pub table_name: Option<String>,
    #[serde(default)]
    pub table_id: Option<i64>,
    pub definition: Value,
}

/// Input payload for `PUT /api/segment/:id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateSegmentInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub table_name: Option<String>,
    #[serde(default)]
    pub definition: Option<Value>,
    #[serde(default)]
    pub archived: Option<bool>,
}

/// Governed organization-wide reusable MBQL aggregation (e.g. `"Net ARR"`, `"Gross Margin %"`,
/// `"30-Day Churn Rate"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub database_id: i64,
    pub table_name: String,
    /// Normalized Metabase-compatible definition object:
    /// `{"aggregation": [...], "filter": <optional>, "expressions": <optional>}`.
    pub definition: Value,
    pub archived: bool,
    pub creator_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Input payload for `POST /api/metric`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateMetricInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub database_id: Option<i64>,
    #[serde(default)]
    pub table_name: Option<String>,
    #[serde(default)]
    pub table_id: Option<i64>,
    pub definition: Value,
}

/// Input payload for `PUT /api/metric/:id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateMetricInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub table_name: Option<String>,
    #[serde(default)]
    pub definition: Option<Value>,
    #[serde(default)]
    pub archived: Option<bool>,
}

/// Output of expanding all governed `["segment", ...]` and `["metric", ...]` references in an MBQL AST.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExpandedSemanticQuery {
    pub query: Value,
    pub used_segment_ids: Vec<i64>,
    pub used_metric_ids: Vec<i64>,
}

/// Matched governed semantic reference discovered inside a natural-language question.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchedSemanticSpan {
    pub start_byte: usize,
    pub end_byte: usize,
    pub id: i64,
    pub name: String,
    pub table_name: String,
    pub is_metric: bool,
}

pub fn validate_semantic_name(name: &str, kind: &str) -> Result<String, QueryError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidMbql(format!(
            "{kind} name cannot be empty"
        )));
    }
    if trimmed.len() > 200 {
        return Err(QueryError::InvalidMbql(format!(
            "{kind} name exceeds 200 character limit"
        )));
    }
    if trimmed.contains('\0') {
        return Err(QueryError::InvalidMbql(format!(
            "{kind} name cannot contain NUL bytes"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_semantic_table_name(table_name: &str) -> Result<String, QueryError> {
    let trimmed = table_name.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidMbql(
            "semantic table_name cannot be empty".into(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "semantic table_name cannot contain NUL bytes".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate and normalize a segment definition into canonical `{"filter": [...]}`.
/// Accepts either `{"filter": [...]}` or a bare MBQL filter array `[...]`.
pub fn validate_and_normalize_segment_definition(definition: &Value) -> Result<Value, QueryError> {
    let filter_node = if let Some(obj) = definition.as_object() {
        obj.get("filter").ok_or_else(|| {
            QueryError::InvalidMbql(
                "segment definition object must contain a 'filter' clause".into(),
            )
        })?
    } else if definition.is_array() {
        definition
    } else {
        return Err(QueryError::InvalidMbql(
            "segment definition must be a JSON object with 'filter' or an MBQL filter array".into(),
        ));
    };

    validate_filter_node_shape(filter_node)?;
    Ok(json!({ "filter": filter_node }))
}

fn validate_filter_node_shape(node: &Value) -> Result<(), QueryError> {
    let arr = node.as_array().ok_or_else(|| {
        QueryError::InvalidMbql("segment filter must be a non-empty MBQL JSON array".into())
    })?;
    let op = arr.first().and_then(Value::as_str).ok_or_else(|| {
        QueryError::InvalidMbql("segment filter missing leading operator string".into())
    })?;
    if op.trim().is_empty() || op.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "segment filter operator is invalid".into(),
        ));
    }
    if arr.len() < 2 {
        return Err(QueryError::InvalidMbql(format!(
            "segment filter operator '{op}' requires at least one operand"
        )));
    }
    Ok(())
}

/// Validate and normalize a metric definition into canonical
/// `{"aggregation": [<single_agg_expr>], "filter": <optional>, "expressions": <optional>}`.
/// Accepts:
/// - `{"aggregation": [["sum", ["field", "revenue"]]], "filter": ...}`
/// - `{"aggregation": ["sum", ["field", "revenue"]], "filter": ...}`
/// - bare aggregation array `["sum", ["field", "revenue"]]`
pub fn validate_and_normalize_metric_definition(definition: &Value) -> Result<Value, QueryError> {
    let (raw_agg, raw_filter, raw_exprs) = if let Some(obj) = definition.as_object() {
        let agg = obj.get("aggregation").ok_or_else(|| {
            QueryError::InvalidMbql(
                "metric definition object must contain an 'aggregation' clause".into(),
            )
        })?;
        let filter = obj.get("filter").filter(|v| !v.is_null());
        let exprs = obj.get("expressions").filter(|v| !v.is_null());
        (agg, filter, exprs)
    } else if definition.is_array() {
        (definition, None, None)
    } else {
        return Err(QueryError::InvalidMbql(
            "metric definition must be a JSON object with 'aggregation' or an MBQL aggregation array"
                .into(),
        ));
    };

    let single_agg = extract_single_aggregation_expr(raw_agg)?;
    validate_agg_node_shape(&single_agg)?;

    let mut out = Map::new();
    out.insert("aggregation".to_string(), Value::Array(vec![single_agg]));
    if let Some(f) = raw_filter {
        validate_filter_node_shape(f)?;
        out.insert("filter".to_string(), f.clone());
    }
    if let Some(e) = raw_exprs {
        if !e.is_object() {
            return Err(QueryError::InvalidMbql(
                "metric definition 'expressions' must be a JSON object".into(),
            ));
        }
        out.insert("expressions".to_string(), e.clone());
    }
    Ok(Value::Object(out))
}

fn extract_single_aggregation_expr(raw_agg: &Value) -> Result<Value, QueryError> {
    let arr = raw_agg.as_array().ok_or_else(|| {
        QueryError::InvalidMbql("metric 'aggregation' must be an MBQL JSON array".into())
    })?;
    if arr.is_empty() {
        return Err(QueryError::InvalidMbql(
            "metric 'aggregation' cannot be empty".into(),
        ));
    }
    // Metabase stores metric definition aggregations as `[[...]]` (a list with 1 agg),
    // while callers may also pass a single agg `[op, ...]` directly.
    if arr.first().is_some_and(Value::is_array) {
        if arr.len() != 1 {
            return Err(QueryError::InvalidMbql(
                "metric definition must specify exactly one aggregation expression".into(),
            ));
        }
        arr.first()
            .cloned()
            .ok_or_else(|| QueryError::InvalidMbql("metric aggregation missing".into()))
    } else {
        Ok(Value::Array(arr.clone()))
    }
}

fn validate_agg_node_shape(node: &Value) -> Result<(), QueryError> {
    let arr = node.as_array().ok_or_else(|| {
        QueryError::InvalidMbql("metric aggregation expression must be a JSON array".into())
    })?;
    let op = arr.first().and_then(Value::as_str).ok_or_else(|| {
        QueryError::InvalidMbql("metric aggregation missing leading operator string".into())
    })?;
    if op.trim().is_empty() || op.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "metric aggregation operator is invalid".into(),
        ));
    }
    Ok(())
}

/// Extract the canonical filter AST from a `SegmentRecord`.
pub fn segment_filter_ast(segment: &SegmentRecord) -> Result<&Value, QueryError> {
    segment
        .definition
        .as_object()
        .and_then(|o| o.get("filter"))
        .or_else(|| {
            if segment.definition.is_array() {
                Some(&segment.definition)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            QueryError::InvalidMbql(format!(
                "segment '{}' has no filter definition",
                segment.name
            ))
        })
}

/// Extracted components of a normalized `MetricRecord`.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricComponents {
    pub aggregation: Value,
    pub filter: Option<Value>,
    pub expressions: Option<Map<String, Value>>,
}

/// Extract `(aggregation_expr, optional_filter, optional_expressions)` from a `MetricRecord`.
pub fn metric_components(metric: &MetricRecord) -> Result<MetricComponents, QueryError> {
    if let Some(obj) = metric.definition.as_object() {
        let raw_agg = obj.get("aggregation").ok_or_else(|| {
            QueryError::InvalidMbql(format!(
                "metric '{}' has no aggregation definition",
                metric.name
            ))
        })?;
        let aggregation = extract_single_aggregation_expr(raw_agg)?;
        let filter = obj.get("filter").filter(|v| !v.is_null()).cloned();
        let expressions = obj.get("expressions").and_then(Value::as_object).cloned();
        Ok(MetricComponents {
            aggregation,
            filter,
            expressions,
        })
    } else if metric.definition.is_array() {
        Ok(MetricComponents {
            aggregation: metric.definition.clone(),
            filter: None,
            expressions: None,
        })
    } else {
        Err(QueryError::InvalidMbql(format!(
            "metric '{}' has invalid definition",
            metric.name
        )))
    }
}

/// Expand all governed `["segment", id_or_name]` and `["metric", id_or_name]` references inside
/// an MBQL query JSON, validating table compatibility and detecting reference cycles.
pub fn expand_semantic_mbql(
    mbql: &Value,
    segments: &[SegmentRecord],
    metrics: &[MetricRecord],
) -> Result<ExpandedSemanticQuery, QueryError> {
    let empty_models: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    expand_semantic_mbql_with_model_tables(mbql, segments, metrics, &empty_models)
}

/// Like `expand_semantic_mbql`, also accepting a map of Saved Model CTE names (`"card__<id>"`)
/// to their underlying physical table names so queries built on top of CTE models can safely
/// reference governed metrics and segments defined on those underlying tables.
pub fn expand_semantic_mbql_with_model_tables(
    mbql: &Value,
    segments: &[SegmentRecord],
    metrics: &[MetricRecord],
    model_underlying_tables: &BTreeMap<String, BTreeSet<String>>,
) -> Result<ExpandedSemanticQuery, QueryError> {
    let mut ctx = ExpandCtx::new(segments, metrics, model_underlying_tables);
    let mut cloned = mbql.clone();

    if let Some(stages) = cloned.get_mut("stages").and_then(Value::as_array_mut) {
        for stage in stages.iter_mut() {
            if let Some(obj) = stage.as_object_mut() {
                expand_query_obj(obj, &mut ctx, 0)?;
            }
        }
    } else if let Some(inner_stages) = cloned
        .get_mut("query")
        .and_then(Value::as_object_mut)
        .and_then(|q| q.get_mut("stages"))
        .and_then(Value::as_array_mut)
    {
        for stage in inner_stages.iter_mut() {
            if let Some(obj) = stage.as_object_mut() {
                expand_query_obj(obj, &mut ctx, 0)?;
            }
        }
    } else if let Some(q) = cloned.get_mut("query").and_then(Value::as_object_mut) {
        expand_query_obj(q, &mut ctx, 0)?;
    } else if let Some(obj) = cloned.as_object_mut() {
        if obj.contains_key("source-table")
            || obj.contains_key("source-query")
            || obj.contains_key("filter")
            || obj.contains_key("aggregation")
        {
            expand_query_obj(obj, &mut ctx, 0)?;
        }
    }

    Ok(ExpandedSemanticQuery {
        query: cloned,
        used_segment_ids: ctx.used_segment_ids.into_iter().collect(),
        used_metric_ids: ctx.used_metric_ids.into_iter().collect(),
    })
}

struct ExpandCtx<'a> {
    segments_by_id: BTreeMap<i64, &'a SegmentRecord>,
    segments_by_name: BTreeMap<String, &'a SegmentRecord>,
    metrics_by_id: BTreeMap<i64, &'a MetricRecord>,
    metrics_by_name: BTreeMap<String, &'a MetricRecord>,
    model_underlying_tables: &'a BTreeMap<String, BTreeSet<String>>,
    used_segment_ids: BTreeSet<i64>,
    used_metric_ids: BTreeSet<i64>,
}

impl<'a> ExpandCtx<'a> {
    fn new(
        segments: &'a [SegmentRecord],
        metrics: &'a [MetricRecord],
        model_underlying_tables: &'a BTreeMap<String, BTreeSet<String>>,
    ) -> Self {
        let mut segments_by_id = BTreeMap::new();
        let mut segments_by_name = BTreeMap::new();
        for s in segments {
            segments_by_id.insert(s.id, s);
            segments_by_name.insert(s.name.trim().to_ascii_lowercase(), s);
        }
        let mut metrics_by_id = BTreeMap::new();
        let mut metrics_by_name = BTreeMap::new();
        for m in metrics {
            metrics_by_id.insert(m.id, m);
            metrics_by_name.insert(m.name.trim().to_ascii_lowercase(), m);
        }
        Self {
            segments_by_id,
            segments_by_name,
            metrics_by_id,
            metrics_by_name,
            model_underlying_tables,
            used_segment_ids: BTreeSet::new(),
            used_metric_ids: BTreeSet::new(),
        }
    }

    fn lookup_segment(&self, key: &Value) -> Result<&'a SegmentRecord, QueryError> {
        let seg = if let Some(id) = key.as_i64() {
            self.segments_by_id.get(&id).copied()
        } else if let Some(name) = key.as_str() {
            let norm = name.trim().to_ascii_lowercase();
            self.segments_by_name.get(&norm).copied()
        } else {
            return Err(QueryError::InvalidMbql(
                "segment reference requires an integer ID or segment name string".into(),
            ));
        };
        let Some(record) = seg else {
            return Err(QueryError::NotFound(format!(
                "governed segment {key} not found"
            )));
        };
        if record.archived {
            return Err(QueryError::InvalidMbql(format!(
                "governed segment '{}' (id={}) is archived and cannot be queried",
                record.name, record.id
            )));
        }
        Ok(record)
    }

    fn lookup_metric(&self, key: &Value) -> Result<&'a MetricRecord, QueryError> {
        let met = if let Some(id) = key.as_i64() {
            self.metrics_by_id.get(&id).copied()
        } else if let Some(name) = key.as_str() {
            let norm = name.trim().to_ascii_lowercase();
            self.metrics_by_name.get(&norm).copied()
        } else {
            return Err(QueryError::InvalidMbql(
                "metric reference requires an integer ID or metric name string".into(),
            ));
        };
        let Some(record) = met else {
            return Err(QueryError::NotFound(format!(
                "governed metric {key} not found"
            )));
        };
        if record.archived {
            return Err(QueryError::InvalidMbql(format!(
                "governed metric '{}' (id={}) is archived and cannot be queried",
                record.name, record.id
            )));
        }
        Ok(record)
    }

    fn check_table_compat(
        &self,
        expected_table: &str,
        allowed_tables: &BTreeSet<String>,
        kind: &str,
        name: &str,
    ) -> Result<(), QueryError> {
        if allowed_tables.is_empty() {
            return Ok(());
        }
        let exp_lower = expected_table.trim().to_ascii_lowercase();
        if allowed_tables.contains(&exp_lower) {
            return Ok(());
        }
        let actual_list: Vec<&str> = allowed_tables.iter().map(String::as_str).collect();
        Err(QueryError::InvalidMbql(format!(
            "{kind} '{name}' is defined on table '{expected_table}', which is incompatible with query source {actual_list:?}"
        )))
    }
}

fn collect_allowed_tables_for_query(
    q: &Map<String, Value>,
    model_underlying_tables: &BTreeMap<String, BTreeSet<String>>,
    depth: usize,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if depth >= MAX_SEMANTIC_DEPTH {
        return out;
    }
    if let Some(src) = q.get("source-table").and_then(Value::as_str) {
        let lower = src.trim().to_ascii_lowercase();
        if let Some(underlying) = model_underlying_tables.get(&lower) {
            for t in underlying {
                out.insert(t.to_ascii_lowercase());
            }
        } else if let Some(underlying) = model_underlying_tables.get(src) {
            for t in underlying {
                out.insert(t.to_ascii_lowercase());
            }
        } else {
            out.insert(lower);
        }
    }
    if let Some(sq) = q.get("source-query").and_then(Value::as_object) {
        out.extend(collect_allowed_tables_for_query(
            sq,
            model_underlying_tables,
            depth + 1,
        ));
    }
    if let Some(joins) = q.get("joins").and_then(Value::as_array) {
        for j in joins {
            if let Some(jobj) = j.as_object() {
                if let Some(jt) = jobj.get("source-table").and_then(Value::as_str) {
                    let lower = jt.trim().to_ascii_lowercase();
                    if let Some(underlying) = model_underlying_tables.get(&lower) {
                        for t in underlying {
                            out.insert(t.to_ascii_lowercase());
                        }
                    } else {
                        out.insert(lower);
                    }
                }
                if let Some(jsq) = jobj.get("source-query").and_then(Value::as_object) {
                    out.extend(collect_allowed_tables_for_query(
                        jsq,
                        model_underlying_tables,
                        depth + 1,
                    ));
                }
            }
        }
    }
    out
}

fn expand_query_obj(
    q: &mut Map<String, Value>,
    ctx: &mut ExpandCtx<'_>,
    depth: usize,
) -> Result<(), QueryError> {
    if depth >= MAX_SEMANTIC_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum semantic query nesting depth exceeded".into(),
        ));
    }

    // 1. Recurse into nested `source-query` and joined `source-query` blocks first.
    if let Some(sq) = q.get_mut("source-query").and_then(Value::as_object_mut) {
        expand_query_obj(sq, ctx, depth + 1)?;
    }
    if let Some(joins) = q.get_mut("joins").and_then(Value::as_array_mut) {
        for join in joins.iter_mut() {
            if let Some(jobj) = join.as_object_mut() {
                if let Some(sq) = jobj.get_mut("source-query").and_then(Value::as_object_mut) {
                    expand_query_obj(sq, ctx, depth + 1)?;
                }
            }
        }
    }

    let allowed_tables = collect_allowed_tables_for_query(q, ctx.model_underlying_tables, 0);

    // 2. Expand segment references inside `filter` and `having`.
    let mut visiting_segments = BTreeSet::new();
    if let Some(filter) = q.get("filter").cloned() {
        if !filter.is_null() {
            let expanded =
                expand_segments_in_value(&filter, &allowed_tables, ctx, &mut visiting_segments, 0)?;
            q.insert("filter".to_string(), expanded);
        }
    }
    if let Some(having) = q.get("having").cloned() {
        if !having.is_null() {
            let expanded =
                expand_segments_in_value(&having, &allowed_tables, ctx, &mut visiting_segments, 0)?;
            q.insert("having".to_string(), expanded);
        }
    }
    if let Some(qualify) = q.get("qualify").cloned() {
        if !qualify.is_null() {
            let expanded = expand_segments_in_value(
                &qualify,
                &allowed_tables,
                ctx,
                &mut visiting_segments,
                0,
            )?;
            q.insert("qualify".to_string(), expanded);
        }
    }

    // 3. Expand segment references inside `expressions` (e.g. `case` predicates).
    if let Some(exprs) = q.get("expressions").cloned() {
        let expanded =
            expand_segments_in_value(&exprs, &allowed_tables, ctx, &mut visiting_segments, 0)?;
        q.insert("expressions".to_string(), expanded);
    }

    // 4. Expand `["metric", ...]` (and any segments nested inside metric definitions or conditional aggs)
    //    inside `aggregation`.
    let mut injected_expressions: Map<String, Value> = Map::new();
    if let Some(aggs) = q.get("aggregation").and_then(Value::as_array).cloned() {
        let mut new_aggs = Vec::with_capacity(aggs.len());
        let mut visiting_metrics = BTreeSet::new();
        for agg in &aggs {
            let expanded_agg = expand_metric_node(
                agg,
                &allowed_tables,
                ctx,
                &mut visiting_metrics,
                &mut visiting_segments,
                &mut injected_expressions,
                true,
                0,
            )?;
            new_aggs.push(expanded_agg);
        }
        q.insert("aggregation".to_string(), Value::Array(new_aggs));
    }

    // Merge any expressions defined on referenced metrics without overwriting explicit query expressions.
    if !injected_expressions.is_empty() {
        let existing = q
            .entry("expressions".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = existing.as_object_mut() {
            for (k, v) in injected_expressions {
                map.entry(k).or_insert(v);
            }
        }
    }

    Ok(())
}

fn expand_segments_in_value(
    node: &Value,
    allowed_tables: &BTreeSet<String>,
    ctx: &mut ExpandCtx<'_>,
    visiting: &mut BTreeSet<i64>,
    depth: usize,
) -> Result<Value, QueryError> {
    if depth >= MAX_SEMANTIC_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum segment expansion depth exceeded".into(),
        ));
    }
    match node {
        Value::Array(arr) => {
            if arr.first().and_then(Value::as_str) == Some("segment") {
                let key = arr.get(1).ok_or_else(|| {
                    QueryError::InvalidMbql("segment clause requires a segment ID or name".into())
                })?;
                let seg = ctx.lookup_segment(key)?;
                ctx.check_table_compat(&seg.table_name, allowed_tables, "segment", &seg.name)?;
                if !visiting.insert(seg.id) {
                    return Err(QueryError::InvalidMbql(format!(
                        "cyclic segment reference detected involving '{}' (id={})",
                        seg.name, seg.id
                    )));
                }
                ctx.used_segment_ids.insert(seg.id);
                let filter_ast = segment_filter_ast(seg)?;
                let expanded =
                    expand_segments_in_value(filter_ast, allowed_tables, ctx, visiting, depth + 1)?;
                visiting.remove(&seg.id);
                return Ok(expanded);
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(expand_segments_in_value(
                    item,
                    allowed_tables,
                    ctx,
                    visiting,
                    depth + 1,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    expand_segments_in_value(v, allowed_tables, ctx, visiting, depth + 1)?,
                );
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_metric_node(
    node: &Value,
    allowed_tables: &BTreeSet<String>,
    ctx: &mut ExpandCtx<'_>,
    visiting_metrics: &mut BTreeSet<i64>,
    visiting_segments: &mut BTreeSet<i64>,
    injected_expressions: &mut Map<String, Value>,
    wrap_display_name: bool,
    depth: usize,
) -> Result<Value, QueryError> {
    if depth >= MAX_SEMANTIC_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum metric expansion depth exceeded".into(),
        ));
    }

    let Some(arr) = node.as_array() else {
        return Ok(node.clone());
    };
    let Some(op) = arr.first().and_then(Value::as_str) else {
        return Ok(node.clone());
    };

    if op == "metric" {
        let key = arr.get(1).ok_or_else(|| {
            QueryError::InvalidMbql("metric clause requires a metric ID or name".into())
        })?;
        let metric = ctx.lookup_metric(key)?;
        ctx.check_table_compat(&metric.table_name, allowed_tables, "metric", &metric.name)?;
        if !visiting_metrics.insert(metric.id) {
            return Err(QueryError::InvalidMbql(format!(
                "cyclic metric reference detected involving '{}' (id={})",
                metric.name, metric.id
            )));
        }
        ctx.used_metric_ids.insert(metric.id);

        let MetricComponents {
            aggregation: agg_ast,
            filter: opt_filter,
            expressions: opt_exprs,
        } = metric_components(metric)?;
        if let Some(exprs) = opt_exprs {
            for (k, v) in exprs {
                let expanded_v = expand_segments_in_value(
                    &v,
                    allowed_tables,
                    ctx,
                    visiting_segments,
                    depth + 1,
                )?;
                injected_expressions.entry(k).or_insert(expanded_v);
            }
        }

        let expanded_filter = match opt_filter {
            Some(f) => Some(expand_segments_in_value(
                &f,
                allowed_tables,
                ctx,
                visiting_segments,
                depth + 1,
            )?),
            None => None,
        };

        let mut expanded_agg = expand_metric_node(
            &agg_ast,
            allowed_tables,
            ctx,
            visiting_metrics,
            visiting_segments,
            injected_expressions,
            false,
            depth + 1,
        )?;
        expanded_agg = expand_segments_in_value(
            &expanded_agg,
            allowed_tables,
            ctx,
            visiting_segments,
            depth + 1,
        )?;

        if let Some(mf) = expanded_filter {
            expanded_agg = push_filter_into_aggregation(&expanded_agg, &mf, 0)?;
        }

        visiting_metrics.remove(&metric.id);

        if wrap_display_name && !is_wrapped_in_aggregation_options(&expanded_agg) {
            return Ok(json!([
                "aggregation-options",
                expanded_agg,
                { "display-name": metric.name }
            ]));
        }
        return Ok(expanded_agg);
    }

    if op == "aggregation-options" {
        let inner = arr.get(1).ok_or_else(|| {
            QueryError::InvalidMbql("aggregation-options missing inner aggregation".into())
        })?;
        let opts = arr.get(2).cloned().unwrap_or_else(|| json!({}));
        let expanded_inner = expand_metric_node(
            inner,
            allowed_tables,
            ctx,
            visiting_metrics,
            visiting_segments,
            injected_expressions,
            false,
            depth + 1,
        )?;
        return Ok(json!(["aggregation-options", expanded_inner, opts]));
    }

    // Recurse into compound aggregations (`+`, `-`, `*`, `/`, `coalesce`, `round`, `offset`, etc.)
    // and also expand any `["segment", ...]` inside conditional aggregations (`sum-where`, `count-where`, `share`).
    let mut out = Vec::with_capacity(arr.len());
    out.push(Value::String(op.to_string()));
    for item in arr.iter().skip(1) {
        let after_metric = expand_metric_node(
            item,
            allowed_tables,
            ctx,
            visiting_metrics,
            visiting_segments,
            injected_expressions,
            false,
            depth + 1,
        )?;
        let after_seg = expand_segments_in_value(
            &after_metric,
            allowed_tables,
            ctx,
            visiting_segments,
            depth + 1,
        )?;
        out.push(after_seg);
    }
    Ok(Value::Array(out))
}

fn is_wrapped_in_aggregation_options(node: &Value) -> bool {
    node.as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        == Some("aggregation-options")
}

/// Push a metric's embedded filter predicate into its aggregation expression so multiple
/// filtered metrics compose cleanly inside a single SELECT query across PG/SQLite/MySQL.
fn push_filter_into_aggregation(
    agg: &Value,
    filter: &Value,
    depth: usize,
) -> Result<Value, QueryError> {
    if depth >= MAX_SEMANTIC_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum metric filter pushdown depth exceeded".into(),
        ));
    }
    let Some(arr) = agg.as_array() else {
        return Ok(agg.clone());
    };
    let Some(op) = arr.first().and_then(Value::as_str) else {
        return Ok(agg.clone());
    };

    match op {
        "aggregation-options" => {
            let inner = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("aggregation-options missing inner expression".into())
            })?;
            let opts = arr.get(2).cloned().unwrap_or_else(|| json!({}));
            let pushed = push_filter_into_aggregation(inner, filter, depth + 1)?;
            Ok(json!(["aggregation-options", pushed, opts]))
        }
        "count" => {
            if let Some(arg) = arr.get(1) {
                Ok(json!(["count", ["case", [[filter.clone(), arg.clone()]]]]))
            } else {
                Ok(json!(["count-where", filter.clone()]))
            }
        }
        "sum" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("sum metric aggregation missing operand".into())
            })?;
            Ok(json!(["sum-where", arg.clone(), filter.clone()]))
        }
        "avg" | "min" | "max" | "distinct" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("{op} metric aggregation missing operand"))
            })?;
            Ok(json!([op, ["case", [[filter.clone(), arg.clone()]]]]))
        }
        "median" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("median metric aggregation missing operand".into())
            })?;
            Ok(json!(["median", ["case", [[filter.clone(), arg.clone()]]]]))
        }
        "percentile" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("percentile metric aggregation missing operand".into())
            })?;
            let p = arr.get(2).cloned().ok_or_else(|| {
                QueryError::InvalidMbql("percentile metric aggregation missing percentile".into())
            })?;
            Ok(json!([
                "percentile",
                ["case", [[filter.clone(), arg.clone()]]],
                p
            ]))
        }
        "count-where" => {
            let existing = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("count-where missing condition".into()))?;
            Ok(json!([
                "count-where",
                ["and", filter.clone(), existing.clone()]
            ]))
        }
        "sum-where" => {
            let val = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("sum-where missing value".into()))?;
            let existing = arr
                .get(2)
                .ok_or_else(|| QueryError::InvalidMbql("sum-where missing condition".into()))?;
            Ok(json!([
                "sum-where",
                val.clone(),
                ["and", filter.clone(), existing.clone()]
            ]))
        }
        "share" => {
            let existing = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("share missing condition".into()))?;
            // Share within the metric's filtered population:
            // COUNT(CASE WHEN filter AND existing THEN 1 END) / NULLIF(COUNT(CASE WHEN filter THEN 1 END), 0)
            Ok(json!([
                "/",
                ["count-where", ["and", filter.clone(), existing.clone()]],
                ["count-where", filter.clone()]
            ]))
        }
        "+" | "-" | "*" | "/" | "coalesce" | "round" | "abs" | "floor" | "ceil" => {
            let mut out = Vec::with_capacity(arr.len());
            out.push(Value::String(op.to_string()));
            for operand in arr.iter().skip(1) {
                out.push(push_filter_into_aggregation(operand, filter, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        _ => Ok(agg.clone()),
    }
}

/// Find non-overlapping case-insensitive occurrences of governed metric & segment names in a
/// natural-language question (longest name matches first, respecting token boundaries).
pub fn match_semantic_references_in_text(
    question: &str,
    segments: &[SegmentRecord],
    metrics: &[MetricRecord],
) -> Vec<MatchedSemanticSpan> {
    let lower_q = question.to_ascii_lowercase();
    let q_bytes = lower_q.as_bytes();

    struct Candidate<'a> {
        lower_name: String,
        id: i64,
        name: &'a str,
        table_name: &'a str,
        is_metric: bool,
    }

    let mut candidates: Vec<Candidate<'_>> = Vec::new();
    for m in metrics {
        if !m.archived && !m.name.trim().is_empty() {
            candidates.push(Candidate {
                lower_name: m.name.trim().to_ascii_lowercase(),
                id: m.id,
                name: m.name.trim(),
                table_name: m.table_name.trim(),
                is_metric: true,
            });
        }
    }
    for s in segments {
        if !s.archived && !s.name.trim().is_empty() {
            candidates.push(Candidate {
                lower_name: s.name.trim().to_ascii_lowercase(),
                id: s.id,
                name: s.name.trim(),
                table_name: s.table_name.trim(),
                is_metric: false,
            });
        }
    }

    // Longest match first, deterministic tie-break by (is_metric desc, lower_name asc, id asc).
    candidates.sort_by(|a, b| {
        b.lower_name
            .len()
            .cmp(&a.lower_name.len())
            .then_with(|| b.is_metric.cmp(&a.is_metric))
            .then_with(|| a.lower_name.cmp(&b.lower_name))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut claimed = vec![false; q_bytes.len()];
    let mut matches: Vec<MatchedSemanticSpan> = Vec::new();

    for cand in &candidates {
        let needle = cand.lower_name.as_bytes();
        if needle.is_empty() || needle.len() > q_bytes.len() {
            continue;
        }
        let mut search_from = 0usize;
        while search_from + needle.len() <= q_bytes.len() {
            let Some(rel_idx) = lower_q
                .get(search_from..)
                .and_then(|slice| slice.find(&cand.lower_name))
            else {
                break;
            };
            let start = search_from + rel_idx;
            let end = start + needle.len();
            search_from = start + 1;

            let left_ok = start == 0
                || q_bytes
                    .get(start - 1)
                    .is_none_or(|&b| !b.is_ascii_alphanumeric() && b != b'_');
            let right_ok = end == q_bytes.len()
                || q_bytes
                    .get(end)
                    .is_none_or(|&b| !b.is_ascii_alphanumeric() && b != b'_');

            if !left_ok || !right_ok {
                continue;
            }
            let overlaps = claimed
                .get(start..end)
                .is_none_or(|sl| sl.iter().any(|&c| c));
            if overlaps {
                continue;
            }
            if let Some(sl) = claimed.get_mut(start..end) {
                for flag in sl {
                    *flag = true;
                }
            }
            matches.push(MatchedSemanticSpan {
                start_byte: start,
                end_byte: end,
                id: cand.id,
                name: cand.name.to_string(),
                table_name: cand.table_name.to_string(),
                is_metric: cand.is_metric,
            });
            break;
        }
    }

    matches.sort_by_key(|m| m.start_byte);
    matches
}
