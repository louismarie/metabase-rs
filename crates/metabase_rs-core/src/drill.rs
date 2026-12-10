use crate::catalog::{Catalog, DashboardRecord, DashcardRecord, PermissionLevel, UserRecord};
use crate::dashboard_exec::{
    apply_parameters_with_defs, combine_dashboard_inputs, params_for_dashcard, CrossFilterSelection,
};
use crate::dialect::{Dialect, TemporalUnit};
use crate::engine::{DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::mbql::{
    apply_drill_through, build_drill_through_query, extract_mbql_tables, DrillThroughAction,
};
use crate::native::is_valid_iso_date_or_datetime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Default row cap when drilling into raw underlying records (`view-underlying-records`).
pub const DEFAULT_UNDERLYING_LIMIT: u64 = 500;
/// Maximum allowed row cap for `view-underlying-records`.
pub const MAX_UNDERLYING_LIMIT: u64 = 10_000;

/// Temporal bucket clicked on a time-series chart when drilling into underlying records.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeBucketClick {
    pub field: String,
    pub bucket_start: String,
    pub unit: TemporalUnit,
}

/// Supported interactive BI drill-through & cross-filter actions on any chart point or table cell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum DashboardDrillAction {
    /// Filter target card where `field = value` (or `IS NULL` if `value` is null; `IN` if array).
    FilterEquals { field: String, value: Value },
    /// Filter target card where `field != value` (or `IS NOT NULL` if `value` is null; `NOT IN` if array).
    FilterExclude { field: String, value: Value },
    /// Zoom into a clicked time bucket (`Year -> Quarter -> Month -> Day -> Hour -> Minute -> Second`),
    /// bounding `[bucket_start, bucket_end)` and refining breakout/order-by granularity.
    ZoomTimeGranularity {
        field: String,
        bucket_start: String,
        from_unit: TemporalUnit,
        #[serde(default)]
        to_unit: Option<TemporalUnit>,
    },
    /// Strip aggregations/breakouts/having/qualify and return raw underlying records matching
    /// clicked dimension values and optional time bucket, strictly preserving RBAC/sandboxes/PII masks.
    ViewUnderlyingRecords {
        #[serde(default)]
        dimensions: BTreeMap<String, Value>,
        #[serde(default)]
        filters: Vec<Value>,
        #[serde(default)]
        time_bucket: Option<TimeBucketClick>,
        #[serde(default)]
        limit: Option<u64>,
    },
    /// Cross-filter all compatible / parameter-mapped cards on the dashboard from a clicked value.
    CrossFilterDashboard {
        field: String,
        value: Value,
        #[serde(default)]
        parameter_id: Option<String>,
        #[serde(default)]
        slug: Option<String>,
        #[serde(default)]
        exclude_source: bool,
        #[serde(default)]
        target_dashcard_ids: Vec<i64>,
    },
}

impl DashboardDrillAction {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::FilterEquals { .. } => "filter-equals",
            Self::FilterExclude { .. } => "filter-exclude",
            Self::ZoomTimeGranularity { .. } => "zoom-time-granularity",
            Self::ViewUnderlyingRecords { .. } => "view-underlying-records",
            Self::CrossFilterDashboard { .. } => "cross-filter-dashboard",
        }
    }
}

/// Request payload for `POST /api/dashboard/{id}/drill`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashboardDrillRequest {
    /// Source dashcard ID on the dashboard (optional if `card_id` is supplied, or for dashboard-wide cross-filter).
    #[serde(default)]
    pub dashcard_id: Option<i64>,
    /// Optional card ID fallback when targeting a specific card on the dashboard.
    #[serde(default)]
    pub card_id: Option<i64>,
    /// Interactive drill-through or cross-filter action to apply.
    pub drill: DashboardDrillAction,
    /// Existing active dashboard parameters to compose with this drill action.
    #[serde(default)]
    pub parameters: Vec<Value>,
    /// Optional key-value dashboard parameters map to compose with this drill action.
    #[serde(default)]
    pub params: Option<BTreeMap<String, Value>>,
    /// Existing active cross-filters to compose with this drill action.
    #[serde(default)]
    pub cross_filters: Vec<CrossFilterSelection>,
    /// If true, rewrite and compile SQL without executing against the warehouse.
    #[serde(default)]
    pub compile_only: bool,
}

/// Per-dashcard result returned from `POST /api/dashboard/{id}/drill`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DrilledDashcardResult {
    pub dashcard_id: i64,
    pub card_id: i64,
    pub card_name: String,
    pub display: String,
    pub action_applied: String,
    pub status: String,
    pub sandboxed: bool,
    pub masked: bool,
    pub rewritten_query: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_sql: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset: Option<DatasetResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Complete response for `POST /api/dashboard/{id}/drill`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashboardDrillResponse {
    pub dashboard_id: i64,
    pub dashboard_name: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_dashcard_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_card_id: Option<i64>,
    pub applied_parameters: BTreeMap<String, Value>,
    pub active_cross_filters: Vec<CrossFilterSelection>,
    pub results: Vec<DrilledDashcardResult>,
    pub card_count: usize,
    pub failed_count: usize,
    pub sandboxed: bool,
    pub masked: bool,
}

/// Pre-execution plan for a single dashcard produced by `plan_dashboard_drill`.
#[derive(Debug, Clone)]
pub struct PlannedDashcardDrill {
    pub dashcard_id: i64,
    pub card_id: i64,
    pub card_name: String,
    pub display: String,
    pub database_id: i64,
    pub collection_id: Option<i64>,
    pub action_applied: String,
    pub rewritten_query: Value,
}

/// Full deterministic plan for a dashboard drill/cross-filter request, reusable across both
/// direct `QueryDriver` execution and the multi-DB HTTP server.
#[derive(Debug, Clone)]
pub struct DashboardDrillPlan {
    pub dashboard: DashboardRecord,
    pub action: String,
    pub source_dashcard_id: Option<i64>,
    pub source_card_id: Option<i64>,
    pub applied_parameters: BTreeMap<String, Value>,
    pub active_cross_filters: Vec<CrossFilterSelection>,
    pub targets: Vec<PlannedDashcardDrill>,
}

fn validate_drill_field(field: &str, label: &str) -> Result<String, QueryError> {
    let trimmed = field.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidMbql(format!("{label} cannot be empty")));
    }
    if trimmed.contains('\0') {
        return Err(QueryError::InvalidMbql(format!(
            "{label} cannot contain NUL bytes"
        )));
    }
    Ok(trimmed.to_string())
}

fn is_native_query(val: &Value) -> bool {
    val.as_object().is_some_and(|obj| {
        obj.get("type").and_then(Value::as_str) == Some("native")
            || obj.contains_key("native")
            || obj.contains_key("native_sql")
    })
}

fn temporal_unit_rank(unit: TemporalUnit) -> u8 {
    match unit {
        TemporalUnit::Year => 7,
        TemporalUnit::Quarter => 6,
        TemporalUnit::Month => 5,
        TemporalUnit::Week => 4,
        TemporalUnit::Day => 3,
        TemporalUnit::Hour => 2,
        TemporalUnit::Minute => 1,
        TemporalUnit::Second => 0,
    }
}

/// Return the next finer temporal granularity in the canonical drill-down hierarchy:
/// `Year -> Quarter -> Month -> Day -> Hour -> Minute -> Second` (and `Week -> Day`).
pub fn next_zoom_granularity(unit: TemporalUnit) -> TemporalUnit {
    match unit {
        TemporalUnit::Year => TemporalUnit::Quarter,
        TemporalUnit::Quarter => TemporalUnit::Month,
        TemporalUnit::Month | TemporalUnit::Week => TemporalUnit::Day,
        TemporalUnit::Day => TemporalUnit::Hour,
        TemporalUnit::Hour => TemporalUnit::Minute,
        TemporalUnit::Minute | TemporalUnit::Second => TemporalUnit::Second,
    }
}

/// Normalize shorthand bucket labels emitted by charts/warehouses (`"2025"`, `"2025-Q2"`,
/// `"2025-03"`, `"2025-03-01"`, `"2025-03-01T00:00:00Z"`) into strict ISO-8601 start dates.
pub fn normalize_bucket_start(raw: &str, unit: TemporalUnit) -> Result<String, QueryError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(QueryError::InvalidMbql(
            "drill-through bucket_start cannot be empty".into(),
        ));
    }

    // "YYYY" shorthand for Year
    if s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()) && unit == TemporalUnit::Year {
        return Ok(format!("{s}-01-01"));
    }

    // "YYYY-Qn" shorthand for Quarter (e.g. "2025-Q1" .. "2025-Q4")
    if s.len() == 7 {
        if let (Some(year_part), Some(sep), Some(q_char), Some(q_digit)) = (
            s.get(0..4),
            s.as_bytes().get(4),
            s.as_bytes().get(5),
            s.as_bytes().get(6),
        ) {
            if *sep == b'-'
                && (*q_char == b'Q' || *q_char == b'q')
                && year_part.bytes().all(|b| b.is_ascii_digit())
            {
                let start_month = match *q_digit {
                    b'1' => "01",
                    b'2' => "04",
                    b'3' => "07",
                    b'4' => "10",
                    _ => {
                        return Err(QueryError::InvalidMbql(format!(
                            "invalid quarter in bucket_start '{raw}'"
                        )));
                    }
                };
                return Ok(format!("{year_part}-{start_month}-01"));
            }
        }
        // "YYYY-MM" shorthand for Month
        if let (Some(year_part), Some(sep), Some(month_part)) =
            (s.get(0..4), s.as_bytes().get(4), s.get(5..7))
        {
            if *sep == b'-'
                && year_part.bytes().all(|b| b.is_ascii_digit())
                && month_part.bytes().all(|b| b.is_ascii_digit())
            {
                let cand = format!("{year_part}-{month_part}-01");
                if is_valid_iso_date_or_datetime(&cand) {
                    return Ok(cand);
                }
            }
        }
    }

    if !is_valid_iso_date_or_datetime(s) {
        return Err(QueryError::InvalidMbql(format!(
            "drill-through bucket_start must be ISO-8601 (or YYYY / YYYY-Qn / YYYY-MM), got '{raw}'"
        )));
    }
    Ok(s.to_string())
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn add_days_ymd(mut year: i32, mut month: u32, mut day: u32, mut add: u32) -> (i32, u32, u32) {
    while add > 0 {
        let dim = days_in_month(year, month);
        if day + add <= dim {
            day += add;
            break;
        }
        add -= dim - day + 1;
        day = 1;
        month += 1;
        if month > 12 {
            month = 1;
            year += 1;
        }
    }
    (year, month, day)
}

fn advance_bucket_end(iso_start: &str, unit: TemporalUnit) -> Result<String, QueryError> {
    let year: i32 = iso_start
        .get(0..4)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QueryError::InvalidMbql("invalid ISO year in bucket_start".into()))?;
    let month: u32 = iso_start
        .get(5..7)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QueryError::InvalidMbql("invalid ISO month in bucket_start".into()))?;
    let day: u32 = iso_start
        .get(8..10)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QueryError::InvalidMbql("invalid ISO day in bucket_start".into()))?;

    let has_time = iso_start.len() > 10;
    let sep = if iso_start.as_bytes().get(10) == Some(&b' ') {
        ' '
    } else {
        'T'
    };
    let tz_suffix = if iso_start.ends_with('Z') { "Z" } else { "" };
    let (mut hour, mut min, mut sec) = if has_time && iso_start.len() >= 19 {
        (
            iso_start
                .get(11..13)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            iso_start
                .get(14..16)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            iso_start
                .get(17..19)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
        )
    } else {
        (0, 0, 0)
    };

    let (ny, nm, nd) = match unit {
        TemporalUnit::Year => (year + 1, month, day.min(days_in_month(year + 1, month))),
        TemporalUnit::Quarter => {
            let total_m = (month - 1) + 3;
            let ny = year + i32::try_from(total_m / 12).unwrap_or(0);
            let nm = (total_m % 12) + 1;
            (ny, nm, day.min(days_in_month(ny, nm)))
        }
        TemporalUnit::Month => {
            let total_m = month;
            let ny = year + i32::try_from(total_m / 12).unwrap_or(0);
            let nm = (total_m % 12) + 1;
            (ny, nm, day.min(days_in_month(ny, nm)))
        }
        TemporalUnit::Week => add_days_ymd(year, month, day, 7),
        TemporalUnit::Day => add_days_ymd(year, month, day, 1),
        TemporalUnit::Hour => {
            hour += 1;
            if hour >= 24 {
                hour = 0;
                add_days_ymd(year, month, day, 1)
            } else {
                (year, month, day)
            }
        }
        TemporalUnit::Minute => {
            min += 1;
            if min >= 60 {
                min = 0;
                hour += 1;
                if hour >= 24 {
                    hour = 0;
                    add_days_ymd(year, month, day, 1)
                } else {
                    (year, month, day)
                }
            } else {
                (year, month, day)
            }
        }
        TemporalUnit::Second => {
            sec += 1;
            if sec >= 60 {
                sec = 0;
                min += 1;
                if min >= 60 {
                    min = 0;
                    hour += 1;
                    if hour >= 24 {
                        hour = 0;
                        add_days_ymd(year, month, day, 1)
                    } else {
                        (year, month, day)
                    }
                } else {
                    (year, month, day)
                }
            } else {
                (year, month, day)
            }
        }
    };

    if has_time
        || matches!(
            unit,
            TemporalUnit::Hour | TemporalUnit::Minute | TemporalUnit::Second
        )
    {
        Ok(format!(
            "{ny:04}-{nm:02}-{nd:02}{sep}{hour:02}:{min:02}:{sec:02}{tz_suffix}"
        ))
    } else {
        Ok(format!("{ny:04}-{nm:02}-{nd:02}"))
    }
}

fn build_value_filter(field: &str, value: &Value, exclude: bool) -> Result<Value, QueryError> {
    let clean_field = validate_drill_field(field, "drill-through field")?;
    if value.is_null() {
        return Ok(if exclude {
            json!(["not-null", ["field", clean_field]])
        } else {
            json!(["is-null", ["field", clean_field]])
        });
    }
    if let Some(arr) = value.as_array() {
        if arr.is_empty() {
            return Err(QueryError::InvalidMbql(format!(
                "drill-through filter value list for '{clean_field}' cannot be empty"
            )));
        }
        let op = if exclude { "!=" } else { "=" };
        let mut clause = Vec::with_capacity(arr.len() + 2);
        clause.push(Value::String(op.to_string()));
        clause.push(json!(["field", clean_field]));
        clause.extend(arr.iter().cloned());
        return Ok(Value::Array(clause));
    }
    let op = if exclude { "!=" } else { "=" };
    Ok(json!([op, ["field", clean_field], value]))
}

fn strip_post_aggregation_clauses(mbql: &mut Value) -> Result<(), QueryError> {
    let target_obj = if let Some(stages) = mbql.get_mut("stages").and_then(Value::as_array_mut) {
        stages
            .last_mut()
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("cannot drill through empty 'stages'".into()))?
    } else if let Some(inner_stages) = mbql
        .get_mut("query")
        .and_then(Value::as_object_mut)
        .and_then(|q| q.get_mut("stages"))
        .and_then(Value::as_array_mut)
    {
        inner_stages
            .last_mut()
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("cannot drill through empty 'stages'".into()))?
    } else if let Some(q) = mbql.get_mut("query").and_then(Value::as_object_mut) {
        q
    } else if let Some(obj) = mbql.as_object_mut() {
        obj
    } else {
        return Err(QueryError::InvalidMbql(
            "MBQL root must be a JSON object".into(),
        ));
    };

    target_obj.remove("having");
    target_obj.remove("qualify");
    Ok(())
}

/// Deterministically rewrite a single MBQL card query according to a `DashboardDrillAction`.
///
/// - Preserves existing filters via `["and", ...]` so stacked drills compose cleanly.
/// - Rejects raw native SQL queries for AST-level actions (`filter-equals`, `filter-exclude`,
///   `zoom-time-granularity`, `view-underlying-records`) with a clear `QueryError::InvalidMbql`.
/// - Never injects raw values into SQL; every predicate remains a structured MBQL AST node
///   that compiles through the parameterized compiler with full RBAC, sandbox, and PII masking.
pub fn compile_drill_action(
    mbql: &Value,
    action: &DashboardDrillAction,
) -> Result<Value, QueryError> {
    if is_native_query(mbql) {
        return Err(QueryError::InvalidMbql(format!(
            "drill action '{}' requires an MBQL query (native SQL cards support mapped 'cross-filter-dashboard' parameters)",
            action.kind_name()
        )));
    }

    match action {
        DashboardDrillAction::FilterEquals { field, value } => {
            let clause = build_value_filter(field, value, false)?;
            apply_drill_through(mbql, &[clause], None)
        }
        DashboardDrillAction::FilterExclude { field, value } => {
            let clause = build_value_filter(field, value, true)?;
            apply_drill_through(mbql, &[clause], None)
        }
        DashboardDrillAction::ZoomTimeGranularity {
            field,
            bucket_start,
            from_unit,
            to_unit,
        } => {
            let clean_field = validate_drill_field(field, "drill-through time field")?;
            let norm_start = normalize_bucket_start(bucket_start, *from_unit)?;
            let target_unit = to_unit.unwrap_or_else(|| next_zoom_granularity(*from_unit));
            if *from_unit != TemporalUnit::Second
                && temporal_unit_rank(target_unit) >= temporal_unit_rank(*from_unit)
            {
                return Err(QueryError::InvalidMbql(format!(
                    "zoom-time-granularity target unit '{target_unit:?}' must be finer than '{from_unit:?}'"
                )));
            }
            build_drill_through_query(
                mbql,
                &DrillThroughAction::ZoomTimeBucket {
                    field: clean_field,
                    bucket_start: norm_start,
                    from_unit: *from_unit,
                    to_unit: Some(target_unit),
                },
            )
        }
        DashboardDrillAction::ViewUnderlyingRecords {
            dimensions,
            filters,
            time_bucket,
            limit,
        } => {
            let mut combined_filters: Vec<Value> = Vec::with_capacity(
                dimensions.len() + filters.len() + usize::from(time_bucket.is_some()),
            );

            // Deterministic BTreeMap iteration order for clicked dimension values.
            for (col, val) in dimensions {
                combined_filters.push(build_value_filter(col, val, false)?);
            }

            if let Some(tb) = time_bucket {
                let clean_field = validate_drill_field(&tb.field, "time_bucket field")?;
                let norm_start = normalize_bucket_start(&tb.bucket_start, tb.unit)?;
                let bucket_end = advance_bucket_end(&norm_start, tb.unit)?;
                combined_filters.push(json!([
                    "and",
                    [">=", ["field", clean_field], norm_start],
                    ["<", ["field", clean_field], bucket_end]
                ]));
            }

            for extra in filters {
                let Some(arr) = extra.as_array() else {
                    return Err(QueryError::InvalidMbql(
                        "each view-underlying-records filter must be an MBQL filter array".into(),
                    ));
                };
                if arr.first().and_then(Value::as_str).is_none() {
                    return Err(QueryError::InvalidMbql(
                        "view-underlying-records filter missing operator string".into(),
                    ));
                }
                combined_filters.push(extra.clone());
            }

            let effective_limit = limit
                .unwrap_or(DEFAULT_UNDERLYING_LIMIT)
                .clamp(1, MAX_UNDERLYING_LIMIT);

            let mut drilled = build_drill_through_query(
                mbql,
                &DrillThroughAction::ViewUnderlying {
                    filters: combined_filters,
                    limit: Some(effective_limit),
                },
            )?;
            strip_post_aggregation_clauses(&mut drilled)?;
            Ok(drilled)
        }
        DashboardDrillAction::CrossFilterDashboard { field, value, .. } => {
            let clause = build_value_filter(field, value, false)?;
            apply_drill_through(mbql, &[clause], None)
        }
    }
}

fn resolve_target_dashcard(
    dash: &DashboardRecord,
    dashcard_id: Option<i64>,
    card_id: Option<i64>,
) -> Result<&DashcardRecord, QueryError> {
    if let Some(dc_id) = dashcard_id {
        return dash
            .dashcards
            .iter()
            .find(|dc| dc.id == dc_id)
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "dashcard {dc_id} not found on dashboard {}",
                    dash.id
                ))
            });
    }
    if let Some(cid) = card_id {
        return dash
            .dashcards
            .iter()
            .find(|dc| dc.card_id == cid)
            .ok_or_else(|| {
                QueryError::NotFound(format!("card {cid} not found on dashboard {}", dash.id))
            });
    }
    if dash.dashcards.len() == 1 {
        if let Some(only) = dash.dashcards.first() {
            return Ok(only);
        }
    }
    Err(QueryError::InvalidMbql(
        "specify 'dashcard_id' or 'card_id' when drilling into a multi-card dashboard".into(),
    ))
}

fn dashcard_has_explicit_mapping(
    dc: &DashcardRecord,
    dashboard_params: &[Value],
    parameter_id: Option<&str>,
    slug: Option<&str>,
    field: &str,
) -> bool {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    keys.insert(field.to_ascii_lowercase());
    if let Some(pid) = parameter_id {
        keys.insert(pid.to_ascii_lowercase());
    }
    if let Some(sl) = slug {
        keys.insert(sl.to_ascii_lowercase());
    }
    for p in dashboard_params {
        if let Some(obj) = p.as_object() {
            let id = obj.get("id").and_then(Value::as_str);
            let p_slug = obj.get("slug").and_then(Value::as_str);
            let name = obj.get("name").and_then(Value::as_str);
            let matches_def = [id, p_slug, name]
                .into_iter()
                .flatten()
                .any(|k| keys.contains(&k.to_ascii_lowercase()));
            if matches_def {
                for k in [id, p_slug, name].into_iter().flatten() {
                    keys.insert(k.to_ascii_lowercase());
                }
            }
        }
    }
    dc.parameter_mappings
        .iter()
        .any(|m| keys.contains(&m.parameter_id.to_ascii_lowercase()))
}

fn mbql_card_supports_field(
    catalog: &Catalog,
    database_id: i64,
    dataset_query: &Value,
    field: &str,
) -> bool {
    if is_native_query(dataset_query) {
        return false;
    }
    let field_lower = field.trim().to_ascii_lowercase();
    let Ok(meta) = catalog.get_database_metadata(database_id) else {
        return false;
    };
    let referenced_tables = extract_mbql_tables(dataset_query);
    if referenced_tables.is_empty() {
        return false;
    }

    let mut table_has_field: BTreeMap<String, bool> = BTreeMap::new();
    for tbl in &meta.tables {
        let has = tbl
            .fields
            .iter()
            .any(|f| f.name.trim().to_ascii_lowercase() == field_lower);
        table_has_field.insert(tbl.name.trim().to_ascii_lowercase(), has);
    }

    for tbl_ref in &referenced_tables {
        let lower = tbl_ref.trim().to_ascii_lowercase();
        if table_has_field.get(&lower).copied().unwrap_or(false) {
            return true;
        }
        // Also inspect underlying table columns if this card queries a Saved Model (`card__<id>`).
        if let Some(id_str) = lower.strip_prefix("card__") {
            if let Ok(model_id) = id_str.parse::<i64>() {
                if let Ok(model_card) = catalog.get_card(model_id) {
                    if mbql_card_supports_field(
                        catalog,
                        model_card.database_id,
                        &model_card.dataset_query,
                        field,
                    ) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Build a deterministic per-dashcard drill/cross-filter plan for `dashboard_id`, enforcing
/// dashboard-level collection RBAC up front and resolving target dashcards strictly inside
/// `dashboard_id` (preventing cross-dashboard IDOR).
pub fn plan_dashboard_drill(
    catalog: &Catalog,
    user: Option<&UserRecord>,
    dashboard_id: i64,
    req: &DashboardDrillRequest,
) -> Result<DashboardDrillPlan, QueryError> {
    let dash = catalog.get_dashboard(dashboard_id)?;
    catalog.authorize_collection_access(user, dash.collection_id, PermissionLevel::Read)?;

    match &req.drill {
        DashboardDrillAction::CrossFilterDashboard {
            field,
            value,
            parameter_id,
            slug,
            exclude_source,
            target_dashcard_ids,
        } => {
            let clean_field = validate_drill_field(field, "cross-filter field")?;
            let source_dc = if req.dashcard_id.is_some() || req.card_id.is_some() {
                Some(resolve_target_dashcard(
                    &dash,
                    req.dashcard_id,
                    req.card_id,
                )?)
            } else {
                None
            };
            let source_dc_id = source_dc.map(|d| d.id);
            let source_card_id = source_dc.map(|d| d.card_id);

            let new_cf = CrossFilterSelection {
                source_dashcard_id: source_dc_id,
                parameter_id: parameter_id.clone(),
                slug: slug.clone().or_else(|| Some(clean_field.clone())),
                column: Some(clean_field.clone()),
                value: value.clone(),
                exclude_source: *exclude_source,
            };

            let mut all_cfs = req.cross_filters.clone();
            all_cfs.push(new_cf);

            let (combined_params, applied_summary) = combine_dashboard_inputs(
                &dash.parameters,
                &req.parameters,
                req.params.as_ref(),
                &all_cfs,
            );

            let target_filter_set: BTreeSet<i64> = target_dashcard_ids.iter().copied().collect();
            let mut targets = Vec::with_capacity(dash.dashcards.len());

            for dc in &dash.dashcards {
                let card = catalog.get_card(dc.card_id)?;
                let is_excluded_source = *exclude_source && Some(dc.id) == source_dc_id;
                let in_target_subset =
                    target_filter_set.is_empty() || target_filter_set.contains(&dc.id);

                if is_excluded_source || !in_target_subset {
                    // Execute/preserve card with pre-existing dashboard params (without the new click).
                    let (base_params, _) = combine_dashboard_inputs(
                        &dash.parameters,
                        &req.parameters,
                        req.params.as_ref(),
                        &req.cross_filters,
                    );
                    let dc_base_params = params_for_dashcard(&base_params, dc.id);
                    let preserved = apply_parameters_with_defs(
                        &card.dataset_query,
                        &dash.parameters,
                        &dc.parameter_mappings,
                        &dc_base_params,
                        false,
                    )?;
                    targets.push(PlannedDashcardDrill {
                        dashcard_id: dc.id,
                        card_id: card.id,
                        card_name: card.name,
                        display: card.display,
                        database_id: card.database_id,
                        collection_id: card.collection_id,
                        action_applied: if is_excluded_source {
                            "source-preserved".to_string()
                        } else {
                            "outside-target-set".to_string()
                        },
                        rewritten_query: preserved,
                    });
                    continue;
                }

                let dc_params = params_for_dashcard(&combined_params, dc.id);
                let has_mapping = dashcard_has_explicit_mapping(
                    dc,
                    &dash.parameters,
                    parameter_id.as_deref(),
                    slug.as_deref(),
                    &clean_field,
                );

                let mut rewritten = apply_parameters_with_defs(
                    &card.dataset_query,
                    &dash.parameters,
                    &dc.parameter_mappings,
                    &dc_params,
                    false,
                )?;

                let action_applied = if has_mapping {
                    "cross-filter-mapped".to_string()
                } else if mbql_card_supports_field(
                    catalog,
                    card.database_id,
                    &rewritten,
                    &clean_field,
                ) {
                    let clause = build_value_filter(&clean_field, value, false)?;
                    rewritten = apply_drill_through(&rewritten, &[clause], None)?;
                    "cross-filter-field".to_string()
                } else if is_native_query(&card.dataset_query) && rewritten != card.dataset_query {
                    "cross-filter-native-tag".to_string()
                } else {
                    "unmapped-preserved".to_string()
                };

                targets.push(PlannedDashcardDrill {
                    dashcard_id: dc.id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    database_id: card.database_id,
                    collection_id: card.collection_id,
                    action_applied,
                    rewritten_query: rewritten,
                });
            }

            Ok(DashboardDrillPlan {
                dashboard: dash,
                action: req.drill.kind_name().to_string(),
                source_dashcard_id: source_dc_id,
                source_card_id,
                applied_parameters: applied_summary,
                active_cross_filters: all_cfs,
                targets,
            })
        }
        other_action => {
            let dc = resolve_target_dashcard(&dash, req.dashcard_id, req.card_id)?;
            let dc_id = dc.id;
            let dc_mappings = dc.parameter_mappings.clone();
            let card = catalog.get_card(dc.card_id)?;

            let (combined_params, applied_summary) = combine_dashboard_inputs(
                &dash.parameters,
                &req.parameters,
                req.params.as_ref(),
                &req.cross_filters,
            );
            let dc_params = params_for_dashcard(&combined_params, dc_id);
            let with_params = apply_parameters_with_defs(
                &card.dataset_query,
                &dash.parameters,
                &dc_mappings,
                &dc_params,
                false,
            )?;
            let rewritten = compile_drill_action(&with_params, other_action)?;

            Ok(DashboardDrillPlan {
                dashboard: dash,
                action: other_action.kind_name().to_string(),
                source_dashcard_id: Some(dc_id),
                source_card_id: Some(card.id),
                applied_parameters: applied_summary,
                active_cross_filters: req.cross_filters.clone(),
                targets: vec![PlannedDashcardDrill {
                    dashcard_id: dc_id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    database_id: card.database_id,
                    collection_id: card.collection_id,
                    action_applied: other_action.kind_name().to_string(),
                    rewritten_query: rewritten,
                }],
            })
        }
    }
}

/// Compile and execute an interactive dashboard drill-through or cross-filter action against
/// a `QueryDriver` (SQLite or live PostgreSQL 16), strictly preserving collection RBAC,
/// table-level RBAC, row-level sandboxes, field-level whitelists, and SQL PII column masking.
pub fn execute_dashboard_drill_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    user: Option<&UserRecord>,
    dashboard_id: i64,
    req: &DashboardDrillRequest,
) -> Result<DashboardDrillResponse, QueryError> {
    let plan = plan_dashboard_drill(catalog, user, dashboard_id, req)?;
    let dialect = driver.dialect();
    execute_dashboard_drill_plan(catalog, Some(driver), dialect, user, plan, req.compile_only)
}

/// Compile a dashboard drill-through or cross-filter plan for any of the 6 SQL dialects
/// without executing against a live warehouse (useful for multi-warehouse compile previews).
pub fn compile_dashboard_drill_for_dialect(
    catalog: &Catalog,
    dialect: Dialect,
    user: Option<&UserRecord>,
    dashboard_id: i64,
    req: &DashboardDrillRequest,
) -> Result<DashboardDrillResponse, QueryError> {
    let plan = plan_dashboard_drill(catalog, user, dashboard_id, req)?;
    execute_dashboard_drill_plan(catalog, None, dialect, user, plan, true)
}

fn execute_dashboard_drill_plan(
    catalog: &Catalog,
    driver: Option<&dyn QueryDriver>,
    dialect: Dialect,
    user: Option<&UserRecord>,
    plan: DashboardDrillPlan,
    compile_only: bool,
) -> Result<DashboardDrillResponse, QueryError> {
    let mut results = Vec::with_capacity(plan.targets.len());
    let mut failed_count = 0usize;
    let mut any_sandboxed = false;
    let mut any_masked = false;

    for target in plan.targets {
        if let Err(err) =
            catalog.authorize_collection_access(user, target.collection_id, PermissionLevel::Read)
        {
            failed_count += 1;
            results.push(DrilledDashcardResult {
                dashcard_id: target.dashcard_id,
                card_id: target.card_id,
                card_name: target.card_name,
                display: target.display,
                action_applied: target.action_applied,
                status: "denied".to_string(),
                sandboxed: false,
                masked: false,
                rewritten_query: target.rewritten_query,
                compiled_sql: None,
                dataset: None,
                error: Some(err.to_string()),
            });
            continue;
        }

        match catalog.authorize_and_prepare_query(
            user,
            target.database_id,
            &target.rewritten_query,
            dialect,
        ) {
            Ok(prepared) => {
                let is_sb = !prepared.sandboxes.is_empty();
                let is_masked = !prepared.masks.is_empty();
                if is_sb {
                    any_sandboxed = true;
                }
                if is_masked {
                    any_masked = true;
                }
                let compiled_sql = prepared.compiled.sql.clone();

                if compile_only {
                    results.push(DrilledDashcardResult {
                        dashcard_id: target.dashcard_id,
                        card_id: target.card_id,
                        card_name: target.card_name,
                        display: target.display,
                        action_applied: target.action_applied,
                        status: "compiled".to_string(),
                        sandboxed: is_sb,
                        masked: is_masked,
                        rewritten_query: target.rewritten_query,
                        compiled_sql: Some(compiled_sql),
                        dataset: None,
                        error: None,
                    });
                    continue;
                }

                let Some(drv) = driver else {
                    failed_count += 1;
                    results.push(DrilledDashcardResult {
                        dashcard_id: target.dashcard_id,
                        card_id: target.card_id,
                        card_name: target.card_name,
                        display: target.display,
                        action_applied: target.action_applied,
                        status: "failed".to_string(),
                        sandboxed: is_sb,
                        masked: is_masked,
                        rewritten_query: target.rewritten_query,
                        compiled_sql: Some(compiled_sql),
                        dataset: None,
                        error: Some("no query driver configured for execution".to_string()),
                    });
                    continue;
                };

                match drv.execute_compiled(&prepared.compiled) {
                    Ok(dataset) => {
                        results.push(DrilledDashcardResult {
                            dashcard_id: target.dashcard_id,
                            card_id: target.card_id,
                            card_name: target.card_name,
                            display: target.display,
                            action_applied: target.action_applied,
                            status: "completed".to_string(),
                            sandboxed: is_sb,
                            masked: is_masked,
                            rewritten_query: target.rewritten_query,
                            compiled_sql: Some(compiled_sql),
                            dataset: Some(dataset),
                            error: None,
                        });
                    }
                    Err(err) => {
                        failed_count += 1;
                        results.push(DrilledDashcardResult {
                            dashcard_id: target.dashcard_id,
                            card_id: target.card_id,
                            card_name: target.card_name,
                            display: target.display,
                            action_applied: target.action_applied,
                            status: "failed".to_string(),
                            sandboxed: is_sb,
                            masked: is_masked,
                            rewritten_query: target.rewritten_query,
                            compiled_sql: Some(compiled_sql),
                            dataset: None,
                            error: Some(err.to_string()),
                        });
                    }
                }
            }
            Err(err) => {
                failed_count += 1;
                results.push(DrilledDashcardResult {
                    dashcard_id: target.dashcard_id,
                    card_id: target.card_id,
                    card_name: target.card_name,
                    display: target.display,
                    action_applied: target.action_applied,
                    status: if matches!(err, QueryError::Forbidden(_)) {
                        "denied".to_string()
                    } else {
                        "failed".to_string()
                    },
                    sandboxed: false,
                    masked: false,
                    rewritten_query: target.rewritten_query,
                    compiled_sql: None,
                    dataset: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let card_count = results.len();
    Ok(DashboardDrillResponse {
        dashboard_id: plan.dashboard.id,
        dashboard_name: plan.dashboard.name,
        action: plan.action,
        source_dashcard_id: plan.source_dashcard_id,
        source_card_id: plan.source_card_id,
        applied_parameters: plan.applied_parameters,
        active_cross_filters: plan.active_cross_filters,
        results,
        card_count,
        failed_count,
        sandboxed: any_sandboxed,
        masked: any_masked,
    })
}
