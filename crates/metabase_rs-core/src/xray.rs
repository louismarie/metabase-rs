use crate::catalog::{
    AddDashcardInput, Catalog, CreateCardInput, CreateDashboardInput, FieldMetadata,
    PermissionLevel, TableMetadata, UserRecord, ADMIN_GROUP_ID,
};
use crate::engine::{DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::sandbox::ActiveSandbox;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Live table summary statistics discovered during X-Ray introspection (sandbox-scoped).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct XRayTableStats {
    pub row_count: i64,
    pub primary_date_column: Option<String>,
    pub primary_measure: Option<String>,
    pub primary_dimension: Option<String>,
    pub measure_sum: Option<f64>,
    pub measure_avg: Option<f64>,
    pub measure_min: Option<f64>,
    pub measure_max: Option<f64>,
    pub measure_median: Option<f64>,
}

/// An executed card generated as part of an X-Ray Auto-Dashboard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct XRayExecutedCard {
    pub name: String,
    pub kind: String,
    pub display: String,
    pub row: i64,
    pub col: i64,
    pub size_x: i64,
    pub size_y: i64,
    pub card_id: Option<i64>,
    pub dataset_query: Value,
    pub result: DatasetResponse,
}

/// Structured multi-card BI dashboard returned by `POST /api/automagic-dashboards/table/:id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct XRayDashboardResponse {
    pub name: String,
    pub database_id: i64,
    pub table_id: i64,
    pub table_name: String,
    pub sandboxed: bool,
    pub dashboard_id: Option<i64>,
    pub stats: XRayTableStats,
    pub cards: Vec<XRayExecutedCard>,
}

struct PlannedCard {
    name: String,
    kind: &'static str,
    display: &'static str,
    row: i64,
    col: i64,
    size_x: i64,
    size_y: i64,
    dataset_query: Value,
}

/// Introspect a table's schema and live statistics and automatically generate a structured
/// multi-card X-Ray BI dashboard (KPIs, time-series trend, top-N category breakdown, and
/// numeric distribution histogram) with full RBAC + row/field sandbox enforcement.
pub fn generate_xray_dashboard(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    user: Option<&UserRecord>,
    table_id: i64,
    persist: bool,
) -> Result<XRayDashboardResponse, QueryError> {
    let table = catalog.get_table_metadata(table_id)?;
    let db_id = table.db_id;
    let dialect = driver.dialect();

    // 1. Enforce RBAC read access and resolve active row/field sandboxes BEFORE inspecting anything.
    let mut table_set = BTreeSet::new();
    table_set.insert(table.name.clone());
    let sandboxes = if let Some(u) = user {
        let is_admin = u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID);
        if !is_admin {
            let perm = catalog.effective_table_permission(u, db_id, &table.name)?;
            if perm < PermissionLevel::Read {
                return Err(QueryError::Forbidden(format!(
                    "user '{}' denied read access to table '{}'",
                    u.email, table.name
                )));
            }
            catalog.active_sandboxes_for_user(u, db_id, &table_set)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // 2. Restrict visible fields strictly to field-level sandbox whitelists (if any).
    let visible_fields = filter_visible_fields(&table, &sandboxes);

    let primary_date = pick_primary_date_field(&visible_fields);
    let primary_measure = pick_primary_measure_field(&visible_fields);
    let primary_dimension = pick_primary_dimension_field(&visible_fields);

    // 3. Gather live sandbox-enforced summary statistics.
    let stats_query = if let Some(measure) = primary_measure {
        json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": table.name,
                "aggregation": [
                    ["count"],
                    ["sum", ["field", measure.name]],
                    ["avg", ["field", measure.name]],
                    ["min", ["field", measure.name]],
                    ["max", ["field", measure.name]],
                    ["median", ["field", measure.name]]
                ]
            }
        })
    } else {
        json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": table.name,
                "aggregation": [["count"]]
            }
        })
    };

    let stats_prep = catalog.authorize_and_prepare_query(user, db_id, &stats_query, dialect)?;
    let stats_resp = driver.execute_compiled(&stats_prep.compiled)?;
    let first_row = stats_resp.data.rows.first();

    let row_count = first_row
        .and_then(|r| r.first())
        .and_then(value_to_i64)
        .unwrap_or(0);
    let measure_sum = first_row.and_then(|r| r.get(1)).and_then(value_to_f64);
    let measure_avg = first_row.and_then(|r| r.get(2)).and_then(value_to_f64);
    let measure_min = first_row.and_then(|r| r.get(3)).and_then(value_to_f64);
    let measure_max = first_row.and_then(|r| r.get(4)).and_then(value_to_f64);
    let measure_median = first_row.and_then(|r| r.get(5)).and_then(value_to_f64);

    let stats = XRayTableStats {
        row_count,
        primary_date_column: primary_date.map(|f| f.name.clone()),
        primary_measure: primary_measure.map(|f| f.name.clone()),
        primary_dimension: primary_dimension.map(|f| f.name.clone()),
        measure_sum,
        measure_avg,
        measure_min,
        measure_max,
        measure_median,
    };

    // 4. Plan structured multi-card BI dashboard layout.
    let mut planned: Vec<PlannedCard> = Vec::new();

    // Card 1: Total Records KPI
    planned.push(PlannedCard {
        name: format!("Total {}", table.display_name),
        kind: "kpi",
        display: "scalar",
        row: 0,
        col: 0,
        size_x: 4,
        size_y: 3,
        dataset_query: json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": table.name,
                "aggregation": [["count"]]
            }
        }),
    });

    // Card 2 & 3: Numeric Measure KPIs
    if let Some(measure) = primary_measure {
        planned.push(PlannedCard {
            name: format!("Total & Average {}", measure.display_name),
            kind: "kpi",
            display: "scalar",
            row: 0,
            col: 4,
            size_x: 4,
            size_y: 3,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": table.name,
                    "aggregation": [
                        ["aggregation-options", ["sum", ["field", measure.name]], {"display-name": "total"}],
                        ["aggregation-options", ["avg", ["field", measure.name]], {"display-name": "average"}]
                    ]
                }
            }),
        });

        planned.push(PlannedCard {
            name: format!("Median {}", measure.display_name),
            kind: "kpi",
            display: "scalar",
            row: 0,
            col: 8,
            size_x: 4,
            size_y: 3,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": table.name,
                    "aggregation": [["median", ["field", measure.name]]]
                }
            }),
        });
    }

    // Card 4: Time-Series Trend
    if let Some(date_col) = primary_date {
        let aggs = if let Some(measure) = primary_measure {
            json!([["count"], ["sum", ["field", measure.name]]])
        } else {
            json!([["count"]])
        };
        planned.push(PlannedCard {
            name: format!("{} over Time", table.display_name),
            kind: "time_series",
            display: "line",
            row: 3,
            col: 0,
            size_x: 12,
            size_y: 5,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": table.name,
                    "breakout": [["field", date_col.name, {"temporal-unit": "month"}]],
                    "aggregation": aggs,
                    "order-by": [["asc", ["field", date_col.name, {"temporal-unit": "month"}]]]
                }
            }),
        });
    }

    // Card 5: Top-N Category Breakdown
    if let Some(dim_col) = primary_dimension {
        let (aggs, order_idx) = if let Some(measure) = primary_measure {
            (json!([["count"], ["sum", ["field", measure.name]]]), 1)
        } else {
            (json!([["count"]]), 0)
        };
        planned.push(PlannedCard {
            name: format!("Top {} by {}", table.display_name, dim_col.display_name),
            kind: "category_breakdown",
            display: "bar",
            row: 8,
            col: 0,
            size_x: 6,
            size_y: 5,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": table.name,
                    "breakout": [["field", dim_col.name]],
                    "aggregation": aggs,
                    "order-by": [["desc", ["aggregation", order_idx]]],
                    "limit": 10
                }
            }),
        });
    }

    // Card 6: Numeric Distribution Histogram
    if let (Some(measure), Some(min_v), Some(max_v)) = (primary_measure, measure_min, measure_max) {
        let hist_query = build_histogram_mbql(db_id, &table.name, &measure.name, min_v, max_v);
        planned.push(PlannedCard {
            name: format!("{} Distribution", measure.display_name),
            kind: "histogram",
            display: "bar",
            row: 8,
            col: 6,
            size_x: 6,
            size_y: 5,
            dataset_query: hist_query,
        });
    }

    // 5. Optionally persist dashboard + cards into the catalog and execute every card under sandbox.
    let dash_name = format!("A look at {}", table.display_name);
    let saved_dash_id = if persist {
        let dash = catalog.create_dashboard(
            &CreateDashboardInput {
                name: dash_name.clone(),
                description: Some(format!(
                    "Auto-generated X-Ray dashboard for '{}'",
                    table.name
                )),
                collection_id: None,
                parameters: Vec::new(),
            },
            user.map(|u| u.id),
        )?;
        Some(dash.id)
    } else {
        None
    };

    let mut executed_cards = Vec::with_capacity(planned.len());
    for card in planned {
        let prep =
            catalog.authorize_and_prepare_query(user, db_id, &card.dataset_query, dialect)?;
        let result = driver.execute_compiled(&prep.compiled)?;

        let saved_card_id = if let Some(dash_id) = saved_dash_id {
            let created = catalog.create_card(
                &CreateCardInput {
                    name: card.name.clone(),
                    description: Some(format!("X-Ray {} card", card.kind)),
                    collection_id: None,
                    database_id: Some(db_id),
                    dataset_query: card.dataset_query.clone(),
                    display: card.display.to_string(),
                    visualization_settings: json!({"xray_kind": card.kind}),
                    is_model: false,
                },
                user.map(|u| u.id),
            )?;
            let _ = catalog.add_card_to_dashboard(
                dash_id,
                &AddDashcardInput {
                    card_id: created.id,
                    row: card.row,
                    col: card.col,
                    size_x: card.size_x,
                    size_y: card.size_y,
                    parameter_mappings: Vec::new(),
                    visualization_settings: json!({"xray_kind": card.kind}),
                },
            )?;
            Some(created.id)
        } else {
            None
        };

        executed_cards.push(XRayExecutedCard {
            name: card.name,
            kind: card.kind.to_string(),
            display: card.display.to_string(),
            row: card.row,
            col: card.col,
            size_x: card.size_x,
            size_y: card.size_y,
            card_id: saved_card_id,
            dataset_query: card.dataset_query,
            result,
        });
    }

    Ok(XRayDashboardResponse {
        name: dash_name,
        database_id: db_id,
        table_id: table.id,
        table_name: table.name,
        sandboxed: !sandboxes.is_empty(),
        dashboard_id: saved_dash_id,
        stats,
        cards: executed_cards,
    })
}

fn filter_visible_fields<'a>(
    table: &'a TableMetadata,
    sandboxes: &[ActiveSandbox],
) -> Vec<&'a FieldMetadata> {
    let mut allowed_intersection: Option<BTreeSet<String>> = None;
    for sb in sandboxes {
        if sb.table_name.eq_ignore_ascii_case(&table.name) {
            if let Some(fields) = &sb.allowed_fields {
                let set: BTreeSet<String> = fields
                    .iter()
                    .map(|f| f.trim().to_ascii_lowercase())
                    .collect();
                allowed_intersection = Some(match allowed_intersection {
                    Some(prev) => prev.intersection(&set).cloned().collect(),
                    None => set,
                });
            }
        }
    }

    table
        .fields
        .iter()
        .filter(|f| {
            allowed_intersection
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&f.name.to_ascii_lowercase()))
        })
        .collect()
}

fn pick_primary_date_field<'a>(fields: &[&'a FieldMetadata]) -> Option<&'a FieldMetadata> {
    fields
        .iter()
        .copied()
        .find(|f| {
            matches!(
                f.semantic_type.as_deref(),
                Some("type/CreationTimestamp" | "type/UpdatedTimestamp")
            )
        })
        .or_else(|| {
            fields
                .iter()
                .copied()
                .find(|f| matches!(f.base_type.as_str(), "type/Date" | "type/DateTime"))
        })
}

fn pick_primary_measure_field<'a>(fields: &[&'a FieldMetadata]) -> Option<&'a FieldMetadata> {
    let is_measure = |f: &FieldMetadata| {
        matches!(
            f.base_type.as_str(),
            "type/Decimal" | "type/Float" | "type/Integer"
        ) && !matches!(f.semantic_type.as_deref(), Some("type/PK" | "type/FK"))
    };
    fields
        .iter()
        .copied()
        .find(|f| is_measure(f) && f.semantic_type.as_deref() == Some("type/Currency"))
        .or_else(|| {
            fields
                .iter()
                .copied()
                .find(|f| is_measure(f) && f.semantic_type.as_deref() == Some("type/Quantity"))
        })
        .or_else(|| fields.iter().copied().find(|f| is_measure(f)))
}

fn pick_primary_dimension_field<'a>(fields: &[&'a FieldMetadata]) -> Option<&'a FieldMetadata> {
    fields
        .iter()
        .copied()
        .find(|f| f.semantic_type.as_deref() == Some("type/Category"))
        .or_else(|| {
            fields.iter().copied().find(|f| {
                f.base_type == "type/Text"
                    && !matches!(
                        f.semantic_type.as_deref(),
                        Some(
                            "type/PK"
                                | "type/FK"
                                | "type/Email"
                                | "type/URL"
                                | "type/Name"
                                | "type/CreationTimestamp"
                                | "type/UpdatedTimestamp"
                        )
                    )
            })
        })
        .or_else(|| {
            fields
                .iter()
                .copied()
                .find(|f| f.base_type == "type/Boolean")
        })
}

fn build_histogram_mbql(
    db_id: i64,
    table_name: &str,
    measure_col: &str,
    min_v: f64,
    max_v: f64,
) -> Value {
    let bin_expr = if !min_v.is_finite() || !max_v.is_finite() || (max_v - min_v).abs() < 1e-9 {
        let label = format!("1: [{:.2}]", min_v);
        json!(["case", [[["not-null", ["field", measure_col]], label]], {"default": "NULL"}])
    } else {
        let bin_count = 5usize;
        let width = (max_v - min_v) / (bin_count as f64);
        let mut branches = Vec::with_capacity(bin_count);
        for i in 0..bin_count {
            let lo = min_v + width * (i as f64);
            let hi = if i + 1 == bin_count {
                max_v
            } else {
                min_v + width * ((i + 1) as f64)
            };
            let label = format!("{}: [{:.2} - {:.2}]", i + 1, lo, hi);
            let cond = if i + 1 == bin_count {
                json!([">=", ["field", measure_col], lo])
            } else {
                json!(["<", ["field", measure_col], hi])
            };
            branches.push(json!([cond, label]));
        }
        json!(["case", branches, {"default": "Other"}])
    };

    json!({
        "database": db_id,
        "type": "query",
        "stages": [
            {
                "source-table": table_name,
                "expressions": {
                    "bin": bin_expr
                },
                "fields": [["expression", "bin"]]
            },
            {
                "breakout": [["field", "bin"]],
                "aggregation": [["count"]],
                "order-by": [["asc", ["field", "bin"]]]
            }
        ]
    })
}

fn value_to_i64(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))
}

fn value_to_f64(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_i64().map(|i| i as f64))
}
