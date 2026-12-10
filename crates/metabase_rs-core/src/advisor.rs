use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::explain::{extract_filter_columns, SeqScanFinding};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_ADVISOR_PLAN_DEPTH: usize = 64;

/// Severity level for a query performance diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorSeverity {
    Info,
    Warning,
    Critical,
}

/// Classification of performance issues detected in an `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorFindingKind {
    SeqScanFiltered,
    SortSpill,
    HighCostSort,
    NestedLoopRowMismatch,
    RowEstimateMismatch,
    MissingJoinIndex,
    HashSpill,
}

/// Category of an index recommendation emitted by the performance advisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexRecommendationCategory {
    Filter,
    Join,
    Sort,
    CompositeFilterJoin,
    CompositeFilterSort,
}

/// Aggregated PostgreSQL buffer & temporary disk I/O telemetry extracted from `EXPLAIN (ANALYZE, BUFFERS)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BufferStats {
    pub shared_hit_blocks: i64,
    pub shared_read_blocks: i64,
    pub shared_dirtied_blocks: i64,
    pub shared_written_blocks: i64,
    pub local_hit_blocks: i64,
    pub local_read_blocks: i64,
    pub temp_read_blocks: i64,
    pub temp_written_blocks: i64,
    pub cache_hit_ratio_pct: Option<f64>,
}

/// Individual actionable performance diagnostic finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdvisorFinding {
    pub kind: AdvisorFindingKind,
    pub severity: AdvisorSeverity,
    pub node_type: String,
    pub table: Option<String>,
    pub columns: Vec<String>,
    pub message: String,
    pub suggestion: String,
    pub cost_impact: f64,
}

/// High-cost `Sort` or external disk merge spill diagnostic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SortSpillFinding {
    pub node_type: String,
    pub sort_keys: Vec<String>,
    pub sort_method: Option<String>,
    pub sort_space_type: Option<String>,
    pub sort_space_used_kb: Option<i64>,
    pub temp_written_blocks: i64,
    pub total_cost: f64,
    pub is_disk_spill: bool,
}

/// Planner row-estimate vs actual-row cardinality mismatch (especially inside `Nested Loop`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RowEstimateMismatch {
    pub node_type: String,
    pub table: Option<String>,
    pub plan_rows: f64,
    pub actual_rows: f64,
    pub actual_loops: f64,
    pub mismatch_ratio: f64,
    pub inside_nested_loop: bool,
    pub analyze_sql: Option<String>,
}

/// Missing index on a join key column scanned sequentially inside a Join node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MissingJoinIndexFinding {
    pub join_type: String,
    pub condition: String,
    pub table: String,
    pub columns: Vec<String>,
    pub scan_cost: f64,
}

/// Production-safe `CREATE INDEX CONCURRENTLY` recommendation produced by the performance advisor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdvisorIndexRecommendation {
    pub table: String,
    pub index_name: String,
    pub columns: Vec<String>,
    pub category: IndexRecommendationCategory,
    pub create_index_concurrently_sql: String,
    pub create_index_sql: String,
    pub estimated_cost_before: f64,
    pub reason: String,
}

/// Full structured Performance Advisor diagnostic report embedded in `ExplainPlanSummary`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PerformanceAdvisorReport {
    /// Deterministic query cost score in `[0.0, 100.0]` (lower is faster/healthier; higher means heavier bottlenecks).
    pub query_cost_score: f64,
    /// Human-readable performance grade (`"A"`, `"B"`, `"C"`, `"D"`, `"F"`).
    pub performance_grade: String,
    pub buffers: BufferStats,
    pub findings: Vec<AdvisorFinding>,
    pub sort_spills: Vec<SortSpillFinding>,
    pub row_estimate_mismatches: Vec<RowEstimateMismatch>,
    pub missing_join_indexes: Vec<MissingJoinIndexFinding>,
    pub index_recommendations: Vec<AdvisorIndexRecommendation>,
    pub summary: String,
}

#[derive(Debug, Clone)]
struct ScannedRelation {
    table: String,
    alias: Option<String>,
    total_cost: f64,
    is_seq_scan: bool,
}

#[derive(Default)]
struct TableIndexAccumulator {
    filter_cols: BTreeSet<String>,
    join_cols: BTreeSet<String>,
    sort_cols: Vec<String>,
    max_cost: f64,
    max_rows_removed: Option<f64>,
    has_disk_sort_spill: bool,
}

struct WalkCtx {
    root_total_cost: f64,
    findings: Vec<AdvisorFinding>,
    sort_spills: Vec<SortSpillFinding>,
    row_estimate_mismatches: Vec<RowEstimateMismatch>,
    missing_join_indexes: Vec<MissingJoinIndexFinding>,
    table_recs: BTreeMap<String, TableIndexAccumulator>,
    max_temp_written_blocks: i64,
    max_temp_read_blocks: i64,
}

/// Analyze a PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` (or `EXPLAIN (FORMAT JSON)`)
/// JSON plan tree in pure Rust and emit deterministic performance diagnostics, buffer telemetry,
/// `CREATE INDEX CONCURRENTLY` recommendations, and a bounded query cost score.
pub fn analyze_postgres_explain_json(
    raw_plan: &Value,
) -> Result<PerformanceAdvisorReport, QueryError> {
    let top_obj = match raw_plan {
        Value::Array(arr) => arr.first().and_then(Value::as_object).ok_or_else(|| {
            QueryError::Database("PostgreSQL EXPLAIN JSON array was empty".into())
        })?,
        Value::Object(obj) => obj,
        _ => {
            return Err(QueryError::Database(
                "PostgreSQL EXPLAIN output was not a JSON array or object".into(),
            ));
        }
    };

    let root_plan = top_obj
        .get("Plan")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            QueryError::Database("PostgreSQL EXPLAIN JSON missing root 'Plan' object".into())
        })?;

    let root_total_cost = finite_non_neg(root_plan.get("Total Cost").and_then(Value::as_f64));
    let mut buffers = extract_buffer_stats(root_plan);

    let mut ctx = WalkCtx {
        root_total_cost,
        findings: Vec::new(),
        sort_spills: Vec::new(),
        row_estimate_mismatches: Vec::new(),
        missing_join_indexes: Vec::new(),
        table_recs: BTreeMap::new(),
        max_temp_written_blocks: buffers.temp_written_blocks,
        max_temp_read_blocks: buffers.temp_read_blocks,
    };

    let _ = walk_pg_advisor_node(root_plan, false, 0, &mut ctx);

    if ctx.max_temp_written_blocks > buffers.temp_written_blocks {
        buffers.temp_written_blocks = ctx.max_temp_written_blocks;
    }
    if ctx.max_temp_read_blocks > buffers.temp_read_blocks {
        buffers.temp_read_blocks = ctx.max_temp_read_blocks;
    }

    let index_recommendations =
        synthesize_index_recommendations(&ctx.table_recs, Dialect::Postgres);
    let query_cost_score =
        compute_query_cost_score(root_total_cost, &ctx.findings, buffers.temp_written_blocks);
    let performance_grade = grade_from_cost_score(query_cost_score).to_string();
    let summary = build_advisor_summary(
        query_cost_score,
        &performance_grade,
        &ctx.findings,
        &index_recommendations,
    );

    Ok(PerformanceAdvisorReport {
        query_cost_score,
        performance_grade,
        buffers,
        findings: ctx.findings,
        sort_spills: ctx.sort_spills,
        row_estimate_mismatches: ctx.row_estimate_mismatches,
        missing_join_indexes: ctx.missing_join_indexes,
        index_recommendations,
        summary,
    })
}

/// Build a matching `PerformanceAdvisorReport` for SQLite `EXPLAIN QUERY PLAN` results so
/// `POST /api/dataset/explain` exposes a uniform schema across both PostgreSQL and SQLite engines.
pub fn analyze_sqlite_explain_findings(
    seq_scans: &[SeqScanFinding],
    node_types: &[String],
) -> PerformanceAdvisorReport {
    let mut table_recs: BTreeMap<String, TableIndexAccumulator> = BTreeMap::new();
    let mut findings = Vec::new();

    for scan in seq_scans {
        let cols = scan
            .filter
            .as_deref()
            .map(|f| extract_filter_columns(f, &scan.table, scan.alias.as_deref()))
            .unwrap_or_default();
        if !cols.is_empty() {
            let entry = table_recs.entry(scan.table.clone()).or_default();
            for c in &cols {
                entry.filter_cols.insert(c.clone());
            }
            if scan.total_cost > entry.max_cost {
                entry.max_cost = scan.total_cost;
            }
            findings.push(AdvisorFinding {
                kind: AdvisorFindingKind::SeqScanFiltered,
                severity: AdvisorSeverity::Warning,
                node_type: "Seq Scan".to_string(),
                table: Some(scan.table.clone()),
                columns: cols.clone(),
                message: format!(
                    "Full table scan on '{}' filtered on column(s): {}",
                    scan.table,
                    cols.join(", ")
                ),
                suggestion: format!(
                    "Add a B-tree index on '{}' ({}) to replace full scan with an index search.",
                    scan.table,
                    cols.join(", ")
                ),
                cost_impact: 15.0,
            });
        }
    }

    if node_types.iter().any(|n| n == "Sort") {
        findings.push(AdvisorFinding {
            kind: AdvisorFindingKind::HighCostSort,
            severity: AdvisorSeverity::Info,
            node_type: "Sort".to_string(),
            table: None,
            columns: Vec::new(),
            message: "Query uses a temporary B-tree for ORDER BY / GROUP BY sorting.".to_string(),
            suggestion:
                "Consider indexing the ORDER BY / GROUP BY columns to avoid temporary sorts."
                    .to_string(),
            cost_impact: 5.0,
        });
    }

    let index_recommendations = synthesize_index_recommendations(&table_recs, Dialect::Sqlite);
    let query_cost_score = compute_query_cost_score(0.0, &findings, 0);
    let performance_grade = grade_from_cost_score(query_cost_score).to_string();
    let summary = build_advisor_summary(
        query_cost_score,
        &performance_grade,
        &findings,
        &index_recommendations,
    );

    PerformanceAdvisorReport {
        query_cost_score,
        performance_grade,
        buffers: BufferStats::default(),
        findings,
        sort_spills: Vec::new(),
        row_estimate_mismatches: Vec::new(),
        missing_join_indexes: Vec::new(),
        index_recommendations,
        summary,
    }
}

fn walk_pg_advisor_node(
    node: &serde_json::Map<String, Value>,
    inside_nested_loop: bool,
    depth: usize,
    ctx: &mut WalkCtx,
) -> Vec<ScannedRelation> {
    if depth >= MAX_ADVISOR_PLAN_DEPTH {
        return Vec::new();
    }

    let node_type = node
        .get("Node Type")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    let total_cost = finite_non_neg(node.get("Total Cost").and_then(Value::as_f64));
    let plan_rows = node
        .get("Plan Rows")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let actual_rows = node
        .get("Actual Rows")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let actual_loops = node
        .get("Actual Loops")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1.0);
    let relation = node
        .get("Relation Name")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let alias = node
        .get("Alias")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let node_temp_written = get_i64(node, "Temp Written Blocks");
    let node_temp_read = get_i64(node, "Temp Read Blocks");
    if node_temp_written > ctx.max_temp_written_blocks {
        ctx.max_temp_written_blocks = node_temp_written;
    }
    if node_temp_read > ctx.max_temp_read_blocks {
        ctx.max_temp_read_blocks = node_temp_read;
    }

    let child_inside_nl = inside_nested_loop || node_type == "Nested Loop";
    let mut subtree_relations: Vec<ScannedRelation> = Vec::new();

    if let Some(children) = node.get("Plans").and_then(Value::as_array) {
        for child in children {
            if let Some(child_obj) = child.as_object() {
                let child_rels = walk_pg_advisor_node(child_obj, child_inside_nl, depth + 1, ctx);
                subtree_relations.extend(child_rels);
            }
        }
    }

    if let Some(tbl) = &relation {
        subtree_relations.push(ScannedRelation {
            table: tbl.clone(),
            alias: alias.clone(),
            total_cost,
            is_seq_scan: node_type == "Seq Scan",
        });
    }

    // 1. Sequential Scan on filtered table
    if node_type == "Seq Scan" {
        if let Some(tbl) = &relation {
            if let Some(filter_expr) = node.get("Filter").and_then(Value::as_str) {
                let cols = extract_filter_columns(filter_expr, tbl, alias.as_deref());
                let rows_removed = node
                    .get("Rows Removed by Filter")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite());

                if !cols.is_empty() {
                    let entry = ctx.table_recs.entry(tbl.clone()).or_default();
                    for c in &cols {
                        entry.filter_cols.insert(c.clone());
                    }
                    if total_cost > entry.max_cost {
                        entry.max_cost = total_cost;
                    }
                    if let Some(rem) = rows_removed {
                        entry.max_rows_removed =
                            Some(entry.max_rows_removed.map_or(rem, |prev| prev.max(rem)));
                    }

                    let is_critical = rows_removed.is_some_and(|r| r >= 1000.0)
                        || total_cost >= 500.0
                        || (inside_nested_loop && actual_loops >= 10.0);
                    let severity = if is_critical {
                        AdvisorSeverity::Critical
                    } else {
                        AdvisorSeverity::Warning
                    };
                    let msg = match rows_removed {
                        Some(rem) if rem > 0.0 => format!(
                            "Sequential scan on '{tbl}' discarded {rem:.0} rows via filter on ({}) (cost={total_cost:.2}).",
                            cols.join(", ")
                        ),
                        _ => format!(
                            "Sequential scan on '{tbl}' evaluated filter predicate on ({}) (cost={total_cost:.2}).",
                            cols.join(", ")
                        ),
                    };
                    ctx.findings.push(AdvisorFinding {
                        kind: AdvisorFindingKind::SeqScanFiltered,
                        severity,
                        node_type: node_type.to_string(),
                        table: Some(tbl.clone()),
                        columns: cols.clone(),
                        message: msg,
                        suggestion: format!(
                            "Create a B-tree index concurrently on '{tbl}' ({}) to eliminate the sequential scan.",
                            cols.join(", ")
                        ),
                        cost_impact: if is_critical { 22.0 } else { 15.0 },
                    });
                }
            }
        }
    }

    // 2. Sort / Incremental Sort — external disk merge spill or high-cost sort
    if node_type == "Sort" || node_type == "Incremental Sort" {
        let sort_keys: Vec<String> = node
            .get("Sort Key")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let sort_method = node
            .get("Sort Method")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let sort_space_type = node
            .get("Sort Space Type")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let sort_space_used_kb = node.get("Sort Space Used").and_then(Value::as_i64);

        let is_disk_spill = sort_space_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("Disk"))
            || sort_method
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("external"))
            || node_temp_written > 0;

        let cost_share = if ctx.root_total_cost > 0.0 {
            total_cost / ctx.root_total_cost
        } else {
            0.0
        };
        let is_high_cost_sort = !is_disk_spill
            && ((cost_share >= 0.30 && total_cost >= 50.0)
                || sort_space_used_kb.is_some_and(|kb| kb >= 1024)
                || actual_rows.is_some_and(|r| r >= 5000.0 && !sort_keys.is_empty()));

        if is_disk_spill || is_high_cost_sort {
            ctx.sort_spills.push(SortSpillFinding {
                node_type: node_type.to_string(),
                sort_keys: sort_keys.clone(),
                sort_method: sort_method.clone(),
                sort_space_type: sort_space_type.clone(),
                sort_space_used_kb,
                temp_written_blocks: node_temp_written,
                total_cost,
                is_disk_spill,
            });

            // Map sort keys back to sequentially scanned table(s) for index recommendation.
            let mapped_sort_cols = map_sort_keys_to_seq_scan_tables(&sort_keys, &subtree_relations);
            let mut primary_table: Option<String> = None;
            let mut primary_cols: Vec<String> = Vec::new();
            for (tbl, cols) in &mapped_sort_cols {
                if primary_table.is_none() {
                    primary_table = Some(tbl.clone());
                    primary_cols = cols.clone();
                }
                let entry = ctx.table_recs.entry(tbl.clone()).or_default();
                for c in cols {
                    if !entry.sort_cols.contains(c) {
                        entry.sort_cols.push(c.clone());
                    }
                }
                if total_cost > entry.max_cost {
                    entry.max_cost = total_cost;
                }
                if is_disk_spill {
                    entry.has_disk_sort_spill = true;
                }
            }

            if is_disk_spill {
                let kb = sort_space_used_kb.unwrap_or(0);
                let method = sort_method.as_deref().unwrap_or("external merge");
                ctx.findings.push(AdvisorFinding {
                    kind: AdvisorFindingKind::SortSpill,
                    severity: AdvisorSeverity::Critical,
                    node_type: node_type.to_string(),
                    table: primary_table,
                    columns: primary_cols,
                    message: format!(
                        "{node_type} spilled to disk using '{method}' ({kb} kB, temp_written_blocks={node_temp_written}, cost={total_cost:.2}) on sort key [{}].",
                        sort_keys.join(", ")
                    ),
                    suggestion: "Add a B-tree index aligned with the filter + ORDER BY columns to enable an ordered index scan, or increase session work_mem.".to_string(),
                    cost_impact: 25.0,
                });
            } else {
                ctx.findings.push(AdvisorFinding {
                    kind: AdvisorFindingKind::HighCostSort,
                    severity: AdvisorSeverity::Warning,
                    node_type: node_type.to_string(),
                    table: primary_table,
                    columns: primary_cols,
                    message: format!(
                        "High-cost {node_type} (cost={total_cost:.2}, {:.0}% of query cost) on sort key [{}].",
                        cost_share * 100.0,
                        sort_keys.join(", ")
                    ),
                    suggestion: "Add an index covering the WHERE filter and ORDER BY sort key to avoid sorting large intermediate sets.".to_string(),
                    cost_impact: 10.0,
                });
            }
        }
    }

    // 3. Hash spill to multiple temp batches
    if node_type == "Hash" {
        let batches = get_i64(node, "Hash Batches");
        if batches > 1 {
            ctx.findings.push(AdvisorFinding {
                kind: AdvisorFindingKind::HashSpill,
                severity: if batches >= 4 {
                    AdvisorSeverity::Critical
                } else {
                    AdvisorSeverity::Warning
                },
                node_type: node_type.to_string(),
                table: subtree_relations.first().map(|r| r.table.clone()),
                columns: Vec::new(),
                message: format!(
                    "Hash table spilled into {batches} batches (temp_written_blocks={node_temp_written}, cost={total_cost:.2})."
                ),
                suggestion: "Increase work_mem or filter/index the build-side relation before joining."
                    .to_string(),
                cost_impact: 15.0,
            });
        }
    }

    // 4. Nested Loop row-estimate mismatch & general cardinality drift
    if let (Some(p_rows), Some(a_rows)) = (plan_rows, actual_rows) {
        let p_safe = p_rows.max(1.0);
        let a_safe = a_rows.max(1.0);
        let ratio = (a_safe / p_safe).max(p_safe / a_safe);
        let max_rows = p_rows.max(a_rows);
        let is_nl_context = node_type == "Nested Loop" || inside_nested_loop;
        let is_repeated_inner_seq_scan = node_type == "Seq Scan"
            && inside_nested_loop
            && actual_loops >= 10.0
            && (a_rows * actual_loops) >= 100.0;

        if is_nl_context && ((ratio >= 5.0 && max_rows >= 10.0) || is_repeated_inner_seq_scan) {
            let target_table = relation
                .clone()
                .or_else(|| subtree_relations.first().map(|r| r.table.clone()));
            let analyze_sql = target_table
                .as_deref()
                .map(|t| format!("ANALYZE {};", Dialect::Postgres.quote_ident(t)));
            let is_critical = ratio >= 50.0 || (is_repeated_inner_seq_scan && actual_loops >= 50.0);
            ctx.row_estimate_mismatches.push(RowEstimateMismatch {
                node_type: node_type.to_string(),
                table: target_table.clone(),
                plan_rows: p_rows,
                actual_rows: a_rows,
                actual_loops,
                mismatch_ratio: round2(ratio),
                inside_nested_loop: true,
                analyze_sql: analyze_sql.clone(),
            });
            ctx.findings.push(AdvisorFinding {
                kind: AdvisorFindingKind::NestedLoopRowMismatch,
                severity: if is_critical {
                    AdvisorSeverity::Critical
                } else {
                    AdvisorSeverity::Warning
                },
                node_type: node_type.to_string(),
                table: target_table,
                columns: Vec::new(),
                message: format!(
                    "Nested Loop cardinality mismatch on {node_type}: planned {p_rows:.0} rows vs actual {a_rows:.0} rows ({ratio:.1}x drift, loops={actual_loops:.0})."
                ),
                suggestion: match analyze_sql {
                    Some(sql) => format!(
                        "Run `{sql}` (or create extended multivariate statistics) and index the join key so the planner picks Hash/Index Join."
                    ),
                    None => "Run ANALYZE on participating tables and index join keys so the planner chooses an optimal join strategy.".to_string(),
                },
                cost_impact: if is_critical { 25.0 } else { 20.0 },
            });
        } else if !is_nl_context && ratio >= 10.0 && max_rows >= 50.0 {
            let target_table = relation.clone();
            let analyze_sql = target_table
                .as_deref()
                .map(|t| format!("ANALYZE {};", Dialect::Postgres.quote_ident(t)));
            ctx.row_estimate_mismatches.push(RowEstimateMismatch {
                node_type: node_type.to_string(),
                table: target_table.clone(),
                plan_rows: p_rows,
                actual_rows: a_rows,
                actual_loops,
                mismatch_ratio: round2(ratio),
                inside_nested_loop: false,
                analyze_sql: analyze_sql.clone(),
            });
            ctx.findings.push(AdvisorFinding {
                kind: AdvisorFindingKind::RowEstimateMismatch,
                severity: AdvisorSeverity::Warning,
                node_type: node_type.to_string(),
                table: target_table,
                columns: Vec::new(),
                message: format!(
                    "Row-estimate mismatch on {node_type}: planned {p_rows:.0} rows vs actual {a_rows:.0} rows ({ratio:.1}x drift)."
                ),
                suggestion: analyze_sql
                    .map(|sql| format!("Refresh planner statistics with `{sql}`."))
                    .unwrap_or_else(|| "Run ANALYZE on queried tables to refresh planner statistics.".to_string()),
                cost_impact: 10.0,
            });
        }
    }

    // 5. Missing join index detection on Hash Join / Merge Join / Nested Loop
    if matches!(node_type, "Hash Join" | "Merge Join" | "Nested Loop") {
        let join_conds: Vec<&str> = ["Hash Cond", "Merge Cond", "Join Filter"]
            .iter()
            .filter_map(|k| node.get(*k).and_then(Value::as_str))
            .collect();

        for cond in join_conds {
            let seq_rels: Vec<&ScannedRelation> =
                subtree_relations.iter().filter(|r| r.is_seq_scan).collect();
            if seq_rels.is_empty() {
                continue;
            }
            let matched = extract_join_columns_for_relations(cond, &seq_rels);
            for (tbl, (cols_set, scan_cost)) in matched {
                let cols: Vec<String> = cols_set.into_iter().collect();
                if cols.is_empty() {
                    continue;
                }
                let entry = ctx.table_recs.entry(tbl.clone()).or_default();
                for c in &cols {
                    entry.join_cols.insert(c.clone());
                }
                if scan_cost > entry.max_cost {
                    entry.max_cost = scan_cost;
                }

                ctx.missing_join_indexes.push(MissingJoinIndexFinding {
                    join_type: node_type.to_string(),
                    condition: cond.to_string(),
                    table: tbl.clone(),
                    columns: cols.clone(),
                    scan_cost,
                });
                ctx.findings.push(AdvisorFinding {
                    kind: AdvisorFindingKind::MissingJoinIndex,
                    severity: if node_type == "Nested Loop" || scan_cost >= 200.0 {
                        AdvisorSeverity::Critical
                    } else {
                        AdvisorSeverity::Warning
                    },
                    node_type: node_type.to_string(),
                    table: Some(tbl.clone()),
                    columns: cols.clone(),
                    message: format!(
                        "{node_type} performs sequential scan on '{tbl}' for join predicate {cond} (scan_cost={scan_cost:.2})."
                    ),
                    suggestion: format!(
                        "Add a concurrent index on '{tbl}' ({}) to accelerate join lookups.",
                        cols.join(", ")
                    ),
                    cost_impact: 15.0,
                });
            }
        }
    }

    subtree_relations
}

fn extract_buffer_stats(root_plan: &serde_json::Map<String, Value>) -> BufferStats {
    let shared_hit_blocks = get_i64(root_plan, "Shared Hit Blocks");
    let shared_read_blocks = get_i64(root_plan, "Shared Read Blocks");
    let shared_dirtied_blocks = get_i64(root_plan, "Shared Dirtied Blocks");
    let shared_written_blocks = get_i64(root_plan, "Shared Written Blocks");
    let local_hit_blocks = get_i64(root_plan, "Local Hit Blocks");
    let local_read_blocks = get_i64(root_plan, "Local Read Blocks");
    let temp_read_blocks = get_i64(root_plan, "Temp Read Blocks");
    let temp_written_blocks = get_i64(root_plan, "Temp Written Blocks");

    let total_shared = shared_hit_blocks.saturating_add(shared_read_blocks);
    let cache_hit_ratio_pct = if total_shared > 0 {
        Some(round2(
            (shared_hit_blocks as f64) * 100.0 / (total_shared as f64),
        ))
    } else {
        None
    };

    BufferStats {
        shared_hit_blocks,
        shared_read_blocks,
        shared_dirtied_blocks,
        shared_written_blocks,
        local_hit_blocks,
        local_read_blocks,
        temp_read_blocks,
        temp_written_blocks,
        cache_hit_ratio_pct,
    }
}

fn extract_join_columns_for_relations(
    cond: &str,
    seq_rels: &[&ScannedRelation],
) -> BTreeMap<String, (BTreeSet<String>, f64)> {
    let mut out: BTreeMap<String, (BTreeSet<String>, f64)> = BTreeMap::new();
    for rel in seq_rels {
        let cols = extract_filter_columns(cond, &rel.table, rel.alias.as_deref());
        // If multiple relations exist in the join, require explicit qualifier match when possible
        // so we don't attribute table A's unqualified column to table B.
        let filtered_cols: Vec<String> = if seq_rels.len() > 1 {
            extract_qualified_columns_for_relation(cond, &rel.table, rel.alias.as_deref())
        } else {
            cols
        };
        if !filtered_cols.is_empty() {
            let entry = out
                .entry(rel.table.clone())
                .or_insert_with(|| (BTreeSet::new(), rel.total_cost));
            for c in filtered_cols {
                entry.0.insert(c);
            }
            if rel.total_cost > entry.1 {
                entry.1 = rel.total_cost;
            }
        }
    }
    out
}

/// Extract column names explicitly qualified by `relation.` or `alias.` inside a join condition
/// such as `((o.customer_id = c.id) AND (o.tenant_id = c.tenant_id))`.
fn extract_qualified_columns_for_relation(
    expr: &str,
    relation: &str,
    alias: Option<&str>,
) -> Vec<String> {
    let mut cols = BTreeSet::new();
    let bytes = expr.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes.get(i) == Some(&b'\'') {
                    if bytes.get(i + 1) == Some(&b'\'') {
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
        if let Some((qual, next_i)) = read_ident_at(expr, i) {
            if bytes.get(next_i) == Some(&b'.') {
                if let Some((col, after_col)) = read_ident_at(expr, next_i + 1) {
                    let matches_rel = qual.eq_ignore_ascii_case(relation);
                    let matches_alias = alias.is_some_and(|a| qual.eq_ignore_ascii_case(a));
                    if (matches_rel || matches_alias) && !col.is_empty() {
                        cols.insert(col.to_ascii_lowercase());
                    }
                    i = after_col;
                    continue;
                }
            }
            i = next_i;
            continue;
        }
        i += 1;
    }

    cols.into_iter().collect()
}

fn read_ident_at(input: &str, start: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    let &first = bytes.get(start)?;
    if first == b'"' {
        let mut i = start + 1;
        let mut ident = String::new();
        while i < bytes.len() {
            let &c = bytes.get(i)?;
            if c == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    ident.push('"');
                    i += 2;
                    continue;
                }
                return Some((ident, i + 1));
            }
            ident.push(char::from(c));
            i += 1;
        }
        return None;
    }
    if first.is_ascii_alphabetic() || first == b'_' {
        let mut i = start + 1;
        while i < bytes.len()
            && bytes
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            i += 1;
        }
        let slice = input.get(start..i)?;
        return Some((slice.to_string(), i));
    }
    None
}

fn map_sort_keys_to_seq_scan_tables(
    sort_keys: &[String],
    subtree_relations: &[ScannedRelation],
) -> BTreeMap<String, Vec<String>> {
    let seq_rels: Vec<&ScannedRelation> =
        subtree_relations.iter().filter(|r| r.is_seq_scan).collect();
    if seq_rels.is_empty() {
        return BTreeMap::new();
    }

    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw_key in sort_keys {
        let Some((qual_opt, col)) = parse_sort_key_column(raw_key) else {
            continue;
        };
        let target_table = if let Some(q) = qual_opt {
            seq_rels
                .iter()
                .find(|r| {
                    r.table.eq_ignore_ascii_case(&q)
                        || r.alias
                            .as_deref()
                            .is_some_and(|a| a.eq_ignore_ascii_case(&q))
                })
                .map(|r| r.table.clone())
        } else if seq_rels.len() == 1 {
            seq_rels.first().map(|r| r.table.clone())
        } else {
            None
        };
        if let Some(tbl) = target_table {
            let list = out.entry(tbl).or_default();
            if !list.contains(&col) {
                list.push(col);
            }
        }
    }
    out
}

fn parse_sort_key_column(raw: &str) -> Option<(Option<String>, String)> {
    let mut s = raw.trim();
    // Strip trailing modifiers (`NULLS FIRST`, `NULLS LAST`, `DESC`, `ASC`)
    loop {
        let upper = s.to_ascii_uppercase();
        if upper.ends_with(" NULLS FIRST") {
            s = s.get(..s.len().saturating_sub(12))?.trim();
        } else if upper.ends_with(" NULLS LAST") {
            s = s.get(..s.len().saturating_sub(11))?.trim();
        } else if upper.ends_with(" DESC") {
            s = s.get(..s.len().saturating_sub(5))?.trim();
        } else if upper.ends_with(" ASC") {
            s = s.get(..s.len().saturating_sub(4))?.trim();
        } else {
            break;
        }
    }
    s = s.trim_matches(|c| c == '(' || c == ')').trim();
    // Ignore complex function calls or arithmetic expressions
    if s.contains('(') || s.contains(' ') || s.is_empty() {
        return None;
    }
    if let Some((q, c)) = s.split_once('.') {
        let q_clean = q.trim_matches('"').trim();
        let c_clean = c.trim_matches('"').trim();
        if is_clean_ident(q_clean) && is_clean_ident(c_clean) {
            return Some((
                Some(q_clean.to_ascii_lowercase()),
                c_clean.to_ascii_lowercase(),
            ));
        }
        return None;
    }
    let clean = s.trim_matches('"').trim();
    if is_clean_ident(clean) {
        Some((None, clean.to_ascii_lowercase()))
    } else {
        None
    }
}

fn is_clean_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn synthesize_index_recommendations(
    table_recs: &BTreeMap<String, TableIndexAccumulator>,
    dialect: Dialect,
) -> Vec<AdvisorIndexRecommendation> {
    let mut recs = Vec::with_capacity(table_recs.len());

    for (table, acc) in table_recs {
        // B-tree column ordering: filter columns (sorted) -> join columns (sorted) -> sort columns (key order)
        let mut columns: Vec<String> = Vec::new();
        for c in &acc.filter_cols {
            if !columns.contains(c) {
                columns.push(c.clone());
            }
        }
        for c in &acc.join_cols {
            if !columns.contains(c) {
                columns.push(c.clone());
            }
        }
        for c in &acc.sort_cols {
            if !columns.contains(c) {
                columns.push(c.clone());
            }
        }
        if columns.is_empty() {
            continue;
        }

        let has_filter = !acc.filter_cols.is_empty();
        let has_join = !acc.join_cols.is_empty();
        let has_sort = !acc.sort_cols.is_empty();

        let category = match (has_filter, has_join, has_sort) {
            (true, true, _) => IndexRecommendationCategory::CompositeFilterJoin,
            (true, false, true) => IndexRecommendationCategory::CompositeFilterSort,
            (false, true, _) => IndexRecommendationCategory::Join,
            (false, false, true) => IndexRecommendationCategory::Sort,
            _ => IndexRecommendationCategory::Filter,
        };

        let index_name = build_advisor_index_name(table, &columns);
        let q_idx = dialect.quote_ident(&index_name);
        let q_tbl = dialect.quote_ident(table);
        let q_cols: Vec<String> = columns.iter().map(|c| dialect.quote_ident(c)).collect();
        let cols_sql = q_cols.join(", ");

        let create_index_concurrently_sql = if dialect == Dialect::Postgres {
            format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {q_idx} ON {q_tbl} ({cols_sql});")
        } else {
            format!("CREATE INDEX IF NOT EXISTS {q_idx} ON {q_tbl} ({cols_sql});")
        };
        let create_index_sql =
            format!("CREATE INDEX IF NOT EXISTS {q_idx} ON {q_tbl} ({cols_sql});");

        let reason = match category {
            IndexRecommendationCategory::CompositeFilterJoin => format!(
                "Composite index on '{table}' ({}) eliminates sequential scan filters and accelerates join key lookup.",
                columns.join(", ")
            ),
            IndexRecommendationCategory::CompositeFilterSort => format!(
                "Composite index on '{table}' ({}) covers filter predicates and eliminates {}sort overhead.",
                columns.join(", "),
                if acc.has_disk_sort_spill {
                    "external disk merge "
                } else {
                    ""
                }
            ),
            IndexRecommendationCategory::Join => format!(
                "Index on join key '{table}' ({}) eliminates sequential scan during join execution.",
                columns.join(", ")
            ),
            IndexRecommendationCategory::Sort => format!(
                "Index on sort key '{table}' ({}) avoids {}sort over sequentially scanned rows.",
                columns.join(", "),
                if acc.has_disk_sort_spill {
                    "external disk merge "
                } else {
                    ""
                }
            ),
            IndexRecommendationCategory::Filter => match acc.max_rows_removed {
                Some(rem) if rem > 0.0 => format!(
                    "Sequential scan on '{table}' filtered out {rem:.0} rows on ({}).",
                    columns.join(", ")
                ),
                _ => format!(
                    "Sequential scan on '{table}' filtered on ({}).",
                    columns.join(", ")
                ),
            },
        };

        recs.push(AdvisorIndexRecommendation {
            table: table.clone(),
            index_name,
            columns,
            category,
            create_index_concurrently_sql,
            create_index_sql,
            estimated_cost_before: round2(acc.max_cost),
            reason,
        });
    }

    recs
}

fn build_advisor_index_name(table: &str, columns: &[String]) -> String {
    let mut raw = format!("idx_{}", sanitize_ident_part(table));
    for col in columns {
        raw.push('_');
        raw.push_str(&sanitize_ident_part(col));
    }
    if raw.len() > 63 {
        raw.truncate(63);
    }
    raw
}

fn sanitize_ident_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "col".to_string()
    } else {
        trimmed.to_string()
    }
}

fn compute_query_cost_score(
    root_total_cost: f64,
    findings: &[AdvisorFinding],
    temp_written_blocks: i64,
) -> f64 {
    let base = if root_total_cost <= 0.0 || !root_total_cost.is_finite() {
        0.0
    } else {
        ((root_total_cost + 1.0).log10() * 12.0).min(40.0)
    };
    let penalty: f64 = findings.iter().map(|f| f.cost_impact).sum();
    let temp_penalty = if temp_written_blocks > 0 {
        (((temp_written_blocks as f64).log10().max(1.0)) * 4.0).min(10.0)
    } else {
        0.0
    };
    round2((base + penalty + temp_penalty).clamp(0.0, 100.0))
}

fn grade_from_cost_score(score: f64) -> &'static str {
    if score < 15.0 {
        "A"
    } else if score < 35.0 {
        "B"
    } else if score < 60.0 {
        "C"
    } else if score < 80.0 {
        "D"
    } else {
        "F"
    }
}

fn build_advisor_summary(
    score: f64,
    grade: &str,
    findings: &[AdvisorFinding],
    recs: &[AdvisorIndexRecommendation],
) -> String {
    if findings.is_empty() && recs.is_empty() {
        format!("Grade {grade} (cost_score={score:.2}): Plan is well-indexed with no detected bottlenecks.")
    } else {
        let critical = findings
            .iter()
            .filter(|f| f.severity == AdvisorSeverity::Critical)
            .count();
        format!(
            "Grade {grade} (cost_score={score:.2}): {} finding(s) ({critical} critical), {} concurrent index recommendation(s).",
            findings.len(),
            recs.len()
        )
    }
}

fn get_i64(obj: &serde_json::Map<String, Value>, key: &str) -> i64 {
    obj.get(key)
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)))
        .unwrap_or(0)
}

fn finite_non_neg(v: Option<f64>) -> f64 {
    match v {
        Some(f) if f.is_finite() && f >= 0.0 => f,
        _ => 0.0,
    }
}

fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    (val * 100.0).round() / 100.0
}
