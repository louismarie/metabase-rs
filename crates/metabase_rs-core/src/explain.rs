use crate::advisor::{
    analyze_postgres_explain_json, analyze_sqlite_explain_findings, PerformanceAdvisorReport,
};
use crate::dialect::Dialect;
use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PLAN_DEPTH: usize = 64;

/// A sequential table scan detected inside an execution plan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeqScanFinding {
    pub table: String,
    pub alias: Option<String>,
    pub filter: Option<String>,
    pub plan_rows: f64,
    pub actual_rows: Option<f64>,
    pub total_cost: f64,
    pub rows_removed_by_filter: Option<f64>,
}

/// Actionable index recommendation emitted from sequential scan & filter analysis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IndexRecommendation {
    pub table: String,
    pub columns: Vec<String>,
    pub reason: String,
    pub create_index_sql: String,
    pub estimated_cost_before: f64,
}

/// Structured query cost & index advisor summary returned by `POST /api/dataset/explain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExplainPlanSummary {
    pub dialect: String,
    pub executed_sql: String,
    pub analyze: bool,
    pub read_only_rolled_back: bool,
    pub startup_cost: f64,
    pub total_cost: f64,
    pub plan_rows: f64,
    pub actual_rows: Option<f64>,
    pub actual_time_ms: Option<f64>,
    pub planning_time_ms: Option<f64>,
    pub execution_time_ms: Option<f64>,
    pub node_types: Vec<String>,
    pub seq_scans: Vec<SeqScanFinding>,
    pub index_recommendations: Vec<IndexRecommendation>,
    pub advisor: PerformanceAdvisorReport,
    pub raw_plan: Value,
}

/// Parse PostgreSQL `EXPLAIN (FORMAT JSON)` or `EXPLAIN (ANALYZE, FORMAT JSON)` JSON output
/// into a deterministic `ExplainPlanSummary` with `Seq Scan` detection and actionable
/// `CREATE INDEX` recommendations.
pub fn parse_postgres_explain_json(
    raw_plan: &Value,
    executed_sql: &str,
    analyze: bool,
    read_only_rolled_back: bool,
) -> Result<ExplainPlanSummary, QueryError> {
    let top_obj = match raw_plan {
        Value::Array(arr) => arr.first().and_then(Value::as_object).ok_or_else(|| {
            QueryError::Database("PostgreSQL EXPLAIN JSON array was empty".into())
        })?,
        Value::Object(obj) => obj,
        _ => {
            return Err(QueryError::Database(
                "PostgreSQL EXPLAIN output was not a JSON array or object".into(),
            ))
        }
    };

    let root_plan = top_obj
        .get("Plan")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            QueryError::Database("PostgreSQL EXPLAIN JSON missing root 'Plan' object".into())
        })?;

    let startup_cost = root_plan
        .get("Startup Cost")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let total_cost = root_plan
        .get("Total Cost")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let plan_rows = root_plan
        .get("Plan Rows")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let actual_rows = root_plan.get("Actual Rows").and_then(Value::as_f64);
    let root_actual_total_time = root_plan.get("Actual Total Time").and_then(Value::as_f64);
    let planning_time_ms = top_obj.get("Planning Time").and_then(Value::as_f64);
    let execution_time_ms = top_obj.get("Execution Time").and_then(Value::as_f64);
    let actual_time_ms = execution_time_ms.or(root_actual_total_time);

    let mut node_types = Vec::new();
    let mut seq_scans = Vec::new();
    walk_pg_plan_node(root_plan, &mut node_types, &mut seq_scans, 0);

    let index_recommendations = build_index_recommendations(&seq_scans, Dialect::Postgres);
    let advisor = analyze_postgres_explain_json(raw_plan)?;

    Ok(ExplainPlanSummary {
        dialect: "postgres".to_string(),
        executed_sql: executed_sql.to_string(),
        analyze,
        read_only_rolled_back,
        startup_cost,
        total_cost,
        plan_rows,
        actual_rows,
        actual_time_ms,
        planning_time_ms,
        execution_time_ms,
        node_types,
        seq_scans,
        index_recommendations,
        advisor,
        raw_plan: raw_plan.clone(),
    })
}

fn walk_pg_plan_node(
    node: &serde_json::Map<String, Value>,
    node_types: &mut Vec<String>,
    seq_scans: &mut Vec<SeqScanFinding>,
    depth: usize,
) {
    if depth >= MAX_PLAN_DEPTH {
        return;
    }
    let node_type = node
        .get("Node Type")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    node_types.push(node_type.to_string());

    if node_type == "Seq Scan" {
        if let Some(table) = node.get("Relation Name").and_then(Value::as_str) {
            let alias = node
                .get("Alias")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let filter = node
                .get("Filter")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let plan_rows = node.get("Plan Rows").and_then(Value::as_f64).unwrap_or(0.0);
            let actual_rows = node.get("Actual Rows").and_then(Value::as_f64);
            let total_cost = node
                .get("Total Cost")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let rows_removed_by_filter = node.get("Rows Removed by Filter").and_then(Value::as_f64);
            seq_scans.push(SeqScanFinding {
                table: table.to_string(),
                alias,
                filter,
                plan_rows,
                actual_rows,
                total_cost,
                rows_removed_by_filter,
            });
        }
    }

    if let Some(children) = node.get("Plans").and_then(Value::as_array) {
        for child in children {
            if let Some(child_obj) = child.as_object() {
                walk_pg_plan_node(child_obj, node_types, seq_scans, depth + 1);
            }
        }
    }
}

/// Parse SQLite `EXPLAIN QUERY PLAN` output lines into the unified `ExplainPlanSummary` contract,
/// identifying full table scans (`SCAN <table>`) and recommending indexes for filtered columns.
pub fn parse_sqlite_explain_plan(
    detail_lines: &[String],
    executed_sql: &str,
    read_only_rolled_back: bool,
) -> ExplainPlanSummary {
    let mut node_types = Vec::with_capacity(detail_lines.len());
    let mut seq_scans = Vec::new();
    let where_clause = extract_sql_where_clause(executed_sql);

    for line in detail_lines {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("SCAN ") {
            if let Some((table, alias)) = parse_sqlite_scan_target(trimmed) {
                if !table.eq_ignore_ascii_case("SUBQUERY")
                    && !table.starts_with("CONSTANT")
                    && !table.starts_with("MATERIALIZE")
                {
                    node_types.push("Seq Scan".to_string());
                    seq_scans.push(SeqScanFinding {
                        table,
                        alias,
                        filter: where_clause.clone(),
                        plan_rows: 0.0,
                        actual_rows: None,
                        total_cost: 0.0,
                        rows_removed_by_filter: None,
                    });
                    continue;
                }
            }
        } else if upper.starts_with("SEARCH ")
            && (upper.contains("USING INDEX") || upper.contains("PRIMARY KEY"))
        {
            node_types.push("Index Scan".to_string());
            continue;
        } else if upper.contains("TEMP B-TREE") {
            node_types.push("Sort".to_string());
            continue;
        }
        node_types.push(trimmed.to_string());
    }

    let index_recommendations = build_index_recommendations(&seq_scans, Dialect::Sqlite);
    let advisor = analyze_sqlite_explain_findings(&seq_scans, &node_types);

    ExplainPlanSummary {
        dialect: "sqlite".to_string(),
        executed_sql: executed_sql.to_string(),
        analyze: false,
        read_only_rolled_back,
        startup_cost: 0.0,
        total_cost: 0.0,
        plan_rows: 0.0,
        actual_rows: None,
        actual_time_ms: None,
        planning_time_ms: None,
        execution_time_ms: None,
        node_types,
        seq_scans,
        index_recommendations,
        advisor,
        raw_plan: json!(detail_lines),
    }
}

fn parse_sqlite_scan_target(line: &str) -> Option<(String, Option<String>)> {
    let rest = line
        .strip_prefix("SCAN ")
        .or_else(|| line.strip_prefix("scan "))?;
    let mut parts = rest.split_whitespace();
    let first = parts.next()?;
    let table_tok = if first.eq_ignore_ascii_case("TABLE") {
        parts.next()?
    } else {
        first
    };
    let table = table_tok.trim_matches('"').trim_matches('`').to_string();
    if table.is_empty() {
        return None;
    }
    let alias = match parts.next() {
        Some(kw) if kw.eq_ignore_ascii_case("AS") => parts
            .next()
            .map(|a| a.trim_matches('"').trim_matches('`').to_string()),
        _ => None,
    };
    Some((table, alias))
}

fn extract_sql_where_clause(sql: &str) -> Option<String> {
    let upper = sql.to_ascii_uppercase();
    let idx = upper.find(" WHERE ")?;
    let tail = sql.get(idx + 7..)?;
    let tail_upper = tail.to_ascii_uppercase();
    let mut end = tail.len();
    for stop in [
        " GROUP BY ",
        " HAVING ",
        " ORDER BY ",
        " LIMIT ",
        " OFFSET ",
    ] {
        if let Some(pos) = tail_upper.find(stop) {
            if pos < end {
                end = pos;
            }
        }
    }
    let clause = tail.get(..end)?.trim();
    if clause.is_empty() {
        None
    } else {
        Some(clause.to_string())
    }
}

fn build_index_recommendations(
    seq_scans: &[SeqScanFinding],
    dialect: Dialect,
) -> Vec<IndexRecommendation> {
    // Merge filtered columns per table deterministically via BTreeMap.
    let mut by_table: BTreeMap<String, (BTreeSet<String>, f64, Option<f64>)> = BTreeMap::new();

    for scan in seq_scans {
        let Some(filter_expr) = &scan.filter else {
            continue;
        };
        let cols = extract_filter_columns(filter_expr, &scan.table, scan.alias.as_deref());
        if cols.is_empty() {
            continue;
        }
        let entry = by_table.entry(scan.table.clone()).or_insert_with(|| {
            (
                BTreeSet::new(),
                scan.total_cost,
                scan.rows_removed_by_filter,
            )
        });
        for c in cols {
            entry.0.insert(c);
        }
        if scan.total_cost > entry.1 {
            entry.1 = scan.total_cost;
        }
        if let Some(removed) = scan.rows_removed_by_filter {
            entry.2 = Some(entry.2.map_or(removed, |prev| prev.max(removed)));
        }
    }

    let mut recs = Vec::with_capacity(by_table.len());
    for (table, (cols_set, cost, removed_opt)) in by_table {
        let columns: Vec<String> = cols_set.into_iter().collect();
        if columns.is_empty() {
            continue;
        }
        let idx_name = build_index_name(&table, &columns);
        let quoted_idx = dialect.quote_ident(&idx_name);
        let quoted_tbl = dialect.quote_ident(&table);
        let quoted_cols: Vec<String> = columns.iter().map(|c| dialect.quote_ident(c)).collect();
        let create_index_sql = format!(
            "CREATE INDEX {quoted_idx} ON {quoted_tbl} ({});",
            quoted_cols.join(", ")
        );
        let reason = match removed_opt {
            Some(removed) if removed > 0.0 => format!(
                "Sequential scan on '{table}' filtered out {removed:.0} rows on column(s): {}",
                columns.join(", ")
            ),
            _ => format!(
                "Sequential scan on '{table}' with filter predicate on column(s): {}",
                columns.join(", ")
            ),
        };
        recs.push(IndexRecommendation {
            table,
            columns,
            reason,
            create_index_sql,
            estimated_cost_before: cost,
        });
    }
    recs
}

fn build_index_name(table: &str, columns: &[String]) -> String {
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

/// Extract candidate filtered column names from a PostgreSQL `Filter` expression or SQL `WHERE`
/// clause (handling `col = $1`, `alias.col = 'val'::text`, `"col" >= ...`, `col ~~ '%x%'`,
/// `col = ANY (...)`, and ignoring string literals, type casts, functions, and SQL keywords).
pub fn extract_filter_columns(
    filter_expr: &str,
    relation: &str,
    alias: Option<&str>,
) -> Vec<String> {
    let tokens = tokenize_filter(filter_expr);
    let mut cols: BTreeSet<String> = BTreeSet::new();
    let len = tokens.len();
    let mut i = 0usize;

    while i < len {
        let Some(tok) = tokens.get(i) else {
            break;
        };
        match tok {
            FilterToken::Ident(ident) => {
                // Skip function calls like `lower(col)` -> advance past ident, keep scanning inside parens.
                if matches!(tokens.get(i + 1), Some(FilterToken::LParen)) {
                    i += 1;
                    continue;
                }
                // Check for qualified `tbl.col`.
                let (qual_opt, col_name, next_idx) =
                    if matches!(tokens.get(i + 1), Some(FilterToken::Dot)) {
                        if let Some(FilterToken::Ident(col)) = tokens.get(i + 2) {
                            (Some(ident.as_str()), col.as_str(), i + 3)
                        } else {
                            i += 1;
                            continue;
                        }
                    } else {
                        (None, ident.as_str(), i + 1)
                    };

                // If qualified, ensure qualifier matches either relation or alias (if known).
                if let Some(q) = qual_opt {
                    let matches_rel = q.eq_ignore_ascii_case(relation);
                    let matches_alias = alias.is_some_and(|a| q.eq_ignore_ascii_case(a));
                    if !matches_rel && !matches_alias {
                        i = next_idx;
                        continue;
                    }
                }

                // Check if followed by a comparison/predicate operator (or preceded by one).
                let followed_by_op = is_comparison_token(tokens.get(next_idx));
                let preceded_by_op = i > 0 && is_comparison_token(tokens.get(i - 1));

                if (followed_by_op || preceded_by_op) && !is_filter_keyword(col_name) {
                    cols.insert(col_name.to_ascii_lowercase());
                }
                i = next_idx;
            }
            _ => {
                i += 1;
            }
        }
    }

    cols.into_iter().collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterToken {
    Ident(String),
    Dot,
    LParen,
    RParen,
    Op(String),
    Other,
}

fn is_comparison_token(tok: Option<&FilterToken>) -> bool {
    match tok {
        Some(FilterToken::Op(op)) => matches!(
            op.as_str(),
            "=" | "!="
                | "<>"
                | "<"
                | "<="
                | ">"
                | ">="
                | "~~"
                | "~~*"
                | "!~~"
                | "!~~*"
                | "~"
                | "~*"
        ),
        Some(FilterToken::Ident(kw)) => matches!(
            kw.to_ascii_uppercase().as_str(),
            "IN" | "IS" | "LIKE" | "ILIKE" | "BETWEEN" | "NOT" | "SIMILAR"
        ),
        _ => false,
    }
}

fn is_filter_keyword(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "AND"
            | "OR"
            | "NOT"
            | "IS"
            | "NULL"
            | "TRUE"
            | "FALSE"
            | "IN"
            | "ANY"
            | "ALL"
            | "SOME"
            | "LIKE"
            | "ILIKE"
            | "SIMILAR"
            | "TO"
            | "BETWEEN"
            | "CASE"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "CAST"
            | "AS"
            | "TEXT"
            | "INTEGER"
            | "INT"
            | "INT4"
            | "INT8"
            | "BIGINT"
            | "NUMERIC"
            | "DECIMAL"
            | "FLOAT"
            | "DOUBLE"
            | "PRECISION"
            | "REAL"
            | "BOOLEAN"
            | "BOOL"
            | "DATE"
            | "TIMESTAMP"
            | "TIMESTAMPTZ"
            | "CHARACTER"
            | "VARYING"
            | "VARCHAR"
            | "BPCHAR"
            | "UUID"
            | "INTERVAL"
            | "JSON"
            | "JSONB"
            | "EXISTS"
            | "SELECT"
            | "FROM"
            | "WHERE"
    )
}

fn tokenize_filter(input: &str) -> Vec<FilterToken> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Skip single-quoted string literals `'...'`
        if b == b'\'' {
            i += 1;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                if c == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(FilterToken::Other);
            continue;
        }
        // Skip PostgreSQL type casts `::type` (including `::character varying` / `::text[]`)
        if b == b':' && bytes.get(i + 1) == Some(&b':') {
            i += 2;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'[' || c == b']' || c == b'"' {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        // Quoted identifier `"col"` or `` `col` ``
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut ident = String::new();
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                if c == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        ident.push(char::from(quote));
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                ident.push(char::from(c));
                i += 1;
            }
            if !ident.is_empty() {
                out.push(FilterToken::Ident(ident));
            }
            continue;
        }
        // Parameters `$1` or `?`
        if b == b'$' {
            i += 1;
            while i < len && bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            out.push(FilterToken::Other);
            continue;
        }
        if b == b'?' {
            i += 1;
            out.push(FilterToken::Other);
            continue;
        }
        // Numbers
        if b.is_ascii_digit() {
            while i < len
                && bytes
                    .get(i)
                    .is_some_and(|c| c.is_ascii_digit() || *c == b'.')
            {
                i += 1;
            }
            out.push(FilterToken::Other);
            continue;
        }
        // Bare identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len
                && bytes
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i += 1;
            }
            if let Some(word) = input.get(start..i) {
                out.push(FilterToken::Ident(word.to_string()));
            }
            continue;
        }
        match b {
            b'.' => {
                out.push(FilterToken::Dot);
                i += 1;
            }
            b'(' => {
                out.push(FilterToken::LParen);
                i += 1;
            }
            b')' => {
                out.push(FilterToken::RParen);
                i += 1;
            }
            b'=' | b'<' | b'>' | b'!' | b'~' => {
                let start = i;
                i += 1;
                while i < len
                    && bytes
                        .get(i)
                        .is_some_and(|c| matches!(*c, b'=' | b'<' | b'>' | b'~' | b'*'))
                {
                    i += 1;
                }
                if let Some(op) = input.get(start..i) {
                    out.push(FilterToken::Op(op.to_string()));
                }
            }
            _ => {
                out.push(FilterToken::Other);
                i += 1;
            }
        }
    }

    out
}
