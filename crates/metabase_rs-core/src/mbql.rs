use crate::dialect::{Dialect, TemporalUnit};
use crate::error::QueryError;
use crate::masking::{
    attach_masking_ctes_to_native_sql, build_masked_table_select, build_native_masking_ctes,
    compile_masked_column_expr, group_masks_by_table, masked_cte_name, ActiveColumnMask,
};
use crate::native::{compile_native_sql_with_offset, is_valid_iso_date_or_datetime};
use crate::sandbox::{wrap_native_sql_with_sandboxes_offset, ActiveSandbox};
use crate::types::{CompiledSql, SqlValue, TemplateTag};
use crate::windows::{
    compile_window_function, parse_pct_change_period_offset, parse_window_frame_json, NullsOrder,
    WindowFunction, WindowOrderDirection, WindowOrderItem, WindowSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DEPTH: usize = 32;

/// Source definition for a pre-authorized, sandbox- and masking-enforced Saved Model CTE.
#[derive(Debug, Clone)]
pub enum ModelCteSource {
    /// Already-sandboxed MBQL query JSON compiled directly into the shared parameter stream.
    Mbql(Value),
    /// Native SQL model compiled with exact parameter offset, PII masking, and sandbox wrapping.
    Native {
        template: String,
        vars: BTreeMap<String, Value>,
        tags: BTreeMap<String, TemplateTag>,
        sandboxes: Vec<ActiveSandbox>,
        masks: Vec<ActiveColumnMask>,
        table_columns: BTreeMap<String, Vec<String>>,
        table_schemas: BTreeMap<String, Option<String>>,
    },
    /// Materialized view / cache table backing a persisted Saved Model, with row-level,
    /// field-level sandboxes, and column-level PII masking strictly applied on top (zero bypass).
    PersistedView {
        schema: Option<String>,
        view_name: String,
        output_columns: Vec<String>,
        sandboxes: Vec<ActiveSandbox>,
        masks: Vec<ActiveColumnMask>,
    },
}

/// A named SQL CTE backing a resolved Saved Question / Model (`source-table: "card__<id>"`).
#[derive(Debug, Clone)]
pub struct ModelCte {
    pub name: String,
    pub source: ModelCteSource,
}

/// Interactive drill-through action applied to an existing MBQL query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum DrillThroughAction {
    /// Filter by a clicked cell value (defaults to `"="`, or `is-null` if value is null).
    CellFilter {
        field: String,
        value: Value,
        #[serde(default)]
        operator: Option<String>,
    },
    /// Zoom into a temporal bucket (`[bucket_start, bucket_end)`) and refine breakout granularity.
    ZoomTimeBucket {
        field: String,
        bucket_start: String,
        from_unit: TemporalUnit,
        #[serde(default)]
        to_unit: Option<TemporalUnit>,
    },
    /// View underlying raw records for a clicked aggregate cell (strips aggregation & breakout).
    ViewUnderlying {
        #[serde(default)]
        filters: Vec<Value>,
        #[serde(default)]
        limit: Option<u64>,
    },
}

fn validate_identifier(ident: &str, label: &str) -> Result<(), QueryError> {
    if ident.trim().is_empty() {
        return Err(QueryError::InvalidMbql(format!("{label} cannot be empty")));
    }
    if ident.contains('\0') {
        return Err(QueryError::InvalidMbql(format!(
            "{label} cannot contain NUL bytes"
        )));
    }
    Ok(())
}

fn compile_persisted_view_cte(
    schema: Option<&str>,
    view_name: &str,
    output_columns: &[String],
    sandboxes: &[ActiveSandbox],
    masks: &[ActiveColumnMask],
    ctx: &mut CompilerCtx,
) -> Result<String, QueryError> {
    validate_identifier(view_name, "persisted view name")?;
    let relation = match (schema, ctx.dialect) {
        (Some(s), Dialect::Postgres) if !s.trim().is_empty() => {
            validate_identifier(s, "persisted schema name")?;
            format!(
                "{}.{}",
                ctx.dialect.quote_ident(s),
                ctx.dialect.quote_ident(view_name)
            )
        }
        _ => ctx.dialect.quote_ident(view_name),
    };

    // Map lowercase column name -> strictest active column mask applicable to this persisted model.
    let mut col_masks: BTreeMap<String, &ActiveColumnMask> = BTreeMap::new();
    for m in masks {
        let key = m.column_name.trim().to_ascii_lowercase();
        match col_masks.get(&key) {
            Some(existing) if existing.strategy > m.strategy => {}
            _ => {
                col_masks.insert(key, m);
            }
        }
    }

    if sandboxes.is_empty() && col_masks.is_empty() {
        return Ok(format!("SELECT * FROM {relation}"));
    }

    // Intersect any configured `allowed_fields` whitelists with the persisted view's actual columns.
    let mut allowed_set: Option<BTreeSet<String>> = None;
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
        }
    }

    let projected_cols: Option<Vec<String>> = if let Some(allowed) = allowed_set {
        let cols: Vec<String> = if output_columns.is_empty() {
            allowed.into_iter().collect()
        } else {
            output_columns
                .iter()
                .filter(|c| allowed.contains(&c.trim().to_ascii_lowercase()))
                .cloned()
                .collect()
        };
        if cols.is_empty() {
            return Err(QueryError::Forbidden(
                "field-level sandbox hides all columns of persisted model".into(),
            ));
        }
        Some(cols)
    } else if !col_masks.is_empty() {
        if output_columns.is_empty() {
            return Err(QueryError::Forbidden(
                "cannot enforce PII masking on persisted model without known output columns".into(),
            ));
        }
        Some(output_columns.to_vec())
    } else {
        None
    };

    let projection = if let Some(cols) = projected_cols {
        let mut items = Vec::with_capacity(cols.len());
        for col in cols {
            let qcol = ctx.dialect.quote_ident(&col);
            if let Some(mask) = col_masks.get(&col.trim().to_ascii_lowercase()) {
                let expr = compile_masked_column_expr(
                    &qcol,
                    mask.strategy,
                    mask.salt.as_deref(),
                    ctx.dialect,
                    &mut ctx.params,
                    0,
                );
                items.push(format!("{expr} AS {qcol}"));
            } else {
                items.push(qcol);
            }
        }
        items.join(", ")
    } else {
        "*".to_string()
    };

    // Deduplicate row-level predicates deterministically and bind all values as parameters.
    let mut seen_preds: BTreeSet<String> = BTreeSet::new();
    let mut clauses = Vec::with_capacity(sandboxes.len());
    for sb in sandboxes {
        let pred_key = format!(
            "{}={}",
            sb.column_name.to_ascii_lowercase(),
            sb.attribute_value.to_json()
        );
        if !seen_preds.insert(pred_key) {
            continue;
        }
        let ph = ctx
            .dialect
            .typed_placeholder(ctx.params.len() + 1, &sb.attribute_value);
        ctx.params.push(sb.attribute_value.clone());
        let qcol = ctx.dialect.quote_ident(&sb.column_name);
        clauses.push(format!("{qcol} = {ph}"));
    }

    if clauses.is_empty() {
        Ok(format!("SELECT {projection} FROM {relation}"))
    } else {
        Ok(format!(
            "SELECT {projection} FROM {relation} WHERE {}",
            clauses.join(" AND ")
        ))
    }
}

fn compile_prefix_ctes_and_masks(
    model_ctes: &[ModelCte],
    masks: &[ActiveColumnMask],
    table_columns: &BTreeMap<String, Vec<String>>,
    ctx: &mut CompilerCtx,
    prefix_ctes: &mut Vec<String>,
) -> Result<(), QueryError> {
    // 1. Emit masked physical table CTEs FIRST so every downstream model CTE, join, subquery,
    //    stage, and outer query transparently reads pre-masked columns (zero inference leak).
    if !masks.is_empty() {
        let grouped = group_masks_by_table(masks);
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
            validate_identifier(canonical_table, "masked table name")?;
            let cte_name = masked_cte_name(canonical_table);
            let source_rel = ctx.dialect.quote_ident(canonical_table);
            let cte_select = build_masked_table_select(
                &source_rel,
                cols,
                col_masks,
                ctx.dialect,
                &mut ctx.params,
                0,
            )?;
            prefix_ctes.push(format!(
                "{} AS ({cte_select})",
                ctx.dialect.quote_ident(&cte_name)
            ));
            ctx.masked_table_rewrites
                .insert(tbl_lower.clone(), cte_name);
        }
    }

    // 2. Compile every Saved Model CTE (`card__<id>`) in topological order.
    for cte in model_ctes {
        validate_identifier(&cte.name, "CTE name")?;
        let cte_sql = match &cte.source {
            ModelCteSource::Mbql(inner_mbql) => {
                if let Some(stages) = extract_stages_array(inner_mbql)? {
                    compile_stages(stages, ctx, 0, prefix_ctes)?
                } else {
                    let query_obj = extract_query_object(inner_mbql)?;
                    compile_query_inner(query_obj, ctx, 0)?
                }
            }
            ModelCteSource::Native {
                template,
                vars,
                tags,
                sandboxes,
                masks: native_masks,
                table_columns: native_tcols,
                table_schemas: native_tschemas,
            } => {
                let base_offset = ctx.params.len();
                let (mask_ctes, mask_params) = build_native_masking_ctes(
                    native_masks,
                    native_tcols,
                    native_tschemas,
                    ctx.dialect,
                    base_offset,
                )?;
                let native_offset = base_offset + mask_params.len();
                let compiled_base = compile_native_sql_with_offset(
                    template,
                    vars,
                    tags,
                    ctx.dialect,
                    native_offset,
                )?;
                let sandboxed =
                    wrap_native_sql_with_sandboxes_offset(&compiled_base, sandboxes, native_offset);
                let final_native =
                    attach_masking_ctes_to_native_sql(&mask_ctes, mask_params, sandboxed);
                ctx.params.extend(final_native.params);
                final_native.sql
            }
            ModelCteSource::PersistedView {
                schema,
                view_name,
                output_columns,
                sandboxes,
                masks: view_masks,
            } => compile_persisted_view_cte(
                schema.as_deref(),
                view_name,
                output_columns,
                sandboxes,
                view_masks,
                ctx,
            )?,
        };
        let quoted_cte = ctx.dialect.quote_ident(&cte.name);
        prefix_ctes.push(format!("{quoted_cte} AS ({cte_sql})"));
    }

    Ok(())
}

/// Compile a Metabase MBQL JSON query into parameterized SQL for the requested dialect.
/// Supports both classic single-stage (`{"query": {...}}`) and multi-stage CTE pipelines
/// (`{"stages": [...]}` or `{"query": {"stages": [...]}}`).
pub fn compile_mbql(mbql: &Value, dialect: Dialect) -> Result<CompiledSql, QueryError> {
    compile_mbql_with_ctes(mbql, dialect, &[])
}

/// Compile an MBQL query together with pre-authorized Saved Model CTEs (`WITH "card__<id>" AS (...)`),
/// seamlessly merging any multi-stage `stages` CTEs and maintaining exact `$1..$N` parameter order.
pub fn compile_mbql_with_ctes(
    mbql: &Value,
    dialect: Dialect,
    model_ctes: &[ModelCte],
) -> Result<CompiledSql, QueryError> {
    compile_mbql_with_ctes_and_masks(mbql, dialect, model_ctes, &[], &BTreeMap::new())
}

/// Compile an MBQL query together with pre-authorized Saved Model CTEs and dynamic column-level
/// PII masking policies (`__mb_masked_<table>` CTEs), maintaining exact `$1..$N` / `?` order.
pub fn compile_mbql_with_ctes_and_masks(
    mbql: &Value,
    dialect: Dialect,
    model_ctes: &[ModelCte],
    masks: &[ActiveColumnMask],
    table_columns: &BTreeMap<String, Vec<String>>,
) -> Result<CompiledSql, QueryError> {
    let mut ctx = CompilerCtx::new(dialect);
    let mut prefix_ctes: Vec<String> = Vec::with_capacity(model_ctes.len() + masks.len());

    compile_prefix_ctes_and_masks(model_ctes, masks, table_columns, &mut ctx, &mut prefix_ctes)?;

    let main_sql = if let Some(stages) = extract_stages_array(mbql)? {
        compile_stages(stages, &mut ctx, 0, &mut prefix_ctes)?
    } else {
        let query_obj = extract_query_object(mbql)?;
        compile_query_inner(query_obj, &mut ctx, 0)?
    };

    let sql = if prefix_ctes.is_empty() {
        main_sql
    } else {
        format!("WITH {} {main_sql}", prefix_ctes.join(", "))
    };

    Ok(CompiledSql {
        dialect,
        sql,
        params: ctx.params,
    })
}

/// Deterministic bundle containing identical MBQL compiled across all six supported SQL dialects
/// (`bigquery`, `clickhouse`, `mysql`, `postgres`, `snowflake`, `sqlite`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MultiDialectCompiledSql {
    pub dialects: BTreeMap<String, CompiledSql>,
}

impl MultiDialectCompiledSql {
    pub fn get(&self, dialect: Dialect) -> Option<&CompiledSql> {
        self.dialects.get(&dialect.to_string())
    }
}

/// Compile a single MBQL AST cleanly across all six supported SQL dialects
/// (`PostgreSQL`, `SQLite`, `MySQL/MariaDB`, `ClickHouse`, `Snowflake`, and `BigQuery`) in deterministic `BTreeMap` order.
pub fn compile_mbql_all_dialects(mbql: &Value) -> Result<MultiDialectCompiledSql, QueryError> {
    compile_mbql_all_dialects_with_ctes_and_masks(mbql, &[], &[], &BTreeMap::new())
}

/// Compile a single MBQL AST (with optional model CTEs and PII masking policies) across
/// `PostgreSQL`, `SQLite`, `MySQL/MariaDB`, `ClickHouse`, `Snowflake`, and `BigQuery`.
pub fn compile_mbql_all_dialects_with_ctes_and_masks(
    mbql: &Value,
    model_ctes: &[ModelCte],
    masks: &[ActiveColumnMask],
    table_columns: &BTreeMap<String, Vec<String>>,
) -> Result<MultiDialectCompiledSql, QueryError> {
    let mut dialects = BTreeMap::new();
    for dialect in Dialect::all() {
        let compiled =
            compile_mbql_with_ctes_and_masks(mbql, dialect, model_ctes, masks, table_columns)?;
        dialects.insert(dialect.to_string(), compiled);
    }
    Ok(MultiDialectCompiledSql { dialects })
}

/// Convenience helper targeting PostgreSQL.
pub fn compile_mbql_to_postgres(mbql: &Value) -> Result<CompiledSql, QueryError> {
    compile_mbql(mbql, Dialect::Postgres)
}

/// Normalize and validate `(pivot_rows, pivot_cols)` against the breakout count, applying
/// Metabase's standard default split when both are empty.
pub fn resolve_pivot_axes(
    breakout_count: usize,
    pivot_rows: &[usize],
    pivot_cols: &[usize],
) -> Result<(Vec<usize>, Vec<usize>), QueryError> {
    if breakout_count == 0 {
        return Err(QueryError::InvalidMbql(
            "pivot query requires at least one 'breakout' dimension".into(),
        ));
    }
    if breakout_count > 6 {
        return Err(QueryError::InvalidMbql(format!(
            "pivot query supports at most 6 breakout dimensions, got {breakout_count}"
        )));
    }
    let (rows, cols) = if pivot_rows.is_empty() && pivot_cols.is_empty() {
        if breakout_count == 1 {
            (vec![0], Vec::new())
        } else {
            ((0..breakout_count - 1).collect(), vec![breakout_count - 1])
        }
    } else {
        (pivot_rows.to_vec(), pivot_cols.to_vec())
    };

    let mut seen = BTreeSet::new();
    for &idx in rows.iter().chain(cols.iter()) {
        if idx >= breakout_count {
            return Err(QueryError::InvalidMbql(format!(
                "pivot breakout index {idx} out of bounds (breakout count = {breakout_count})"
            )));
        }
        if !seen.insert(idx) {
            return Err(QueryError::InvalidMbql(format!(
                "duplicate pivot breakout index {idx}"
            )));
        }
    }
    Ok((rows, cols))
}

/// Compute the deterministic map of `pivot-grouping` bitmask -> active breakout indices for
/// Metabase server-side pivot tables (bit `i` = 1 means breakout `i` is collapsed/subtotaled).
pub fn compute_pivot_grouping_sets(
    breakout_count: usize,
    pivot_rows: &[usize],
    pivot_cols: &[usize],
) -> BTreeMap<u64, Vec<usize>> {
    let mut sets: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for r_len in 0..=pivot_rows.len() {
        for c_len in 0..=pivot_cols.len() {
            let mut active = BTreeSet::new();
            for &ri in pivot_rows.iter().take(r_len) {
                active.insert(ri);
            }
            for &ci in pivot_cols.iter().take(c_len) {
                active.insert(ci);
            }
            let mut mask = 0u64;
            for i in 0..breakout_count {
                if !active.contains(&i) {
                    mask |= 1u64 << i;
                }
            }
            sets.entry(mask)
                .or_insert_with(|| active.into_iter().collect());
        }
    }
    sets
}

/// Compile a server-side Pivot Table MBQL query into parameterized SQL producing detail cells,
/// row subtotals, column subtotals, and grand totals with Metabase's `pivot-grouping` bitmask.
pub fn compile_pivot_mbql(
    mbql: &Value,
    pivot_rows: &[usize],
    pivot_cols: &[usize],
    dialect: Dialect,
) -> Result<CompiledSql, QueryError> {
    compile_pivot_mbql_with_ctes(mbql, pivot_rows, pivot_cols, dialect, &[])
}

/// Compile a server-side Pivot Table MBQL query together with pre-authorized Saved Model CTEs.
pub fn compile_pivot_mbql_with_ctes(
    mbql: &Value,
    pivot_rows: &[usize],
    pivot_cols: &[usize],
    dialect: Dialect,
    model_ctes: &[ModelCte],
) -> Result<CompiledSql, QueryError> {
    compile_pivot_mbql_with_ctes_and_masks(
        mbql,
        pivot_rows,
        pivot_cols,
        dialect,
        model_ctes,
        &[],
        &BTreeMap::new(),
    )
}

/// Compile a server-side Pivot Table MBQL query together with Saved Model CTEs and PII masks.
pub fn compile_pivot_mbql_with_ctes_and_masks(
    mbql: &Value,
    pivot_rows: &[usize],
    pivot_cols: &[usize],
    dialect: Dialect,
    model_ctes: &[ModelCte],
    masks: &[ActiveColumnMask],
    table_columns: &BTreeMap<String, Vec<String>>,
) -> Result<CompiledSql, QueryError> {
    let mut ctx = CompilerCtx::new(dialect);
    let mut prefix_ctes: Vec<String> = Vec::with_capacity(model_ctes.len() + masks.len());

    compile_prefix_ctes_and_masks(model_ctes, masks, table_columns, &mut ctx, &mut prefix_ctes)?;

    let final_stage_owned: serde_json::Map<String, Value>;
    let target_q = if let Some(stages) = extract_stages_array(mbql)? {
        if stages.is_empty() {
            return Err(QueryError::InvalidMbql("'stages' cannot be empty".into()));
        }
        let last_idx = stages.len().saturating_sub(1);
        for (idx, stage_val) in stages.iter().enumerate().take(last_idx) {
            let stage_obj = stage_val.as_object().ok_or_else(|| {
                QueryError::InvalidMbql(format!("stage[{idx}] must be a JSON object"))
            })?;
            let mut effective = stage_obj.clone();
            if idx > 0
                && !effective.contains_key("source-table")
                && !effective.contains_key("source-query")
            {
                effective.insert(
                    "source-table".to_string(),
                    Value::String(format!("stage_{}", idx - 1)),
                );
            }
            let stage_sql = compile_query_inner(&effective, &mut ctx, 1)?;
            let cte_name = ctx.dialect.quote_ident(&format!("stage_{idx}"));
            prefix_ctes.push(format!("{cte_name} AS ({stage_sql})"));
        }
        let mut last = stages
            .get(last_idx)
            .and_then(Value::as_object)
            .ok_or_else(|| {
                QueryError::InvalidMbql(format!("stage[{last_idx}] must be a JSON object"))
            })?
            .clone();
        if last_idx > 0 && !last.contains_key("source-table") && !last.contains_key("source-query")
        {
            last.insert(
                "source-table".to_string(),
                Value::String(format!("stage_{}", last_idx - 1)),
            );
        }
        final_stage_owned = last;
        &final_stage_owned
    } else {
        extract_query_object(mbql)?
    };

    let breakouts = target_q
        .get("breakout")
        .and_then(Value::as_array)
        .ok_or_else(|| QueryError::InvalidMbql("pivot query requires 'breakout' array".into()))?;
    let aggs = target_q
        .get("aggregation")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            QueryError::InvalidMbql("pivot query requires 'aggregation' array".into())
        })?;
    if aggs.is_empty() {
        return Err(QueryError::InvalidMbql(
            "pivot query requires at least one aggregation".into(),
        ));
    }

    let (eff_rows, eff_cols) = resolve_pivot_axes(breakouts.len(), pivot_rows, pivot_cols)?;
    let grouping_sets = compute_pivot_grouping_sets(breakouts.len(), &eff_rows, &eff_cols);

    let main_sql = match dialect {
        Dialect::Postgres | Dialect::ClickHouse | Dialect::Snowflake | Dialect::BigQuery => {
            compile_pivot_postgres(target_q, breakouts, aggs, &grouping_sets, &mut ctx)?
        }
        Dialect::Sqlite | Dialect::Mysql => {
            compile_pivot_union(target_q, breakouts, aggs, &grouping_sets, &mut ctx)?
        }
    };

    let sql = if prefix_ctes.is_empty() {
        main_sql
    } else {
        format!("WITH {} {main_sql}", prefix_ctes.join(", "))
    };

    Ok(CompiledSql {
        dialect,
        sql,
        params: ctx.params,
    })
}

fn prepare_query_scope(
    q: &serde_json::Map<String, Value>,
    ctx: &mut CompilerCtx,
) -> Result<(Option<String>, Option<String>, QueryScope), QueryError> {
    let joins_val = q.get("joins").and_then(Value::as_array);
    let has_joins = joins_val.is_some_and(|j| !j.is_empty());

    let (source_table_name, source_subquery_alias) = if let Some(st) = q.get("source-table") {
        let table_name = parse_table_ident(st)?;
        (Some(table_name), None)
    } else if q.get("source-query").is_some() {
        let alias = ctx.next_source_alias();
        (None, Some(alias))
    } else {
        return Err(QueryError::InvalidMbql(
            "missing 'source-table' or 'source-query'".into(),
        ));
    };

    let base_qualifier = if has_joins {
        source_table_name
            .clone()
            .or_else(|| source_subquery_alias.clone())
    } else {
        None
    };

    let mut valid_join_aliases = BTreeSet::new();
    if let Some(joins) = joins_val {
        for j in joins {
            if let Some(alias) = j.get("alias").and_then(Value::as_str) {
                valid_join_aliases.insert(alias.to_string());
            } else if let Some(st) = j.get("source-table") {
                if let Ok(name) = parse_table_ident(st) {
                    valid_join_aliases.insert(name);
                }
            }
        }
    }

    let mut expressions = BTreeMap::new();
    if let Some(exprs_val) = q.get("expressions") {
        let exprs_obj = exprs_val
            .as_object()
            .ok_or_else(|| QueryError::InvalidMbql("'expressions' must be a JSON object".into()))?;
        for (name, expr) in exprs_obj {
            validate_identifier(name, "expression name")?;
            expressions.insert(name.clone(), expr.clone());
        }
    }

    Ok((
        source_table_name,
        source_subquery_alias,
        QueryScope {
            base_qualifier,
            expressions,
            valid_join_aliases,
        },
    ))
}

fn breakout_alias_hint(node: &Value, idx: usize) -> String {
    if let Some(arr) = node.as_array() {
        match arr.first().and_then(Value::as_str) {
            Some("field") => {
                if let Some(s) = arr.get(1).and_then(Value::as_str) {
                    return s.to_string();
                }
            }
            Some("expression") => {
                if let Some(s) = arr.get(1).and_then(Value::as_str) {
                    return s.to_string();
                }
            }
            _ => {}
        }
    }
    format!("breakout_{idx}")
}

fn compile_pivot_postgres(
    q: &serde_json::Map<String, Value>,
    breakouts: &[Value],
    aggs: &[Value],
    grouping_sets: &BTreeMap<u64, Vec<usize>>,
    ctx: &mut CompilerCtx,
) -> Result<String, QueryError> {
    let (source_table_name, source_subquery_alias, scope) = prepare_query_scope(q, ctx)?;
    let mut select_items: Vec<String> = Vec::new();
    let mut breakout_exprs: Vec<String> = Vec::with_capacity(breakouts.len());
    let mut used_aliases: BTreeSet<String> = BTreeSet::new();

    for (idx, b) in breakouts.iter().enumerate() {
        let (expr_sql, opt_alias) = compile_select_target(b, &scope, ctx, 1)?;
        let alias = opt_alias.unwrap_or_else(|| breakout_alias_hint(b, idx));
        let unique = deduplicate_alias(&alias, &mut used_aliases);
        select_items.push(format!(
            "{expr_sql} AS {}",
            ctx.dialect.quote_ident(&unique)
        ));
        breakout_exprs.push(expr_sql);
    }

    let mut compiled_aggs: Vec<CompiledAgg> = Vec::with_capacity(aggs.len());
    for agg in aggs {
        let compiled =
            compile_aggregation(agg, &breakout_exprs, &scope, ctx, &mut used_aliases, 1)?;
        select_items.push(format!(
            "{} AS {}",
            compiled.sql_expr,
            ctx.dialect.quote_ident(&compiled.alias)
        ));
        compiled_aggs.push(compiled);
    }

    let grouping_terms: Vec<String> = breakout_exprs
        .iter()
        .enumerate()
        .map(|(i, expr)| {
            let weight = 1u64 << i;
            format!("(GROUPING({expr}) * {weight})")
        })
        .collect();
    select_items.push(format!(
        "CAST(({}) AS BIGINT) AS {}",
        grouping_terms.join(" + "),
        ctx.dialect.quote_ident("pivot-grouping")
    ));

    let from_clause = if let Some(table_name) = source_table_name {
        ctx.format_table_source(&table_name, None)
    } else if let Some(sq_val) = q.get("source-query") {
        let sq_obj = sq_val.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("'source-query' must be a JSON object".into())
        })?;
        let inner_sql = compile_query_inner(sq_obj, ctx, 1)?;
        let alias = source_subquery_alias.unwrap_or_else(|| "source".to_string());
        format!("({inner_sql}) AS {}", ctx.dialect.quote_ident(&alias))
    } else {
        return Err(QueryError::InvalidMbql(
            "missing 'source-table' or 'source-query'".into(),
        ));
    };

    let mut sql = format!("SELECT {} FROM {from_clause}", select_items.join(", "));

    if let Some(joins) = q.get("joins").and_then(Value::as_array) {
        for join in joins {
            let join_sql = compile_join(join, &scope, ctx, 1)?;
            sql.push(' ');
            sql.push_str(&join_sql);
        }
    }

    if let Some(filter) = q.get("filter") {
        if !filter.is_null() {
            let where_sql = compile_filter(filter, &scope, ctx, 1)?;
            sql.push_str(" WHERE ");
            sql.push_str(&where_sql);
        }
    }

    let gs_parts: Vec<String> = grouping_sets
        .values()
        .map(|indices| {
            let cols: Vec<&str> = indices
                .iter()
                .filter_map(|&idx| breakout_exprs.get(idx).map(String::as_str))
                .collect();
            format!("({})", cols.join(", "))
        })
        .collect();
    sql.push_str(&format!(
        " GROUP BY GROUPING SETS ({})",
        gs_parts.join(", ")
    ));

    if let Some(having) = q.get("having") {
        if !having.is_null() {
            let having_sql =
                compile_having_filter(having, &compiled_aggs, &breakout_exprs, &scope, ctx, 1)?;
            sql.push_str(" HAVING ");
            sql.push_str(&having_sql);
        }
    }

    let mut order_parts = vec![format!("{} ASC", ctx.dialect.quote_ident("pivot-grouping"))];
    for i in 1..=breakouts.len() {
        order_parts.push(format!("{i} ASC NULLS LAST"));
    }
    sql.push_str(&format!(" ORDER BY {}", order_parts.join(", ")));

    Ok(sql)
}

fn compile_pivot_union(
    q: &serde_json::Map<String, Value>,
    breakouts: &[Value],
    aggs: &[Value],
    grouping_sets: &BTreeMap<u64, Vec<usize>>,
    ctx: &mut CompilerCtx,
) -> Result<String, QueryError> {
    let mut branches: Vec<String> = Vec::with_capacity(grouping_sets.len());
    let mut breakout_aliases: Vec<String> = Vec::with_capacity(breakouts.len());

    for (&mask, active_indices) in grouping_sets {
        let active_set: BTreeSet<usize> = active_indices.iter().copied().collect();
        let (source_table_name, source_subquery_alias, scope) = prepare_query_scope(q, ctx)?;
        let mut select_items: Vec<String> = Vec::new();
        let mut group_by_items: Vec<String> = Vec::new();
        let mut used_aliases: BTreeSet<String> = BTreeSet::new();
        let mut branch_aliases: Vec<String> = Vec::with_capacity(breakouts.len());

        for (idx, b) in breakouts.iter().enumerate() {
            let (expr_sql, opt_alias) = compile_select_target(b, &scope, ctx, 1)?;
            let alias = opt_alias.unwrap_or_else(|| breakout_alias_hint(b, idx));
            let unique = deduplicate_alias(&alias, &mut used_aliases);
            branch_aliases.push(unique.clone());
            if active_set.contains(&idx) {
                group_by_items.push(expr_sql.clone());
                select_items.push(format!(
                    "{expr_sql} AS {}",
                    ctx.dialect.quote_ident(&unique)
                ));
            } else {
                select_items.push(format!("NULL AS {}", ctx.dialect.quote_ident(&unique)));
            }
        }
        if breakout_aliases.is_empty() {
            breakout_aliases = branch_aliases;
        }

        let mut compiled_aggs: Vec<CompiledAgg> = Vec::with_capacity(aggs.len());
        for agg in aggs {
            let compiled =
                compile_aggregation(agg, &group_by_items, &scope, ctx, &mut used_aliases, 1)?;
            select_items.push(format!(
                "{} AS {}",
                compiled.sql_expr,
                ctx.dialect.quote_ident(&compiled.alias)
            ));
            compiled_aggs.push(compiled);
        }

        select_items.push(format!(
            "{mask} AS {}",
            ctx.dialect.quote_ident("pivot-grouping")
        ));

        let from_clause = if let Some(table_name) = source_table_name {
            ctx.format_table_source(&table_name, None)
        } else if let Some(sq_val) = q.get("source-query") {
            let sq_obj = sq_val.as_object().ok_or_else(|| {
                QueryError::InvalidMbql("'source-query' must be a JSON object".into())
            })?;
            let inner_sql = compile_query_inner(sq_obj, ctx, 1)?;
            let alias = source_subquery_alias.unwrap_or_else(|| "source".to_string());
            format!("({inner_sql}) AS {}", ctx.dialect.quote_ident(&alias))
        } else {
            return Err(QueryError::InvalidMbql(
                "missing 'source-table' or 'source-query'".into(),
            ));
        };

        let mut branch_sql = format!("SELECT {} FROM {from_clause}", select_items.join(", "));

        if let Some(joins) = q.get("joins").and_then(Value::as_array) {
            for join in joins {
                let join_sql = compile_join(join, &scope, ctx, 1)?;
                branch_sql.push(' ');
                branch_sql.push_str(&join_sql);
            }
        }

        if let Some(filter) = q.get("filter") {
            if !filter.is_null() {
                let where_sql = compile_filter(filter, &scope, ctx, 1)?;
                branch_sql.push_str(" WHERE ");
                branch_sql.push_str(&where_sql);
            }
        }

        if !group_by_items.is_empty() {
            branch_sql.push_str(" GROUP BY ");
            branch_sql.push_str(&group_by_items.join(", "));
        }

        if let Some(having) = q.get("having") {
            if !having.is_null() {
                let having_sql =
                    compile_having_filter(having, &compiled_aggs, &group_by_items, &scope, ctx, 1)?;
                branch_sql.push_str(" HAVING ");
                branch_sql.push_str(&having_sql);
            }
        }

        branches.push(branch_sql);
    }

    let mut order_parts = vec![format!("{} ASC", ctx.dialect.quote_ident("pivot-grouping"))];
    for alias in &breakout_aliases {
        let qcol = ctx.dialect.quote_ident(alias);
        match ctx.dialect {
            Dialect::Mysql => {
                order_parts.push(format!("CASE WHEN {qcol} IS NULL THEN 1 ELSE 0 END ASC"));
                order_parts.push(format!("{qcol} ASC"));
            }
            Dialect::Sqlite
            | Dialect::Postgres
            | Dialect::ClickHouse
            | Dialect::Snowflake
            | Dialect::BigQuery => {
                order_parts.push(format!("{qcol} ASC NULLS LAST"));
            }
        }
    }

    Ok(format!(
        "SELECT * FROM ({}) AS {} ORDER BY {}",
        branches.join(" UNION ALL "),
        ctx.dialect.quote_ident("_mb_pivot"),
        order_parts.join(", ")
    ))
}

fn extract_stages_array(mbql: &Value) -> Result<Option<&[Value]>, QueryError> {
    let obj = mbql
        .as_object()
        .ok_or_else(|| QueryError::InvalidMbql("MBQL root must be a JSON object".into()))?;
    if let Some(stages_val) = obj.get("stages") {
        let arr = stages_val
            .as_array()
            .ok_or_else(|| QueryError::InvalidMbql("'stages' must be a JSON array".into()))?;
        return Ok(Some(arr.as_slice()));
    }
    if let Some(inner) = obj.get("query").and_then(Value::as_object) {
        if let Some(stages_val) = inner.get("stages") {
            let arr = stages_val
                .as_array()
                .ok_or_else(|| QueryError::InvalidMbql("'stages' must be a JSON array".into()))?;
            return Ok(Some(arr.as_slice()));
        }
    }
    Ok(None)
}

fn compile_stages(
    stages: &[Value],
    ctx: &mut CompilerCtx,
    depth: usize,
    ctes_out: &mut Vec<String>,
) -> Result<String, QueryError> {
    if stages.is_empty() {
        return Err(QueryError::InvalidMbql("'stages' cannot be empty".into()));
    }
    if stages.len() == 1 {
        let first = stages
            .first()
            .and_then(Value::as_object)
            .ok_or_else(|| QueryError::InvalidMbql("stage[0] must be a JSON object".into()))?;
        return compile_query_inner(first, ctx, depth);
    }

    let last_idx = stages.len().saturating_sub(1);
    for (idx, stage_val) in stages.iter().enumerate() {
        let stage_obj = stage_val.as_object().ok_or_else(|| {
            QueryError::InvalidMbql(format!("stage[{idx}] must be a JSON object"))
        })?;
        let mut effective = stage_obj.clone();
        if idx > 0
            && !effective.contains_key("source-table")
            && !effective.contains_key("source-query")
        {
            effective.insert(
                "source-table".to_string(),
                Value::String(format!("stage_{}", idx - 1)),
            );
        }
        let stage_sql = compile_query_inner(&effective, ctx, depth + 1)?;
        if idx < last_idx {
            let cte_name = ctx.dialect.quote_ident(&format!("stage_{idx}"));
            ctes_out.push(format!("{cte_name} AS ({stage_sql})"));
        } else {
            return Ok(stage_sql);
        }
    }

    Err(QueryError::InvalidMbql("empty stages pipeline".into()))
}

fn extract_query_object(mbql: &Value) -> Result<&serde_json::Map<String, Value>, QueryError> {
    let obj = mbql
        .as_object()
        .ok_or_else(|| QueryError::InvalidMbql("MBQL root must be a JSON object".into()))?;

    if let Some(inner) = obj.get("query") {
        inner
            .as_object()
            .ok_or_else(|| QueryError::InvalidMbql("'query' must be a JSON object".into()))
    } else if obj.contains_key("source-table") || obj.contains_key("source-query") {
        Ok(obj)
    } else {
        Err(QueryError::InvalidMbql(
            "missing 'query' object or 'source-table'/'source-query'".into(),
        ))
    }
}

struct CompilerCtx {
    dialect: Dialect,
    params: Vec<SqlValue>,
    subquery_counter: usize,
    masked_table_rewrites: BTreeMap<String, String>,
}

impl CompilerCtx {
    fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            params: Vec::new(),
            subquery_counter: 0,
            masked_table_rewrites: BTreeMap::new(),
        }
    }

    fn format_table_source(&self, table_name: &str, explicit_alias: Option<&str>) -> String {
        if let Some(cte_name) = self
            .masked_table_rewrites
            .get(&table_name.to_ascii_lowercase())
        {
            let alias = explicit_alias.unwrap_or(table_name);
            format!(
                "{} AS {}",
                self.dialect.quote_ident(cte_name),
                self.dialect.quote_ident(alias)
            )
        } else if let Some(alias) = explicit_alias {
            format!(
                "{} AS {}",
                self.dialect.quote_ident(table_name),
                self.dialect.quote_ident(alias)
            )
        } else {
            self.dialect.quote_ident(table_name)
        }
    }

    fn bind(&mut self, value: SqlValue) -> String {
        let ph = self
            .dialect
            .typed_placeholder(self.params.len() + 1, &value);
        self.params.push(value);
        ph
    }

    fn next_source_alias(&mut self) -> String {
        self.subquery_counter += 1;
        if self.subquery_counter == 1 {
            "source".to_string()
        } else {
            format!("source_{}", self.subquery_counter)
        }
    }

    fn float_cast(&self, expr: &str) -> String {
        match self.dialect {
            Dialect::Postgres => format!("CAST({expr} AS DOUBLE PRECISION)"),
            Dialect::Sqlite => format!("CAST({expr} AS REAL)"),
            Dialect::Mysql | Dialect::Snowflake => format!("CAST({expr} AS DOUBLE)"),
            Dialect::ClickHouse => format!("toFloat64({expr})"),
            Dialect::BigQuery => format!("CAST({expr} AS FLOAT64)"),
        }
    }
}

struct QueryScope {
    base_qualifier: Option<String>,
    expressions: BTreeMap<String, Value>,
    valid_join_aliases: BTreeSet<String>,
}

impl QueryScope {
    fn qualify_field(&self, col_name: &str, join_alias: Option<&str>, dialect: Dialect) -> String {
        let quoted_col = dialect.quote_ident(col_name);
        if let Some(alias) = join_alias {
            format!("{}.{}", dialect.quote_ident(alias), quoted_col)
        } else if let Some(base) = &self.base_qualifier {
            format!("{}.{}", dialect.quote_ident(base), quoted_col)
        } else {
            quoted_col
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledAgg {
    sql_expr: String,
    alias: String,
    raw_node: Value,
}

fn compile_query_inner(
    q: &serde_json::Map<String, Value>,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum query nesting depth exceeded".into(),
        ));
    }

    let joins_val = q.get("joins").and_then(Value::as_array);
    let has_joins = joins_val.is_some_and(|j| !j.is_empty());

    // Determine source kind & alias up front so SELECT/WHERE/GROUP BY can qualify fields if needed,
    // while keeping actual FROM subquery compilation in exact SQL left-to-right order so positional
    // '?' parameters match `ctx.params` order!
    let (source_table_name, source_subquery_alias) = if let Some(st) = q.get("source-table") {
        let table_name = parse_table_ident(st)?;
        (Some(table_name), None)
    } else if q.get("source-query").is_some() {
        let alias = ctx.next_source_alias();
        (None, Some(alias))
    } else {
        return Err(QueryError::InvalidMbql(
            "missing 'source-table' or 'source-query'".into(),
        ));
    };

    let base_qualifier = if has_joins {
        source_table_name
            .clone()
            .or_else(|| source_subquery_alias.clone())
    } else {
        None
    };

    let mut valid_join_aliases = BTreeSet::new();
    if let Some(joins) = joins_val {
        for j in joins {
            if let Some(alias) = j.get("alias").and_then(Value::as_str) {
                valid_join_aliases.insert(alias.to_string());
            } else if let Some(st) = j.get("source-table") {
                if let Ok(name) = parse_table_ident(st) {
                    valid_join_aliases.insert(name);
                }
            }
        }
    }

    // Collect custom calculated expressions into a deterministic BTreeMap.
    let mut expressions = BTreeMap::new();
    if let Some(exprs_val) = q.get("expressions") {
        let exprs_obj = exprs_val
            .as_object()
            .ok_or_else(|| QueryError::InvalidMbql("'expressions' must be a JSON object".into()))?;
        for (name, expr) in exprs_obj {
            validate_identifier(name, "expression name")?;
            expressions.insert(name.clone(), expr.clone());
        }
    }

    let scope = QueryScope {
        base_qualifier,
        expressions,
        valid_join_aliases,
    };

    // 1. Compile SELECT list (breakouts, aggregations, or explicit fields / * + expressions).
    let mut select_items: Vec<String> = Vec::new();
    let mut group_by_items: Vec<String> = Vec::new();
    let mut used_aliases: BTreeSet<String> = BTreeSet::new();

    if let Some(breakouts) = q.get("breakout").and_then(Value::as_array) {
        for b in breakouts {
            let (expr_sql, opt_alias) = compile_select_target(b, &scope, ctx, depth + 1)?;
            group_by_items.push(expr_sql.clone());
            if let Some(alias) = opt_alias {
                let unique = deduplicate_alias(&alias, &mut used_aliases);
                select_items.push(format!(
                    "{expr_sql} AS {}",
                    ctx.dialect.quote_ident(&unique)
                ));
            } else {
                select_items.push(expr_sql);
            }
        }
    }

    let mut compiled_aggs: Vec<CompiledAgg> = Vec::new();
    if let Some(aggs) = q.get("aggregation").and_then(Value::as_array) {
        for agg in aggs {
            let compiled = compile_aggregation(
                agg,
                &group_by_items,
                &scope,
                ctx,
                &mut used_aliases,
                depth + 1,
            )?;
            select_items.push(format!(
                "{} AS {}",
                compiled.sql_expr,
                ctx.dialect.quote_ident(&compiled.alias)
            ));
            compiled_aggs.push(compiled);
        }
    }

    if select_items.is_empty() {
        if let Some(fields) = q.get("fields").and_then(Value::as_array) {
            if fields.is_empty() {
                return Err(QueryError::InvalidMbql("'fields' cannot be empty".into()));
            }
            for f in fields {
                let (expr_sql, opt_alias) = compile_select_target(f, &scope, ctx, depth + 1)?;
                if let Some(alias) = opt_alias {
                    let unique = deduplicate_alias(&alias, &mut used_aliases);
                    select_items.push(format!(
                        "{expr_sql} AS {}",
                        ctx.dialect.quote_ident(&unique)
                    ));
                } else {
                    select_items.push(expr_sql);
                }
            }
        } else {
            if let Some(base) = &scope.base_qualifier {
                select_items.push(format!("{}.*", ctx.dialect.quote_ident(base)));
            } else {
                select_items.push("*".to_string());
            }
            for (expr_name, expr_val) in &scope.expressions {
                let mut visiting = BTreeSet::new();
                visiting.insert(expr_name.clone());
                let expr_sql = compile_value_expr(expr_val, &scope, ctx, &mut visiting, depth + 1)?;
                let unique = deduplicate_alias(expr_name, &mut used_aliases);
                select_items.push(format!(
                    "{expr_sql} AS {}",
                    ctx.dialect.quote_ident(&unique)
                ));
            }
        }
    }

    // 2. Compile FROM clause (in exact SQL left-to-right order).
    let from_clause = if let Some(table_name) = source_table_name {
        ctx.format_table_source(&table_name, None)
    } else if let Some(sq_val) = q.get("source-query") {
        let sq_obj = sq_val.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("'source-query' must be a JSON object".into())
        })?;
        let inner_sql = compile_query_inner(sq_obj, ctx, depth + 1)?;
        let alias = source_subquery_alias.unwrap_or_else(|| "source".to_string());
        format!("({inner_sql}) AS {}", ctx.dialect.quote_ident(&alias))
    } else {
        return Err(QueryError::InvalidMbql(
            "missing 'source-table' or 'source-query'".into(),
        ));
    };

    let mut sql = format!("SELECT {} FROM {from_clause}", select_items.join(", "));

    // 3. Compile JOIN clauses.
    if let Some(joins) = joins_val {
        for join in joins {
            let join_sql = compile_join(join, &scope, ctx, depth + 1)?;
            sql.push(' ');
            sql.push_str(&join_sql);
        }
    }

    // 4. Compile WHERE filter.
    if let Some(filter) = q.get("filter") {
        if !filter.is_null() {
            let where_sql = compile_filter(filter, &scope, ctx, depth + 1)?;
            sql.push_str(" WHERE ");
            sql.push_str(&where_sql);
        }
    }

    // 5. Compile GROUP BY.
    if !group_by_items.is_empty() {
        sql.push_str(" GROUP BY ");
        sql.push_str(&group_by_items.join(", "));
    }

    // 5b. Compile post-aggregation HAVING filter.
    if let Some(having) = q.get("having") {
        if !having.is_null() {
            let having_sql = compile_having_filter(
                having,
                &compiled_aggs,
                &group_by_items,
                &scope,
                ctx,
                depth + 1,
            )?;
            sql.push_str(" HAVING ");
            sql.push_str(&having_sql);
        }
    }

    // 5c. Compile post-window QUALIFY filter (native `QUALIFY` on Snowflake & BigQuery;
    //     derived subquery wrapper `SELECT * FROM (...) AS "__mb_qualify" WHERE ...` on other dialects).
    let mut wrapped_for_qualify = false;
    if let Some(qualify) = q.get("qualify") {
        if !qualify.is_null() {
            if ctx.dialect.supports_native_qualify() {
                let qualify_sql = compile_having_filter(
                    qualify,
                    &compiled_aggs,
                    &group_by_items,
                    &scope,
                    ctx,
                    depth + 1,
                )?;
                sql.push_str(" QUALIFY ");
                sql.push_str(&qualify_sql);
            } else {
                let outer_alias = "__mb_qualify";
                let q_outer = ctx.dialect.quote_ident(outer_alias);
                let qualify_sql = compile_qualify_outer_filter(
                    qualify,
                    &compiled_aggs,
                    outer_alias,
                    ctx,
                    depth + 1,
                )?;
                sql = format!("SELECT * FROM ({sql}) AS {q_outer} WHERE {qualify_sql}");
                wrapped_for_qualify = true;
            }
        }
    }

    // 6. Compile ORDER BY.
    if let Some(order_by) = q.get("order-by").and_then(Value::as_array) {
        if !order_by.is_empty() {
            let mut order_parts = Vec::with_capacity(order_by.len());
            for item in order_by {
                if wrapped_for_qualify {
                    order_parts.push(compile_wrapped_order_by_item(
                        item,
                        &compiled_aggs,
                        "__mb_qualify",
                        ctx,
                    )?);
                } else {
                    order_parts.push(compile_order_by_item(
                        item,
                        &compiled_aggs,
                        &scope,
                        ctx,
                        depth + 1,
                    )?);
                }
            }
            sql.push_str(" ORDER BY ");
            sql.push_str(&order_parts.join(", "));
        }
    }

    // 7. Compile LIMIT and optional OFFSET using dialect-safe syntax
    //    (SQLite requires `LIMIT -1 OFFSET N`, MySQL requires `LIMIT 18446744073709551615 OFFSET N`).
    let limit = match q.get("limit") {
        Some(limit_val) if !limit_val.is_null() => Some(limit_val.as_u64().ok_or_else(|| {
            QueryError::InvalidMbql("'limit' must be a non-negative integer".into())
        })?),
        _ => None,
    };
    let offset = match q.get("offset") {
        Some(offset_val) if !offset_val.is_null() => {
            Some(offset_val.as_u64().ok_or_else(|| {
                QueryError::InvalidMbql("'offset' must be a non-negative integer".into())
            })?)
        }
        _ => None,
    };
    sql.push_str(&ctx.dialect.limit_offset_clause(limit, offset));

    Ok(sql)
}

fn parse_table_ident(val: &Value) -> Result<String, QueryError> {
    if let Some(s) = val.as_str() {
        validate_identifier(s, "'source-table' name")?;
        Ok(s.to_string())
    } else if let Some(id) = val.as_u64() {
        Ok(format!("table_{id}"))
    } else {
        Err(QueryError::InvalidMbql(
            "'source-table' must be a table name string or integer ID".into(),
        ))
    }
}

fn deduplicate_alias(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn compile_join(
    join: &Value,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum join nesting depth exceeded".into(),
        ));
    }
    let obj = join
        .as_object()
        .ok_or_else(|| QueryError::InvalidMbql("each join entry must be a JSON object".into()))?;

    let strategy = match obj
        .get("strategy")
        .and_then(Value::as_str)
        .unwrap_or("left-join")
    {
        "left-join" => "LEFT JOIN",
        "inner-join" => "INNER JOIN",
        "right-join" => "RIGHT JOIN",
        "full-join" => "FULL OUTER JOIN",
        other => {
            return Err(QueryError::InvalidMbql(format!(
                "unsupported join strategy: {other}"
            )))
        }
    };

    let explicit_alias = match obj.get("alias").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => {
            validate_identifier(s, "join alias")?;
            Some(s.to_string())
        }
        _ => None,
    };

    let target_sql = if let Some(st) = obj.get("source-table") {
        let table = parse_table_ident(st)?;
        ctx.format_table_source(&table, explicit_alias.as_deref())
    } else if let Some(sq) = obj.get("source-query") {
        let sq_obj = sq.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("join 'source-query' must be a JSON object".into())
        })?;
        let inner_sql = compile_query_inner(sq_obj, ctx, depth + 1)?;
        let alias = explicit_alias.unwrap_or_else(|| ctx.next_source_alias());
        format!("({inner_sql}) AS {}", ctx.dialect.quote_ident(&alias))
    } else {
        return Err(QueryError::InvalidMbql(
            "join must specify 'source-table' or 'source-query'".into(),
        ));
    };

    let cond = obj
        .get("condition")
        .ok_or_else(|| QueryError::InvalidMbql("join missing 'condition'".into()))?;
    let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;

    Ok(format!("{strategy} {target_sql} ON {cond_sql}"))
}

/// Compile an MBQL target for `SELECT` or `breakout`.
/// Returns `(sql_expr, optional_alias)`.
fn compile_select_target(
    node: &Value,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<(String, Option<String>), QueryError> {
    let arr = node.as_array().ok_or_else(|| {
        QueryError::InvalidMbql("field/expression target must be an array".into())
    })?;
    let tag = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("target array missing operator tag".into()))?;

    match tag {
        "field" => {
            let (col_name, sql_expr, has_temporal) = compile_field_ref(arr, scope, ctx)?;
            let alias = if has_temporal { Some(col_name) } else { None };
            Ok((sql_expr, alias))
        }
        "expression" => {
            let name = arr
                .get(1)
                .and_then(Value::as_str)
                .ok_or_else(|| QueryError::InvalidMbql("expression ref missing name".into()))?;
            let expr_val = scope
                .expressions
                .get(name)
                .ok_or_else(|| QueryError::InvalidMbql(format!("undefined expression '{name}'")))?;
            let mut visiting = BTreeSet::new();
            visiting.insert(name.to_string());
            let sql_expr = compile_value_expr(expr_val, scope, ctx, &mut visiting, depth + 1)?;
            Ok((sql_expr, Some(name.to_string())))
        }
        _ => {
            let mut visiting = BTreeSet::new();
            let sql_expr = compile_value_expr(node, scope, ctx, &mut visiting, depth + 1)?;
            Ok((sql_expr, None))
        }
    }
}

/// Compile `["field", name_or_id, optional_opts]`.
/// Returns `(raw_col_name, sql_expr, has_temporal_unit)`.
fn compile_field_ref(
    arr: &[Value],
    scope: &QueryScope,
    ctx: &CompilerCtx,
) -> Result<(String, String, bool), QueryError> {
    let col_val = arr
        .get(1)
        .ok_or_else(|| QueryError::InvalidMbql("field ref missing column identifier".into()))?;
    let col_name = if let Some(s) = col_val.as_str() {
        validate_identifier(s, "field column name")?;
        s.to_string()
    } else if let Some(id) = col_val.as_u64() {
        format!("field_{id}")
    } else {
        return Err(QueryError::InvalidMbql(
            "field identifier must be a string or integer".into(),
        ));
    };

    let opts = arr.get(2).and_then(Value::as_object);
    let join_alias = opts
        .and_then(|o| o.get("join-alias"))
        .and_then(Value::as_str);

    if let Some(alias) = join_alias {
        validate_identifier(alias, "join-alias")?;
        if !scope.valid_join_aliases.contains(alias) {
            return Err(QueryError::InvalidMbql(format!(
                "unknown join-alias '{alias}'"
            )));
        }
    }

    let base_expr = scope.qualify_field(&col_name, join_alias, ctx.dialect);

    if let Some(unit_str) = opts
        .and_then(|o| o.get("temporal-unit"))
        .and_then(Value::as_str)
    {
        let unit = TemporalUnit::from_name(unit_str)?;
        let bucketed = ctx.dialect.temporal_bucket(&base_expr, unit);
        Ok((col_name, bucketed, true))
    } else {
        Ok((col_name, base_expr, false))
    }
}

fn compile_value_expr(
    node: &Value,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum expression nesting depth exceeded".into(),
        ));
    }

    match node {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.to_string())
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    Ok(format!("{f}"))
                } else {
                    Err(QueryError::InvalidMbql(
                        "non-finite numeric literal in expression".into(),
                    ))
                }
            } else {
                Err(QueryError::InvalidMbql(format!(
                    "unsupported number in expression: {n}"
                )))
            }
        }
        Value::String(s) => Ok(ctx.bind(SqlValue::Text(s.clone()))),
        Value::Bool(b) => Ok(ctx.bind(SqlValue::Bool(*b))),
        Value::Null => Ok("NULL".to_string()),
        Value::Array(arr) => {
            let op = arr.first().and_then(Value::as_str).ok_or_else(|| {
                QueryError::InvalidMbql("expression array missing operator".into())
            })?;
            match op {
                "field" => {
                    let (_, expr_sql, _) = compile_field_ref(arr, scope, ctx)?;
                    Ok(expr_sql)
                }
                "expression" => {
                    let name = arr.get(1).and_then(Value::as_str).ok_or_else(|| {
                        QueryError::InvalidMbql("expression reference missing name".into())
                    })?;
                    if !visiting.insert(name.to_string()) {
                        return Err(QueryError::InvalidMbql(format!(
                            "cyclic expression reference '{name}'"
                        )));
                    }
                    let expr_val = scope.expressions.get(name).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("undefined expression '{name}'"))
                    })?;
                    let sql = compile_value_expr(expr_val, scope, ctx, visiting, depth + 1)?;
                    visiting.remove(name);
                    Ok(sql)
                }
                "+" | "-" | "*" | "/" => {
                    let operands = arr.get(1..).unwrap_or(&[]);
                    if operands.len() < 2 {
                        return Err(QueryError::InvalidMbql(format!(
                            "arithmetic operator '{op}' requires at least 2 operands"
                        )));
                    }
                    let mut compiled_ops = Vec::with_capacity(operands.len());
                    for operand in operands {
                        compiled_ops.push(compile_value_expr(
                            operand,
                            scope,
                            ctx,
                            visiting,
                            depth + 1,
                        )?);
                    }
                    if op == "/" {
                        // Prevent silent integer truncation across dialects; emit native `SAFE_DIVIDE` on BigQuery.
                        let mut iter = compiled_ops.into_iter();
                        let first = iter.next().ok_or_else(|| {
                            QueryError::InvalidMbql("division missing first operand".into())
                        })?;
                        if ctx.dialect == Dialect::BigQuery {
                            let mut acc = first;
                            for next in iter {
                                acc = format!("SAFE_DIVIDE({acc}, {next})");
                            }
                            Ok(acc)
                        } else {
                            let mut acc = ctx.float_cast(&first);
                            for next in iter {
                                acc = format!("({acc} / {next})");
                            }
                            Ok(acc)
                        }
                    } else {
                        Ok(format!("({})", compiled_ops.join(&format!(" {op} "))))
                    }
                }
                "if" | "iff" => {
                    let cond = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing condition operand"))
                    })?;
                    let then_val = arr.get(2).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing true-branch value"))
                    })?;
                    let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;
                    let then_sql = compile_value_expr(then_val, scope, ctx, visiting, depth + 1)?;
                    let else_sql = match arr.get(3) {
                        Some(else_val) => Some(compile_value_expr(
                            else_val,
                            scope,
                            ctx,
                            visiting,
                            depth + 1,
                        )?),
                        None => None,
                    };
                    Ok(ctx
                        .dialect
                        .conditional_expr(&cond_sql, &then_sql, else_sql.as_deref()))
                }
                "case" => {
                    let clauses = arr.get(1).and_then(Value::as_array).ok_or_else(|| {
                        QueryError::InvalidMbql(
                            "'case' requires an array of [cond, value] pairs".into(),
                        )
                    })?;
                    if clauses.is_empty() {
                        return Err(QueryError::InvalidMbql(
                            "'case' requires at least one [cond, value] branch".into(),
                        ));
                    }
                    if clauses.len() == 1 && ctx.dialect == Dialect::Snowflake {
                        let pair = clauses.first().and_then(Value::as_array).ok_or_else(|| {
                            QueryError::InvalidMbql(
                                "each 'case' branch must be a [condition, value] array".into(),
                            )
                        })?;
                        let cond = pair.first().ok_or_else(|| {
                            QueryError::InvalidMbql("'case' branch missing condition".into())
                        })?;
                        let then_val = pair.get(1).ok_or_else(|| {
                            QueryError::InvalidMbql("'case' branch missing result value".into())
                        })?;
                        let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;
                        let then_sql =
                            compile_value_expr(then_val, scope, ctx, visiting, depth + 1)?;
                        let else_sql = match arr
                            .get(2)
                            .and_then(Value::as_object)
                            .and_then(|opts| opts.get("default"))
                        {
                            Some(default_val) => Some(compile_value_expr(
                                default_val,
                                scope,
                                ctx,
                                visiting,
                                depth + 1,
                            )?),
                            None => None,
                        };
                        return Ok(ctx.dialect.conditional_expr(
                            &cond_sql,
                            &then_sql,
                            else_sql.as_deref(),
                        ));
                    }
                    let mut sql = String::from("CASE");
                    for branch in clauses {
                        let pair = branch.as_array().ok_or_else(|| {
                            QueryError::InvalidMbql(
                                "each 'case' branch must be a [condition, value] array".into(),
                            )
                        })?;
                        let cond = pair.first().ok_or_else(|| {
                            QueryError::InvalidMbql("'case' branch missing condition".into())
                        })?;
                        let then_val = pair.get(1).ok_or_else(|| {
                            QueryError::InvalidMbql("'case' branch missing result value".into())
                        })?;
                        let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;
                        let then_sql =
                            compile_value_expr(then_val, scope, ctx, visiting, depth + 1)?;
                        sql.push_str(&format!(" WHEN {cond_sql} THEN {then_sql}"));
                    }
                    if let Some(opts) = arr.get(2).and_then(Value::as_object) {
                        if let Some(default_val) = opts.get("default") {
                            let else_sql =
                                compile_value_expr(default_val, scope, ctx, visiting, depth + 1)?;
                            sql.push_str(&format!(" ELSE {else_sql}"));
                        }
                    }
                    sql.push_str(" END");
                    Ok(sql)
                }
                "coalesce" => {
                    let operands = arr.get(1..).unwrap_or(&[]);
                    if operands.len() < 2 {
                        return Err(QueryError::InvalidMbql(
                            "'coalesce' requires at least 2 operands".into(),
                        ));
                    }
                    let mut compiled_ops = Vec::with_capacity(operands.len());
                    for operand in operands {
                        compiled_ops.push(compile_value_expr(
                            operand,
                            scope,
                            ctx,
                            visiting,
                            depth + 1,
                        )?);
                    }
                    Ok(format!("COALESCE({})", compiled_ops.join(", ")))
                }
                "concat" => {
                    let operands = arr.get(1..).unwrap_or(&[]);
                    if operands.len() < 2 {
                        return Err(QueryError::InvalidMbql(
                            "'concat' requires at least 2 operands".into(),
                        ));
                    }
                    let mut compiled_ops = Vec::with_capacity(operands.len());
                    for operand in operands {
                        compiled_ops.push(compile_value_expr(
                            operand,
                            scope,
                            ctx,
                            visiting,
                            depth + 1,
                        )?);
                    }
                    Ok(ctx.dialect.concat_expr(&compiled_ops))
                }
                "substring" => {
                    let target = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("'substring' missing string operand".into())
                    })?;
                    let start = arr.get(2).ok_or_else(|| {
                        QueryError::InvalidMbql("'substring' missing start position".into())
                    })?;
                    let target_sql = compile_value_expr(target, scope, ctx, visiting, depth + 1)?;
                    let start_sql = compile_value_expr(start, scope, ctx, visiting, depth + 1)?;
                    let len_sql = match arr.get(3) {
                        Some(len_node) if !len_node.is_null() => Some(compile_value_expr(
                            len_node,
                            scope,
                            ctx,
                            visiting,
                            depth + 1,
                        )?),
                        _ => None,
                    };
                    Ok(ctx
                        .dialect
                        .substring_expr(&target_sql, &start_sql, len_sql.as_deref()))
                }
                "regex-match-first" => {
                    let target = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("'regex-match-first' missing string operand".into())
                    })?;
                    let pattern = arr.get(2).and_then(Value::as_str).ok_or_else(|| {
                        QueryError::InvalidMbql(
                            "'regex-match-first' requires a regex pattern string".into(),
                        )
                    })?;
                    if pattern.contains('\0') {
                        return Err(QueryError::InvalidMbql(
                            "'regex-match-first' pattern cannot contain NUL bytes".into(),
                        ));
                    }
                    let target_sql = compile_value_expr(target, scope, ctx, visiting, depth + 1)?;
                    let pat_ph = ctx.bind(SqlValue::Text(pattern.to_string()));
                    Ok(ctx.dialect.regex_match_first_expr(&target_sql, &pat_ph))
                }
                "datetime-add" | "datetime-subtract" => {
                    let target = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing datetime operand"))
                    })?;
                    let amount_val = arr.get(2).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing amount operand"))
                    })?;
                    let unit_str = arr.get(3).and_then(Value::as_str).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing unit string"))
                    })?;
                    let unit = TemporalUnit::from_name(unit_str)?;
                    let target_sql = compile_value_expr(target, scope, ctx, visiting, depth + 1)?;
                    if let Some(n) = amount_val.as_i64() {
                        let signed = if op == "datetime-subtract" {
                            n.saturating_neg()
                        } else {
                            n
                        };
                        Ok(ctx.dialect.datetime_add_expr(&target_sql, signed, unit))
                    } else {
                        let amt_sql =
                            compile_value_expr(amount_val, scope, ctx, visiting, depth + 1)?;
                        let effective_amt = if op == "datetime-subtract" {
                            format!("(-({amt_sql}))")
                        } else {
                            amt_sql
                        };
                        Ok(ctx
                            .dialect
                            .datetime_add_dynamic_expr(&target_sql, &effective_amt, unit))
                    }
                }
                "datetime-diff" | "datediff" => {
                    let start = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing start operand"))
                    })?;
                    let end = arr.get(2).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing end operand"))
                    })?;
                    let unit_str = arr.get(3).and_then(Value::as_str).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' missing unit string"))
                    })?;
                    let unit = TemporalUnit::from_name(unit_str)?;
                    let start_sql = compile_value_expr(start, scope, ctx, visiting, depth + 1)?;
                    let end_sql = compile_value_expr(end, scope, ctx, visiting, depth + 1)?;
                    Ok(ctx.dialect.datetime_diff_expr(&start_sql, &end_sql, unit))
                }
                "offset" => {
                    let target = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("'offset' missing target operand".into())
                    })?;
                    let offset_n = arr.get(2).and_then(Value::as_i64).ok_or_else(|| {
                        QueryError::InvalidMbql("'offset' requires an integer offset".into())
                    })?;
                    let target_sql = compile_value_expr(target, scope, ctx, visiting, depth + 1)?;
                    if offset_n == 0 {
                        Ok(target_sql)
                    } else if offset_n < 0 {
                        Ok(format!(
                            "LAG({target_sql}, {}) OVER ()",
                            offset_n.unsigned_abs()
                        ))
                    } else {
                        Ok(format!("LEAD({target_sql}, {offset_n}) OVER ()"))
                    }
                }
                "row-number" | "row_number" | "rank" | "dense-rank" | "dense_rank" | "lag"
                | "lead" | "cum-sum" | "cum_sum" | "moving-avg" | "moving_avg" | "pct-change"
                | "pct_change" | "window" => {
                    compile_window_value_expr(op, arr, scope, ctx, visiting, depth)
                }
                "lower" | "upper" | "trim" | "length" | "abs" | "floor" | "ceil" => {
                    let arg = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("'{op}' requires 1 operand"))
                    })?;
                    let arg_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                    let fn_name = match op {
                        "lower" => "LOWER",
                        "upper" => "UPPER",
                        "trim" => "TRIM",
                        "length" => "LENGTH",
                        "abs" => "ABS",
                        "floor" => "FLOOR",
                        "ceil" => "CEIL",
                        _ => "LOWER",
                    };
                    Ok(format!("{fn_name}({arg_sql})"))
                }
                "round" => {
                    let arg = arr.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("'round' requires at least 1 operand".into())
                    })?;
                    let arg_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                    if let Some(digits) = arr.get(2) {
                        let d_sql = compile_value_expr(digits, scope, ctx, visiting, depth + 1)?;
                        Ok(format!("ROUND({arg_sql}, {d_sql})"))
                    } else {
                        Ok(format!("ROUND({arg_sql})"))
                    }
                }
                other => Err(QueryError::InvalidMbql(format!(
                    "unsupported expression operator: {other}"
                ))),
            }
        }
        Value::Object(_) => Err(QueryError::InvalidMbql(
            "unexpected object in value expression".into(),
        )),
    }
}

fn compile_aggregation(
    node: &Value,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    used_aliases: &mut BTreeSet<String>,
    depth: usize,
) -> Result<CompiledAgg, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum aggregation nesting depth exceeded".into(),
        ));
    }
    let arr = node
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("aggregation must be a JSON array".into()))?;
    let op = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("aggregation missing operator".into()))?;

    if op == "aggregation-options" {
        let inner = arr.get(1).ok_or_else(|| {
            QueryError::InvalidMbql("aggregation-options missing inner aggregation".into())
        })?;
        let opts = arr.get(2).and_then(Value::as_object).ok_or_else(|| {
            QueryError::InvalidMbql("aggregation-options missing options object".into())
        })?;
        let custom_name = match opts
            .get("display-name")
            .and_then(Value::as_str)
            .or_else(|| opts.get("name").and_then(Value::as_str))
        {
            Some(s) if !s.trim().is_empty() => {
                validate_identifier(s, "aggregation display-name")?;
                Some(s.to_string())
            }
            _ => None,
        };

        let mut compiled = compile_aggregation_raw(inner, group_by_items, scope, ctx, depth + 1)?;
        if let Some(name) = custom_name {
            compiled.alias = deduplicate_alias(&name, used_aliases);
        } else {
            compiled.alias = deduplicate_alias(&compiled.alias, used_aliases);
        }
        return Ok(compiled);
    }

    let mut compiled = compile_aggregation_raw(node, group_by_items, scope, ctx, depth + 1)?;
    compiled.alias = deduplicate_alias(&compiled.alias, used_aliases);
    Ok(compiled)
}

fn is_agg_operator(tag: &str) -> bool {
    matches!(
        tag,
        "count"
            | "sum"
            | "avg"
            | "min"
            | "max"
            | "distinct"
            | "count-where"
            | "sum-where"
            | "share"
            | "median"
            | "percentile"
            | "cum-sum"
            | "cum_sum"
            | "cum-count"
            | "offset"
            | "row-number"
            | "row_number"
            | "rank"
            | "dense-rank"
            | "dense_rank"
            | "lag"
            | "lead"
            | "moving-avg"
            | "moving_avg"
            | "pct-change"
            | "pct_change"
            | "window"
            | "aggregation-options"
            | "+"
            | "-"
            | "*"
            | "/"
            | "coalesce"
            | "round"
            | "abs"
            | "floor"
            | "ceil"
    )
}

fn compile_agg_operand(
    node: &Value,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum aggregation operand nesting depth exceeded".into(),
        ));
    }
    match node {
        Value::Number(_) | Value::Null => {
            let mut visiting = BTreeSet::new();
            compile_value_expr(node, scope, ctx, &mut visiting, depth + 1)
        }
        Value::Array(arr) => {
            let op = arr.first().and_then(Value::as_str).unwrap_or("");
            if is_agg_operator(op) {
                Ok(compile_aggregation_raw(node, group_by_items, scope, ctx, depth + 1)?.sql_expr)
            } else {
                let mut visiting = BTreeSet::new();
                compile_value_expr(node, scope, ctx, &mut visiting, depth + 1)
            }
        }
        _ => {
            let mut visiting = BTreeSet::new();
            compile_value_expr(node, scope, ctx, &mut visiting, depth + 1)
        }
    }
}

fn compile_aggregation_raw(
    node: &Value,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<CompiledAgg, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum aggregation nesting depth exceeded".into(),
        ));
    }
    let arr = node
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("aggregation must be a JSON array".into()))?;
    let op = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("aggregation missing operator".into()))?;

    let mut visiting = BTreeSet::new();
    match op {
        "aggregation-options" => {
            let inner = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("aggregation-options missing inner aggregation".into())
            })?;
            compile_aggregation_raw(inner, group_by_items, scope, ctx, depth + 1)
        }
        "count" => {
            if let Some(arg) = arr.get(1) {
                let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
                Ok(CompiledAgg {
                    sql_expr: format!("COUNT({expr})"),
                    alias: "count".to_string(),
                    raw_node: node.clone(),
                })
            } else {
                Ok(CompiledAgg {
                    sql_expr: "COUNT(*)".to_string(),
                    alias: "count".to_string(),
                    raw_node: node.clone(),
                })
            }
        }
        "sum" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("sum aggregation requires an operand".into())
            })?;
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: format!("SUM({expr})"),
                alias: "sum".to_string(),
                raw_node: node.clone(),
            })
        }
        "avg" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("avg aggregation requires an operand".into())
            })?;
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: format!("AVG({expr})"),
                alias: "avg".to_string(),
                raw_node: node.clone(),
            })
        }
        "min" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("min aggregation requires an operand".into())
            })?;
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: format!("MIN({expr})"),
                alias: "min".to_string(),
                raw_node: node.clone(),
            })
        }
        "max" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("max aggregation requires an operand".into())
            })?;
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: format!("MAX({expr})"),
                alias: "max".to_string(),
                raw_node: node.clone(),
            })
        }
        "distinct" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("distinct aggregation requires an operand".into())
            })?;
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: ctx.dialect.count_distinct_expr(&expr),
                alias: "count_distinct".to_string(),
                raw_node: node.clone(),
            })
        }
        "count-where" => {
            let cond = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "count-where aggregation requires a filter predicate".into(),
                )
            })?;
            let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;
            let inner = ctx.dialect.conditional_expr(&cond_sql, "1", None);
            Ok(CompiledAgg {
                sql_expr: format!("COUNT({inner})"),
                alias: "count".to_string(),
                raw_node: node.clone(),
            })
        }
        "sum-where" => {
            let val = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "sum-where aggregation requires a numeric expression".into(),
                )
            })?;
            let cond = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql("sum-where aggregation requires a filter predicate".into())
            })?;
            // Compile predicate BEFORE value so bound parameters match SQL left-to-right order.
            let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;
            let val_sql = compile_value_expr(val, scope, ctx, &mut visiting, depth + 1)?;
            let inner = ctx.dialect.conditional_expr(&cond_sql, &val_sql, Some("0"));
            Ok(CompiledAgg {
                sql_expr: format!("SUM({inner})"),
                alias: "sum".to_string(),
                raw_node: node.clone(),
            })
        }
        "share" => {
            let cond = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("share aggregation requires a filter predicate".into())
            })?;
            let cond_sql = compile_filter(cond, scope, ctx, depth + 1)?;
            let cond_count = format!(
                "COUNT({})",
                ctx.dialect.conditional_expr(&cond_sql, "1", None)
            );
            let cast_num_sql = ctx.float_cast(&cond_count);
            Ok(CompiledAgg {
                sql_expr: ctx
                    .dialect
                    .safe_divide_expr(&cond_count, &cast_num_sql, "COUNT(*)"),
                alias: "share".to_string(),
                raw_node: node.clone(),
            })
        }
        "median" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("median aggregation requires an operand".into())
            })?;
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: ctx.dialect.percentile_expr(&expr, 0.5),
                alias: "median".to_string(),
                raw_node: node.clone(),
            })
        }
        "percentile" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("percentile aggregation requires an operand".into())
            })?;
            let p = arr.get(2).and_then(Value::as_f64).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "percentile aggregation requires a numeric percentile in [0.0, 1.0]".into(),
                )
            })?;
            if !p.is_finite() || !(0.0..=1.0).contains(&p) {
                return Err(QueryError::InvalidMbql(format!(
                    "percentile must be finite and within [0.0, 1.0], got {p}"
                )));
            }
            let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: ctx.dialect.percentile_expr(&expr, p),
                alias: "percentile".to_string(),
                raw_node: node.clone(),
            })
        }
        "cum-sum" | "cum_sum" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("cum-sum aggregation requires an operand".into())
            })?;
            // Preserve exact legacy 2-element `["cum-sum", expr]` SQL for 100% parity compatibility.
            if op == "cum-sum" && arr.len() == 2 {
                let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
                let sql_expr = if group_by_items.is_empty() {
                    format!("SUM({expr}) OVER (ROWS UNBOUNDED PRECEDING)")
                } else {
                    format!(
                        "SUM(SUM({expr})) OVER (ORDER BY {} ROWS UNBOUNDED PRECEDING)",
                        group_by_items.join(", ")
                    )
                };
                return Ok(CompiledAgg {
                    sql_expr,
                    alias: "cum_sum".to_string(),
                    raw_node: node.clone(),
                });
            }
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let opts = arr.get(2).and_then(Value::as_object);
            let spec = parse_window_spec_agg(opts, group_by_items, scope, ctx, depth + 1)?;
            let sql_expr =
                compile_window_function(&WindowFunction::CumSum { expr_sql }, &spec, ctx.dialect)?;
            Ok(CompiledAgg {
                sql_expr,
                alias: "cum_sum".to_string(),
                raw_node: node.clone(),
            })
        }
        "cum-count" => {
            let inner_count = if let Some(arg) = arr.get(1) {
                let expr = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
                format!("COUNT({expr})")
            } else {
                "COUNT(*)".to_string()
            };
            let sql_expr = if group_by_items.is_empty() {
                "COUNT(*) OVER (ROWS UNBOUNDED PRECEDING)".to_string()
            } else {
                format!(
                    "SUM({inner_count}) OVER (ORDER BY {} ROWS UNBOUNDED PRECEDING)",
                    group_by_items.join(", ")
                )
            };
            Ok(CompiledAgg {
                sql_expr,
                alias: "cum_count".to_string(),
                raw_node: node.clone(),
            })
        }
        "offset" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("offset window aggregation requires an operand".into())
            })?;
            let offset_n = arr.get(2).and_then(Value::as_i64).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "offset window aggregation requires an integer offset".into(),
                )
            })?;
            let inner_is_agg = arg
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .is_some_and(is_agg_operator);
            let inner_sql = if inner_is_agg {
                compile_aggregation_raw(arg, group_by_items, scope, ctx, depth + 1)?.sql_expr
            } else {
                compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?
            };
            let order_clause = if group_by_items.is_empty() {
                String::new()
            } else {
                format!("ORDER BY {}", group_by_items.join(", "))
            };
            let sql_expr = if offset_n == 0 {
                inner_sql
            } else if offset_n < 0 {
                format!(
                    "LAG({inner_sql}, {}) OVER ({order_clause})",
                    offset_n.unsigned_abs()
                )
            } else {
                format!("LEAD({inner_sql}, {offset_n}) OVER ({order_clause})")
            };
            Ok(CompiledAgg {
                sql_expr,
                alias: "offset".to_string(),
                raw_node: node.clone(),
            })
        }
        "row-number" | "row_number" | "rank" | "dense-rank" | "dense_rank" => {
            let (func, alias) = match op {
                "row-number" | "row_number" => (WindowFunction::RowNumber, "row_number"),
                "rank" => (WindowFunction::Rank, "rank"),
                _ => (WindowFunction::DenseRank, "dense_rank"),
            };
            let opts = arr.get(1).and_then(Value::as_object);
            let spec = parse_window_spec_agg(opts, group_by_items, scope, ctx, depth + 1)?;
            let sql_expr = compile_window_function(&func, &spec, ctx.dialect)?;
            Ok(CompiledAgg {
                sql_expr,
                alias: alias.to_string(),
                raw_node: node.clone(),
            })
        }
        "lag" | "lead" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' window aggregation requires an operand"))
            })?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let LagLeadArgs {
                offset,
                default_val,
                opts,
            } = parse_lag_lead_args(arr, op)?;
            let default_sql = match default_val {
                Some(v) => Some(compile_window_default_agg(
                    v,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?),
                None => None,
            };
            let spec = parse_window_spec_agg(opts, group_by_items, scope, ctx, depth + 1)?;
            let func = if op == "lag" {
                WindowFunction::Lag {
                    expr_sql,
                    offset,
                    default_sql,
                }
            } else {
                WindowFunction::Lead {
                    expr_sql,
                    offset,
                    default_sql,
                }
            };
            let sql_expr = compile_window_function(&func, &spec, ctx.dialect)?;
            Ok(CompiledAgg {
                sql_expr,
                alias: op.to_string(),
                raw_node: node.clone(),
            })
        }
        "moving-avg" | "moving_avg" => {
            let arg = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("moving-avg requires an operand".into()))?;
            let window_size = arr.get(2).and_then(Value::as_u64).ok_or_else(|| {
                QueryError::InvalidMbql("moving-avg requires a positive integer window size".into())
            })?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let opts = arr.get(3).and_then(Value::as_object);
            let spec = parse_window_spec_agg(opts, group_by_items, scope, ctx, depth + 1)?;
            let sql_expr = compile_window_function(
                &WindowFunction::MovingAvg {
                    expr_sql,
                    window_size,
                },
                &spec,
                ctx.dialect,
            )?;
            Ok(CompiledAgg {
                sql_expr,
                alias: "moving_avg".to_string(),
                raw_node: node.clone(),
            })
        }
        "pct-change" | "pct_change" => {
            let arg = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("pct-change requires an operand".into()))?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let PctChangeArgs {
                offset,
                as_percent,
                opts,
            } = parse_pct_change_args(arr)?;
            let spec = parse_window_spec_agg(opts, group_by_items, scope, ctx, depth + 1)?;
            let sql_expr = compile_window_function(
                &WindowFunction::PctChange {
                    expr_sql,
                    offset,
                    as_percent,
                },
                &spec,
                ctx.dialect,
            )?;
            Ok(CompiledAgg {
                sql_expr,
                alias: "pct_change".to_string(),
                raw_node: node.clone(),
            })
        }
        "window" => {
            let inner = arr.get(1).and_then(Value::as_array).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "'window' requires a function expression array as first argument".into(),
                )
            })?;
            let opts = arr.get(2).and_then(Value::as_object);
            let spec = parse_window_spec_agg(opts, group_by_items, scope, ctx, depth + 1)?;
            compile_generic_window_agg(inner, &spec, group_by_items, scope, ctx, node, depth + 1)
        }
        "+" | "-" | "*" | "/" => {
            let operands = arr.get(1..).unwrap_or(&[]);
            if operands.len() < 2 {
                return Err(QueryError::InvalidMbql(format!(
                    "compound aggregation operator '{op}' requires at least 2 operands"
                )));
            }
            let mut compiled_ops = Vec::with_capacity(operands.len());
            for operand in operands {
                compiled_ops.push(compile_agg_operand(
                    operand,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?);
            }
            let sql_expr = if op == "/" {
                let mut iter = compiled_ops.into_iter();
                let first = iter.next().ok_or_else(|| {
                    QueryError::InvalidMbql("division aggregation missing first operand".into())
                })?;
                if ctx.dialect == Dialect::BigQuery {
                    let mut acc = first;
                    for next in iter {
                        acc = format!("SAFE_DIVIDE({acc}, {next})");
                    }
                    acc
                } else {
                    let mut acc = ctx.float_cast(&first);
                    for next in iter {
                        acc = format!("({acc} / NULLIF({next}, 0))");
                    }
                    acc
                }
            } else {
                format!("({})", compiled_ops.join(&format!(" {op} ")))
            };
            Ok(CompiledAgg {
                sql_expr,
                alias: "metric".to_string(),
                raw_node: node.clone(),
            })
        }
        "coalesce" => {
            let operands = arr.get(1..).unwrap_or(&[]);
            if operands.len() < 2 {
                return Err(QueryError::InvalidMbql(
                    "coalesce aggregation requires at least 2 operands".into(),
                ));
            }
            let mut compiled_ops = Vec::with_capacity(operands.len());
            for operand in operands {
                compiled_ops.push(compile_agg_operand(
                    operand,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?);
            }
            Ok(CompiledAgg {
                sql_expr: format!("COALESCE({})", compiled_ops.join(", ")),
                alias: "metric".to_string(),
                raw_node: node.clone(),
            })
        }
        "abs" | "floor" | "ceil" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' aggregation requires 1 operand"))
            })?;
            let arg_sql = compile_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let fn_name = match op {
                "abs" => "ABS",
                "floor" => "FLOOR",
                _ => "CEIL",
            };
            Ok(CompiledAgg {
                sql_expr: format!("{fn_name}({arg_sql})"),
                alias: "metric".to_string(),
                raw_node: node.clone(),
            })
        }
        "round" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'round' aggregation requires at least 1 operand".into())
            })?;
            let arg_sql = compile_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let sql_expr = if let Some(digits) = arr.get(2) {
                let d_sql = compile_agg_operand(digits, group_by_items, scope, ctx, depth + 1)?;
                match ctx.dialect {
                    Dialect::Postgres => format!("ROUND(CAST({arg_sql} AS NUMERIC), {d_sql})"),
                    Dialect::Sqlite
                    | Dialect::Mysql
                    | Dialect::ClickHouse
                    | Dialect::Snowflake
                    | Dialect::BigQuery => {
                        format!("ROUND({arg_sql}, {d_sql})")
                    }
                }
            } else {
                format!("ROUND({arg_sql})")
            };
            Ok(CompiledAgg {
                sql_expr,
                alias: "metric".to_string(),
                raw_node: node.clone(),
            })
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported aggregation operator: {other}"
        ))),
    }
}

fn is_field_or_expr_node(val: &Value) -> bool {
    val.as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .is_some_and(|tag| {
            matches!(
                tag,
                "field"
                    | "expression"
                    | "+"
                    | "-"
                    | "*"
                    | "/"
                    | "if"
                    | "iff"
                    | "case"
                    | "coalesce"
                    | "concat"
                    | "substring"
                    | "regex-match-first"
                    | "datetime-add"
                    | "datetime-subtract"
                    | "datetime-diff"
                    | "datediff"
                    | "offset"
                    | "row-number"
                    | "row_number"
                    | "rank"
                    | "dense-rank"
                    | "dense_rank"
                    | "lag"
                    | "lead"
                    | "cum-sum"
                    | "cum_sum"
                    | "moving-avg"
                    | "moving_avg"
                    | "pct-change"
                    | "pct_change"
                    | "window"
                    | "lower"
                    | "upper"
                    | "trim"
                    | "length"
                    | "abs"
                    | "round"
                    | "floor"
                    | "ceil"
            )
        })
}

fn compile_filter_operand(
    val: &Value,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if is_field_or_expr_node(val) {
        let mut visiting = BTreeSet::new();
        compile_value_expr(val, scope, ctx, &mut visiting, depth + 1)
    } else {
        let sql_val = SqlValue::from_json(val)?;
        Ok(ctx.bind(sql_val))
    }
}

fn compile_filter(
    node: &Value,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum filter nesting depth exceeded".into(),
        ));
    }

    let arr = node
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("filter clause must be a JSON array".into()))?;
    let op = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("filter clause missing operator".into()))?;

    match op {
        "and" | "or" => {
            let children = arr.get(1..).unwrap_or(&[]);
            if children.is_empty() {
                return Err(QueryError::InvalidMbql(format!(
                    "logical operator '{op}' requires at least 1 child filter"
                )));
            }
            let kw = if op == "and" { " AND " } else { " OR " };
            let mut parts = Vec::with_capacity(children.len());
            for child in children {
                parts.push(compile_filter(child, scope, ctx, depth + 1)?);
            }
            if parts.len() == 1 {
                Ok(parts.into_iter().next().unwrap_or_default())
            } else {
                Ok(format!("({})", parts.join(kw)))
            }
        }
        "not" => {
            let child = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("'not' filter requires 1 operand".into()))?;
            let inner = compile_filter(child, scope, ctx, depth + 1)?;
            Ok(format!("NOT ({inner})"))
        }
        "is-null" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'is-null' filter requires 1 operand".into())
            })?;
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} IS NULL"))
        }
        "not-null" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'not-null' filter requires 1 operand".into())
            })?;
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} IS NOT NULL"))
        }
        "=" | "!=" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' filter missing left-hand operand"))
            })?;
            let rhs_items = arr.get(2..).unwrap_or(&[]);
            if rhs_items.is_empty() {
                return Err(QueryError::InvalidMbql(format!(
                    "'{op}' filter requires at least 1 right-hand value"
                )));
            }
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            if rhs_items.len() == 1 {
                let rhs = rhs_items
                    .first()
                    .ok_or_else(|| QueryError::InvalidMbql("missing rhs".into()))?;
                if rhs.is_null() {
                    return if op == "=" {
                        Ok(format!("{lhs_sql} IS NULL"))
                    } else {
                        Ok(format!("{lhs_sql} IS NOT NULL"))
                    };
                }
                let rhs_sql = compile_filter_operand(rhs, scope, ctx, depth + 1)?;
                Ok(format!("{lhs_sql} {op} {rhs_sql}"))
            } else {
                let mut non_null_placeholders = Vec::new();
                let mut has_null = false;
                for item in rhs_items {
                    if item.is_null() {
                        has_null = true;
                    } else {
                        non_null_placeholders.push(compile_filter_operand(
                            item,
                            scope,
                            ctx,
                            depth + 1,
                        )?);
                    }
                }
                if non_null_placeholders.is_empty() {
                    return if op == "=" {
                        Ok(format!("{lhs_sql} IS NULL"))
                    } else {
                        Ok(format!("{lhs_sql} IS NOT NULL"))
                    };
                }
                let in_kw = if op == "=" { "IN" } else { "NOT IN" };
                let in_clause = format!("{lhs_sql} {in_kw} ({})", non_null_placeholders.join(", "));
                if has_null {
                    if op == "=" {
                        Ok(format!("({in_clause} OR {lhs_sql} IS NULL)"))
                    } else {
                        Ok(format!("({in_clause} AND {lhs_sql} IS NOT NULL)"))
                    }
                } else {
                    Ok(in_clause)
                }
            }
        }
        "<" | "<=" | ">" | ">=" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' filter missing left-hand operand"))
            })?;
            let rhs = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' filter missing right-hand operand"))
            })?;
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            let rhs_sql = compile_filter_operand(rhs, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} {op} {rhs_sql}"))
        }
        "between" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'between' filter missing target operand".into())
            })?;
            let low = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql("'between' filter missing lower bound".into())
            })?;
            let high = arr.get(3).ok_or_else(|| {
                QueryError::InvalidMbql("'between' filter missing upper bound".into())
            })?;
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            let low_sql = compile_filter_operand(low, scope, ctx, depth + 1)?;
            let high_sql = compile_filter_operand(high, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} BETWEEN {low_sql} AND {high_sql}"))
        }
        "contains" | "starts-with" | "ends-with" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' filter missing target field"))
            })?;
            let rest = arr.get(2..).unwrap_or(&[]);
            if rest.is_empty() {
                return Err(QueryError::InvalidMbql(format!(
                    "'{op}' filter missing match string"
                )));
            }

            // Optional trailing options object: {"case-sensitive": false}
            let (values_slice, case_sensitive) = if let Some(last) = rest.last() {
                if let Some(opts) = last.as_object() {
                    let cs = opts
                        .get("case-sensitive")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    (rest.get(..rest.len().saturating_sub(1)).unwrap_or(&[]), cs)
                } else {
                    (rest, true)
                }
            } else {
                (rest, true)
            };

            if values_slice.is_empty() {
                return Err(QueryError::InvalidMbql(format!(
                    "'{op}' filter missing string pattern"
                )));
            }

            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            let mut clauses = Vec::with_capacity(values_slice.len());
            for val in values_slice {
                let s = val.as_str().ok_or_else(|| {
                    QueryError::InvalidMbql(format!("'{op}' filter pattern must be a string"))
                })?;
                let pattern = match op {
                    "contains" => format!("%{s}%"),
                    "starts-with" => format!("{s}%"),
                    "ends-with" => format!("%{s}"),
                    _ => s.to_string(),
                };
                let ph = ctx.bind(SqlValue::Text(pattern));
                clauses.push(ctx.dialect.like_expr(&lhs_sql, &ph, case_sensitive));
            }
            if clauses.len() == 1 {
                Ok(clauses.into_iter().next().unwrap_or_default())
            } else {
                Ok(format!("({})", clauses.join(" OR ")))
            }
        }
        "does-not-contain" => {
            let mut inner_arr = arr.to_vec();
            if let Some(first) = inner_arr.first_mut() {
                *first = Value::String("contains".to_string());
            }
            let inner_sql = compile_filter(&Value::Array(inner_arr), scope, ctx, depth + 1)?;
            Ok(format!("NOT ({inner_sql})"))
        }
        "regex" | "does-not-match-regex" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' filter missing target field"))
            })?;
            let pattern = arr.get(2).and_then(Value::as_str).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' filter requires a regex pattern string"))
            })?;
            if pattern.contains('\0') {
                return Err(QueryError::InvalidMbql(format!(
                    "'{op}' filter pattern cannot contain NUL bytes"
                )));
            }
            let case_sensitive = arr
                .get(3)
                .and_then(Value::as_object)
                .and_then(|o| o.get("case-sensitive"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            let pat_ph = ctx.bind(SqlValue::Text(pattern.to_string()));
            let expr = ctx
                .dialect
                .regex_match_filter_expr(&lhs_sql, &pat_ph, case_sensitive);
            if op == "does-not-match-regex" {
                Ok(format!("NOT ({expr})"))
            } else {
                Ok(expr)
            }
        }
        "is-empty" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'is-empty' filter requires 1 operand".into())
            })?;
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            Ok(format!("({lhs_sql} IS NULL OR {lhs_sql} = '')"))
        }
        "not-empty" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'not-empty' filter requires 1 operand".into())
            })?;
            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            Ok(format!("({lhs_sql} IS NOT NULL AND {lhs_sql} != '')"))
        }
        "time-interval" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("'time-interval' missing target field".into())
            })?;
            let amount_val = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql("'time-interval' missing amount or keyword".into())
            })?;
            let unit_str = arr.get(3).and_then(Value::as_str).ok_or_else(|| {
                QueryError::InvalidMbql("'time-interval' missing temporal unit".into())
            })?;
            let unit = TemporalUnit::from_name(unit_str)?;

            let (amount, is_current) = if let Some(kw) = amount_val.as_str() {
                match kw.trim().to_ascii_lowercase().as_str() {
                    "current" => (0i64, true),
                    "last" => (-1i64, false),
                    "next" => (1i64, false),
                    other => {
                        return Err(QueryError::InvalidMbql(format!(
                            "unsupported time-interval keyword: {other}"
                        )))
                    }
                }
            } else if let Some(n) = amount_val.as_i64() {
                if n == 0 {
                    (0i64, true)
                } else {
                    (n, false)
                }
            } else {
                return Err(QueryError::InvalidMbql(
                    "'time-interval' amount must be an integer or 'current'/'last'/'next'".into(),
                ));
            };

            let opts = arr.get(4).and_then(Value::as_object);
            let include_current = opts
                .and_then(|o| o.get("include-current"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let as_of = opts
                .and_then(|o| o.get("as-of"))
                .and_then(Value::as_str)
                .map(ToString::to_string);

            let lhs_sql = compile_filter_operand(lhs, scope, ctx, depth + 1)?;
            if let Some(as_of_date) = as_of {
                if !is_valid_iso_date_or_datetime(as_of_date.trim()) {
                    return Err(QueryError::InvalidMbql(format!(
                        "'time-interval' as-of date must be ISO-8601, got '{as_of_date}'"
                    )));
                }
                let sql = ctx.dialect.time_interval_filter(
                    &lhs_sql,
                    amount,
                    unit,
                    include_current,
                    is_current,
                    Some(|| ctx.bind(SqlValue::Text(as_of_date.trim().to_string()))),
                );
                Ok(sql)
            } else {
                let sql = ctx.dialect.time_interval_filter::<fn() -> String>(
                    &lhs_sql,
                    amount,
                    unit,
                    include_current,
                    is_current,
                    None,
                );
                Ok(sql)
            }
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported filter operator: {other}"
        ))),
    }
}

fn compile_having_operand(
    val: &Value,
    compiled_aggs: &[CompiledAgg],
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum HAVING operand nesting depth exceeded".into(),
        ));
    }
    if let Some(arr) = val.as_array() {
        if let Some(tag) = arr.first().and_then(Value::as_str) {
            if tag == "aggregation" {
                let idx = arr.get(1).and_then(Value::as_u64).ok_or_else(|| {
                    QueryError::InvalidMbql("HAVING aggregation reference missing index".into())
                })?;
                let idx_usize = usize::try_from(idx).map_err(|_| {
                    QueryError::InvalidMbql("HAVING aggregation index overflow".into())
                })?;
                let agg = compiled_aggs.get(idx_usize).ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "HAVING aggregation index {idx_usize} out of bounds"
                    ))
                })?;
                // Re-compile the raw aggregation node so any bound parameters inside conditional
                // aggregations (count-where, sum-where, share) receive fresh placeholders in exact
                // left-to-right SQL order.
                return Ok(compile_aggregation_raw(
                    &agg.raw_node,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?
                .sql_expr);
            }
            if is_agg_operator(tag) {
                return Ok(
                    compile_aggregation_raw(val, group_by_items, scope, ctx, depth + 1)?.sql_expr,
                );
            }
            if matches!(tag, "+" | "-" | "*" | "/") {
                let operands = arr.get(1..).unwrap_or(&[]);
                if operands.len() < 2 {
                    return Err(QueryError::InvalidMbql(format!(
                        "HAVING arithmetic operator '{tag}' requires at least 2 operands"
                    )));
                }
                let mut compiled_ops = Vec::with_capacity(operands.len());
                for operand in operands {
                    compiled_ops.push(compile_having_operand(
                        operand,
                        compiled_aggs,
                        group_by_items,
                        scope,
                        ctx,
                        depth + 1,
                    )?);
                }
                if tag == "/" {
                    let mut iter = compiled_ops.into_iter();
                    let first = iter.next().ok_or_else(|| {
                        QueryError::InvalidMbql("HAVING division missing first operand".into())
                    })?;
                    if ctx.dialect == Dialect::BigQuery {
                        let mut acc = first;
                        for next in iter {
                            acc = format!("SAFE_DIVIDE({acc}, {next})");
                        }
                        return Ok(acc);
                    }
                    let mut acc = ctx.float_cast(&first);
                    for next in iter {
                        acc = format!("({acc} / {next})");
                    }
                    return Ok(acc);
                }
                return Ok(format!("({})", compiled_ops.join(&format!(" {tag} "))));
            }
            if is_field_or_expr_node(val) {
                let mut visiting = BTreeSet::new();
                return compile_value_expr(val, scope, ctx, &mut visiting, depth + 1);
            }
        }
    }
    let sql_val = SqlValue::from_json(val)?;
    Ok(ctx.bind(sql_val))
}

fn compile_having_filter(
    node: &Value,
    compiled_aggs: &[CompiledAgg],
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum HAVING filter nesting depth exceeded".into(),
        ));
    }
    let arr = node
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("HAVING clause must be a JSON array".into()))?;
    let op = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("HAVING clause missing operator".into()))?;

    match op {
        "and" | "or" => {
            let children = arr.get(1..).unwrap_or(&[]);
            if children.is_empty() {
                return Err(QueryError::InvalidMbql(format!(
                    "HAVING logical operator '{op}' requires at least 1 child"
                )));
            }
            let kw = if op == "and" { " AND " } else { " OR " };
            let mut parts = Vec::with_capacity(children.len());
            for child in children {
                parts.push(compile_having_filter(
                    child,
                    compiled_aggs,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?);
            }
            if parts.len() == 1 {
                Ok(parts.into_iter().next().unwrap_or_default())
            } else {
                Ok(format!("({})", parts.join(kw)))
            }
        }
        "not" => {
            let child = arr
                .get(1)
                .ok_or_else(|| QueryError::InvalidMbql("HAVING 'not' requires 1 operand".into()))?;
            let inner =
                compile_having_filter(child, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            Ok(format!("NOT ({inner})"))
        }
        "is-null" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("HAVING 'is-null' requires 1 operand".into())
            })?;
            let lhs_sql =
                compile_having_operand(lhs, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} IS NULL"))
        }
        "not-null" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("HAVING 'not-null' requires 1 operand".into())
            })?;
            let lhs_sql =
                compile_having_operand(lhs, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} IS NOT NULL"))
        }
        "=" | "!=" | "<" | "<=" | ">" | ">=" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("HAVING '{op}' missing left operand"))
            })?;
            let rhs = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql(format!("HAVING '{op}' missing right operand"))
            })?;
            let lhs_sql =
                compile_having_operand(lhs, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            if rhs.is_null() && (op == "=" || op == "!=") {
                return if op == "=" {
                    Ok(format!("{lhs_sql} IS NULL"))
                } else {
                    Ok(format!("{lhs_sql} IS NOT NULL"))
                };
            }
            let rhs_sql =
                compile_having_operand(rhs, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} {op} {rhs_sql}"))
        }
        "between" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("HAVING 'between' missing target operand".into())
            })?;
            let low = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql("HAVING 'between' missing lower bound".into())
            })?;
            let high = arr.get(3).ok_or_else(|| {
                QueryError::InvalidMbql("HAVING 'between' missing upper bound".into())
            })?;
            let lhs_sql =
                compile_having_operand(lhs, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            let low_sql =
                compile_having_operand(low, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            let high_sql =
                compile_having_operand(high, compiled_aggs, group_by_items, scope, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} BETWEEN {low_sql} AND {high_sql}"))
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported HAVING operator: {other}"
        ))),
    }
}

fn compile_order_by_item(
    item: &Value,
    compiled_aggs: &[CompiledAgg],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    let arr = item
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("order-by entry must be a JSON array".into()))?;
    let dir = match arr.first().and_then(Value::as_str) {
        Some("asc") => "ASC",
        Some("desc") => "DESC",
        Some(other) => {
            return Err(QueryError::InvalidMbql(format!(
                "unsupported order-by direction: {other}"
            )))
        }
        None => {
            return Err(QueryError::InvalidMbql(
                "order-by entry missing direction".into(),
            ))
        }
    };

    let target = arr
        .get(1)
        .ok_or_else(|| QueryError::InvalidMbql("order-by entry missing target".into()))?;

    if let Some(target_arr) = target.as_array() {
        if target_arr.first().and_then(Value::as_str) == Some("aggregation") {
            let idx = target_arr.get(1).and_then(Value::as_u64).ok_or_else(|| {
                QueryError::InvalidMbql("order-by aggregation reference missing index".into())
            })?;
            let idx_usize = usize::try_from(idx).map_err(|_| {
                QueryError::InvalidMbql("order-by aggregation index overflow".into())
            })?;
            let agg = compiled_aggs.get(idx_usize).ok_or_else(|| {
                QueryError::InvalidMbql(format!(
                    "order-by aggregation index {idx_usize} out of bounds"
                ))
            })?;
            return Ok(format!("{} {dir}", ctx.dialect.quote_ident(&agg.alias)));
        }
    }

    let mut visiting = BTreeSet::new();
    let expr_sql = compile_value_expr(target, scope, ctx, &mut visiting, depth + 1)?;
    Ok(format!("{expr_sql} {dir}"))
}

fn compile_qualify_outer_operand(
    val: &Value,
    compiled_aggs: &[CompiledAgg],
    outer_alias: &str,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum QUALIFY operand nesting depth exceeded".into(),
        ));
    }
    let q_outer = ctx.dialect.quote_ident(outer_alias);
    if let Some(arr) = val.as_array() {
        if let Some(tag) = arr.first().and_then(Value::as_str) {
            if tag == "aggregation" {
                let idx = arr.get(1).and_then(Value::as_u64).ok_or_else(|| {
                    QueryError::InvalidMbql("QUALIFY aggregation reference missing index".into())
                })?;
                let idx_usize = usize::try_from(idx).map_err(|_| {
                    QueryError::InvalidMbql("QUALIFY aggregation index overflow".into())
                })?;
                let agg = compiled_aggs.get(idx_usize).ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "QUALIFY aggregation index {idx_usize} out of bounds"
                    ))
                })?;
                return Ok(format!("{q_outer}.{}", ctx.dialect.quote_ident(&agg.alias)));
            }
            if tag == "expression" {
                let name = arr.get(1).and_then(Value::as_str).ok_or_else(|| {
                    QueryError::InvalidMbql("QUALIFY expression reference missing name".into())
                })?;
                validate_identifier(name, "QUALIFY expression name")?;
                return Ok(format!("{q_outer}.{}", ctx.dialect.quote_ident(name)));
            }
            if tag == "field" {
                let col = match arr.get(1) {
                    Some(Value::String(s)) => {
                        validate_identifier(s, "QUALIFY field name")?;
                        s.clone()
                    }
                    Some(Value::Number(n)) => {
                        let id = n.as_u64().ok_or_else(|| {
                            QueryError::InvalidMbql("QUALIFY field id must be non-negative".into())
                        })?;
                        format!("field_{id}")
                    }
                    _ => {
                        return Err(QueryError::InvalidMbql(
                            "QUALIFY field reference missing column name".into(),
                        ))
                    }
                };
                return Ok(format!("{q_outer}.{}", ctx.dialect.quote_ident(&col)));
            }
            if matches!(tag, "+" | "-" | "*" | "/") {
                let operands = arr.get(1..).unwrap_or(&[]);
                if operands.len() < 2 {
                    return Err(QueryError::InvalidMbql(format!(
                        "QUALIFY arithmetic operator '{tag}' requires at least 2 operands"
                    )));
                }
                let mut compiled_ops = Vec::with_capacity(operands.len());
                for operand in operands {
                    compiled_ops.push(compile_qualify_outer_operand(
                        operand,
                        compiled_aggs,
                        outer_alias,
                        ctx,
                        depth + 1,
                    )?);
                }
                if tag == "/" {
                    let mut iter = compiled_ops.into_iter();
                    let first = iter.next().ok_or_else(|| {
                        QueryError::InvalidMbql("QUALIFY division missing first operand".into())
                    })?;
                    let mut acc = ctx.float_cast(&first);
                    for next in iter {
                        acc = format!("({acc} / {next})");
                    }
                    return Ok(acc);
                }
                return Ok(format!("({})", compiled_ops.join(&format!(" {tag} "))));
            }
            // Match inline window expression against an already-projected aggregation.
            if let Some(matched) = compiled_aggs.iter().find(|a| &a.raw_node == val) {
                return Ok(format!(
                    "{q_outer}.{}",
                    ctx.dialect.quote_ident(&matched.alias)
                ));
            }
            return Err(QueryError::InvalidMbql(format!(
                "QUALIFY on {} must reference a projected ['aggregation', idx] or field",
                ctx.dialect
            )));
        }
    }
    let sql_val = SqlValue::from_json(val)?;
    Ok(ctx.bind(sql_val))
}

fn compile_qualify_outer_filter(
    node: &Value,
    compiled_aggs: &[CompiledAgg],
    outer_alias: &str,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    if depth >= MAX_DEPTH {
        return Err(QueryError::InvalidMbql(
            "maximum QUALIFY filter nesting depth exceeded".into(),
        ));
    }
    let arr = node
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("QUALIFY clause must be a JSON array".into()))?;
    let op = arr
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("QUALIFY clause missing operator".into()))?;
    match op {
        "and" | "or" => {
            let children = arr.get(1..).unwrap_or(&[]);
            if children.is_empty() {
                return Err(QueryError::InvalidMbql(format!(
                    "QUALIFY logical operator '{op}' requires at least 1 child"
                )));
            }
            let kw = if op == "and" { " AND " } else { " OR " };
            let mut parts = Vec::with_capacity(children.len());
            for child in children {
                parts.push(compile_qualify_outer_filter(
                    child,
                    compiled_aggs,
                    outer_alias,
                    ctx,
                    depth + 1,
                )?);
            }
            if parts.len() == 1 {
                Ok(parts.into_iter().next().unwrap_or_default())
            } else {
                Ok(format!("({})", parts.join(kw)))
            }
        }
        "not" => {
            let child = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("QUALIFY 'not' requires 1 operand".into())
            })?;
            let inner =
                compile_qualify_outer_filter(child, compiled_aggs, outer_alias, ctx, depth + 1)?;
            Ok(format!("NOT ({inner})"))
        }
        "is-null" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("QUALIFY 'is-null' requires 1 operand".into())
            })?;
            let lhs_sql =
                compile_qualify_outer_operand(lhs, compiled_aggs, outer_alias, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} IS NULL"))
        }
        "not-null" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("QUALIFY 'not-null' requires 1 operand".into())
            })?;
            let lhs_sql =
                compile_qualify_outer_operand(lhs, compiled_aggs, outer_alias, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} IS NOT NULL"))
        }
        "=" | "!=" | "<" | "<=" | ">" | ">=" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("QUALIFY '{op}' missing left operand"))
            })?;
            let rhs = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql(format!("QUALIFY '{op}' missing right operand"))
            })?;
            let lhs_sql =
                compile_qualify_outer_operand(lhs, compiled_aggs, outer_alias, ctx, depth + 1)?;
            if rhs.is_null() && (op == "=" || op == "!=") {
                return if op == "=" {
                    Ok(format!("{lhs_sql} IS NULL"))
                } else {
                    Ok(format!("{lhs_sql} IS NOT NULL"))
                };
            }
            let rhs_sql =
                compile_qualify_outer_operand(rhs, compiled_aggs, outer_alias, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} {op} {rhs_sql}"))
        }
        "between" => {
            let lhs = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("QUALIFY 'between' missing target operand".into())
            })?;
            let low = arr.get(2).ok_or_else(|| {
                QueryError::InvalidMbql("QUALIFY 'between' missing lower bound".into())
            })?;
            let high = arr.get(3).ok_or_else(|| {
                QueryError::InvalidMbql("QUALIFY 'between' missing upper bound".into())
            })?;
            let lhs_sql =
                compile_qualify_outer_operand(lhs, compiled_aggs, outer_alias, ctx, depth + 1)?;
            let low_sql =
                compile_qualify_outer_operand(low, compiled_aggs, outer_alias, ctx, depth + 1)?;
            let high_sql =
                compile_qualify_outer_operand(high, compiled_aggs, outer_alias, ctx, depth + 1)?;
            Ok(format!("{lhs_sql} BETWEEN {low_sql} AND {high_sql}"))
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported QUALIFY operator: {other}"
        ))),
    }
}

fn compile_wrapped_order_by_item(
    item: &Value,
    compiled_aggs: &[CompiledAgg],
    outer_alias: &str,
    ctx: &mut CompilerCtx,
) -> Result<String, QueryError> {
    let arr = item
        .as_array()
        .ok_or_else(|| QueryError::InvalidMbql("order-by entry must be a JSON array".into()))?;
    let dir = match arr.first().and_then(Value::as_str) {
        Some("asc") => "ASC",
        Some("desc") => "DESC",
        other => {
            return Err(QueryError::InvalidMbql(format!(
                "unsupported order-by direction: {other:?}"
            )));
        }
    };
    let target = arr
        .get(1)
        .ok_or_else(|| QueryError::InvalidMbql("order-by entry missing target".into()))?;
    let target_sql = compile_qualify_outer_operand(target, compiled_aggs, outer_alias, ctx, 0)?;
    Ok(format!("{target_sql} {dir}"))
}

/// Extract all physical table names (or numeric IDs formatted as `table_<id>`) referenced by
/// an MBQL query (including nested `source-query`, `joins`, and `stages`), excluding synthetic
/// CTE stage references (`stage_0`, `stage_1`, ...).
pub fn extract_mbql_tables(mbql: &Value) -> BTreeSet<String> {
    let mut tables = BTreeSet::new();
    let mut synthetic_stages = BTreeSet::new();
    if let Ok(Some(stages)) = extract_stages_array(mbql) {
        for (idx, stage) in stages.iter().enumerate() {
            if let Some(obj) = stage.as_object() {
                collect_tables_from_query_obj(obj, &synthetic_stages, &mut tables, 0);
            }
            // Only earlier stages (0..=idx) exist as CTEs for subsequent stages.
            synthetic_stages.insert(format!("stage_{idx}"));
        }
    } else if let Ok(query_obj) = extract_query_object(mbql) {
        collect_tables_from_query_obj(query_obj, &synthetic_stages, &mut tables, 0);
    }
    tables
}

fn collect_tables_from_query_obj(
    q: &serde_json::Map<String, Value>,
    synthetic_stages: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_DEPTH {
        return;
    }
    if let Some(st) = q.get("source-table") {
        if let Ok(name) = parse_table_ident(st) {
            if !synthetic_stages.contains(&name) {
                out.insert(name);
            }
        }
    }
    if let Some(sq) = q.get("source-query").and_then(Value::as_object) {
        collect_tables_from_query_obj(sq, synthetic_stages, out, depth + 1);
    }
    if let Some(joins) = q.get("joins").and_then(Value::as_array) {
        for join in joins {
            if let Some(jobj) = join.as_object() {
                if let Some(st) = jobj.get("source-table") {
                    if let Ok(name) = parse_table_ident(st) {
                        if !synthetic_stages.contains(&name) {
                            out.insert(name);
                        }
                    }
                }
                if let Some(sq) = jobj.get("source-query").and_then(Value::as_object) {
                    collect_tables_from_query_obj(sq, synthetic_stages, out, depth + 1);
                }
            }
        }
    }
}

/// Resolve numeric `source-table` IDs and `["field", <id>, ...]` references to physical table/column
/// names using metadata lookup maps. Unknown IDs are left intact.
pub fn resolve_mbql_ids(
    node: &Value,
    table_names: &BTreeMap<i64, String>,
    field_names: &BTreeMap<i64, String>,
) -> Value {
    resolve_mbql_ids_inner(node, table_names, field_names, 0)
}

fn resolve_mbql_ids_inner(
    node: &Value,
    table_names: &BTreeMap<i64, String>,
    field_names: &BTreeMap<i64, String>,
    depth: usize,
) -> Value {
    if depth >= MAX_DEPTH {
        return node.clone();
    }
    match node {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "source-table" {
                    if let Some(id) = v.as_i64() {
                        if let Some(name) = table_names.get(&id) {
                            out.insert(k.clone(), Value::String(name.clone()));
                            continue;
                        }
                    }
                }
                out.insert(
                    k.clone(),
                    resolve_mbql_ids_inner(v, table_names, field_names, depth + 1),
                );
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            if arr.first().and_then(Value::as_str) == Some("field") {
                if let Some(id) = arr.get(1).and_then(Value::as_i64) {
                    if let Some(name) = field_names.get(&id) {
                        let mut new_arr = Vec::with_capacity(arr.len());
                        new_arr.push(Value::String("field".to_string()));
                        new_arr.push(Value::String(name.clone()));
                        for item in arr.iter().skip(2) {
                            new_arr.push(resolve_mbql_ids_inner(
                                item,
                                table_names,
                                field_names,
                                depth + 1,
                            ));
                        }
                        return Value::Array(new_arr);
                    }
                }
            }
            Value::Array(
                arr.iter()
                    .map(|item| resolve_mbql_ids_inner(item, table_names, field_names, depth + 1))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

/// Apply drill-through filters (and optional breakout) onto an existing MBQL query, producing a new
/// query (combining existing filters with `["and", ...]`). Works on both single-stage and multi-stage
/// (`stages`) queries.
pub fn apply_drill_through(
    mbql: &Value,
    drill_filters: &[Value],
    breakout: Option<&[Value]>,
) -> Result<Value, QueryError> {
    let mut cloned = mbql.clone();
    let target_obj = if let Some(stages) = cloned.get_mut("stages").and_then(Value::as_array_mut) {
        stages
            .last_mut()
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("cannot drill through empty 'stages'".into()))?
    } else if let Some(inner_stages) = cloned
        .get_mut("query")
        .and_then(Value::as_object_mut)
        .and_then(|q| q.get_mut("stages"))
        .and_then(Value::as_array_mut)
    {
        inner_stages
            .last_mut()
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("cannot drill through empty 'stages'".into()))?
    } else if let Some(q) = cloned.get_mut("query").and_then(Value::as_object_mut) {
        q
    } else if let Some(obj) = cloned.as_object_mut() {
        obj
    } else {
        return Err(QueryError::InvalidMbql(
            "MBQL root must be a JSON object".into(),
        ));
    };

    if !drill_filters.is_empty() {
        let mut combined: Vec<Value> = Vec::new();
        if let Some(existing) = target_obj.get("filter") {
            if !existing.is_null() {
                combined.push(existing.clone());
            }
        }
        for f in drill_filters {
            combined.push(f.clone());
        }
        let new_filter = if combined.len() == 1 {
            combined.into_iter().next().unwrap_or(Value::Null)
        } else {
            let mut and_arr = Vec::with_capacity(combined.len() + 1);
            and_arr.push(Value::String("and".to_string()));
            and_arr.extend(combined);
            Value::Array(and_arr)
        };
        target_obj.insert("filter".to_string(), new_filter);
    }

    if let Some(bo) = breakout {
        target_obj.insert("breakout".to_string(), Value::Array(bo.to_vec()));
    }

    Ok(cloned)
}

/// Interactive drill-through query builder supporting:
/// - `CellFilter`: filter by a clicked cell value (`=`, `!=`, `<`, `<=`, `>`, `>=`, or `is-null`)
/// - `ZoomTimeBucket`: zoom into `[bucket_start, bucket_end)` and refine temporal breakout unit
/// - `ViewUnderlying`: strip aggregations/breakouts and return raw underlying records for a clicked cell
pub fn build_drill_through_query(
    mbql: &Value,
    action: &DrillThroughAction,
) -> Result<Value, QueryError> {
    match action {
        DrillThroughAction::CellFilter {
            field,
            value,
            operator,
        } => {
            validate_identifier(field, "drill-through field")?;
            let filter = if value.is_null() {
                match operator.as_deref() {
                    Some("!=") => json!(["not-null", ["field", field]]),
                    None | Some("=") => json!(["is-null", ["field", field]]),
                    Some(other) => {
                        return Err(QueryError::InvalidMbql(format!(
                            "unsupported drill-through operator for null: {other}"
                        )))
                    }
                }
            } else {
                let op = operator.as_deref().unwrap_or("=");
                if !matches!(op, "=" | "!=" | "<" | "<=" | ">" | ">=") {
                    return Err(QueryError::InvalidMbql(format!(
                        "unsupported drill-through operator: {op}"
                    )));
                }
                json!([op, ["field", field], value])
            };
            apply_drill_through(mbql, &[filter], None)
        }
        DrillThroughAction::ZoomTimeBucket {
            field,
            bucket_start,
            from_unit,
            to_unit,
        } => {
            validate_identifier(field, "drill-through time field")?;
            let trimmed_start = bucket_start.trim();
            if !is_valid_iso_date_or_datetime(trimmed_start) {
                return Err(QueryError::InvalidMbql(format!(
                    "drill-through bucket_start must be ISO-8601, got '{bucket_start}'"
                )));
            }
            let bucket_end = advance_iso_bucket(trimmed_start, *from_unit)?;
            let next_unit = to_unit.unwrap_or_else(|| finer_temporal_unit(*from_unit));
            let next_unit_str = temporal_unit_name(next_unit);

            let range_filter = json!([
                "and",
                [">=", ["field", field], trimmed_start],
                ["<", ["field", field], bucket_end]
            ]);
            let mut drilled = apply_drill_through(mbql, &[range_filter], None)?;

            let target_obj = mutable_target_query_obj(&mut drilled)?;
            let updated_breakout =
                if let Some(existing_bo) = target_obj.get("breakout").and_then(Value::as_array) {
                    let mut replaced = false;
                    let mut out_bo = Vec::with_capacity(existing_bo.len());
                    for item in existing_bo {
                        if let Some(arr) = item.as_array() {
                            if arr.first().and_then(Value::as_str) == Some("field")
                                && arr.get(1).and_then(Value::as_str) == Some(field.as_str())
                            {
                                let mut opts = arr
                                    .get(2)
                                    .and_then(Value::as_object)
                                    .cloned()
                                    .unwrap_or_default();
                                opts.insert(
                                    "temporal-unit".to_string(),
                                    Value::String(next_unit_str.to_string()),
                                );
                                out_bo.push(json!(["field", field, Value::Object(opts)]));
                                replaced = true;
                                continue;
                            }
                        }
                        out_bo.push(item.clone());
                    }
                    if !replaced {
                        out_bo.push(json!(["field", field, {"temporal-unit": next_unit_str}]));
                    }
                    out_bo
                } else {
                    vec![json!(["field", field, {"temporal-unit": next_unit_str}])]
                };
            target_obj.insert("breakout".to_string(), Value::Array(updated_breakout));

            // Update matching temporal order-by clauses so ORDER BY stays aligned with GROUP BY.
            if let Some(order_by) = target_obj.get_mut("order-by").and_then(Value::as_array_mut) {
                for entry in order_by.iter_mut() {
                    if let Some(arr) = entry.as_array_mut() {
                        if let Some(target_arr) = arr.get_mut(1).and_then(Value::as_array_mut) {
                            if target_arr.first().and_then(Value::as_str) == Some("field")
                                && target_arr.get(1).and_then(Value::as_str) == Some(field.as_str())
                            {
                                let mut opts = target_arr
                                    .get(2)
                                    .and_then(Value::as_object)
                                    .cloned()
                                    .unwrap_or_default();
                                opts.insert(
                                    "temporal-unit".to_string(),
                                    Value::String(next_unit_str.to_string()),
                                );
                                *target_arr = vec![
                                    Value::String("field".to_string()),
                                    Value::String(field.clone()),
                                    Value::Object(opts),
                                ];
                            }
                        }
                    }
                }
            }

            Ok(drilled)
        }
        DrillThroughAction::ViewUnderlying { filters, limit } => {
            let mut drilled = apply_drill_through(mbql, filters, None)?;
            let target_obj = mutable_target_query_obj(&mut drilled)?;
            target_obj.remove("aggregation");
            target_obj.remove("breakout");
            if let Some(order_by) = target_obj.get("order-by").and_then(Value::as_array) {
                let kept: Vec<Value> = order_by
                    .iter()
                    .filter(|entry| {
                        entry
                            .as_array()
                            .and_then(|a| a.get(1))
                            .and_then(Value::as_array)
                            .and_then(|t| t.first())
                            .and_then(Value::as_str)
                            != Some("aggregation")
                    })
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    target_obj.remove("order-by");
                } else {
                    target_obj.insert("order-by".to_string(), Value::Array(kept));
                }
            }
            if let Some(lim) = limit {
                target_obj.insert("limit".to_string(), Value::Number((*lim).into()));
            }
            Ok(drilled)
        }
    }
}

fn mutable_target_query_obj(
    mbql: &mut Value,
) -> Result<&mut serde_json::Map<String, Value>, QueryError> {
    if mbql.get("stages").and_then(Value::as_array).is_some() {
        mbql.get_mut("stages")
            .and_then(Value::as_array_mut)
            .and_then(|s| s.last_mut())
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("cannot drill through empty 'stages'".into()))
    } else if mbql
        .get("query")
        .and_then(Value::as_object)
        .and_then(|q| q.get("stages"))
        .and_then(Value::as_array)
        .is_some()
    {
        mbql.get_mut("query")
            .and_then(Value::as_object_mut)
            .and_then(|q| q.get_mut("stages"))
            .and_then(Value::as_array_mut)
            .and_then(|s| s.last_mut())
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("cannot drill through empty 'stages'".into()))
    } else if mbql.get("query").and_then(Value::as_object).is_some() {
        mbql.get_mut("query")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| QueryError::InvalidMbql("'query' must be a JSON object".into()))
    } else {
        mbql.as_object_mut()
            .ok_or_else(|| QueryError::InvalidMbql("MBQL root must be a JSON object".into()))
    }
}

fn finer_temporal_unit(unit: TemporalUnit) -> TemporalUnit {
    match unit {
        TemporalUnit::Year => TemporalUnit::Quarter,
        TemporalUnit::Quarter => TemporalUnit::Month,
        TemporalUnit::Month | TemporalUnit::Week => TemporalUnit::Day,
        TemporalUnit::Day => TemporalUnit::Hour,
        TemporalUnit::Hour => TemporalUnit::Minute,
        TemporalUnit::Minute | TemporalUnit::Second => TemporalUnit::Second,
    }
}

fn temporal_unit_name(unit: TemporalUnit) -> &'static str {
    match unit {
        TemporalUnit::Second => "second",
        TemporalUnit::Minute => "minute",
        TemporalUnit::Hour => "hour",
        TemporalUnit::Day => "day",
        TemporalUnit::Week => "week",
        TemporalUnit::Month => "month",
        TemporalUnit::Quarter => "quarter",
        TemporalUnit::Year => "year",
    }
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

fn advance_iso_bucket(start: &str, unit: TemporalUnit) -> Result<String, QueryError> {
    let year: i32 = start
        .get(0..4)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QueryError::InvalidMbql("invalid ISO year in bucket_start".into()))?;
    let month: u32 = start
        .get(5..7)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QueryError::InvalidMbql("invalid ISO month in bucket_start".into()))?;
    let day: u32 = start
        .get(8..10)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QueryError::InvalidMbql("invalid ISO day in bucket_start".into()))?;

    let has_time = start.len() > 10;
    let sep = if start.as_bytes().get(10) == Some(&b' ') {
        ' '
    } else {
        'T'
    };
    let tz_suffix = if start.ends_with('Z') { "Z" } else { "" };
    let (mut hour, mut min, mut sec) = if has_time && start.len() >= 19 {
        (
            start
                .get(11..13)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            start
                .get(14..16)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            start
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

fn compile_window_metric_agg_operand(
    arg: &Value,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    let is_agg = arg
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .is_some_and(is_agg_operator);
    if is_agg {
        Ok(compile_aggregation_raw(arg, group_by_items, scope, ctx, depth + 1)?.sql_expr)
    } else {
        let mut visiting = BTreeSet::new();
        let raw = compile_value_expr(arg, scope, ctx, &mut visiting, depth + 1)?;
        if group_by_items.is_empty() {
            Ok(raw)
        } else {
            Ok(format!("SUM({raw})"))
        }
    }
}

fn parse_nulls_order_from_item(item_arr: &[Value]) -> Result<Option<NullsOrder>, QueryError> {
    match item_arr.get(2) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(NullsOrder::from_name(s)?)),
        Some(Value::Object(obj)) => match obj.get("nulls").and_then(Value::as_str) {
            Some(s) => Ok(Some(NullsOrder::from_name(s)?)),
            None => Ok(None),
        },
        Some(other) => Err(QueryError::InvalidMbql(format!(
            "invalid window order-by nulls modifier: {other}"
        ))),
    }
}

fn parse_window_spec_agg(
    opts: Option<&serde_json::Map<String, Value>>,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<WindowSpec, QueryError> {
    let mut spec = WindowSpec::default();
    if let Some(opts_map) = opts {
        if let Some(part_by) = opts_map
            .get("partition-by")
            .or_else(|| opts_map.get("partition_by"))
            .and_then(Value::as_array)
        {
            for p in part_by {
                spec.partition_by.push(compile_agg_operand(
                    p,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?);
            }
        }
        if let Some(ord_by) = opts_map
            .get("order-by")
            .or_else(|| opts_map.get("order_by"))
            .and_then(Value::as_array)
        {
            for item in ord_by {
                let item_arr = item.as_array().ok_or_else(|| {
                    QueryError::InvalidMbql("window order-by entry must be [dir, expr]".into())
                })?;
                let dir_str = item_arr.first().and_then(Value::as_str).ok_or_else(|| {
                    QueryError::InvalidMbql("window order-by entry missing direction".into())
                })?;
                let direction = WindowOrderDirection::from_name(dir_str)?;
                let target = item_arr.get(1).ok_or_else(|| {
                    QueryError::InvalidMbql("window order-by entry missing expr".into())
                })?;
                let expr_sql = compile_agg_operand(target, group_by_items, scope, ctx, depth + 1)?;
                let nulls = parse_nulls_order_from_item(item_arr)?;
                spec.order_by.push(WindowOrderItem {
                    expr_sql,
                    direction,
                    nulls,
                });
            }
        }
        if let Some(frame_val) = opts_map.get("frame") {
            if !frame_val.is_null() {
                spec.frame = Some(parse_window_frame_json(frame_val)?);
            }
        }
    }
    if spec.partition_by.is_empty() && spec.order_by.is_empty() && !group_by_items.is_empty() {
        for g in group_by_items {
            spec.order_by.push(WindowOrderItem::asc(g.clone()));
        }
    }
    Ok(spec)
}

fn parse_window_spec_value(
    opts: Option<&serde_json::Map<String, Value>>,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<WindowSpec, QueryError> {
    let mut spec = WindowSpec::default();
    if let Some(opts_map) = opts {
        if let Some(part_by) = opts_map
            .get("partition-by")
            .or_else(|| opts_map.get("partition_by"))
            .and_then(Value::as_array)
        {
            for p in part_by {
                spec.partition_by
                    .push(compile_value_expr(p, scope, ctx, visiting, depth + 1)?);
            }
        }
        if let Some(ord_by) = opts_map
            .get("order-by")
            .or_else(|| opts_map.get("order_by"))
            .and_then(Value::as_array)
        {
            for item in ord_by {
                let item_arr = item.as_array().ok_or_else(|| {
                    QueryError::InvalidMbql("window order-by entry must be [dir, expr]".into())
                })?;
                let dir_str = item_arr.first().and_then(Value::as_str).ok_or_else(|| {
                    QueryError::InvalidMbql("window order-by entry missing direction".into())
                })?;
                let direction = WindowOrderDirection::from_name(dir_str)?;
                let target = item_arr.get(1).ok_or_else(|| {
                    QueryError::InvalidMbql("window order-by entry missing expr".into())
                })?;
                let expr_sql = compile_value_expr(target, scope, ctx, visiting, depth + 1)?;
                let nulls = parse_nulls_order_from_item(item_arr)?;
                spec.order_by.push(WindowOrderItem {
                    expr_sql,
                    direction,
                    nulls,
                });
            }
        }
        if let Some(frame_val) = opts_map.get("frame") {
            if !frame_val.is_null() {
                spec.frame = Some(parse_window_frame_json(frame_val)?);
            }
        }
    }
    Ok(spec)
}

struct LagLeadArgs<'a> {
    offset: u64,
    default_val: Option<&'a Value>,
    opts: Option<&'a serde_json::Map<String, Value>>,
}

struct PctChangeArgs<'a> {
    offset: u64,
    as_percent: bool,
    opts: Option<&'a serde_json::Map<String, Value>>,
}

fn parse_lag_lead_args<'a>(arr: &'a [Value], op: &str) -> Result<LagLeadArgs<'a>, QueryError> {
    // Forms supported:
    // ["lag", expr]
    // ["lag", expr, {opts}]
    // ["lag", expr, offset]
    // ["lag", expr, offset, {opts}]
    // ["lag", expr, offset, default]
    // ["lag", expr, offset, default, {opts}]
    let (offset, next_idx) = match arr.get(2) {
        None => (1u64, 2usize),
        Some(Value::Object(map)) => {
            return Ok(LagLeadArgs {
                offset: 1,
                default_val: None,
                opts: Some(map),
            });
        }
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' offset must be a positive integer"))
            })?;
            (n, 3usize)
        }
    };
    match arr.get(next_idx) {
        None => Ok(LagLeadArgs {
            offset,
            default_val: None,
            opts: None,
        }),
        Some(Value::Object(map)) => Ok(LagLeadArgs {
            offset,
            default_val: None,
            opts: Some(map),
        }),
        Some(def_val) => {
            let opts = arr.get(next_idx + 1).and_then(Value::as_object);
            Ok(LagLeadArgs {
                offset,
                default_val: Some(def_val),
                opts,
            })
        }
    }
}

fn parse_pct_change_args(arr: &[Value]) -> Result<PctChangeArgs<'_>, QueryError> {
    // Forms supported:
    // ["pct-change", expr]
    // ["pct-change", expr, 1 | 12 | "mom" | "yoy"]
    // ["pct-change", expr, {opts}]
    // ["pct-change", expr, offset_or_period, {opts}]
    let (mut offset, opts) = match arr.get(2) {
        None => (1u64, None),
        Some(Value::Object(map)) => (1u64, Some(map)),
        Some(Value::String(period)) => (
            parse_pct_change_period_offset(period)?,
            arr.get(3).and_then(Value::as_object),
        ),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                QueryError::InvalidMbql(
                    "pct-change offset must be a positive integer or period name ('mom'/'yoy')"
                        .into(),
                )
            })?;
            (n, arr.get(3).and_then(Value::as_object))
        }
    };
    let mut as_percent = false;
    if let Some(map) = opts {
        if let Some(o) = map.get("offset").and_then(Value::as_u64) {
            offset = o;
        } else if let Some(p) = map.get("period").and_then(Value::as_str) {
            offset = parse_pct_change_period_offset(p)?;
        }
        as_percent = map
            .get("as-percent")
            .or_else(|| map.get("as_percent"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
    Ok(PctChangeArgs {
        offset,
        as_percent,
        opts,
    })
}

fn compile_window_default_agg(
    default_val: &Value,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    depth: usize,
) -> Result<String, QueryError> {
    match default_val {
        Value::Null => Ok("NULL".to_string()),
        Value::Number(_) | Value::String(_) | Value::Bool(_) => {
            let sv = SqlValue::from_json(default_val)?;
            Ok(ctx.bind(sv))
        }
        _ => compile_agg_operand(default_val, group_by_items, scope, ctx, depth + 1),
    }
}

fn compile_window_default_value(
    default_val: &Value,
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<String, QueryError> {
    match default_val {
        Value::Null => Ok("NULL".to_string()),
        Value::Number(_) | Value::String(_) | Value::Bool(_) => {
            let sv = SqlValue::from_json(default_val)?;
            Ok(ctx.bind(sv))
        }
        _ => compile_value_expr(default_val, scope, ctx, visiting, depth + 1),
    }
}

fn compile_generic_window_agg(
    inner: &[Value],
    spec: &WindowSpec,
    group_by_items: &[String],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    raw_node: &Value,
    depth: usize,
) -> Result<CompiledAgg, QueryError> {
    let fn_op = inner
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("window function missing operator".into()))?;
    match fn_op {
        "row-number" | "row_number" => Ok(CompiledAgg {
            sql_expr: compile_window_function(&WindowFunction::RowNumber, spec, ctx.dialect)?,
            alias: "row_number".to_string(),
            raw_node: raw_node.clone(),
        }),
        "rank" => Ok(CompiledAgg {
            sql_expr: compile_window_function(&WindowFunction::Rank, spec, ctx.dialect)?,
            alias: "rank".to_string(),
            raw_node: raw_node.clone(),
        }),
        "dense-rank" | "dense_rank" => Ok(CompiledAgg {
            sql_expr: compile_window_function(&WindowFunction::DenseRank, spec, ctx.dialect)?,
            alias: "dense_rank".to_string(),
            raw_node: raw_node.clone(),
        }),
        "lag" | "lead" => {
            let arg = inner.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("window '{fn_op}' requires an operand"))
            })?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let LagLeadArgs {
                offset,
                default_val,
                ..
            } = parse_lag_lead_args(inner, fn_op)?;
            let default_sql = match default_val {
                Some(v) => Some(compile_window_default_agg(
                    v,
                    group_by_items,
                    scope,
                    ctx,
                    depth + 1,
                )?),
                None => None,
            };
            let func = if fn_op == "lag" {
                WindowFunction::Lag {
                    expr_sql,
                    offset,
                    default_sql,
                }
            } else {
                WindowFunction::Lead {
                    expr_sql,
                    offset,
                    default_sql,
                }
            };
            Ok(CompiledAgg {
                sql_expr: compile_window_function(&func, spec, ctx.dialect)?,
                alias: fn_op.to_string(),
                raw_node: raw_node.clone(),
            })
        }
        "cum-sum" | "cum_sum" => {
            let arg = inner.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("window 'cum_sum' requires an operand".into())
            })?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: compile_window_function(
                    &WindowFunction::CumSum { expr_sql },
                    spec,
                    ctx.dialect,
                )?,
                alias: "cum_sum".to_string(),
                raw_node: raw_node.clone(),
            })
        }
        "moving-avg" | "moving_avg" => {
            let arg = inner.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("window 'moving_avg' requires an operand".into())
            })?;
            let window_size = inner.get(2).and_then(Value::as_u64).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "window 'moving_avg' requires a positive integer window size".into(),
                )
            })?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            Ok(CompiledAgg {
                sql_expr: compile_window_function(
                    &WindowFunction::MovingAvg {
                        expr_sql,
                        window_size,
                    },
                    spec,
                    ctx.dialect,
                )?,
                alias: "moving_avg".to_string(),
                raw_node: raw_node.clone(),
            })
        }
        "pct-change" | "pct_change" => {
            let arg = inner.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("window 'pct_change' requires an operand".into())
            })?;
            let expr_sql =
                compile_window_metric_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
            let PctChangeArgs {
                offset, as_percent, ..
            } = parse_pct_change_args(inner)?;
            Ok(CompiledAgg {
                sql_expr: compile_window_function(
                    &WindowFunction::PctChange {
                        expr_sql,
                        offset,
                        as_percent,
                    },
                    spec,
                    ctx.dialect,
                )?,
                alias: "pct_change".to_string(),
                raw_node: raw_node.clone(),
            })
        }
        "sum" | "avg" | "min" | "max" | "count" => {
            let agg_sql = if fn_op == "count" && inner.get(1).is_none() {
                "COUNT(*)".to_string()
            } else {
                let arg = inner.get(1).ok_or_else(|| {
                    QueryError::InvalidMbql(format!("window '{fn_op}' requires an operand"))
                })?;
                let operand = compile_agg_operand(arg, group_by_items, scope, ctx, depth + 1)?;
                let sql_fn = match fn_op {
                    "sum" => "SUM",
                    "avg" => "AVG",
                    "min" => "MIN",
                    "max" => "MAX",
                    _ => "COUNT",
                };
                format!("{sql_fn}({operand})")
            };
            let over = spec.compile_over_clause(ctx.dialect, spec.frame)?;
            Ok(CompiledAgg {
                sql_expr: format!("{agg_sql} {over}"),
                alias: format!("window_{fn_op}"),
                raw_node: raw_node.clone(),
            })
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported window function: '{other}'"
        ))),
    }
}

fn compile_window_value_expr(
    op: &str,
    arr: &[Value],
    scope: &QueryScope,
    ctx: &mut CompilerCtx,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<String, QueryError> {
    match op {
        "row-number" | "row_number" | "rank" | "dense-rank" | "dense_rank" => {
            let func = match op {
                "row-number" | "row_number" => WindowFunction::RowNumber,
                "rank" => WindowFunction::Rank,
                _ => WindowFunction::DenseRank,
            };
            let opts = arr.get(1).and_then(Value::as_object);
            let spec = parse_window_spec_value(opts, scope, ctx, visiting, depth + 1)?;
            compile_window_function(&func, &spec, ctx.dialect)
        }
        "lag" | "lead" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql(format!("'{op}' window expression requires an operand"))
            })?;
            let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
            let LagLeadArgs {
                offset,
                default_val,
                opts,
            } = parse_lag_lead_args(arr, op)?;
            let default_sql = match default_val {
                Some(v) => Some(compile_window_default_value(
                    v,
                    scope,
                    ctx,
                    visiting,
                    depth + 1,
                )?),
                None => None,
            };
            let spec = parse_window_spec_value(opts, scope, ctx, visiting, depth + 1)?;
            let func = if op == "lag" {
                WindowFunction::Lag {
                    expr_sql,
                    offset,
                    default_sql,
                }
            } else {
                WindowFunction::Lead {
                    expr_sql,
                    offset,
                    default_sql,
                }
            };
            compile_window_function(&func, &spec, ctx.dialect)
        }
        "cum-sum" | "cum_sum" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("cum-sum window expression requires an operand".into())
            })?;
            let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
            let opts = arr.get(2).and_then(Value::as_object);
            let spec = parse_window_spec_value(opts, scope, ctx, visiting, depth + 1)?;
            compile_window_function(&WindowFunction::CumSum { expr_sql }, &spec, ctx.dialect)
        }
        "moving-avg" | "moving_avg" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("moving-avg window expression requires an operand".into())
            })?;
            let window_size = arr.get(2).and_then(Value::as_u64).ok_or_else(|| {
                QueryError::InvalidMbql("moving-avg requires a positive integer window size".into())
            })?;
            let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
            let opts = arr.get(3).and_then(Value::as_object);
            let spec = parse_window_spec_value(opts, scope, ctx, visiting, depth + 1)?;
            compile_window_function(
                &WindowFunction::MovingAvg {
                    expr_sql,
                    window_size,
                },
                &spec,
                ctx.dialect,
            )
        }
        "pct-change" | "pct_change" => {
            let arg = arr.get(1).ok_or_else(|| {
                QueryError::InvalidMbql("pct-change window expression requires an operand".into())
            })?;
            let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
            let PctChangeArgs {
                offset,
                as_percent,
                opts,
            } = parse_pct_change_args(arr)?;
            let spec = parse_window_spec_value(opts, scope, ctx, visiting, depth + 1)?;
            compile_window_function(
                &WindowFunction::PctChange {
                    expr_sql,
                    offset,
                    as_percent,
                },
                &spec,
                ctx.dialect,
            )
        }
        "window" => {
            let inner = arr.get(1).and_then(Value::as_array).ok_or_else(|| {
                QueryError::InvalidMbql(
                    "'window' requires a function expression array as first argument".into(),
                )
            })?;
            let opts = arr.get(2).and_then(Value::as_object);
            let spec = parse_window_spec_value(opts, scope, ctx, visiting, depth + 1)?;
            let fn_op = inner.first().and_then(Value::as_str).ok_or_else(|| {
                QueryError::InvalidMbql("window function missing operator".into())
            })?;
            match fn_op {
                "row-number" | "row_number" => {
                    compile_window_function(&WindowFunction::RowNumber, &spec, ctx.dialect)
                }
                "rank" => compile_window_function(&WindowFunction::Rank, &spec, ctx.dialect),
                "dense-rank" | "dense_rank" => {
                    compile_window_function(&WindowFunction::DenseRank, &spec, ctx.dialect)
                }
                "lag" | "lead" => {
                    let arg = inner.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql(format!("window '{fn_op}' requires an operand"))
                    })?;
                    let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                    let LagLeadArgs {
                        offset,
                        default_val,
                        ..
                    } = parse_lag_lead_args(inner, fn_op)?;
                    let default_sql = match default_val {
                        Some(v) => Some(compile_window_default_value(
                            v,
                            scope,
                            ctx,
                            visiting,
                            depth + 1,
                        )?),
                        None => None,
                    };
                    let func = if fn_op == "lag" {
                        WindowFunction::Lag {
                            expr_sql,
                            offset,
                            default_sql,
                        }
                    } else {
                        WindowFunction::Lead {
                            expr_sql,
                            offset,
                            default_sql,
                        }
                    };
                    compile_window_function(&func, &spec, ctx.dialect)
                }
                "cum-sum" | "cum_sum" => {
                    let arg = inner.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("window 'cum_sum' requires an operand".into())
                    })?;
                    let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                    compile_window_function(
                        &WindowFunction::CumSum { expr_sql },
                        &spec,
                        ctx.dialect,
                    )
                }
                "moving-avg" | "moving_avg" => {
                    let arg = inner.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("window 'moving_avg' requires an operand".into())
                    })?;
                    let window_size = inner.get(2).and_then(Value::as_u64).ok_or_else(|| {
                        QueryError::InvalidMbql(
                            "window 'moving_avg' requires a positive integer window size".into(),
                        )
                    })?;
                    let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                    compile_window_function(
                        &WindowFunction::MovingAvg {
                            expr_sql,
                            window_size,
                        },
                        &spec,
                        ctx.dialect,
                    )
                }
                "pct-change" | "pct_change" => {
                    let arg = inner.get(1).ok_or_else(|| {
                        QueryError::InvalidMbql("window 'pct_change' requires an operand".into())
                    })?;
                    let expr_sql = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                    let PctChangeArgs {
                        offset, as_percent, ..
                    } = parse_pct_change_args(inner)?;
                    compile_window_function(
                        &WindowFunction::PctChange {
                            expr_sql,
                            offset,
                            as_percent,
                        },
                        &spec,
                        ctx.dialect,
                    )
                }
                "sum" | "avg" | "min" | "max" | "count" => {
                    let agg_sql = if fn_op == "count" && inner.get(1).is_none() {
                        "COUNT(*)".to_string()
                    } else {
                        let arg = inner.get(1).ok_or_else(|| {
                            QueryError::InvalidMbql(format!("window '{fn_op}' requires an operand"))
                        })?;
                        let operand = compile_value_expr(arg, scope, ctx, visiting, depth + 1)?;
                        let sql_fn = match fn_op {
                            "sum" => "SUM",
                            "avg" => "AVG",
                            "min" => "MIN",
                            "max" => "MAX",
                            _ => "COUNT",
                        };
                        format!("{sql_fn}({operand})")
                    };
                    let over = spec.compile_over_clause(ctx.dialect, spec.frame)?;
                    Ok(format!("{agg_sql} {over}"))
                }
                other => Err(QueryError::InvalidMbql(format!(
                    "unsupported window function: '{other}'"
                ))),
            }
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported window expression operator: '{other}'"
        ))),
    }
}
