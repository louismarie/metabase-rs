use crate::catalog::{Catalog, UserRecord};
use crate::dialect::{Dialect, TemporalUnit};
use crate::engine::{DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::mbql::compile_mbql;
use crate::types::CompiledSql;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Upper bound on moving average window size and lag/lead offsets to prevent degenerate frames.
pub const MAX_WINDOW_OFFSET: u64 = 10_000;
/// Default number of retention periods (0..=12) computed by the cohort retention matrix.
pub const DEFAULT_COHORT_PERIODS: usize = 12;
/// Hard upper bound on retention periods to guarantee bounded memory and response size.
pub const MAX_COHORT_PERIODS: usize = 60;

/// Window frame unit (`ROWS` or `RANGE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowFrameUnits {
    Rows,
    Range,
}

impl WindowFrameUnits {
    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "rows" | "row" => Ok(Self::Rows),
            "range" => Ok(Self::Range),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported window frame units '{other}' (expected 'rows' or 'range')"
            ))),
        }
    }

    pub fn sql_keyword(self) -> &'static str {
        match self {
            Self::Rows => "ROWS",
            Self::Range => "RANGE",
        }
    }
}

/// Window frame boundary specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowFrameBound {
    UnboundedPreceding,
    Preceding(u64),
    CurrentRow,
    Following(u64),
    UnboundedFollowing,
}

impl WindowFrameBound {
    pub fn to_sql(self) -> String {
        match self {
            Self::UnboundedPreceding => "UNBOUNDED PRECEDING".to_string(),
            Self::Preceding(n) => format!("{n} PRECEDING"),
            Self::CurrentRow => "CURRENT ROW".to_string(),
            Self::Following(n) => format!("{n} FOLLOWING"),
            Self::UnboundedFollowing => "UNBOUNDED FOLLOWING".to_string(),
        }
    }

    fn validate_offset(self) -> Result<(), QueryError> {
        match self {
            Self::Preceding(n) | Self::Following(n) if n == 0 => Err(QueryError::InvalidMbql(
                "window frame offset must be >= 1 (use 'current-row' for 0)".into(),
            )),
            Self::Preceding(n) | Self::Following(n) if n > MAX_WINDOW_OFFSET => {
                Err(QueryError::InvalidMbql(format!(
                    "window frame offset {n} exceeds maximum allowed ({MAX_WINDOW_OFFSET})"
                )))
            }
            _ => Ok(()),
        }
    }

    fn order_rank(self) -> (u8, i128) {
        match self {
            Self::UnboundedPreceding => (0, 0),
            Self::Preceding(n) => (1, -(i128::from(n))),
            Self::CurrentRow => (2, 0),
            Self::Following(n) => (3, i128::from(n)),
            Self::UnboundedFollowing => (4, 0),
        }
    }
}

/// Validated `ROWS|RANGE BETWEEN <start> AND <end>` window frame clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowFrame {
    pub units: WindowFrameUnits,
    pub start: WindowFrameBound,
    pub end: WindowFrameBound,
}

impl WindowFrame {
    pub fn unbounded_preceding_to_current_row() -> Self {
        Self {
            units: WindowFrameUnits::Rows,
            start: WindowFrameBound::UnboundedPreceding,
            end: WindowFrameBound::CurrentRow,
        }
    }

    pub fn full_partition_rows() -> Self {
        Self {
            units: WindowFrameUnits::Rows,
            start: WindowFrameBound::UnboundedPreceding,
            end: WindowFrameBound::UnboundedFollowing,
        }
    }

    pub fn moving_window_rows(window_size: u64) -> Result<Self, QueryError> {
        if window_size == 0 || window_size > MAX_WINDOW_OFFSET {
            return Err(QueryError::InvalidMbql(format!(
                "moving_avg window size must be between 1 and {MAX_WINDOW_OFFSET}, got {window_size}"
            )));
        }
        let start = if window_size == 1 {
            WindowFrameBound::CurrentRow
        } else {
            WindowFrameBound::Preceding(window_size - 1)
        };
        Ok(Self {
            units: WindowFrameUnits::Rows,
            start,
            end: WindowFrameBound::CurrentRow,
        })
    }

    pub fn validate(self) -> Result<(), QueryError> {
        self.start.validate_offset()?;
        self.end.validate_offset()?;
        if matches!(self.start, WindowFrameBound::UnboundedFollowing) {
            return Err(QueryError::InvalidMbql(
                "window frame start cannot be UNBOUNDED FOLLOWING".into(),
            ));
        }
        if matches!(self.end, WindowFrameBound::UnboundedPreceding) {
            return Err(QueryError::InvalidMbql(
                "window frame end cannot be UNBOUNDED PRECEDING".into(),
            ));
        }
        if self.start.order_rank() > self.end.order_rank() {
            return Err(QueryError::InvalidMbql(format!(
                "invalid window frame: start ({}) cannot follow end ({})",
                self.start.to_sql(),
                self.end.to_sql()
            )));
        }
        Ok(())
    }

    pub fn to_sql(self) -> Result<String, QueryError> {
        self.validate()?;
        Ok(format!(
            "{} BETWEEN {} AND {}",
            self.units.sql_keyword(),
            self.start.to_sql(),
            self.end.to_sql()
        ))
    }
}

/// Sort direction inside `OVER (ORDER BY ...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowOrderDirection {
    Asc,
    Desc,
}

impl WindowOrderDirection {
    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "asc" => Ok(Self::Asc),
            "desc" => Ok(Self::Desc),
            other => Err(QueryError::InvalidMbql(format!(
                "invalid window order-by direction: '{other}'"
            ))),
        }
    }

    pub fn sql_keyword(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// Optional `NULLS FIRST` / `NULLS LAST` ordering modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NullsOrder {
    First,
    Last,
}

impl NullsOrder {
    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "first" | "nulls-first" | "nulls_first" => Ok(Self::First),
            "last" | "nulls-last" | "nulls_last" => Ok(Self::Last),
            other => Err(QueryError::InvalidMbql(format!(
                "invalid window nulls ordering: '{other}' (expected 'first' or 'last')"
            ))),
        }
    }
}

/// Single `ORDER BY` item inside a window specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowOrderItem {
    pub expr_sql: String,
    pub direction: WindowOrderDirection,
    #[serde(default)]
    pub nulls: Option<NullsOrder>,
}

impl WindowOrderItem {
    pub fn asc(expr_sql: impl Into<String>) -> Self {
        Self {
            expr_sql: expr_sql.into(),
            direction: WindowOrderDirection::Asc,
            nulls: None,
        }
    }

    pub fn desc(expr_sql: impl Into<String>) -> Self {
        Self {
            expr_sql: expr_sql.into(),
            direction: WindowOrderDirection::Desc,
            nulls: None,
        }
    }

    pub fn with_nulls(mut self, nulls: NullsOrder) -> Self {
        self.nulls = Some(nulls);
        self
    }

    pub fn to_sql(&self, dialect: Dialect) -> String {
        let dir = self.direction.sql_keyword();
        match (dialect, self.nulls) {
            // MySQL does not support native NULLS FIRST / NULLS LAST syntax.
            (Dialect::Mysql, Some(NullsOrder::First)) => {
                format!(
                    "({} IS NOT NULL) ASC, {} {dir}",
                    self.expr_sql, self.expr_sql
                )
            }
            (Dialect::Mysql, Some(NullsOrder::Last)) => {
                format!("({} IS NULL) ASC, {} {dir}", self.expr_sql, self.expr_sql)
            }
            (_, Some(NullsOrder::First)) => format!("{} {dir} NULLS FIRST", self.expr_sql),
            (_, Some(NullsOrder::Last)) => format!("{} {dir} NULLS LAST", self.expr_sql),
            (_, None) => format!("{} {dir}", self.expr_sql),
        }
    }
}

/// Full `OVER (PARTITION BY ... ORDER BY ... ROWS/RANGE BETWEEN ...)` clause specification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSpec {
    #[serde(default)]
    pub partition_by: Vec<String>,
    #[serde(default)]
    pub order_by: Vec<WindowOrderItem>,
    #[serde(default)]
    pub frame: Option<WindowFrame>,
}

impl WindowSpec {
    pub fn compile_over_clause(
        &self,
        dialect: Dialect,
        effective_frame: Option<WindowFrame>,
    ) -> Result<String, QueryError> {
        let mut parts = Vec::with_capacity(3);
        if !self.partition_by.is_empty() {
            parts.push(format!("PARTITION BY {}", self.partition_by.join(", ")));
        }
        if !self.order_by.is_empty() {
            let order_items: Vec<String> =
                self.order_by.iter().map(|o| o.to_sql(dialect)).collect();
            parts.push(format!("ORDER BY {}", order_items.join(", ")));
        }
        if let Some(frame) = effective_frame {
            parts.push(frame.to_sql()?);
        }
        Ok(format!("OVER ({})", parts.join(" ")))
    }
}

/// Typed analytical SQL window function variants supported across all 6 warehouses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fn", rename_all = "snake_case")]
pub enum WindowFunction {
    RowNumber,
    Rank,
    DenseRank,
    Lag {
        expr_sql: String,
        offset: u64,
        #[serde(default)]
        default_sql: Option<String>,
    },
    Lead {
        expr_sql: String,
        offset: u64,
        #[serde(default)]
        default_sql: Option<String>,
    },
    CumSum {
        expr_sql: String,
    },
    MovingAvg {
        expr_sql: String,
        window_size: u64,
    },
    PctChange {
        expr_sql: String,
        offset: u64,
        #[serde(default)]
        as_percent: bool,
    },
}

/// Compile any typed analytical `WindowFunction` + `WindowSpec` into exact dialect SQL across
/// PostgreSQL, SQLite, MySQL, ClickHouse, Snowflake, and BigQuery.
pub fn compile_window_function(
    func: &WindowFunction,
    spec: &WindowSpec,
    dialect: Dialect,
) -> Result<String, QueryError> {
    match func {
        WindowFunction::RowNumber | WindowFunction::Rank | WindowFunction::DenseRank => {
            if spec.frame.is_some() {
                return Err(QueryError::InvalidMbql(
                    "ranking window functions (row_number/rank/dense_rank) do not allow a window frame clause"
                        .into(),
                ));
            }
            let fn_name = match func {
                WindowFunction::RowNumber => "ROW_NUMBER",
                WindowFunction::Rank => "RANK",
                _ => "DENSE_RANK",
            };
            let over = spec.compile_over_clause(dialect, None)?;
            Ok(format!("{fn_name}() {over}"))
        }
        WindowFunction::Lag {
            expr_sql,
            offset,
            default_sql,
        }
        | WindowFunction::Lead {
            expr_sql,
            offset,
            default_sql,
        } => {
            validate_window_offset(*offset, "lag/lead")?;
            let is_lag = matches!(func, WindowFunction::Lag { .. });
            if dialect != Dialect::ClickHouse && spec.frame.is_some() {
                return Err(QueryError::InvalidMbql(
                    "lag/lead window functions do not accept a ROWS/RANGE frame clause on standard SQL dialects"
                        .into(),
                ));
            }
            let (fn_name, effective_frame) = match (dialect, is_lag) {
                (Dialect::ClickHouse, true) => (
                    "lagInFrame",
                    Some(spec.frame.unwrap_or_else(WindowFrame::full_partition_rows)),
                ),
                (Dialect::ClickHouse, false) => (
                    "leadInFrame",
                    Some(spec.frame.unwrap_or_else(WindowFrame::full_partition_rows)),
                ),
                (_, true) => ("LAG", None),
                (_, false) => ("LEAD", None),
            };
            let over = spec.compile_over_clause(dialect, effective_frame)?;
            match default_sql {
                Some(def) => Ok(format!("{fn_name}({expr_sql}, {offset}, {def}) {over}")),
                None => Ok(format!("{fn_name}({expr_sql}, {offset}) {over}")),
            }
        }
        WindowFunction::CumSum { expr_sql } => {
            let frame = spec
                .frame
                .unwrap_or_else(WindowFrame::unbounded_preceding_to_current_row);
            let over = spec.compile_over_clause(dialect, Some(frame))?;
            Ok(format!("SUM({expr_sql}) {over}"))
        }
        WindowFunction::MovingAvg {
            expr_sql,
            window_size,
        } => {
            let default_frame = WindowFrame::moving_window_rows(*window_size)?;
            let frame = spec.frame.unwrap_or(default_frame);
            let over = spec.compile_over_clause(dialect, Some(frame))?;
            let avg_call = match dialect {
                Dialect::ClickHouse => format!("avg(toFloat64({expr_sql}))"),
                _ => format!("AVG({})", cast_float_for_dialect(expr_sql, dialect)),
            };
            Ok(format!("{avg_call} {over}"))
        }
        WindowFunction::PctChange {
            expr_sql,
            offset,
            as_percent,
        } => {
            validate_window_offset(*offset, "pct_change")?;
            if dialect != Dialect::ClickHouse && spec.frame.is_some() {
                return Err(QueryError::InvalidMbql(
                    "pct_change does not accept a custom ROWS/RANGE frame clause on standard SQL dialects"
                        .into(),
                ));
            }
            let prev_sql = compile_window_function(
                &WindowFunction::Lag {
                    expr_sql: expr_sql.clone(),
                    offset: *offset,
                    default_sql: None,
                },
                spec,
                dialect,
            )?;
            let ratio_sql = match dialect {
                Dialect::BigQuery => {
                    format!("SAFE_DIVIDE(({expr_sql} - {prev_sql}), {prev_sql})")
                }
                Dialect::ClickHouse => {
                    format!(
                        "((toFloat64({expr_sql}) - toFloat64({prev_sql})) / nullIf(toFloat64({prev_sql}), 0))"
                    )
                }
                _ => {
                    let num =
                        cast_float_for_dialect(&format!("({expr_sql} - {prev_sql})"), dialect);
                    let den = cast_float_for_dialect(&prev_sql, dialect);
                    format!("({num} / NULLIF({den}, 0.0))")
                }
            };
            if *as_percent {
                Ok(format!("({ratio_sql} * 100.0)"))
            } else {
                Ok(ratio_sql)
            }
        }
    }
}

/// Parse an MBQL JSON frame object (`{"units": "rows", "start": ..., "end": ...}`) into a validated
/// `WindowFrame`.
pub fn parse_window_frame_json(val: &Value) -> Result<WindowFrame, QueryError> {
    let obj = val.as_object().ok_or_else(|| {
        QueryError::InvalidMbql(
            "window 'frame' must be a JSON object with 'start' and 'end'".into(),
        )
    })?;
    let units = match obj.get("units").and_then(Value::as_str) {
        Some(u) => WindowFrameUnits::from_name(u)?,
        None => WindowFrameUnits::Rows,
    };
    let start_val = obj
        .get("start")
        .ok_or_else(|| QueryError::InvalidMbql("window 'frame' missing 'start' bound".into()))?;
    let end_val = obj
        .get("end")
        .ok_or_else(|| QueryError::InvalidMbql("window 'frame' missing 'end' bound".into()))?;
    let frame = WindowFrame {
        units,
        start: parse_window_frame_bound_json(start_val)?,
        end: parse_window_frame_bound_json(end_val)?,
    };
    frame.validate()?;
    Ok(frame)
}

/// Parse a single MBQL window frame boundary value.
///
/// Supported forms:
/// - `"unbounded-preceding"` / `"unbounded_preceding"` / `"unbounded preceding"`
/// - `"current-row"` / `"current_row"` / `"current row"`
/// - `"unbounded-following"` / `"unbounded_following"` / `"unbounded following"`
/// - `["preceding", 6]` or `{"preceding": 6}`
/// - `["following", 2]` or `{"following": 2}`
pub fn parse_window_frame_bound_json(val: &Value) -> Result<WindowFrameBound, QueryError> {
    if let Some(s) = val.as_str() {
        let normalized = s.trim().to_ascii_lowercase().replace(['_', ' '], "-");
        return match normalized.as_str() {
            "unbounded-preceding" => Ok(WindowFrameBound::UnboundedPreceding),
            "current-row" => Ok(WindowFrameBound::CurrentRow),
            "unbounded-following" => Ok(WindowFrameBound::UnboundedFollowing),
            other => {
                if let Some(num_str) = other.strip_suffix("-preceding") {
                    let n = num_str.parse::<u64>().map_err(|_| {
                        QueryError::InvalidMbql(format!("invalid window frame bound '{s}'"))
                    })?;
                    let b = WindowFrameBound::Preceding(n);
                    b.validate_offset()?;
                    Ok(b)
                } else if let Some(num_str) = other.strip_suffix("-following") {
                    let n = num_str.parse::<u64>().map_err(|_| {
                        QueryError::InvalidMbql(format!("invalid window frame bound '{s}'"))
                    })?;
                    let b = WindowFrameBound::Following(n);
                    b.validate_offset()?;
                    Ok(b)
                } else {
                    Err(QueryError::InvalidMbql(format!(
                        "unsupported window frame bound: '{s}'"
                    )))
                }
            }
        };
    }

    if let Some(arr) = val.as_array() {
        let tag = arr.first().and_then(Value::as_str).ok_or_else(|| {
            QueryError::InvalidMbql("window frame bound array missing tag".into())
        })?;
        let n = arr.get(1).and_then(Value::as_u64).ok_or_else(|| {
            QueryError::InvalidMbql(format!(
                "window frame bound '{tag}' requires a non-negative integer offset"
            ))
        })?;
        let b = match tag.trim().to_ascii_lowercase().as_str() {
            "preceding" => WindowFrameBound::Preceding(n),
            "following" => WindowFrameBound::Following(n),
            other => {
                return Err(QueryError::InvalidMbql(format!(
                    "unsupported window frame bound tag '{other}'"
                )));
            }
        };
        b.validate_offset()?;
        return Ok(b);
    }

    if let Some(obj) = val.as_object() {
        if let Some(n) = obj.get("preceding").and_then(Value::as_u64) {
            let b = WindowFrameBound::Preceding(n);
            b.validate_offset()?;
            return Ok(b);
        }
        if let Some(n) = obj.get("following").and_then(Value::as_u64) {
            let b = WindowFrameBound::Following(n);
            b.validate_offset()?;
            return Ok(b);
        }
    }

    Err(QueryError::InvalidMbql(format!(
        "invalid window frame bound: {val}"
    )))
}

/// Parse named `pct_change` period shorthand (`"mom"`/`"pop"` -> 1, `"wow"` -> 7, `"yoy"` -> 12).
pub fn parse_pct_change_period_offset(period: &str) -> Result<u64, QueryError> {
    match period.trim().to_ascii_lowercase().as_str() {
        "mom" | "pop" | "qoq" | "dod" => Ok(1),
        "wow" => Ok(7),
        "yoy" | "yoy-monthly" => Ok(12),
        "yoy-quarterly" => Ok(4),
        "yoy-weekly" => Ok(52),
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported pct_change period '{other}' (expected mom, qoq, wow, yoy, or integer offset)"
        ))),
    }
}

fn validate_window_offset(offset: u64, label: &str) -> Result<(), QueryError> {
    if offset == 0 {
        return Err(QueryError::InvalidMbql(format!(
            "{label} offset must be >= 1, got 0"
        )));
    }
    if offset > MAX_WINDOW_OFFSET {
        return Err(QueryError::InvalidMbql(format!(
            "{label} offset {offset} exceeds maximum allowed ({MAX_WINDOW_OFFSET})"
        )));
    }
    Ok(())
}

fn cast_float_for_dialect(expr_sql: &str, dialect: Dialect) -> String {
    match dialect {
        Dialect::Postgres => format!("CAST({expr_sql} AS DOUBLE PRECISION)"),
        Dialect::Sqlite => format!("CAST({expr_sql} AS REAL)"),
        Dialect::Mysql | Dialect::Snowflake => format!("CAST({expr_sql} AS DOUBLE)"),
        Dialect::ClickHouse => format!("toFloat64({expr_sql})"),
        Dialect::BigQuery => format!("CAST({expr_sql} AS FLOAT64)"),
    }
}

// ---------------------------------------------------------------------------
// Declarative Cohort Retention Matrix Compiler & Live Executor
// ---------------------------------------------------------------------------

/// Declarative specification for a Cohort Retention Matrix (`POST /api/dataset/cohort`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CohortRetentionRequest {
    #[serde(default)]
    pub database: Option<i64>,
    pub source_table: String,
    pub entity_column: String,
    pub timestamp_column: String,
    #[serde(default = "default_cohort_unit_name")]
    pub cohort_unit: String,
    #[serde(default = "default_max_cohort_periods")]
    pub max_periods: usize,
    #[serde(default)]
    pub filter: Option<Value>,
    /// Optional target dialect for compile-only preview (`"postgres"`, ..., or `"all"`).
    #[serde(default)]
    pub dialect: Option<String>,
    /// When `true`, returns compiled SQL (and 6-dialect bundle when `dialect == "all"`) without executing.
    #[serde(default)]
    pub compile_only: bool,
}

fn default_cohort_unit_name() -> String {
    "month".to_string()
}

fn default_max_cohort_periods() -> usize {
    DEFAULT_COHORT_PERIODS
}

/// Single `(cohort, period_index)` retention cell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CohortRetentionCell {
    pub period_index: usize,
    pub retained_entities: i64,
    pub retention_pct: f64,
}

/// One acquisition cohort row with its Period `0..=N` retention vector.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CohortRetentionRow {
    pub cohort_period: String,
    pub cohort_size: i64,
    pub periods: Vec<CohortRetentionCell>,
}

/// Full structured Cohort Retention Matrix returned by `POST /api/dataset/cohort`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CohortRetentionMatrix {
    pub source_table: String,
    pub entity_column: String,
    pub timestamp_column: String,
    pub cohort_unit: String,
    pub max_periods: usize,
    pub dialect: String,
    pub compiled_sql: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_dialects: Option<BTreeMap<String, String>>,
    pub total_entities: i64,
    pub cohorts: Vec<CohortRetentionRow>,
    pub overall_retention_pct: Vec<f64>,
}

fn validate_cohort_identifier(ident: &str, label: &str) -> Result<(), QueryError> {
    if ident.trim().is_empty() {
        return Err(QueryError::InvalidMbql(format!(
            "cohort {label} cannot be empty"
        )));
    }
    if ident.contains('\0') {
        return Err(QueryError::InvalidMbql(format!(
            "cohort {label} cannot contain NUL bytes"
        )));
    }
    Ok(())
}

/// Validate a `CohortRetentionRequest` and return its parsed `TemporalUnit`.
pub fn validate_cohort_request(req: &CohortRetentionRequest) -> Result<TemporalUnit, QueryError> {
    validate_cohort_identifier(&req.source_table, "source_table")?;
    validate_cohort_identifier(&req.entity_column, "entity_column")?;
    validate_cohort_identifier(&req.timestamp_column, "timestamp_column")?;
    if req
        .entity_column
        .trim()
        .eq_ignore_ascii_case(req.timestamp_column.trim())
    {
        return Err(QueryError::InvalidMbql(
            "cohort entity_column and timestamp_column must be distinct columns".into(),
        ));
    }
    if req.max_periods == 0 || req.max_periods > MAX_COHORT_PERIODS {
        return Err(QueryError::InvalidMbql(format!(
            "cohort max_periods must be between 1 and {MAX_COHORT_PERIODS}, got {}",
            req.max_periods
        )));
    }
    TemporalUnit::from_name(&req.cohort_unit)
}

/// Build the base MBQL query that feeds the cohort retention CTE pipeline so RBAC, saved models,
/// row/field sandboxing, and PII column masking are enforced with zero bypass.
pub fn build_cohort_base_mbql(
    req: &CohortRetentionRequest,
    database_id: i64,
) -> Result<Value, QueryError> {
    let _ = validate_cohort_request(req)?;
    let mut query_obj = serde_json::Map::new();
    query_obj.insert(
        "source-table".to_string(),
        Value::String(req.source_table.clone()),
    );
    query_obj.insert(
        "fields".to_string(),
        json!([
            ["field", req.entity_column],
            ["field", req.timestamp_column]
        ]),
    );
    if let Some(filter) = &req.filter {
        if !filter.is_null() {
            query_obj.insert("filter".to_string(), filter.clone());
        }
    }
    Ok(json!({
        "database": database_id,
        "type": "query",
        "query": Value::Object(query_obj),
    }))
}

fn cohort_temporal_bucket_sql(dialect: Dialect, expr_sql: &str, unit: TemporalUnit) -> String {
    match (dialect, unit) {
        // PostgreSQL: cast through TIMESTAMP -> DATE for day+ units to avoid timezone drift and
        // ensure uniform YYYY-MM-DD decoding matching SQLite.
        (
            Dialect::Postgres,
            TemporalUnit::Day
            | TemporalUnit::Week
            | TemporalUnit::Month
            | TemporalUnit::Quarter
            | TemporalUnit::Year,
        ) => {
            let truncated = dialect.temporal_bucket(&format!("CAST({expr_sql} AS TIMESTAMP)"), unit);
            format!("CAST({truncated} AS DATE)")
        }
        (Dialect::Postgres, _) => {
            dialect.temporal_bucket(&format!("CAST({expr_sql} AS TIMESTAMP)"), unit)
        }
        // SQLite Quarter: use quarter-start YYYY-MM-DD date so datetime_diff_expr works cleanly.
        (Dialect::Sqlite, TemporalUnit::Quarter) => format!(
            "date({expr_sql}, 'start of month', '-' || ((CAST(strftime('%m', {expr_sql}) AS INTEGER) - 1) % 3) || ' months')"
        ),
        (Dialect::Sqlite, _) => dialect.temporal_bucket(expr_sql, unit),
        // MySQL Quarter: quarter-start date compatible with TIMESTAMPDIFF(QUARTER, ...).
        (Dialect::Mysql, TemporalUnit::Quarter) => {
            format!("(MAKEDATE(YEAR({expr_sql}), 1) + INTERVAL ((QUARTER({expr_sql}) - 1) * 3) MONTH)")
        }
        (Dialect::Mysql, _) => dialect.temporal_bucket(expr_sql, unit),
        (Dialect::ClickHouse, _) => dialect.temporal_bucket(expr_sql, unit),
        (
            Dialect::Snowflake,
            TemporalUnit::Day
            | TemporalUnit::Week
            | TemporalUnit::Month
            | TemporalUnit::Quarter
            | TemporalUnit::Year,
        ) => format!("CAST({} AS DATE)", dialect.temporal_bucket(expr_sql, unit)),
        (Dialect::Snowflake, _) => dialect.temporal_bucket(expr_sql, unit),
        (Dialect::BigQuery, TemporalUnit::Week) => {
            format!("DATE_TRUNC(CAST({expr_sql} AS DATE), WEEK(MONDAY))")
        }
        (
            Dialect::BigQuery,
            TemporalUnit::Day | TemporalUnit::Month | TemporalUnit::Quarter | TemporalUnit::Year,
        ) => dialect.temporal_bucket(&format!("CAST({expr_sql} AS DATE)"), unit),
        (Dialect::BigQuery, _) => {
            dialect.temporal_bucket(&format!("CAST({expr_sql} AS TIMESTAMP)"), unit)
        }
    }
}

fn cohort_retention_pct_sql(dialect: Dialect, retained_expr: &str, size_expr: &str) -> String {
    match dialect {
        Dialect::Postgres => format!(
            "CAST(ROUND(CAST(((CAST({retained_expr} AS DOUBLE PRECISION) * 100.0) / NULLIF(CAST({size_expr} AS DOUBLE PRECISION), 0.0)) AS NUMERIC), 2) AS DOUBLE PRECISION)"
        ),
        Dialect::Sqlite => format!(
            "ROUND(((CAST({retained_expr} AS REAL) * 100.0) / NULLIF(CAST({size_expr} AS REAL), 0.0)), 2)"
        ),
        Dialect::Mysql | Dialect::Snowflake => format!(
            "ROUND(((CAST({retained_expr} AS DOUBLE) * 100.0) / NULLIF(CAST({size_expr} AS DOUBLE), 0.0)), 2)"
        ),
        Dialect::ClickHouse => format!(
            "round(((toFloat64({retained_expr}) * 100.0) / nullIf(toFloat64({size_expr}), 0)), 2)"
        ),
        Dialect::BigQuery => format!(
            "ROUND(SAFE_DIVIDE(CAST({retained_expr} AS FLOAT64) * 100.0, CAST({size_expr} AS FLOAT64)), 2)"
        ),
    }
}

/// Wrap an already-authorized & compiled base `SELECT entity, ts ...` query into a dialect-native
/// CTE Cohort Retention Matrix query preserving all parameterized bindings.
pub fn compile_cohort_retention_sql(
    req: &CohortRetentionRequest,
    base_compiled: &CompiledSql,
    dialect: Dialect,
) -> Result<CompiledSql, QueryError> {
    let unit = validate_cohort_request(req)?;
    if base_compiled.dialect != dialect {
        return Err(QueryError::UnsupportedDialect(format!(
            "cohort base query dialect {} does not match target dialect {dialect}",
            base_compiled.dialect
        )));
    }

    let q_base = dialect.quote_ident("__mb_cohort_base");
    let q_activity = dialect.quote_ident("__mb_cohort_activity");
    let q_first = dialect.quote_ident("__mb_cohort_first");
    let q_sizes = dialect.quote_ident("__mb_cohort_sizes");
    let q_periods = dialect.quote_ident("__mb_cohort_periods");

    let q_entity = dialect.quote_ident(&req.entity_column);
    let q_ts = dialect.quote_ident(&req.timestamp_column);
    let q_entity_out = dialect.quote_ident("cohort_entity");
    let q_act_period = dialect.quote_ident("activity_period");
    let q_coh_period = dialect.quote_ident("cohort_period");
    let q_coh_size = dialect.quote_ident("cohort_size");
    let q_period_idx = dialect.quote_ident("period_index");
    let q_retained = dialect.quote_ident("retained_entities");
    let q_pct = dialect.quote_ident("retention_pct");
    let q_f = dialect.quote_ident("f");
    let q_a = dialect.quote_ident("a");
    let q_s = dialect.quote_ident("s");
    let q_p = dialect.quote_ident("p");

    let base_entity_ref = format!("{q_base}.{q_entity}");
    let base_ts_ref = format!("{q_base}.{q_ts}");
    let bucket_expr = cohort_temporal_bucket_sql(dialect, &base_ts_ref, unit);
    let diff_expr = dialect.datetime_diff_expr(
        &format!("{q_f}.{q_coh_period}"),
        &format!("{q_a}.{q_act_period}"),
        unit,
    );
    let distinct_retained = dialect.count_distinct_expr(&format!("{q_a}.{q_entity_out}"));
    let pct_expr = cohort_retention_pct_sql(
        dialect,
        &format!("{q_p}.{q_retained}"),
        &format!("{q_s}.{q_coh_size}"),
    );

    let max_p = req.max_periods;
    let base_sql = base_compiled.sql.trim().trim_end_matches(';').trim();

    let sql = format!(
        "WITH {q_base} AS ({base_sql}), \
         {q_activity} AS (\
           SELECT {base_entity_ref} AS {q_entity_out}, {bucket_expr} AS {q_act_period} \
           FROM {q_base} \
           WHERE {base_entity_ref} IS NOT NULL AND {base_ts_ref} IS NOT NULL \
           GROUP BY {base_entity_ref}, {bucket_expr}\
         ), \
         {q_first} AS (\
           SELECT {q_entity_out}, MIN({q_act_period}) AS {q_coh_period} \
           FROM {q_activity} \
           GROUP BY {q_entity_out}\
         ), \
         {q_sizes} AS (\
           SELECT {q_coh_period}, COUNT(*) AS {q_coh_size} \
           FROM {q_first} \
           GROUP BY {q_coh_period}\
         ), \
         {q_periods} AS (\
           SELECT {q_f}.{q_coh_period}, {diff_expr} AS {q_period_idx}, {distinct_retained} AS {q_retained} \
           FROM {q_first} AS {q_f} \
           INNER JOIN {q_activity} AS {q_a} ON {q_a}.{q_entity_out} = {q_f}.{q_entity_out} \
           GROUP BY {q_f}.{q_coh_period}, {diff_expr}\
         ) \
         SELECT {q_s}.{q_coh_period}, {q_s}.{q_coh_size}, {q_p}.{q_period_idx}, {q_p}.{q_retained}, {pct_expr} AS {q_pct} \
         FROM {q_sizes} AS {q_s} \
         INNER JOIN {q_periods} AS {q_p} ON {q_p}.{q_coh_period} = {q_s}.{q_coh_period} \
         WHERE {q_p}.{q_period_idx} >= 0 AND {q_p}.{q_period_idx} <= {max_p} \
         ORDER BY {q_s}.{q_coh_period} ASC, {q_p}.{q_period_idx} ASC"
    );

    Ok(CompiledSql {
        dialect,
        sql,
        params: base_compiled.params.clone(),
    })
}

/// Compile a standalone (non-catalog) Cohort Retention Matrix query for a single SQL dialect.
pub fn compile_cohort_retention_standalone(
    req: &CohortRetentionRequest,
    dialect: Dialect,
) -> Result<CompiledSql, QueryError> {
    let base_mbql = build_cohort_base_mbql(req, req.database.unwrap_or(1))?;
    let base_compiled = compile_mbql(&base_mbql, dialect)?;
    compile_cohort_retention_sql(req, &base_compiled, dialect)
}

/// Compile a declarative Cohort Retention Matrix query across ALL 6 supported SQL dialects
/// (`bigquery`, `clickhouse`, `mysql`, `postgres`, `snowflake`, `sqlite`).
pub fn compile_cohort_retention_all_dialects(
    req: &CohortRetentionRequest,
) -> Result<BTreeMap<String, CompiledSql>, QueryError> {
    let mut out = BTreeMap::new();
    for dialect in Dialect::all() {
        let compiled = compile_cohort_retention_standalone(req, dialect)?;
        out.insert(dialect.to_string(), compiled);
    }
    Ok(out)
}

/// Execute a declarative Cohort Retention Matrix query with full catalog RBAC, Saved Model CTE
/// expansion, row/field tenant sandboxing, and PII column masking against any `QueryDriver`
/// (live PostgreSQL 16 or SQLite).
pub fn execute_cohort_retention_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    user: Option<&UserRecord>,
    database_id: i64,
    req: &CohortRetentionRequest,
) -> Result<CohortRetentionMatrix, QueryError> {
    let unit = validate_cohort_request(req)?;
    let base_mbql = build_cohort_base_mbql(req, database_id)?;

    if req.compile_only {
        let target_name = req.dialect.as_deref().unwrap_or("postgres");
        if target_name.eq_ignore_ascii_case("all") {
            let mut compiled_dialects = BTreeMap::new();
            let mut primary_sql = String::new();
            for d in Dialect::all() {
                let prepared =
                    catalog.authorize_and_prepare_query(user, database_id, &base_mbql, d)?;
                let cohort_compiled = compile_cohort_retention_sql(req, &prepared.compiled, d)?;
                if d == Dialect::Postgres {
                    primary_sql = cohort_compiled.sql.clone();
                }
                compiled_dialects.insert(d.to_string(), cohort_compiled.sql);
            }
            return Ok(CohortRetentionMatrix {
                source_table: req.source_table.clone(),
                entity_column: req.entity_column.clone(),
                timestamp_column: req.timestamp_column.clone(),
                cohort_unit: unit_canonical_name(unit).to_string(),
                max_periods: req.max_periods,
                dialect: "all".to_string(),
                compiled_sql: primary_sql,
                compiled_dialects: Some(compiled_dialects),
                total_entities: 0,
                cohorts: Vec::new(),
                overall_retention_pct: Vec::new(),
            });
        }
        let target_dialect = Dialect::from_name(target_name)?;
        let prepared =
            catalog.authorize_and_prepare_query(user, database_id, &base_mbql, target_dialect)?;
        let cohort_compiled =
            compile_cohort_retention_sql(req, &prepared.compiled, target_dialect)?;
        return Ok(CohortRetentionMatrix {
            source_table: req.source_table.clone(),
            entity_column: req.entity_column.clone(),
            timestamp_column: req.timestamp_column.clone(),
            cohort_unit: unit_canonical_name(unit).to_string(),
            max_periods: req.max_periods,
            dialect: target_dialect.to_string(),
            compiled_sql: cohort_compiled.sql,
            compiled_dialects: None,
            total_entities: 0,
            cohorts: Vec::new(),
            overall_retention_pct: Vec::new(),
        });
    }

    let dialect = driver.dialect();
    let prepared = catalog.authorize_and_prepare_query(user, database_id, &base_mbql, dialect)?;
    let cohort_compiled = compile_cohort_retention_sql(req, &prepared.compiled, dialect)?;
    let ds = driver.execute_compiled(&cohort_compiled)?;
    build_cohort_matrix_from_dataset(req, unit, dialect, cohort_compiled.sql, None, &ds)
}

/// Transform raw SQL cohort rows `[cohort_period, cohort_size, period_index, retained_entities, retention_pct]`
/// into a dense, chronologically sorted, deterministic `CohortRetentionMatrix` with zero-filled gaps
/// and weighted overall retention % across Period 0..N.
pub fn build_cohort_matrix_from_dataset(
    req: &CohortRetentionRequest,
    unit: TemporalUnit,
    dialect: Dialect,
    compiled_sql: String,
    compiled_dialects: Option<BTreeMap<String, String>>,
    ds: &DatasetResponse,
) -> Result<CohortRetentionMatrix, QueryError> {
    type PeriodMap = BTreeMap<usize, (i64, f64)>;
    // cohort_period -> (cohort_size, period_index -> (retained, pct))
    let mut grouped: BTreeMap<String, (i64, PeriodMap)> = BTreeMap::new();
    let mut highest_period_seen: usize = 0;

    for row in &ds.data.rows {
        let period_label = match row.first() {
            Some(Value::String(s)) => normalize_cohort_label(s),
            Some(other) if !other.is_null() => other.to_string(),
            _ => continue,
        };
        let cohort_size = value_as_i64(row.get(1)).unwrap_or(0);
        let period_idx_i64 = value_as_i64(row.get(2)).unwrap_or(-1);
        if period_idx_i64 < 0 {
            continue;
        }
        let Ok(period_index) = usize::try_from(period_idx_i64) else {
            continue;
        };
        if period_index > req.max_periods {
            continue;
        }
        let retained_entities = value_as_i64(row.get(3)).unwrap_or(0);
        let retention_pct = value_as_f64(row.get(4)).unwrap_or_else(|| {
            if cohort_size <= 0 {
                0.0
            } else {
                round2((retained_entities as f64) * 100.0 / (cohort_size as f64))
            }
        });

        if period_index > highest_period_seen {
            highest_period_seen = period_index;
        }
        let entry = grouped
            .entry(period_label)
            .or_insert_with(|| (cohort_size, BTreeMap::new()));
        if cohort_size > entry.0 {
            entry.0 = cohort_size;
        }
        entry
            .1
            .insert(period_index, (retained_entities, round2(retention_pct)));
    }

    let mut cohorts = Vec::with_capacity(grouped.len());
    let mut total_entities: i64 = 0;
    let period_slots = if grouped.is_empty() {
        0
    } else {
        highest_period_seen + 1
    };
    let mut overall_retained: Vec<i64> = vec![0; period_slots];

    for (cohort_period, (cohort_size, period_map)) in grouped {
        total_entities = total_entities.saturating_add(cohort_size);
        let mut cells = Vec::with_capacity(period_slots);
        for p in 0..period_slots {
            let (retained, pct) = period_map.get(&p).copied().unwrap_or((0, 0.0));
            if let Some(slot) = overall_retained.get_mut(p) {
                *slot = slot.saturating_add(retained);
            }
            cells.push(CohortRetentionCell {
                period_index: p,
                retained_entities: retained,
                retention_pct: pct,
            });
        }
        cohorts.push(CohortRetentionRow {
            cohort_period,
            cohort_size,
            periods: cells,
        });
    }

    let overall_retention_pct: Vec<f64> = if total_entities <= 0 {
        Vec::new()
    } else {
        overall_retained
            .into_iter()
            .map(|ret| round2((ret as f64) * 100.0 / (total_entities as f64)))
            .collect()
    };

    Ok(CohortRetentionMatrix {
        source_table: req.source_table.clone(),
        entity_column: req.entity_column.clone(),
        timestamp_column: req.timestamp_column.clone(),
        cohort_unit: unit_canonical_name(unit).to_string(),
        max_periods: req.max_periods,
        dialect: dialect.to_string(),
        compiled_sql,
        compiled_dialects,
        total_entities,
        cohorts,
        overall_retention_pct,
    })
}

fn normalize_cohort_label(s: &str) -> String {
    // Normalize ISO midnight timestamps (`2025-01-01T00:00:00Z`) to clean `2025-01-01` when applicable.
    if let Some(prefix) = s.strip_suffix("T00:00:00Z") {
        if prefix.len() == 10 {
            return prefix.to_string();
        }
    }
    if let Some(prefix) = s.strip_suffix(" 00:00:00") {
        if prefix.len() == 10 {
            return prefix.to_string();
        }
    }
    s.to_string()
}

fn value_as_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.round() as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn value_as_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    (val * 100.0).round() / 100.0
}

fn unit_canonical_name(unit: TemporalUnit) -> &'static str {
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

/// Extract physical table names referenced by a `CohortRetentionRequest` (utility for lineage/RBAC).
pub fn extract_cohort_tables(req: &CohortRetentionRequest) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if !req.source_table.trim().is_empty() {
        set.insert(req.source_table.clone());
    }
    set
}
