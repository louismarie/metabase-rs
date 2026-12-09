use crate::engine::{DatasetData, DatasetResponse};
use crate::error::QueryError;
use crate::mbql::resolve_pivot_axes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// Structured summary extracted from a Metabase-compatible pivot result set with `pivot-grouping`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PivotSummary {
    pub detail_row_count: usize,
    pub subtotal_row_count: usize,
    pub grand_total: Option<Vec<Value>>,
    pub grouping_bitmasks: Vec<u64>,
}

/// Metabase-compatible response returned by `POST /api/dataset/pivot`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PivotResponse {
    pub data: DatasetData,
    pub row_count: usize,
    pub status: String,
    pub running_time: u64,
    pub pivot_rows: Vec<usize>,
    pub pivot_cols: Vec<usize>,
    pub pivot: PivotSummary,
}

/// Parse optional `pivot_rows` / `pivot_cols` (or kebab-case `pivot-rows` / `pivot-cols`)
/// from a `/api/dataset/pivot` request payload and normalize them against the query's breakout count.
pub fn extract_pivot_axes_from_request(
    req: &Value,
) -> Result<(Vec<usize>, Vec<usize>, usize), QueryError> {
    let obj = req
        .as_object()
        .ok_or_else(|| QueryError::InvalidMbql("pivot request must be a JSON object".into()))?;

    let breakout_count = extract_breakout_count(req)?;
    let raw_rows = parse_index_array(obj.get("pivot_rows").or_else(|| obj.get("pivot-rows")))?;
    let raw_cols = parse_index_array(obj.get("pivot_cols").or_else(|| obj.get("pivot-cols")))?;

    let (rows, cols) = resolve_pivot_axes(breakout_count, &raw_rows, &raw_cols)?;
    Ok((rows, cols, breakout_count))
}

fn extract_breakout_count(req: &Value) -> Result<usize, QueryError> {
    if let Some(stages) = req.get("stages").and_then(Value::as_array).or_else(|| {
        req.get("query")
            .and_then(|q| q.get("stages"))
            .and_then(Value::as_array)
    }) {
        let last = stages
            .last()
            .and_then(Value::as_object)
            .ok_or_else(|| QueryError::InvalidMbql("pivot stages cannot be empty".into()))?;
        let bo = last
            .get("breakout")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                QueryError::InvalidMbql("final pivot stage requires 'breakout' array".into())
            })?;
        return Ok(bo.len());
    }
    let query_obj = req
        .get("query")
        .and_then(Value::as_object)
        .or_else(|| req.as_object())
        .ok_or_else(|| QueryError::InvalidMbql("pivot request missing 'query' object".into()))?;
    let bo = query_obj
        .get("breakout")
        .and_then(Value::as_array)
        .ok_or_else(|| QueryError::InvalidMbql("pivot query requires 'breakout' array".into()))?;
    Ok(bo.len())
}

fn parse_index_array(val: Option<&Value>) -> Result<Vec<usize>, QueryError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v.as_array().ok_or_else(|| {
        QueryError::InvalidMbql("pivot_rows/pivot_cols must be an array of integers".into())
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let idx = item.as_u64().ok_or_else(|| {
            QueryError::InvalidMbql("pivot breakout index must be a non-negative integer".into())
        })?;
        let idx_usize = usize::try_from(idx)
            .map_err(|_| QueryError::InvalidMbql("pivot breakout index overflow".into()))?;
        out.push(idx_usize);
    }
    Ok(out)
}

/// Wrap an executed pivot `DatasetResponse` (whose final column is `pivot-grouping`) into a
/// structured `PivotResponse` with deterministic detail/subtotal/grand-total summary.
pub fn build_pivot_response(
    dataset: DatasetResponse,
    pivot_rows: Vec<usize>,
    pivot_cols: Vec<usize>,
    breakout_count: usize,
) -> PivotResponse {
    let grand_mask = if breakout_count >= 64 {
        u64::MAX
    } else {
        (1u64 << breakout_count).saturating_sub(1)
    };
    let grouping_col_idx = dataset
        .data
        .cols
        .iter()
        .position(|c| c.name == "pivot-grouping");

    let mut detail_row_count = 0usize;
    let mut subtotal_row_count = 0usize;
    let mut grand_total: Option<Vec<Value>> = None;
    let mut bitmasks: BTreeSet<u64> = BTreeSet::new();

    if let Some(g_idx) = grouping_col_idx {
        for row in &dataset.data.rows {
            if let Some(mask) = row.get(g_idx).and_then(Value::as_u64) {
                bitmasks.insert(mask);
                if mask == 0 {
                    detail_row_count += 1;
                } else if mask == grand_mask {
                    grand_total = Some(row.clone());
                } else {
                    subtotal_row_count += 1;
                }
            }
        }
    }

    PivotResponse {
        row_count: dataset.row_count,
        status: dataset.status,
        running_time: dataset.running_time,
        data: dataset.data,
        pivot_rows,
        pivot_cols,
        pivot: PivotSummary {
            detail_row_count,
            subtotal_row_count,
            grand_total,
            grouping_bitmasks: bitmasks.into_iter().collect(),
        },
    }
}
