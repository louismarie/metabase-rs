#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum QueryError {
    #[error("unsupported MBQL structure: {0}")]
    InvalidMbql(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledSql {
    pub sql: String,
    pub params: Vec<String>,
}

pub fn compile_mbql_to_postgres(mbql: &Value) -> Result<String, QueryError> {
    let q = mbql
        .get("query")
        .ok_or_else(|| QueryError::InvalidMbql("missing query".into()))?;
    let table = q
        .get("source-table")
        .and_then(Value::as_str)
        .ok_or_else(|| QueryError::InvalidMbql("missing source-table".into()))?;

    let mut select_cols = Vec::new();
    let mut group_cols = Vec::new();
    if let Some(breakouts) = q.get("breakout").and_then(Value::as_array) {
        for b in breakouts {
            if let Some(col) = b.get(1).and_then(Value::as_str) {
                select_cols.push(format!("\"{col}\""));
                group_cols.push(format!("\"{col}\""));
            }
        }
    }
    if let Some(aggs) = q.get("aggregation").and_then(Value::as_array) {
        for a in aggs {
            match a.get(0).and_then(Value::as_str) {
                Some("count") => select_cols.push("COUNT(*)".to_string()),
                Some("sum") => {
                    if let Some(col) = a.get(1).and_then(|f| f.get(1)).and_then(Value::as_str) {
                        select_cols.push(format!("SUM(\"{col}\")"));
                    }
                }
                _ => {}
            }
        }
    }
    if select_cols.is_empty() {
        select_cols.push("*".to_string());
    }

    let mut sql = format!("SELECT {} FROM \"{table}\"", select_cols.join(", "));
    if let Some(filter) = q.get("filter").and_then(Value::as_array) {
        if filter.first().and_then(Value::as_str) == Some("=") {
            if let (Some(col), Some(val)) = (
                filter.get(1).and_then(|f| f.get(1)).and_then(Value::as_str),
                filter.get(2).and_then(Value::as_str),
            ) {
                sql.push_str(&format!(" WHERE \"{col}\" = '{val}'"));
            }
        }
    }
    if !group_cols.is_empty() {
        sql.push_str(&format!(" GROUP BY {}", group_cols.join(", ")));
    }
    if let Some(limit) = q.get("limit").and_then(Value::as_u64) {
        sql.push_str(&format!(" LIMIT {limit}"));
    }
    Ok(sql)
}

pub fn compile_native_template(template: &str, vars: &BTreeMap<String, String>) -> CompiledSql {
    let mut out = String::new();
    let mut params = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("[[") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 2..].find("]]") {
            let clause = &rest[start + 2..start + 2 + end];
            if let (Some(vs), Some(ve)) = (clause.find("{{"), clause.find("}}")) {
                let vname = clause[vs + 2..ve].trim();
                if let Some(val) = vars.get(vname) {
                    params.push(val.clone());
                    let replaced =
                        format!("{}${}{}", &clause[..vs], params.len(), &clause[ve + 2..]);
                    out.push_str(&replaced);
                }
            }
            rest = &rest[start + 2 + end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    CompiledSql {
        sql: collapsed,
        params,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn drops_unbound_optional_clauses() {
        let mut vars = BTreeMap::new();
        vars.insert("status".into(), "open".into());
        let res = compile_native_template(
            "SELECT 1 FROM t WHERE 1=1 [[AND status = {{status}}]] [[AND x = {{x}}]]",
            &vars,
        );
        assert_eq!(res.sql, "SELECT 1 FROM t WHERE 1=1 AND status = $1");
        assert_eq!(res.params, vec!["open"]);
    }

    proptest! {
        #[test]
        fn native_template_never_panics(t in ".*") {
            let _ = compile_native_template(&t, &BTreeMap::new());
        }
    }
}
