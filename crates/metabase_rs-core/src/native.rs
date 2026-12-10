use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::types::{CompiledSql, NativeParamType, SqlValue, TemplateTag};
use serde_json::Value;
use std::collections::BTreeMap;

/// Compile a Metabase native SQL query template with `{{var}}` tags and
/// `[[...]]` optional clauses into parameterized SQL for the target dialect.
///
/// Rules:
/// - Never interpolates raw parameter values into SQL; all values are bound as parameters.
/// - Optional clauses `[[...]]` are dropped in full if ANY `{{var}}` inside them is missing or null.
/// - Standalone `{{var}}` outside `[[...]]` are required (falling back to tag `default` if present).
/// - Parameter types (`number`, `text`, `date`) are validated and coerced according to `tags`.
pub fn compile_native_sql(
    template: &str,
    vars: &BTreeMap<String, Value>,
    tags: &BTreeMap<String, TemplateTag>,
    dialect: Dialect,
) -> Result<CompiledSql, QueryError> {
    compile_native_sql_with_offset(template, vars, tags, dialect, 0)
}

/// Compile a Metabase native SQL template starting PostgreSQL `$N` placeholders at `param_offset + 1`.
/// Supports standard scalar `{{var}}` tags, Field Filters (`type: "dimension"`), and `[[...]]`
/// optional clauses without ever interpolating raw user values into SQL.
pub fn compile_native_sql_with_offset(
    template: &str,
    vars: &BTreeMap<String, Value>,
    tags: &BTreeMap<String, TemplateTag>,
    dialect: Dialect,
    param_offset: usize,
) -> Result<CompiledSql, QueryError> {
    let mut out = String::with_capacity(template.len());
    let mut params: Vec<SqlValue> = Vec::new();
    let mut rest = template;

    while let Some(start) = rest.find("[[") {
        let prefix = rest
            .get(..start)
            .ok_or_else(|| QueryError::InvalidNativeTemplate("invalid slice before '[['".into()))?;
        render_required_segment(
            prefix,
            vars,
            tags,
            dialect,
            param_offset,
            &mut out,
            &mut params,
        )?;

        let after_open = rest
            .get(start + 2..)
            .ok_or_else(|| QueryError::InvalidNativeTemplate("invalid slice after '[['".into()))?;

        let Some(end) = after_open.find("]]") else {
            return Err(QueryError::InvalidNativeTemplate(
                "unclosed optional clause '[['".to_string(),
            ));
        };

        let clause = after_open
            .get(..end)
            .ok_or_else(|| QueryError::InvalidNativeTemplate("invalid optional clause".into()))?;
        if clause.contains("[[") {
            return Err(QueryError::InvalidNativeTemplate(
                "nested '[[' optional clauses are not supported".to_string(),
            ));
        }

        render_optional_clause(
            clause,
            vars,
            tags,
            dialect,
            param_offset,
            &mut out,
            &mut params,
        )?;

        rest = after_open.get(end + 2..).unwrap_or("");
    }

    render_required_segment(
        rest,
        vars,
        tags,
        dialect,
        param_offset,
        &mut out,
        &mut params,
    )?;

    Ok(CompiledSql {
        dialect,
        sql: normalize_sql_whitespace(&out),
        params,
    })
}

/// Convenience helper for untyped string-map native templates targeting PostgreSQL.
pub fn compile_native_template(
    template: &str,
    vars: &BTreeMap<String, String>,
) -> Result<CompiledSql, QueryError> {
    let json_vars: BTreeMap<String, Value> = vars
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let tags = BTreeMap::new();
    compile_native_sql(template, &json_vars, &tags, Dialect::Postgres)
}

fn lookup_param<'a>(
    name: &str,
    vars: &'a BTreeMap<String, Value>,
    tags: &'a BTreeMap<String, TemplateTag>,
) -> Option<&'a Value> {
    if let Some(val) = vars.get(name) {
        if !val.is_null() {
            return Some(val);
        }
    }
    if let Some(tag) = tags.get(name) {
        if let Some(def) = &tag.default {
            if !def.is_null() {
                return Some(def);
            }
        }
    }
    None
}

fn coerce_param(
    name: &str,
    raw: &Value,
    tags: &BTreeMap<String, TemplateTag>,
) -> Result<SqlValue, QueryError> {
    let param_type = tags.get(name).and_then(|t| t.param_type);
    match param_type {
        Some(NativeParamType::Number) => coerce_number(name, raw),
        Some(NativeParamType::Text) => coerce_text(name, raw),
        Some(NativeParamType::Date) => coerce_date(name, raw),
        Some(NativeParamType::Dimension) => Err(QueryError::InvalidNativeTemplate(format!(
            "dimension tag '{name}' must be rendered as a Field Filter predicate"
        ))),
        None => SqlValue::from_json(raw),
    }
}

fn coerce_number(name: &str, raw: &Value) -> Result<SqlValue, QueryError> {
    match raw {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(SqlValue::Int(i))
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    Ok(SqlValue::Float(f))
                } else {
                    Err(QueryError::InvalidParamType {
                        name: name.to_string(),
                        expected: "number".to_string(),
                        value: raw.to_string(),
                    })
                }
            } else {
                Err(QueryError::InvalidParamType {
                    name: name.to_string(),
                    expected: "number".to_string(),
                    value: raw.to_string(),
                })
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                Ok(SqlValue::Int(i))
            } else if let Ok(f) = trimmed.parse::<f64>() {
                if f.is_finite() {
                    Ok(SqlValue::Float(f))
                } else {
                    Err(QueryError::InvalidParamType {
                        name: name.to_string(),
                        expected: "number".to_string(),
                        value: s.clone(),
                    })
                }
            } else {
                Err(QueryError::InvalidParamType {
                    name: name.to_string(),
                    expected: "number".to_string(),
                    value: s.clone(),
                })
            }
        }
        other => Err(QueryError::InvalidParamType {
            name: name.to_string(),
            expected: "number".to_string(),
            value: other.to_string(),
        }),
    }
}

fn coerce_text(name: &str, raw: &Value) -> Result<SqlValue, QueryError> {
    match raw {
        Value::String(s) => Ok(SqlValue::Text(s.clone())),
        Value::Number(n) => Ok(SqlValue::Text(n.to_string())),
        Value::Bool(b) => Ok(SqlValue::Text(b.to_string())),
        other => Err(QueryError::InvalidParamType {
            name: name.to_string(),
            expected: "text".to_string(),
            value: other.to_string(),
        }),
    }
}

fn coerce_date(name: &str, raw: &Value) -> Result<SqlValue, QueryError> {
    let s = match raw {
        Value::String(s) => s.trim(),
        other => {
            return Err(QueryError::InvalidParamType {
                name: name.to_string(),
                expected: "date (ISO-8601)".to_string(),
                value: other.to_string(),
            })
        }
    };

    if is_valid_iso_date_or_datetime(s) {
        Ok(SqlValue::Text(s.to_string()))
    } else {
        Err(QueryError::InvalidParamType {
            name: name.to_string(),
            expected: "date (ISO-8601 YYYY-MM-DD)".to_string(),
            value: s.to_string(),
        })
    }
}

pub fn is_valid_iso_date_or_datetime(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return false;
    }

    let Some(year_str) = s.get(0..4) else {
        return false;
    };
    let Some(dash1) = bytes.get(4) else {
        return false;
    };
    let Some(month_str) = s.get(5..7) else {
        return false;
    };
    let Some(dash2) = bytes.get(7) else {
        return false;
    };
    let Some(day_str) = s.get(8..10) else {
        return false;
    };

    if *dash1 != b'-' || *dash2 != b'-' {
        return false;
    }

    let (Ok(year), Ok(month), Ok(day)) = (
        year_str.parse::<u32>(),
        month_str.parse::<u32>(),
        day_str.parse::<u32>(),
    ) else {
        return false;
    };

    if !(1..=12).contains(&month) {
        return false;
    }

    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if day < 1 || day > max_day {
        return false;
    }

    if bytes.len() == 10 {
        return true;
    }

    // Validate optional time component: [T ]HH:MM:SS(.fff)?(Z|[+-]HH:MM|[+-]HHMM)?
    let Some(sep) = bytes.get(10) else {
        return false;
    };
    if *sep != b'T' && *sep != b' ' {
        return false;
    }
    let Some(time_part) = s.get(11..) else {
        return false;
    };
    let tbytes = time_part.as_bytes();
    if tbytes.len() < 8 {
        return false;
    }
    let (Some(h_str), Some(c1), Some(m_str), Some(c2), Some(s_str)) = (
        time_part.get(0..2),
        tbytes.get(2),
        time_part.get(3..5),
        tbytes.get(5),
        time_part.get(6..8),
    ) else {
        return false;
    };
    if *c1 != b':' || *c2 != b':' {
        return false;
    }
    let (Ok(hour), Ok(min), Ok(sec)) = (
        h_str.parse::<u32>(),
        m_str.parse::<u32>(),
        s_str.parse::<u32>(),
    ) else {
        return false;
    };
    if hour > 23 || min > 59 || sec > 59 {
        return false;
    }

    let mut tail = time_part.get(8..).unwrap_or("");
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return false;
        }
        tail = after_dot.get(digits_len..).unwrap_or("");
    }

    if tail.is_empty() || tail == "Z" {
        return true;
    }

    // Timezone offset: [+-]HH:MM or [+-]HHMM
    let tz_bytes = tail.as_bytes();
    let Some(sign) = tz_bytes.first() else {
        return false;
    };
    if *sign != b'+' && *sign != b'-' {
        return false;
    }
    match tz_bytes.len() {
        6 => {
            let (Some(zh), Some(zc), Some(zm)) = (tail.get(1..3), tz_bytes.get(3), tail.get(4..6))
            else {
                return false;
            };
            if *zc != b':' {
                return false;
            }
            matches!(
                (zh.parse::<u32>(), zm.parse::<u32>()),
                (Ok(h), Ok(m)) if h <= 23 && m <= 59
            )
        }
        5 => {
            let (Some(zh), Some(zm)) = (tail.get(1..3), tail.get(3..5)) else {
                return false;
            };
            matches!(
                (zh.parse::<u32>(), zm.parse::<u32>()),
                (Ok(h), Ok(m)) if h <= 23 && m <= 59
            )
        }
        _ => false,
    }
}

#[derive(Debug)]
enum ClausePiece<'a> {
    Literal(&'a str),
    Var(&'a str),
}

fn parse_clause_pieces(segment: &str) -> Result<Vec<ClausePiece<'_>>, QueryError> {
    let mut pieces = Vec::new();
    let mut rest = segment;

    while let Some(vs) = rest.find("{{") {
        let before = rest
            .get(..vs)
            .ok_or_else(|| QueryError::InvalidNativeTemplate("invalid tag prefix".into()))?;
        if !before.is_empty() {
            pieces.push(ClausePiece::Literal(before));
        }
        let after_open = rest
            .get(vs + 2..)
            .ok_or_else(|| QueryError::InvalidNativeTemplate("invalid tag start".into()))?;
        let Some(ve) = after_open.find("}}") else {
            return Err(QueryError::InvalidNativeTemplate(
                "unclosed template tag '{{'".to_string(),
            ));
        };
        let raw_name = after_open
            .get(..ve)
            .ok_or_else(|| QueryError::InvalidNativeTemplate("invalid tag name".into()))?;
        let name = raw_name.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidNativeTemplate(
                "empty template tag '{{}}'".to_string(),
            ));
        }
        if name.contains('\0') {
            return Err(QueryError::InvalidNativeTemplate(
                "template tag name cannot contain NUL bytes".to_string(),
            ));
        }
        pieces.push(ClausePiece::Var(name));
        rest = after_open.get(ve + 2..).unwrap_or("");
    }

    if !rest.is_empty() {
        pieces.push(ClausePiece::Literal(rest));
    }

    Ok(pieces)
}

fn extract_field_filter_column(tag: &TemplateTag, dialect: Dialect) -> Result<String, QueryError> {
    let dim = tag.dimension.as_ref().ok_or_else(|| {
        QueryError::InvalidNativeTemplate(format!(
            "field filter tag '{}' missing 'dimension' field reference",
            tag.name
        ))
    })?;

    let (table_opt, col_name) = match dim {
        Value::String(col) => (tag.table.clone(), col.clone()),
        Value::Array(arr) => {
            if arr.first().and_then(Value::as_str) != Some("field") {
                return Err(QueryError::InvalidNativeTemplate(format!(
                    "field filter '{}' dimension array must start with 'field'",
                    tag.name
                )));
            }
            let col = match arr.get(1) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => {
                    let id = n.as_u64().ok_or_else(|| {
                        QueryError::InvalidNativeTemplate(format!(
                            "field filter '{}' has invalid numeric field id",
                            tag.name
                        ))
                    })?;
                    format!("field_{id}")
                }
                _ => {
                    return Err(QueryError::InvalidNativeTemplate(format!(
                        "field filter '{}' missing column name in dimension",
                        tag.name
                    )))
                }
            };
            let tbl = tag.table.clone().or_else(|| {
                arr.get(2)
                    .and_then(Value::as_object)
                    .and_then(|o| o.get("table").or_else(|| o.get("join-alias")))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            });
            (tbl, col)
        }
        _ => {
            return Err(QueryError::InvalidNativeTemplate(format!(
                "field filter '{}' dimension must be a column string or ['field', name]",
                tag.name
            )))
        }
    };

    if col_name.trim().is_empty() || col_name.contains('\0') {
        return Err(QueryError::InvalidNativeTemplate(format!(
            "field filter '{}' has invalid column name",
            tag.name
        )));
    }
    let quoted_col = dialect.quote_ident(&col_name);
    if let Some(tbl) = table_opt {
        if tbl.trim().is_empty() || tbl.contains('\0') {
            return Err(QueryError::InvalidNativeTemplate(format!(
                "field filter '{}' has invalid table name",
                tag.name
            )));
        }
        Ok(format!("{}.{quoted_col}", dialect.quote_ident(&tbl)))
    } else {
        Ok(quoted_col)
    }
}

fn render_field_filter(
    tag: &TemplateTag,
    raw: &Value,
    dialect: Dialect,
    param_offset: usize,
    params: &mut Vec<SqlValue>,
) -> Result<String, QueryError> {
    let col_sql = extract_field_filter_column(tag, dialect)?;
    match raw {
        Value::Array(items) => {
            if items.is_empty() {
                return Ok("1 = 1".to_string());
            }
            let mut phs = Vec::with_capacity(items.len());
            for item in items {
                let sv = SqlValue::from_json(item)?;
                let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &sv);
                params.push(sv);
                phs.push(ph);
            }
            if phs.len() == 1 {
                Ok(format!("{col_sql} = {}", phs[0]))
            } else {
                Ok(format!("{col_sql} IN ({})", phs.join(", ")))
            }
        }
        Value::Object(map) => {
            if map.contains_key("start")
                || map.contains_key("end")
                || map.contains_key("from")
                || map.contains_key("to")
            {
                let start = map.get("start").or_else(|| map.get("from"));
                let end = map.get("end").or_else(|| map.get("to"));
                return render_field_filter_range(
                    &col_sql,
                    start,
                    end,
                    dialect,
                    param_offset,
                    params,
                );
            }
            let op = map
                .get("operator")
                .and_then(Value::as_str)
                .unwrap_or("=")
                .trim()
                .to_ascii_lowercase();
            match op.as_str() {
                "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                    let val = map.get("value").ok_or_else(|| {
                        QueryError::InvalidNativeTemplate(format!(
                            "field filter '{}' missing 'value'",
                            tag.name
                        ))
                    })?;
                    let sv = SqlValue::from_json(val)?;
                    let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &sv);
                    params.push(sv);
                    Ok(format!("{col_sql} {op} {ph}"))
                }
                "between" => {
                    let vals = map.get("values").and_then(Value::as_array).ok_or_else(|| {
                        QueryError::InvalidNativeTemplate(format!(
                            "field filter '{}' between requires 'values': [low, high]",
                            tag.name
                        ))
                    })?;
                    let (Some(low), Some(high)) = (vals.first(), vals.get(1)) else {
                        return Err(QueryError::InvalidNativeTemplate(format!(
                            "field filter '{}' between requires exactly 2 bounds",
                            tag.name
                        )));
                    };
                    let low_sv = SqlValue::from_json(low)?;
                    let high_sv = SqlValue::from_json(high)?;
                    let p1 = dialect.typed_placeholder(param_offset + params.len() + 1, &low_sv);
                    params.push(low_sv);
                    let p2 = dialect.typed_placeholder(param_offset + params.len() + 1, &high_sv);
                    params.push(high_sv);
                    Ok(format!("{col_sql} BETWEEN {p1} AND {p2}"))
                }
                "contains" | "starts-with" | "ends-with" => {
                    let s = map.get("value").and_then(Value::as_str).ok_or_else(|| {
                        QueryError::InvalidNativeTemplate(format!(
                            "field filter '{}' '{op}' requires a string 'value'",
                            tag.name
                        ))
                    })?;
                    let cs = map
                        .get("case-sensitive")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let pat = match op.as_str() {
                        "contains" => format!("%{s}%"),
                        "starts-with" => format!("{s}%"),
                        "ends-with" => format!("%{s}"),
                        _ => s.to_string(),
                    };
                    let sv = SqlValue::Text(pat);
                    let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &sv);
                    params.push(sv);
                    Ok(dialect.like_expr(&col_sql, &ph, cs))
                }
                other => Err(QueryError::InvalidNativeTemplate(format!(
                    "unsupported field filter operator '{other}' for tag '{}'",
                    tag.name
                ))),
            }
        }
        Value::String(s) => {
            // Support Metabase date-range shorthand: "YYYY-MM-DD~YYYY-MM-DD", "YYYY-MM-DD~", "~YYYY-MM-DD".
            if let Some((start_raw, end_raw)) = parse_tilde_date_range(s) {
                let start_v = start_raw.map(|v| Value::String(v.to_string()));
                let end_v = end_raw.map(|v| Value::String(v.to_string()));
                return render_field_filter_range(
                    &col_sql,
                    start_v.as_ref(),
                    end_v.as_ref(),
                    dialect,
                    param_offset,
                    params,
                );
            }
            let sv = SqlValue::Text(s.clone());
            let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &sv);
            params.push(sv);
            Ok(format!("{col_sql} = {ph}"))
        }
        scalar => {
            let sv = SqlValue::from_json(scalar)?;
            let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &sv);
            params.push(sv);
            Ok(format!("{col_sql} = {ph}"))
        }
    }
}

fn parse_tilde_date_range(s: &str) -> Option<(Option<&str>, Option<&str>)> {
    let (lhs, rhs) = s.split_once('~')?;
    let start = lhs.trim();
    let end = rhs.trim();
    let start_opt = if start.is_empty() {
        None
    } else if is_valid_iso_date_or_datetime(start) {
        Some(start)
    } else {
        return None;
    };
    let end_opt = if end.is_empty() {
        None
    } else if is_valid_iso_date_or_datetime(end) {
        Some(end)
    } else {
        return None;
    };
    if start_opt.is_none() && end_opt.is_none() {
        return None;
    }
    Some((start_opt, end_opt))
}

fn render_field_filter_range(
    col_sql: &str,
    start: Option<&Value>,
    end: Option<&Value>,
    dialect: Dialect,
    param_offset: usize,
    params: &mut Vec<SqlValue>,
) -> Result<String, QueryError> {
    match (start.filter(|v| !v.is_null()), end.filter(|v| !v.is_null())) {
        (Some(lo), Some(hi)) => {
            let sv1 = SqlValue::from_json(lo)?;
            let p1 = dialect.typed_placeholder(param_offset + params.len() + 1, &sv1);
            params.push(sv1);
            let sv2 = SqlValue::from_json(hi)?;
            let p2 = dialect.typed_placeholder(param_offset + params.len() + 1, &sv2);
            params.push(sv2);
            Ok(format!("{col_sql} BETWEEN {p1} AND {p2}"))
        }
        (Some(lo), None) => {
            let sv1 = SqlValue::from_json(lo)?;
            let p1 = dialect.typed_placeholder(param_offset + params.len() + 1, &sv1);
            params.push(sv1);
            Ok(format!("{col_sql} >= {p1}"))
        }
        (None, Some(hi)) => {
            let sv1 = SqlValue::from_json(hi)?;
            let p1 = dialect.typed_placeholder(param_offset + params.len() + 1, &sv1);
            params.push(sv1);
            Ok(format!("{col_sql} <= {p1}"))
        }
        (None, None) => Ok("1 = 1".to_string()),
    }
}

fn render_required_segment(
    segment: &str,
    vars: &BTreeMap<String, Value>,
    tags: &BTreeMap<String, TemplateTag>,
    dialect: Dialect,
    param_offset: usize,
    out: &mut String,
    params: &mut Vec<SqlValue>,
) -> Result<(), QueryError> {
    let pieces = parse_clause_pieces(segment)?;
    for piece in pieces {
        match piece {
            ClausePiece::Literal(lit) => out.push_str(lit),
            ClausePiece::Var(name) => {
                if let Some(tag) = tags.get(name) {
                    if tag.param_type == Some(NativeParamType::Dimension) {
                        match lookup_param(name, vars, tags) {
                            Some(raw) => {
                                let pred =
                                    render_field_filter(tag, raw, dialect, param_offset, params)?;
                                out.push_str(&pred);
                            }
                            None => {
                                if tag.required == Some(true) {
                                    return Err(QueryError::MissingRequiredParam(name.to_string()));
                                }
                                out.push_str("1 = 1");
                            }
                        }
                        continue;
                    }
                }
                let raw = lookup_param(name, vars, tags)
                    .ok_or_else(|| QueryError::MissingRequiredParam(name.to_string()))?;
                let coerced = coerce_param(name, raw, tags)?;
                let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &coerced);
                params.push(coerced);
                out.push_str(&ph);
            }
        }
    }
    Ok(())
}

fn render_optional_clause(
    clause: &str,
    vars: &BTreeMap<String, Value>,
    tags: &BTreeMap<String, TemplateTag>,
    dialect: Dialect,
    param_offset: usize,
    out: &mut String,
    params: &mut Vec<SqlValue>,
) -> Result<(), QueryError> {
    let pieces = parse_clause_pieces(clause)?;

    // First verify that EVERY variable in the optional clause is present.
    // If ANY variable is missing (or null), drop the entire optional clause
    // without mutating `out` or `params`.
    let mut staged_out = String::with_capacity(clause.len());
    let mut staged_params: Vec<SqlValue> = Vec::new();
    let base_offset = param_offset + params.len();

    for piece in pieces {
        match piece {
            ClausePiece::Literal(lit) => staged_out.push_str(lit),
            ClausePiece::Var(name) => {
                let Some(raw) = lookup_param(name, vars, tags) else {
                    return Ok(());
                };
                if let Some(tag) = tags.get(name) {
                    if tag.param_type == Some(NativeParamType::Dimension) {
                        let pred = render_field_filter(
                            tag,
                            raw,
                            dialect,
                            base_offset,
                            &mut staged_params,
                        )?;
                        staged_out.push_str(&pred);
                        continue;
                    }
                }
                let coerced = coerce_param(name, raw, tags)?;
                let ph = dialect.typed_placeholder(base_offset + staged_params.len() + 1, &coerced);
                staged_params.push(coerced);
                staged_out.push_str(&ph);
            }
        }
    }

    out.push_str(&staged_out);
    params.extend(staged_params);
    Ok(())
}

fn normalize_sql_whitespace(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut in_single_quote = false;
    let mut prev_space = true; // trims leading whitespace

    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single_quote {
            result.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    if let Some(escaped) = chars.next() {
                        result.push(escaped);
                    }
                } else {
                    in_single_quote = false;
                }
            }
            prev_space = false;
        } else if ch == '\'' {
            in_single_quote = true;
            result.push(ch);
            prev_space = false;
        } else if ch.is_whitespace() {
            if !prev_space {
                result.push(' ');
                prev_space = true;
            }
        } else {
            result.push(ch);
            prev_space = false;
        }
    }

    if result.ends_with(' ') {
        result.pop();
    }
    result
}
