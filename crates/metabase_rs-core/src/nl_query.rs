use crate::catalog::{Catalog, DatabaseMetadata, FieldMetadata, TableMetadata, UserRecord};
use crate::engine::{DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::metrics_layer::{match_semantic_references_in_text, MetricRecord, SegmentRecord};
use crate::types::SqlValue;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Deterministic compiled BI query plan produced from a structured natural-language question.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NaturalLanguagePlan {
    pub question: String,
    pub database_id: i64,
    pub source_table: String,
    pub mbql: Value,
    pub explanation: String,
    pub confidence: f64,
    pub detected_clauses: Vec<String>,
}

/// Request payload for `POST /api/dataset/ask`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AskDatasetRequest {
    pub database: i64,
    pub question: String,
    /// Optional deterministic ISO date (`YYYY-MM-DD`) anchor for relative time clauses like
    /// `"last 30 days"` or `"this month"`.
    #[serde(default)]
    pub as_of: Option<String>,
    /// When `true`, returns the translated MBQL + compiled authorized SQL without executing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// Unified response returned by `ask_question_with_driver` and `POST /api/dataset/ask`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AskDatasetResponse {
    pub plan: NaturalLanguagePlan,
    pub compiled_sql: String,
    pub params: Vec<SqlValue>,
    pub sandboxes_applied: usize,
    pub masks_applied: usize,
    pub dataset: Option<DatasetResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Number(String),
    Op(String),
    Comma,
    LParen,
    RParen,
}

impl Token {
    fn as_lower_word(&self) -> Option<String> {
        match self {
            Self::Word(w) => Some(w.to_ascii_lowercase()),
            _ => None,
        }
    }

    fn as_text(&self) -> &str {
        match self {
            Self::Word(s) | Self::Quoted(s) | Self::Number(s) | Self::Op(s) => s.as_str(),
            Self::Comma => ",",
            Self::LParen => "(",
            Self::RParen => ")",
        }
    }
}

fn tokenize_question(input: &str) -> Result<Vec<Token>, QueryError> {
    if input.len() > 2048 {
        return Err(QueryError::InvalidMbql(
            "natural-language question exceeds 2048 character limit".into(),
        ));
    }
    if input.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "natural-language question cannot contain NUL bytes".into(),
        ));
    }

    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let Some(&ch) = chars.get(i) else {
            break;
        };
        if ch.is_whitespace() || ch == '?' || ch == ';' {
            i += 1;
            continue;
        }
        if ch == ',' {
            tokens.push(Token::Comma);
            i += 1;
            continue;
        }
        if ch == '(' {
            tokens.push(Token::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            tokens.push(Token::RParen);
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            let quote = ch;
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < len {
                let Some(&c) = chars.get(i) else {
                    break;
                };
                if c == quote {
                    if chars.get(i + 1) == Some(&quote) {
                        buf.push(quote);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                buf.push(c);
                i += 1;
            }
            if !closed {
                return Err(QueryError::InvalidMbql(
                    "unterminated quoted string in natural-language question".into(),
                ));
            }
            tokens.push(Token::Quoted(buf));
            continue;
        }

        // Comparison operators
        if matches!(ch, '=' | '!' | '>' | '<') {
            let next = chars.get(i + 1).copied();
            if let Some(n) = next {
                if (ch == '!' && n == '=')
                    || (ch == '<' && (n == '=' || n == '>'))
                    || (ch == '>' && n == '=')
                    || (ch == '=' && n == '=')
                {
                    tokens.push(Token::Op(format!("{ch}{n}")));
                    i += 2;
                    continue;
                }
            }
            tokens.push(Token::Op(ch.to_string()));
            i += 1;
            continue;
        }

        // Numbers (including negative numbers when immediately followed by digit)
        if ch.is_ascii_digit() || (ch == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit))
        {
            let mut buf = String::new();
            buf.push(ch);
            i += 1;
            let mut has_dot = false;
            while i < len {
                let Some(&c) = chars.get(i) else {
                    break;
                };
                if c.is_ascii_digit() {
                    buf.push(c);
                    i += 1;
                } else if c == '.' && !has_dot && chars.get(i + 1).is_some_and(char::is_ascii_digit)
                {
                    has_dot = true;
                    buf.push(c);
                    i += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token::Number(buf));
            continue;
        }

        // Words & identifiers (letters, digits, underscore, hyphen)
        if ch.is_alphanumeric() || ch == '_' {
            let mut buf = String::new();
            while i < len {
                let Some(&c) = chars.get(i) else {
                    break;
                };
                if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    buf.push(c);
                    i += 1;
                } else {
                    break;
                }
            }
            let cleaned = buf.trim_end_matches('.');
            if !cleaned.is_empty() {
                tokens.push(Token::Word(cleaned.to_string()));
            }
            continue;
        }

        // Skip benign punctuation (like `:`, `/`) cleanly
        i += 1;
    }

    Ok(tokens)
}

fn singularize_candidates(raw: &str) -> Vec<String> {
    let lower = raw.trim().to_ascii_lowercase().replace('-', "_");
    let mut out = vec![lower.clone()];
    if lower.ends_with("ies") && lower.len() > 3 {
        if let Some(stem) = lower.strip_suffix("ies") {
            out.push(format!("{stem}y"));
        }
    }
    if lower.ends_with("es") && lower.len() > 3 {
        if let Some(stem) = lower.strip_suffix("es") {
            out.push(stem.to_string());
        }
    }
    if lower.ends_with('s') && lower.len() > 2 {
        if let Some(stem) = lower.strip_suffix('s') {
            out.push(stem.to_string());
        }
    } else if !lower.ends_with('s') && !lower.is_empty() {
        out.push(format!("{lower}s"));
        if lower.ends_with('y') && lower.len() > 1 {
            if let Some(stem) = lower.strip_suffix('y') {
                out.push(format!("{stem}ies"));
            }
        }
    }
    out
}

fn resolve_table<'a>(meta: &'a DatabaseMetadata, candidate: &str) -> Option<&'a TableMetadata> {
    let variants = singularize_candidates(candidate);
    for v in &variants {
        if let Some(tbl) = meta.tables.iter().find(|t| t.name.eq_ignore_ascii_case(v)) {
            return Some(tbl);
        }
    }
    None
}

fn resolve_column<'a>(table: &'a TableMetadata, candidate: &str) -> Option<&'a FieldMetadata> {
    let variants = singularize_candidates(candidate);
    for v in &variants {
        if let Some(f) = table.fields.iter().find(|f| f.name.eq_ignore_ascii_case(v)) {
            return Some(f);
        }
    }
    None
}

fn resolve_primary_date_column(table: &TableMetadata) -> Option<&FieldMetadata> {
    // Prefer canonical business date names first, then any Date/DateTime typed column.
    const PREFERRED: [&str; 6] = [
        "order_date",
        "created_at",
        "date",
        "updated_at",
        "timestamp",
        "occurred_at",
    ];
    for pref in PREFERRED {
        if let Some(f) = table
            .fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(pref))
        {
            return Some(f);
        }
    }
    table.fields.iter().find(|f| {
        f.base_type == "type/Date"
            || f.base_type == "type/DateTime"
            || f.name.to_ascii_lowercase().ends_with("_at")
            || f.name.to_ascii_lowercase().ends_with("_date")
    })
}

fn parse_temporal_unit_word(word: &str) -> Option<&'static str> {
    match word.to_ascii_lowercase().as_str() {
        "day" | "days" | "daily" => Some("day"),
        "week" | "weeks" | "weekly" => Some("week"),
        "month" | "months" | "monthly" => Some("month"),
        "quarter" | "quarters" | "quarterly" => Some("quarter"),
        "year" | "years" | "yearly" | "annual" => Some("year"),
        "hour" | "hours" | "hourly" => Some("hour"),
        _ => None,
    }
}

fn parse_agg_keyword(word: &str) -> Option<&'static str> {
    match word.to_ascii_lowercase().as_str() {
        "sum" | "total" => Some("sum"),
        "avg" | "average" | "mean" => Some("avg"),
        "count" | "number" => Some("count"),
        "min" | "minimum" | "lowest" => Some("min"),
        "max" | "maximum" | "highest" => Some("max"),
        "median" => Some("median"),
        "distinct" | "unique" => Some("distinct"),
        _ => None,
    }
}

fn parse_scalar_token(tok: &Token, field: &FieldMetadata) -> Value {
    match tok {
        Token::Quoted(s) => Value::String(s.clone()),
        Token::Number(n) => {
            if let Ok(i) = n.parse::<i64>() {
                json!(i)
            } else if let Ok(f) = n.parse::<f64>() {
                json!(f)
            } else {
                Value::String(n.clone())
            }
        }
        Token::Word(w) => {
            if w.eq_ignore_ascii_case("true") {
                if field.base_type == "type/Boolean" {
                    return Value::Bool(true);
                }
                return Value::Bool(true);
            }
            if w.eq_ignore_ascii_case("false") {
                return Value::Bool(false);
            }
            if let Ok(i) = w.parse::<i64>() {
                if i.to_string() == *w {
                    return json!(i);
                }
            }
            if let Ok(f) = w.parse::<f64>() {
                if f.is_finite() && w.contains('.') {
                    return json!(f);
                }
            }
            Value::String(w.clone())
        }
        other => Value::String(other.as_text().to_string()),
    }
}

type TokenSpan = (usize, usize);

/// Detect the target table in the token stream (preferring explicit `in <table>` / `from <table>`
/// / `of <table>`, then matching any introspected table name in the question).
fn detect_source_table<'a>(
    tokens: &[Token],
    meta: &'a DatabaseMetadata,
) -> Result<(&'a TableMetadata, Option<TokenSpan>), QueryError> {
    // 1. Explicit preposition (`in <table>`, `from <table>`, `on <table>`)
    for i in 0..tokens.len().saturating_sub(1) {
        let Some(w) = tokens.get(i).and_then(Token::as_lower_word) else {
            continue;
        };
        if matches!(w.as_str(), "in" | "from") {
            if let Some(next_w) = tokens.get(i + 1).and_then(Token::as_lower_word) {
                if let Some(tbl) = resolve_table(meta, &next_w) {
                    return Ok((tbl, Some((i, i + 2))));
                }
            }
        }
    }

    // 2. Any token matching an introspected table name (e.g. "count users where ...", "orders where ...")
    //    Skip tokens that appear right after `grouped by` or `where <col> =`.
    for (i, tok) in tokens.iter().enumerate() {
        if let Some(w) = tok.as_lower_word() {
            if matches!(
                w.as_str(),
                "top"
                    | "bottom"
                    | "count"
                    | "sum"
                    | "avg"
                    | "average"
                    | "min"
                    | "max"
                    | "median"
                    | "distinct"
                    | "where"
                    | "by"
                    | "grouped"
                    | "group"
                    | "order"
                    | "ordered"
                    | "sort"
                    | "sorted"
                    | "limit"
                    | "last"
                    | "past"
                    | "this"
                    | "and"
                    | "of"
                    | "in"
                    | "from"
                    | "list"
                    | "show"
                    | "select"
            ) {
                continue;
            }
            if let Some(tbl) = resolve_table(meta, &w) {
                return Ok((tbl, Some((i, i + 1))));
            }
        }
    }

    let available: Vec<&str> = meta.tables.iter().map(|t| t.name.as_str()).collect();
    Err(QueryError::InvalidMbql(format!(
        "could not identify a target table in question; available tables: {available:?}"
    )))
}

fn is_clause_boundary(tokens: &[Token], idx: usize) -> bool {
    let Some(w) = tokens.get(idx).and_then(Token::as_lower_word) else {
        return false;
    };
    match w.as_str() {
        "where" | "limit" | "in" | "from" => {
            if w == "in" {
                // `col in (...)` is an operator inside WHERE, not a table clause boundary
                !matches!(tokens.get(idx + 1), Some(Token::LParen))
            } else {
                true
            }
        }
        "grouped" | "group" => {
            tokens
                .get(idx + 1)
                .and_then(Token::as_lower_word)
                .as_deref()
                == Some("by")
        }
        "ordered" | "order" | "sorted" | "sort" => {
            tokens
                .get(idx + 1)
                .and_then(Token::as_lower_word)
                .as_deref()
                == Some("by")
        }
        "last" | "past" => tokens
            .get(idx + 1)
            .is_some_and(|t| matches!(t, Token::Number(_))),
        "this" => tokens
            .get(idx + 1)
            .and_then(Token::as_lower_word)
            .and_then(|u| parse_temporal_unit_word(&u))
            .is_some(),
        _ => false,
    }
}

/// Compile a structured natural-language BI question deterministically into a validated MBQL AST
/// strictly checked against the introspected `DatabaseMetadata`.
pub fn translate_question_to_mbql(
    question: &str,
    meta: &DatabaseMetadata,
    as_of: Option<&str>,
) -> Result<NaturalLanguagePlan, QueryError> {
    translate_question_to_mbql_with_semantics(question, meta, &[], &[], as_of)
}

/// Compile a structured natural-language BI question into a validated MBQL AST, resolving any
/// referenced governed semantic **Metrics** (e.g. `"Net ARR"`, `"Gross Margin %"`) and
/// **Segments** (e.g. `"Active Enterprise Customers"`) into `["metric", id]` and `["segment", id]`
/// clauses before full RBAC, sandboxing, and PII masking.
pub fn translate_question_to_mbql_with_semantics(
    question: &str,
    meta: &DatabaseMetadata,
    segments: &[SegmentRecord],
    metrics: &[MetricRecord],
    as_of: Option<&str>,
) -> Result<NaturalLanguagePlan, QueryError> {
    let trimmed = question.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidMbql(
            "natural-language question cannot be empty".into(),
        ));
    }

    // 0. Match governed Metric and Segment names first (longest-match, case-insensitive) and blank
    //    their spans so the downstream token parser handles breakouts, filters, and ranking cleanly.
    let semantic_matches = match_semantic_references_in_text(trimmed, segments, metrics);
    let working_question = if semantic_matches.is_empty() {
        trimmed.to_string()
    } else {
        let mut bytes = trimmed.as_bytes().to_vec();
        for m in &semantic_matches {
            if let Some(slice) = bytes.get_mut(m.start_byte..m.end_byte) {
                for b in slice {
                    *b = b' ';
                }
            }
        }
        String::from_utf8(bytes).unwrap_or_else(|_| trimmed.to_string())
    };

    let tokens = tokenize_question(&working_question)?;
    if tokens.is_empty() && semantic_matches.is_empty() {
        return Err(QueryError::InvalidMbql(
            "natural-language question contains no parseable tokens".into(),
        ));
    }

    let (table, table_span) = match detect_source_table(&tokens, meta) {
        Ok(found) => found,
        Err(orig_err) => {
            if let Some(first_sem) = semantic_matches.first() {
                let tbl = resolve_table(meta, &first_sem.table_name).ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "semantic '{}' targets table '{}' which is not introspected in database {}",
                        first_sem.name, first_sem.table_name, meta.id
                    ))
                })?;
                (tbl, None)
            } else {
                return Err(orig_err);
            }
        }
    };

    // Build a mask of token indices consumed by explicit `in <table>` / `from <table>` so
    // downstream clause parsers don't mistake the table phrase for a column or value.
    let mut consumed = vec![false; tokens.len()];
    if let Some((start, end)) = table_span {
        if end - start == 2 {
            for slot in consumed.iter_mut().take(end).skip(start) {
                *slot = true;
            }
        }
    }

    let mut aggregations: Vec<Value> = Vec::new();
    let mut breakouts: Vec<Value> = Vec::new();
    let mut filters: Vec<Value> = Vec::new();
    let mut fields_proj: Vec<Value> = Vec::new();
    let mut order_by: Vec<Value> = Vec::new();
    let mut limit: Option<u64> = None;
    let mut rank_dir: Option<&'static str> = None;
    let mut detected_clauses: Vec<String> = vec![format!("source-table:{}", table.name)];

    for sm in &semantic_matches {
        if !sm.table_name.eq_ignore_ascii_case(&table.name) {
            return Err(QueryError::InvalidMbql(format!(
                "semantic '{}' belongs to table '{}', which does not match target table '{}'",
                sm.name, sm.table_name, table.name
            )));
        }
        if sm.is_metric {
            aggregations.push(json!(["metric", sm.id]));
            detected_clauses.push(format!("metric:{}", sm.name));
        } else {
            filters.push(json!(["segment", sm.id]));
            detected_clauses.push(format!("segment:{}", sm.name));
        }
    }

    // 1. Parse relative time intervals (`last N days/weeks/months/quarters/years`, `this month/year/week/day`).
    let mut i = 0usize;
    while i < tokens.len() {
        if consumed.get(i).copied().unwrap_or(false) {
            i += 1;
            continue;
        }
        let w = tokens.get(i).and_then(Token::as_lower_word);
        if matches!(w.as_deref(), Some("last" | "past")) {
            if let (Some(Token::Number(n_str)), Some(unit_tok)) =
                (tokens.get(i + 1), tokens.get(i + 2))
            {
                if let (Ok(n), Some(unit)) = (
                    n_str.parse::<i64>(),
                    unit_tok
                        .as_lower_word()
                        .and_then(|u| parse_temporal_unit_word(&u)),
                ) {
                    if n <= 0 {
                        return Err(QueryError::InvalidMbql(
                            "relative time interval count must be positive".into(),
                        ));
                    }
                    let date_col = resolve_primary_date_column(table).ok_or_else(|| {
                        QueryError::InvalidMbql(format!(
                            "table '{}' has no date/timestamp column for 'last {n} {unit}'",
                            table.name
                        ))
                    })?;
                    let interval_filter = if let Some(anchor) = as_of {
                        json!(["time-interval", ["field", date_col.name], -n, unit, {"as-of": anchor}])
                    } else {
                        json!(["time-interval", ["field", date_col.name], -n, unit])
                    };
                    filters.push(interval_filter);
                    detected_clauses.push(format!("time-interval:{}:-{n}:{unit}", date_col.name));
                    for slot in consumed.iter_mut().take(i + 3).skip(i) {
                        *slot = true;
                    }
                    i += 3;
                    continue;
                }
            }
        } else if w.as_deref() == Some("this") {
            if let Some(unit) = tokens
                .get(i + 1)
                .and_then(Token::as_lower_word)
                .and_then(|u| parse_temporal_unit_word(&u))
            {
                let date_col = resolve_primary_date_column(table).ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "table '{}' has no date/timestamp column for 'this {unit}'",
                        table.name
                    ))
                })?;
                let interval_filter = if let Some(anchor) = as_of {
                    json!(["time-interval", ["field", date_col.name], "current", unit, {"as-of": anchor}])
                } else {
                    json!(["time-interval", ["field", date_col.name], "current", unit])
                };
                filters.push(interval_filter);
                detected_clauses.push(format!("time-interval:{}:current:{unit}", date_col.name));
                for slot in consumed.iter_mut().take(i + 2).skip(i) {
                    *slot = true;
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    // 2. Parse explicit `limit N`.
    for idx in 0..tokens.len().saturating_sub(1) {
        if consumed.get(idx).copied().unwrap_or(false) {
            continue;
        }
        if tokens.get(idx).and_then(Token::as_lower_word).as_deref() == Some("limit") {
            if let Some(Token::Number(n_str)) = tokens.get(idx + 1) {
                if let Ok(n) = n_str.parse::<u64>() {
                    if n == 0 || n > 10_000 {
                        return Err(QueryError::InvalidMbql(format!(
                            "limit {n} out of allowed range 1..=10000"
                        )));
                    }
                    limit = Some(n);
                    detected_clauses.push(format!("limit:{n}"));
                    if let Some(c) = consumed.get_mut(idx) {
                        *c = true;
                    }
                    if let Some(c) = consumed.get_mut(idx + 1) {
                        *c = true;
                    }
                }
            }
        }
    }

    // 3. Parse `where <predicate> [and <predicate>]*`.
    if let Some(where_idx) = tokens.iter().enumerate().position(|(idx, t)| {
        !consumed.get(idx).copied().unwrap_or(false)
            && t.as_lower_word().as_deref() == Some("where")
    }) {
        if let Some(c) = consumed.get_mut(where_idx) {
            *c = true;
        }
        let mut cursor = where_idx + 1;
        while cursor < tokens.len() {
            if consumed.get(cursor).copied().unwrap_or(false) || is_clause_boundary(&tokens, cursor)
            {
                break;
            }
            if tokens.get(cursor).and_then(Token::as_lower_word).as_deref() == Some("and") {
                if let Some(c) = consumed.get_mut(cursor) {
                    *c = true;
                }
                cursor += 1;
                continue;
            }
            let Some(col_word) = tokens.get(cursor).and_then(Token::as_lower_word) else {
                return Err(QueryError::InvalidMbql(format!(
                    "expected column name in WHERE clause near '{}'",
                    tokens.get(cursor).map(Token::as_text).unwrap_or("<end>")
                )));
            };
            let field = resolve_column(table, &col_word).ok_or_else(|| {
                let cols: Vec<&str> = table.fields.iter().map(|f| f.name.as_str()).collect();
                QueryError::InvalidMbql(format!(
                    "unknown column '{col_word}' on table '{}'; available columns: {cols:?}",
                    table.name
                ))
            })?;
            if let Some(c) = consumed.get_mut(cursor) {
                *c = true;
            }
            cursor += 1;

            let op_tok = tokens.get(cursor).ok_or_else(|| {
                QueryError::InvalidMbql(format!(
                    "missing comparison operator after column '{}' in WHERE clause",
                    field.name
                ))
            })?;
            let op_lower = op_tok.as_text().to_ascii_lowercase();

            if op_lower == "is" {
                if let Some(c) = consumed.get_mut(cursor) {
                    *c = true;
                }
                cursor += 1;
                let next_w = tokens.get(cursor).and_then(Token::as_lower_word);
                if next_w.as_deref() == Some("not")
                    && tokens
                        .get(cursor + 1)
                        .and_then(Token::as_lower_word)
                        .as_deref()
                        == Some("null")
                {
                    filters.push(json!(["not-null", ["field", field.name]]));
                    detected_clauses.push(format!("filter:{}:not-null", field.name));
                    for slot in consumed.iter_mut().take(cursor + 2).skip(cursor) {
                        *slot = true;
                    }
                    cursor += 2;
                    continue;
                } else if next_w.as_deref() == Some("null") {
                    filters.push(json!(["is-null", ["field", field.name]]));
                    detected_clauses.push(format!("filter:{}:is-null", field.name));
                    if let Some(c) = consumed.get_mut(cursor) {
                        *c = true;
                    }
                    cursor += 1;
                    continue;
                }
                return Err(QueryError::InvalidMbql(format!(
                    "expected 'null' or 'not null' after '{} is'",
                    field.name
                )));
            }

            if op_lower == "in" && matches!(tokens.get(cursor + 1), Some(Token::LParen)) {
                if let Some(c) = consumed.get_mut(cursor) {
                    *c = true;
                }
                if let Some(c) = consumed.get_mut(cursor + 1) {
                    *c = true;
                }
                cursor += 2;
                let mut vals = Vec::new();
                while cursor < tokens.len() {
                    match tokens.get(cursor) {
                        Some(Token::RParen) => {
                            if let Some(c) = consumed.get_mut(cursor) {
                                *c = true;
                            }
                            cursor += 1;
                            break;
                        }
                        Some(Token::Comma) => {
                            if let Some(c) = consumed.get_mut(cursor) {
                                *c = true;
                            }
                            cursor += 1;
                        }
                        Some(tok) => {
                            vals.push(parse_scalar_token(tok, field));
                            if let Some(c) = consumed.get_mut(cursor) {
                                *c = true;
                            }
                            cursor += 1;
                        }
                        None => break,
                    }
                }
                if vals.is_empty() {
                    return Err(QueryError::InvalidMbql(format!(
                        "empty IN (...) list for column '{}'",
                        field.name
                    )));
                }
                let mut arr = vec![json!("="), json!(["field", field.name])];
                arr.extend(vals);
                filters.push(Value::Array(arr));
                detected_clauses.push(format!("filter:{}:in", field.name));
                continue;
            }

            let mbql_op = match op_lower.as_str() {
                "=" | "==" | "equals" => "=",
                "!=" | "<>" => "!=",
                ">" | "above" | "over" => ">",
                ">=" => ">=",
                "<" | "below" | "under" => "<",
                "<=" => "<=",
                "contains" | "like" => "contains",
                other => {
                    return Err(QueryError::InvalidMbql(format!(
                        "unsupported operator '{other}' in WHERE clause"
                    )))
                }
            };
            if let Some(c) = consumed.get_mut(cursor) {
                *c = true;
            }
            cursor += 1;

            let val_tok = tokens.get(cursor).ok_or_else(|| {
                QueryError::InvalidMbql(format!(
                    "missing value after '{} {mbql_op}' in WHERE clause",
                    field.name
                ))
            })?;
            let val_json = parse_scalar_token(val_tok, field);
            if let Some(c) = consumed.get_mut(cursor) {
                *c = true;
            }
            cursor += 1;

            filters.push(json!([mbql_op, ["field", field.name], val_json]));
            detected_clauses.push(format!("filter:{}:{mbql_op}", field.name));
        }
    }

    // 4. Parse explicit `grouped by <col> [by <temporal_unit>] [, <col>]*`.
    if let Some(gb_idx) = tokens.iter().enumerate().position(|(idx, t)| {
        !consumed.get(idx).copied().unwrap_or(false)
            && matches!(t.as_lower_word().as_deref(), Some("grouped" | "group"))
            && tokens
                .get(idx + 1)
                .and_then(Token::as_lower_word)
                .as_deref()
                == Some("by")
    }) {
        if let Some(c) = consumed.get_mut(gb_idx) {
            *c = true;
        }
        if let Some(c) = consumed.get_mut(gb_idx + 1) {
            *c = true;
        }
        let mut cursor = gb_idx + 2;
        while cursor < tokens.len() {
            if consumed.get(cursor).copied().unwrap_or(false) || is_clause_boundary(&tokens, cursor)
            {
                break;
            }
            if matches!(tokens.get(cursor), Some(Token::Comma))
                || tokens.get(cursor).and_then(Token::as_lower_word).as_deref() == Some("and")
            {
                if let Some(c) = consumed.get_mut(cursor) {
                    *c = true;
                }
                cursor += 1;
                continue;
            }
            let Some(col_word) = tokens.get(cursor).and_then(Token::as_lower_word) else {
                break;
            };
            if let Some(unit) = parse_temporal_unit_word(&col_word) {
                let date_col = resolve_primary_date_column(table).ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "table '{}' has no date column for temporal breakout '{unit}'",
                        table.name
                    ))
                })?;
                breakouts.push(json!(["field", date_col.name, {"temporal-unit": unit}]));
                detected_clauses.push(format!("breakout:{}:{unit}", date_col.name));
                if let Some(c) = consumed.get_mut(cursor) {
                    *c = true;
                }
                cursor += 1;
                continue;
            }
            let field = resolve_column(table, &col_word).ok_or_else(|| {
                let cols: Vec<&str> = table.fields.iter().map(|f| f.name.as_str()).collect();
                QueryError::InvalidMbql(format!(
                    "unknown breakout column '{col_word}' on table '{}'; available columns: {cols:?}",
                    table.name
                ))
            })?;
            if let Some(c) = consumed.get_mut(cursor) {
                *c = true;
            }
            cursor += 1;

            // Optional trailing `by <temporal_unit>` (e.g. `grouped by order_date by month`)
            if tokens.get(cursor).and_then(Token::as_lower_word).as_deref() == Some("by") {
                if let Some(unit) = tokens
                    .get(cursor + 1)
                    .and_then(Token::as_lower_word)
                    .and_then(|u| parse_temporal_unit_word(&u))
                {
                    breakouts.push(json!(["field", field.name, {"temporal-unit": unit}]));
                    detected_clauses.push(format!("breakout:{}:{unit}", field.name));
                    for slot in consumed.iter_mut().take(cursor + 2).skip(cursor) {
                        *slot = true;
                    }
                    cursor += 2;
                    continue;
                }
            }
            breakouts.push(json!(["field", field.name]));
            detected_clauses.push(format!("breakout:{}", field.name));
        }
    }

    // 5. Parse explicit `order by <col> [asc|desc]`.
    if let Some(ob_idx) = tokens.iter().enumerate().position(|(idx, t)| {
        !consumed.get(idx).copied().unwrap_or(false)
            && matches!(
                t.as_lower_word().as_deref(),
                Some("order" | "ordered" | "sort" | "sorted")
            )
            && tokens
                .get(idx + 1)
                .and_then(Token::as_lower_word)
                .as_deref()
                == Some("by")
    }) {
        for slot in consumed.iter_mut().take(ob_idx + 2).skip(ob_idx) {
            *slot = true;
        }
        let mut cursor = ob_idx + 2;
        if let Some(col_word) = tokens.get(cursor).and_then(Token::as_lower_word) {
            if let Some(field) = resolve_column(table, &col_word) {
                if let Some(c) = consumed.get_mut(cursor) {
                    *c = true;
                }
                cursor += 1;
                let dir = match tokens.get(cursor).and_then(Token::as_lower_word).as_deref() {
                    Some("desc" | "descending") => {
                        if let Some(c) = consumed.get_mut(cursor) {
                            *c = true;
                        }
                        "desc"
                    }
                    Some("asc" | "ascending") => {
                        if let Some(c) = consumed.get_mut(cursor) {
                            *c = true;
                        }
                        "asc"
                    }
                    _ => "asc",
                };
                order_by.push(json!([dir, ["field", field.name]]));
                detected_clauses.push(format!("order-by:{}:{dir}", field.name));
            }
        }
    }

    // 6. Parse leading `top N` / `bottom N` ranking pattern (e.g. "top 5 regions by sum of amount in orders"
    //    or "bottom 3 products by unit_price in products").
    let remaining: Vec<(usize, &Token)> = tokens
        .iter()
        .enumerate()
        .filter(|(idx, _)| !consumed.get(*idx).copied().unwrap_or(false))
        .collect();

    let mut rem_pos = 0usize;
    if let Some((_, first_tok)) = remaining.get(rem_pos) {
        let first_lower = first_tok.as_lower_word();
        if matches!(first_lower.as_deref(), Some("top" | "bottom")) {
            let dir = if first_lower.as_deref() == Some("top") {
                "desc"
            } else {
                "asc"
            };
            if let Some((_, Token::Number(n_str))) = remaining.get(rem_pos + 1) {
                if let Ok(n) = n_str.parse::<u64>() {
                    if n == 0 || n > 10_000 {
                        return Err(QueryError::InvalidMbql(format!(
                            "top/bottom N ({n}) out of allowed range 1..=10000"
                        )));
                    }
                    limit = Some(n);
                    rank_dir = Some(dir);
                    detected_clauses.push(format!(
                        "rank:{}:{n}",
                        if dir == "desc" { "top" } else { "bottom" }
                    ));
                    rem_pos += 2;

                    // Optional breakout dimension right after `top N` (e.g. `regions` -> `region`,
                    // unless it is the table name itself like `bottom 3 products by unit_price`).
                    if let Some((_, dim_tok)) = remaining.get(rem_pos) {
                        if let Some(dim_w) = dim_tok.as_lower_word() {
                            if let Some(field) = resolve_column(table, &dim_w) {
                                if breakouts.is_empty() {
                                    breakouts.push(json!(["field", field.name]));
                                    detected_clauses.push(format!("breakout:{}", field.name));
                                }
                                rem_pos += 1;
                            } else if resolve_table(meta, &dim_w)
                                .is_some_and(|t| t.name == table.name)
                            {
                                rem_pos += 1;
                            }
                        }
                    }

                    // Consume `by` before metric or sort column
                    if remaining
                        .get(rem_pos)
                        .and_then(|(_, t)| t.as_lower_word())
                        .as_deref()
                        == Some("by")
                    {
                        rem_pos += 1;
                    }
                }
            }
        }
    }

    // 7. Parse metric / aggregation or explicit field list from the remaining prefix tokens.
    let mut sort_field_for_rank: Option<String> = None;
    let mut explicit_list_mode = false;
    while rem_pos < remaining.len() {
        let Some((_, tok)) = remaining.get(rem_pos) else {
            break;
        };
        let Some(w) = tok.as_lower_word() else {
            rem_pos += 1;
            continue;
        };

        if matches!(w.as_str(), "list" | "show" | "select" | "get" | "find") {
            if semantic_matches.is_empty() {
                explicit_list_mode = true;
            }
            rem_pos += 1;
            continue;
        }
        if matches!(
            w.as_str(),
            "of" | "the" | "all" | "for" | "rows" | "records" | "and" | "with"
        ) {
            rem_pos += 1;
            continue;
        }

        // Trailing `by <col_or_temporal_unit>` (e.g. "sum revenue in orders by month" or "count orders by status")
        if w == "by" {
            if let Some((_, next_tok)) = remaining.get(rem_pos + 1) {
                if let Some(nw) = next_tok.as_lower_word() {
                    if let Some(unit) = parse_temporal_unit_word(&nw) {
                        let date_col = resolve_primary_date_column(table).ok_or_else(|| {
                            QueryError::InvalidMbql(format!(
                                "table '{}' has no date column for 'by {unit}'",
                                table.name
                            ))
                        })?;
                        breakouts.push(json!(["field", date_col.name, {"temporal-unit": unit}]));
                        detected_clauses.push(format!("breakout:{}:{unit}", date_col.name));
                        rem_pos += 2;
                        continue;
                    } else if let Some(field) = resolve_column(table, &nw) {
                        breakouts.push(json!(["field", field.name]));
                        detected_clauses.push(format!("breakout:{}", field.name));
                        rem_pos += 2;
                        continue;
                    }
                }
            }
            rem_pos += 1;
            continue;
        }

        // Handle `count distinct <col>`
        if w == "count"
            && remaining
                .get(rem_pos + 1)
                .and_then(|(_, t)| t.as_lower_word())
                .as_deref()
                == Some("distinct")
        {
            rem_pos += 2;
            if remaining
                .get(rem_pos)
                .and_then(|(_, t)| t.as_lower_word())
                .as_deref()
                == Some("of")
            {
                rem_pos += 1;
            }
            let col_w = remaining
                .get(rem_pos)
                .and_then(|(_, t)| t.as_lower_word())
                .ok_or_else(|| {
                    QueryError::InvalidMbql("expected column name after 'count distinct'".into())
                })?;
            let field = resolve_column(table, &col_w).ok_or_else(|| {
                QueryError::InvalidMbql(format!(
                    "unknown column '{col_w}' on table '{}' in 'count distinct'",
                    table.name
                ))
            })?;
            aggregations.push(json!(["distinct", ["field", field.name]]));
            detected_clauses.push(format!("agg:distinct:{}", field.name));
            rem_pos += 1;
            continue;
        }

        // Disambiguate column named `total` (e.g., "average total in orders") from aggregation keyword `total`!
        let is_agg = parse_agg_keyword(&w).filter(|&agg_name| {
            !(agg_name == "sum" && w == "total" && resolve_column(table, "total").is_some())
        });

        if let Some(agg_name) = is_agg {
            if agg_name == "count" {
                aggregations.push(json!(["count"]));
                detected_clauses.push("agg:count".to_string());
                rem_pos += 1;
                // Skip optional `of <table>` or `<table>` right after `count`
                if remaining
                    .get(rem_pos)
                    .and_then(|(_, t)| t.as_lower_word())
                    .as_deref()
                    == Some("of")
                {
                    rem_pos += 1;
                }
                if let Some((_, next_tok)) = remaining.get(rem_pos) {
                    if let Some(nw) = next_tok.as_lower_word() {
                        if resolve_table(meta, &nw).is_some_and(|t| t.name == table.name) {
                            rem_pos += 1;
                        }
                    }
                }
                continue;
            }
            rem_pos += 1;
            if remaining
                .get(rem_pos)
                .and_then(|(_, t)| t.as_lower_word())
                .as_deref()
                == Some("of")
            {
                rem_pos += 1;
            }
            let col_w = remaining
                .get(rem_pos)
                .and_then(|(_, t)| t.as_lower_word())
                .ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "expected column name after aggregation '{agg_name}'"
                    ))
                })?;
            let field = resolve_column(table, &col_w).ok_or_else(|| {
                let cols: Vec<&str> = table.fields.iter().map(|f| f.name.as_str()).collect();
                QueryError::InvalidMbql(format!(
                    "unknown metric column '{col_w}' on table '{}'; available columns: {cols:?}",
                    table.name
                ))
            })?;
            aggregations.push(json!([agg_name, ["field", field.name]]));
            detected_clauses.push(format!("agg:{agg_name}:{}", field.name));
            rem_pos += 1;
            continue;
        }

        // Skip table name token if it appears standalone (e.g. "show orders where ...")
        if resolve_table(meta, &w).is_some_and(|t| t.name == table.name) {
            rem_pos += 1;
            continue;
        }

        // Column reference (either ranking sort column like "bottom 3 products by unit_price",
        // or explicit field list like "list name, email in customers")
        if let Some(field) = resolve_column(table, &w) {
            if rank_dir.is_some() && aggregations.is_empty() && sort_field_for_rank.is_none() {
                sort_field_for_rank = Some(field.name.clone());
            } else if explicit_list_mode || (aggregations.is_empty() && breakouts.is_empty()) {
                fields_proj.push(json!(["field", field.name]));
                detected_clauses.push(format!("field:{}", field.name));
            }
            rem_pos += 1;
            continue;
        }

        // Unknown column/token in explicit list mode should fail clearly (never silently drop!)
        if explicit_list_mode {
            let cols: Vec<&str> = table.fields.iter().map(|f| f.name.as_str()).collect();
            return Err(QueryError::InvalidMbql(format!(
                "unknown field '{w}' on table '{}'; available columns: {cols:?}",
                table.name
            )));
        }

        rem_pos += 1;
    }

    // Deduplicate projected fields deterministically while preserving requested order.
    if !fields_proj.is_empty() {
        let mut seen = BTreeSet::new();
        fields_proj.retain(|f| {
            f.get(1)
                .and_then(Value::as_str)
                .is_none_or(|name| seen.insert(name.to_ascii_lowercase()))
        });
    }

    // 8. Derive deterministic `order-by` when ranking (`top`/`bottom`) or `grouped by` was requested.
    if order_by.is_empty() {
        if let Some(dir) = rank_dir {
            if !aggregations.is_empty() {
                order_by.push(json!([dir, ["aggregation", 0]]));
            } else if let Some(sort_col) = sort_field_for_rank {
                order_by.push(json!([dir, ["field", sort_col]]));
            }
        } else if !breakouts.is_empty() {
            if let Some(first_bo) = breakouts.first() {
                order_by.push(json!(["asc", first_bo]));
            }
        }
    }

    // 9. Assemble the validated MBQL AST.
    let mut query_obj = serde_json::Map::new();
    query_obj.insert(
        "source-table".to_string(),
        Value::String(table.name.clone()),
    );
    if !fields_proj.is_empty() && aggregations.is_empty() && breakouts.is_empty() {
        query_obj.insert("fields".to_string(), Value::Array(fields_proj));
    }
    if !aggregations.is_empty() {
        query_obj.insert("aggregation".to_string(), Value::Array(aggregations));
    }
    if !breakouts.is_empty() {
        query_obj.insert("breakout".to_string(), Value::Array(breakouts));
    }
    if !filters.is_empty() {
        let filter_node = if filters.len() == 1 {
            filters.into_iter().next().unwrap_or(Value::Null)
        } else {
            let mut and_arr = Vec::with_capacity(filters.len() + 1);
            and_arr.push(Value::String("and".to_string()));
            and_arr.extend(filters);
            Value::Array(and_arr)
        };
        query_obj.insert("filter".to_string(), filter_node);
    }
    if !order_by.is_empty() {
        query_obj.insert("order-by".to_string(), Value::Array(order_by));
    }
    if let Some(lim) = limit {
        query_obj.insert("limit".to_string(), json!(lim));
    }

    let mbql = json!({
        "database": meta.id,
        "type": "query",
        "query": Value::Object(query_obj),
    });

    let explanation = format!(
        "Translated question on table '{}' with clauses [{}]",
        table.name,
        detected_clauses.join(", ")
    );
    let confidence = if detected_clauses.len() >= 3 {
        0.98
    } else if detected_clauses.len() == 2 {
        0.95
    } else {
        0.90
    };

    Ok(NaturalLanguagePlan {
        question: trimmed.to_string(),
        database_id: meta.id,
        source_table: table.name.clone(),
        mbql,
        explanation,
        confidence,
        detected_clauses,
    })
}

/// Translate a natural-language BI question into a validated MBQL AST, enforce full RBAC +
/// row/field sandboxing + dynamic SQL PII masking through `Catalog::authorize_and_prepare_query`,
/// and optionally execute it live against `driver` (PostgreSQL 16 or SQLite).
pub fn ask_question_with_driver(
    catalog: &Catalog,
    user: Option<&UserRecord>,
    req: &AskDatasetRequest,
    driver: &dyn QueryDriver,
) -> Result<AskDatasetResponse, QueryError> {
    let meta = catalog.get_database_metadata(req.database)?;
    let segments = catalog.list_segments(Some(req.database), None, false)?;
    let metrics = catalog.list_metrics(Some(req.database), None, false)?;
    let plan = translate_question_to_mbql_with_semantics(
        &req.question,
        &meta,
        &segments,
        &metrics,
        req.as_of.as_deref(),
    )?;
    let prepared =
        catalog.authorize_and_prepare_query(user, req.database, &plan.mbql, driver.dialect())?;

    let dataset = if req.dry_run {
        None
    } else {
        Some(driver.execute_compiled(&prepared.compiled)?)
    };

    Ok(AskDatasetResponse {
        plan,
        compiled_sql: prepared.compiled.sql,
        params: prepared.compiled.params,
        sandboxes_applied: prepared.sandboxes.len(),
        masks_applied: prepared.masks.len(),
        dataset,
    })
}
