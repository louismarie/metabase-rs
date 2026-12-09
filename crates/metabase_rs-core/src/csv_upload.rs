use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::postgres_driver::PostgresDriver;
use crate::types::SqlValue;
use rusqlite::{params_from_iter, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Default maximum CSV upload payload size (2 MiB).
pub const DEFAULT_CSV_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum CSV data row count.
pub const DEFAULT_CSV_MAX_ROWS: usize = 50_000;
/// Default maximum CSV column count.
pub const DEFAULT_CSV_MAX_COLS: usize = 256;

/// Size and shape limits enforced during CSV ingestion (`QueryError::PayloadTooLarge` -> HTTP 413).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvUploadLimits {
    pub max_bytes: usize,
    pub max_rows: usize,
    pub max_cols: usize,
}

impl Default for CsvUploadLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_CSV_MAX_BYTES,
            max_rows: DEFAULT_CSV_MAX_ROWS,
            max_cols: DEFAULT_CSV_MAX_COLS,
        }
    }
}

/// Deterministic column type inferred from CSV cell values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CsvColumnType {
    Integer,
    Float,
    Boolean,
    Date,
    Timestamp,
    Text,
}

impl CsvColumnType {
    pub fn sqlite_sql_type(self) -> &'static str {
        match self {
            Self::Integer => "INTEGER",
            Self::Float => "REAL",
            Self::Boolean => "BOOLEAN",
            Self::Date => "DATE",
            Self::Timestamp => "TIMESTAMP",
            Self::Text => "TEXT",
        }
    }

    pub fn postgres_sql_type(self) -> &'static str {
        match self {
            Self::Integer => "BIGINT",
            Self::Float => "DOUBLE PRECISION",
            Self::Boolean => "BOOLEAN",
            Self::Date => "DATE",
            Self::Timestamp => "TIMESTAMP",
            Self::Text => "TEXT",
        }
    }

    pub fn metabase_base_type(self) -> &'static str {
        match self {
            Self::Integer => "type/Integer",
            Self::Float => "type/Float",
            Self::Boolean => "type/Boolean",
            Self::Date => "type/Date",
            Self::Timestamp => "type/DateTime",
            Self::Text => "type/Text",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InferredCsvColumn {
    pub name: String,
    pub original_name: String,
    pub inferred_type: CsvColumnType,
    pub nullable: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedCsvTable {
    pub table_name: String,
    pub columns: Vec<InferredCsvColumn>,
    pub rows: Vec<Vec<SqlValue>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CsvUploadSummary {
    pub table_name: String,
    pub row_count: usize,
    pub columns: Vec<InferredCsvColumn>,
}

/// Strictly sanitize a table or column identifier to safe lowercase ASCII `[a-z_][a-z0-9_]*`
/// capped to 63 bytes (PostgreSQL `NAMEDATALEN - 1`).
pub fn sanitize_sql_identifier(
    raw: &str,
    prefix: &str,
    allow_fallback: bool,
) -> Result<String, QueryError> {
    if raw.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "identifier cannot contain NUL bytes".into(),
        ));
    }
    let mut out = String::new();
    let mut last_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_underscore = false;
        } else if !last_underscore && !out.is_empty() {
            out.push('_');
            last_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        if allow_fallback {
            out = format!("{prefix}_1");
        } else {
            return Err(QueryError::InvalidMbql(format!(
                "invalid empty identifier: '{raw}'"
            )));
        }
    }
    if out.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        out = format!("{prefix}_{out}");
    }
    if out.len() > 63 {
        out.truncate(63);
        while out.ends_with('_') {
            out.pop();
        }
        if out.is_empty() {
            out = format!("{prefix}_1");
        }
    }
    Ok(out)
}

/// Parse an RFC 4180 CSV payload, enforce byte/row/column caps (`PayloadTooLarge` -> HTTP 413),
/// sanitize table & column identifiers, and deterministically infer column types.
pub fn parse_and_infer_csv(
    raw_table_name: &str,
    csv_bytes: &[u8],
    limits: CsvUploadLimits,
) -> Result<ParsedCsvTable, QueryError> {
    if csv_bytes.len() > limits.max_bytes {
        return Err(QueryError::PayloadTooLarge(format!(
            "CSV payload ({} bytes) exceeds maximum allowed size ({} bytes)",
            csv_bytes.len(),
            limits.max_bytes
        )));
    }
    if raw_table_name.trim().is_empty() {
        return Err(QueryError::InvalidMbql("table_name cannot be empty".into()));
    }
    let table_name = sanitize_sql_identifier(raw_table_name, "t", false)?;

    let text = std::str::from_utf8(csv_bytes)
        .map_err(|e| QueryError::InvalidMbql(format!("CSV payload is not valid UTF-8: {e}")))?;
    let trimmed_bom = text.strip_prefix('\u{feff}').unwrap_or(text);

    let records = parse_rfc4180_records(trimmed_bom, limits)?;
    if records.is_empty() {
        return Err(QueryError::InvalidMbql(
            "CSV payload must contain a header row".into(),
        ));
    }

    let header = records
        .first()
        .ok_or_else(|| QueryError::InvalidMbql("CSV payload missing header row".into()))?;
    if header.is_empty() {
        return Err(QueryError::InvalidMbql(
            "CSV header must contain at least one column".into(),
        ));
    }
    if header.len() > limits.max_cols {
        return Err(QueryError::PayloadTooLarge(format!(
            "CSV column count ({}) exceeds maximum allowed ({})",
            header.len(),
            limits.max_cols
        )));
    }

    let data_records = records.get(1..).unwrap_or(&[]);
    if data_records.len() > limits.max_rows {
        return Err(QueryError::PayloadTooLarge(format!(
            "CSV row count ({}) exceeds maximum allowed ({})",
            data_records.len(),
            limits.max_rows
        )));
    }

    let col_count = header.len();
    let mut used_names = BTreeSet::new();
    let mut col_names: Vec<(String, String)> = Vec::with_capacity(col_count);
    for (idx, raw_col) in header.iter().enumerate() {
        let base = if raw_col.trim().is_empty() {
            format!("col_{}", idx + 1)
        } else {
            sanitize_sql_identifier(raw_col, "c", true)?
        };
        let unique = deduplicate_ident(&base, &mut used_names);
        col_names.push((unique, raw_col.clone()));
    }

    let mut col_states: Vec<Option<CsvColumnType>> = vec![None; col_count];
    let mut col_nullable: Vec<bool> = vec![false; col_count];

    for (row_idx, rec) in data_records.iter().enumerate() {
        if rec.len() > col_count {
            return Err(QueryError::InvalidMbql(format!(
                "CSV data row {} has {} columns, expected at most {col_count}",
                row_idx + 1,
                rec.len()
            )));
        }
        for col_idx in 0..col_count {
            let cell = rec.get(col_idx).map(String::as_str).unwrap_or("");
            let trimmed = cell.trim();
            if trimmed.is_empty() {
                if let Some(slot) = col_nullable.get_mut(col_idx) {
                    *slot = true;
                }
                continue;
            }
            let cell_ty = classify_csv_scalar(trimmed);
            if let Some(slot) = col_states.get_mut(col_idx) {
                *slot = Some(match *slot {
                    None => cell_ty,
                    Some(prev) => merge_csv_types(prev, cell_ty),
                });
            }
        }
    }

    let mut columns = Vec::with_capacity(col_count);
    for (idx, (name, original_name)) in col_names.into_iter().enumerate() {
        let inferred_type = col_states
            .get(idx)
            .copied()
            .flatten()
            .unwrap_or(CsvColumnType::Text);
        let nullable = col_nullable.get(idx).copied().unwrap_or(false);
        columns.push(InferredCsvColumn {
            name,
            original_name,
            inferred_type,
            nullable,
        });
    }

    let mut typed_rows = Vec::with_capacity(data_records.len());
    for rec in data_records {
        let mut row_vals = Vec::with_capacity(col_count);
        for (col_idx, col_meta) in columns.iter().enumerate() {
            let raw_cell = rec.get(col_idx).map(String::as_str).unwrap_or("");
            let val = convert_cell_value(raw_cell, col_meta.inferred_type);
            row_vals.push(val);
        }
        typed_rows.push(row_vals);
    }

    Ok(ParsedCsvTable {
        table_name,
        columns,
        rows: typed_rows,
    })
}

fn deduplicate_ident(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let suffix = format!("_{n}");
        let max_prefix = 63usize.saturating_sub(suffix.len());
        let prefix: String = base.chars().take(max_prefix).collect();
        let candidate = format!("{prefix}{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn parse_rfc4180_records(
    input: &str,
    limits: CsvUploadLimits,
) -> Result<Vec<Vec<String>>, QueryError> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push(ch);
            }
        } else {
            match ch {
                '"' if !field_started => {
                    in_quotes = true;
                    field_started = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut current_field));
                    field_started = false;
                    if current_row.len() > limits.max_cols {
                        return Err(QueryError::PayloadTooLarge(format!(
                            "CSV column count exceeds maximum allowed ({})",
                            limits.max_cols
                        )));
                    }
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    current_row.push(std::mem::take(&mut current_field));
                    field_started = false;
                    records.push(std::mem::take(&mut current_row));
                    if records.len() > limits.max_rows.saturating_add(1) {
                        return Err(QueryError::PayloadTooLarge(format!(
                            "CSV row count exceeds maximum allowed ({})",
                            limits.max_rows
                        )));
                    }
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut current_field));
                    field_started = false;
                    records.push(std::mem::take(&mut current_row));
                    if records.len() > limits.max_rows.saturating_add(1) {
                        return Err(QueryError::PayloadTooLarge(format!(
                            "CSV row count exceeds maximum allowed ({})",
                            limits.max_rows
                        )));
                    }
                }
                other => {
                    current_field.push(other);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        return Err(QueryError::InvalidMbql(
            "unterminated quoted field in CSV payload".into(),
        ));
    }

    if field_started || !current_row.is_empty() {
        current_row.push(current_field);
        records.push(current_row);
    }

    // Drop trailing completely empty lines.
    while let Some(last) = records.last() {
        if last.len() == 1 && last.first().is_some_and(|s| s.is_empty()) {
            records.pop();
        } else {
            break;
        }
    }

    Ok(records)
}

fn classify_csv_scalar(trimmed: &str) -> CsvColumnType {
    if trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("false") {
        return CsvColumnType::Boolean;
    }
    if is_strict_integer(trimmed) {
        return CsvColumnType::Integer;
    }
    if is_strict_float(trimmed) {
        return CsvColumnType::Float;
    }
    if is_strict_iso_date(trimmed) {
        return CsvColumnType::Date;
    }
    if is_strict_iso_timestamp(trimmed) {
        return CsvColumnType::Timestamp;
    }
    CsvColumnType::Text
}

fn merge_csv_types(a: CsvColumnType, b: CsvColumnType) -> CsvColumnType {
    if a == b {
        return a;
    }
    match (a, b) {
        (CsvColumnType::Integer, CsvColumnType::Float)
        | (CsvColumnType::Float, CsvColumnType::Integer) => CsvColumnType::Float,
        (CsvColumnType::Date, CsvColumnType::Timestamp)
        | (CsvColumnType::Timestamp, CsvColumnType::Date) => CsvColumnType::Timestamp,
        _ => CsvColumnType::Text,
    }
}

fn is_strict_integer(s: &str) -> bool {
    if s.is_empty() || s.starts_with('+') {
        return false;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // Preserve leading-zero identifiers like "007" or ZIP codes "02138" as Text.
    if digits.len() > 1 && digits.starts_with('0') {
        return false;
    }
    s.parse::<i64>().is_ok()
}

fn is_strict_float(s: &str) -> bool {
    if s.is_empty() || s.starts_with('+') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "nan" | "inf" | "-inf" | "infinity" | "-infinity"
    ) {
        return false;
    }
    // Must contain a decimal point or exponent to be distinguished from integers/codes.
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        return false;
    }
    s.parse::<f64>().is_ok_and(f64::is_finite)
}

fn is_strict_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 {
        return false;
    }
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return false;
    }
    let Ok(year) = s.get(0..4).unwrap_or("").parse::<u32>() else {
        return false;
    };
    let Ok(month) = s.get(5..7).unwrap_or("").parse::<u32>() else {
        return false;
    };
    let Ok(day) = s.get(8..10).unwrap_or("").parse::<u32>() else {
        return false;
    };
    (1..=9999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_strict_iso_timestamp(s: &str) -> bool {
    if s.len() < 19 {
        return false;
    }
    let date_part = s.get(0..10).unwrap_or("");
    if !is_strict_iso_date(date_part) {
        return false;
    }
    let sep = s.as_bytes().get(10).copied();
    if !matches!(sep, Some(b'T' | b' ')) {
        return false;
    }
    let time_part = s.get(11..19).unwrap_or("");
    let tb = time_part.as_bytes();
    if tb.get(2) != Some(&b':') || tb.get(5) != Some(&b':') {
        return false;
    }
    let Ok(hour) = time_part.get(0..2).unwrap_or("").parse::<u32>() else {
        return false;
    };
    let Ok(min) = time_part.get(3..5).unwrap_or("").parse::<u32>() else {
        return false;
    };
    let Ok(sec) = time_part.get(6..8).unwrap_or("").parse::<u32>() else {
        return false;
    };
    if hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let rest = s.get(19..).unwrap_or("");
    if rest.is_empty() || rest == "Z" {
        return true;
    }
    // Optional fractional seconds `.123456` followed by optional `Z` or `+/-HH:MM`.
    let after_frac = if let Some(f) = rest.strip_prefix('.') {
        let digits_len = f.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return false;
        }
        f.get(digits_len..).unwrap_or("")
    } else {
        rest
    };
    if after_frac.is_empty() || after_frac == "Z" {
        return true;
    }
    let tz_bytes = after_frac.as_bytes();
    tz_bytes.len() == 6
        && matches!(tz_bytes.first(), Some(b'+' | b'-'))
        && tz_bytes.get(3) == Some(&b':')
        && after_frac
            .get(1..3)
            .is_some_and(|h| h.parse::<u32>().is_ok_and(|v| v <= 23))
        && after_frac
            .get(4..6)
            .is_some_and(|m| m.parse::<u32>().is_ok_and(|v| v <= 59))
}

fn convert_cell_value(raw: &str, ty: CsvColumnType) -> SqlValue {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return SqlValue::Null;
    }
    match ty {
        CsvColumnType::Boolean => SqlValue::Bool(trimmed.eq_ignore_ascii_case("true")),
        CsvColumnType::Integer => trimmed
            .parse::<i64>()
            .map(SqlValue::Int)
            .unwrap_or_else(|_| SqlValue::Text(raw.to_string())),
        CsvColumnType::Float => trimmed
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(SqlValue::Float)
            .unwrap_or_else(|| SqlValue::Text(raw.to_string())),
        CsvColumnType::Date => SqlValue::Text(trimmed.to_string()),
        CsvColumnType::Timestamp => {
            // Normalize `2025-01-15` promoted into Timestamp column to `2025-01-15 00:00:00`.
            if trimmed.len() == 10 {
                SqlValue::Text(format!("{trimmed} 00:00:00"))
            } else {
                SqlValue::Text(trimmed.to_string())
            }
        }
        CsvColumnType::Text => SqlValue::Text(raw.to_string()),
    }
}

/// Ingest a parsed CSV table into an open SQLite database inside an atomic transaction using
/// strictly quoted identifiers and parameterized `?` INSERT bindings.
pub fn ingest_csv_sqlite(
    conn: &Connection,
    parsed: &ParsedCsvTable,
    replace_if_exists: bool,
) -> Result<CsvUploadSummary, QueryError> {
    let q_table = Dialect::Sqlite.quote_ident(&parsed.table_name);
    let col_defs: Vec<String> = parsed
        .columns
        .iter()
        .map(|c| {
            format!(
                "{} {}",
                Dialect::Sqlite.quote_ident(&c.name),
                c.inferred_type.sqlite_sql_type()
            )
        })
        .collect();
    let create_sql = format!("CREATE TABLE {q_table} ({})", col_defs.join(", "));
    let col_list: Vec<String> = parsed
        .columns
        .iter()
        .map(|c| Dialect::Sqlite.quote_ident(&c.name))
        .collect();
    let placeholders: Vec<&str> = vec!["?"; parsed.columns.len()];
    let insert_sql = format!(
        "INSERT INTO {q_table} ({}) VALUES ({})",
        col_list.join(", "),
        placeholders.join(", ")
    );

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| QueryError::Database(e.to_string()))?;

    let tx_res: Result<usize, QueryError> = (|| {
        if replace_if_exists {
            conn.execute(&format!("DROP TABLE IF EXISTS {q_table}"), [])
                .map_err(|e| QueryError::Database(e.to_string()))?;
        }
        conn.execute(&create_sql, [])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut stmt = conn
            .prepare(&insert_sql)
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut count = 0usize;
        for row in &parsed.rows {
            let bound: Vec<rusqlite::types::Value> =
                row.iter().map(SqlValue::to_rusqlite_value).collect();
            stmt.execute(params_from_iter(bound.iter()))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            count += 1;
        }
        Ok(count)
    })();

    match tx_res {
        Ok(row_count) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| QueryError::Database(e.to_string()))?;
            Ok(CsvUploadSummary {
                table_name: parsed.table_name.clone(),
                row_count,
                columns: parsed.columns.clone(),
            })
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

/// Ingest a parsed CSV table into a live PostgreSQL database inside an atomic transaction using
/// strictly quoted identifiers and binary typed `$1..$N` INSERT bindings.
pub fn ingest_csv_postgres(
    driver: &PostgresDriver,
    parsed: &ParsedCsvTable,
    replace_if_exists: bool,
) -> Result<CsvUploadSummary, QueryError> {
    let q_table = Dialect::Postgres.quote_ident(&parsed.table_name);
    let drop_sql = if replace_if_exists {
        Some(format!("DROP TABLE IF EXISTS {q_table} CASCADE"))
    } else {
        None
    };
    let col_defs: Vec<String> = parsed
        .columns
        .iter()
        .map(|c| {
            format!(
                "{} {}",
                Dialect::Postgres.quote_ident(&c.name),
                c.inferred_type.postgres_sql_type()
            )
        })
        .collect();
    let create_sql = format!("CREATE TABLE {q_table} ({})", col_defs.join(", "));
    let col_list: Vec<String> = parsed
        .columns
        .iter()
        .map(|c| Dialect::Postgres.quote_ident(&c.name))
        .collect();
    let placeholders: Vec<String> = (1..=parsed.columns.len())
        .map(|i| Dialect::Postgres.placeholder(i))
        .collect();
    let insert_sql = format!(
        "INSERT INTO {q_table} ({}) VALUES ({})",
        col_list.join(", "),
        placeholders.join(", ")
    );

    let row_count =
        driver.ingest_table(drop_sql.as_deref(), &create_sql, &insert_sql, &parsed.rows)?;

    Ok(CsvUploadSummary {
        table_name: parsed.table_name.clone(),
        row_count,
        columns: parsed.columns.clone(),
    })
}
