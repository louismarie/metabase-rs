use crate::error::QueryError;
use crate::types::SqlValue;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    Postgres,
    Sqlite,
    Mysql,
    ClickHouse,
    Snowflake,
    BigQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemporalUnit {
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

impl Dialect {
    /// Return all supported SQL dialects in deterministic canonical order.
    pub fn all() -> [Self; 6] {
        [
            Self::Postgres,
            Self::Sqlite,
            Self::Mysql,
            Self::ClickHouse,
            Self::Snowflake,
            Self::BigQuery,
        ]
    }

    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Ok(Self::Postgres),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "mysql" | "mariadb" => Ok(Self::Mysql),
            "clickhouse" | "ch" => Ok(Self::ClickHouse),
            "snowflake" | "sf" => Ok(Self::Snowflake),
            "bigquery" | "bq" | "google_bigquery" | "google-bigquery" => Ok(Self::BigQuery),
            other => Err(QueryError::UnsupportedDialect(other.to_string())),
        }
    }

    pub fn quote_ident(self, ident: &str) -> String {
        match self {
            Self::Postgres | Self::Sqlite | Self::Snowflake => {
                format!("\"{}\"", ident.replace('"', "\"\""))
            }
            Self::Mysql | Self::ClickHouse => {
                format!("`{}`", ident.replace('`', "``"))
            }
            Self::BigQuery => {
                // BigQuery GoogleSQL escapes backslashes and backticks with backslash inside `` `...` ``.
                let escaped = ident.replace('\\', "\\\\").replace('`', "\\`");
                format!("`{escaped}`")
            }
        }
    }

    pub fn placeholder(self, one_based_index: usize) -> String {
        match self {
            Self::Postgres => format!("${one_based_index}"),
            Self::Sqlite | Self::Mysql => "?".to_string(),
            Self::ClickHouse => format!("{{p{one_based_index}:String}}"),
            Self::Snowflake => format!(":p{one_based_index}"),
            Self::BigQuery => format!("@p{one_based_index}"),
        }
    }

    /// Emit a dialect-appropriate bind placeholder:
    /// - PostgreSQL: `$1..$N`
    /// - SQLite / MySQL: `?`
    /// - ClickHouse: `{pN:<ClickHouseType>}`
    /// - Snowflake: `:pN`
    /// - BigQuery: `@pN`
    pub fn typed_placeholder(self, one_based_index: usize, value: &SqlValue) -> String {
        match self {
            Self::Postgres => format!("${one_based_index}"),
            Self::Sqlite | Self::Mysql => "?".to_string(),
            Self::ClickHouse => {
                let ch_type = match value {
                    SqlValue::Int(_) => "Int64",
                    SqlValue::Float(_) => "Float64",
                    SqlValue::Bool(_) => "Bool",
                    SqlValue::Text(_) => "String",
                    SqlValue::Null => "Nullable(String)",
                };
                format!("{{p{one_based_index}:{ch_type}}}")
            }
            Self::Snowflake => format!(":p{one_based_index}"),
            Self::BigQuery => format!("@p{one_based_index}"),
        }
    }

    /// Whether this dialect supports a native `QUALIFY` clause for post-window filtering.
    pub fn supports_native_qualify(self) -> bool {
        matches!(self, Self::Snowflake | Self::BigQuery)
    }

    /// Emit a single-branch conditional expression (`IFF(cond, then, else)` on Snowflake,
    /// `CASE WHEN ...` on other SQL dialects).
    pub fn conditional_expr(
        self,
        cond_sql: &str,
        then_sql: &str,
        else_sql: Option<&str>,
    ) -> String {
        match self {
            Self::Snowflake => {
                format!(
                    "IFF({cond_sql}, {then_sql}, {})",
                    else_sql.unwrap_or("NULL")
                )
            }
            _ => match else_sql {
                Some(e) => format!("CASE WHEN {cond_sql} THEN {then_sql} ELSE {e} END"),
                None => format!("CASE WHEN {cond_sql} THEN {then_sql} END"),
            },
        }
    }

    /// Emit zero-safe floating-point division (`SAFE_DIVIDE(num, den)` on BigQuery,
    /// `(CAST(num AS <float>) / NULLIF(den, 0))` on other dialects).
    pub fn safe_divide_expr(self, raw_num_sql: &str, cast_num_sql: &str, den_sql: &str) -> String {
        match self {
            Self::BigQuery => format!("SAFE_DIVIDE({raw_num_sql}, {den_sql})"),
            _ => format!("({cast_num_sql} / NULLIF({den_sql}, 0))"),
        }
    }

    pub fn count_distinct_expr(self, expr_sql: &str) -> String {
        match self {
            Self::Postgres | Self::Sqlite | Self::Mysql | Self::Snowflake | Self::BigQuery => {
                format!("COUNT(DISTINCT {expr_sql})")
            }
            Self::ClickHouse => format!("uniqExact({expr_sql})"),
        }
    }

    pub fn temporal_bucket(self, expr_sql: &str, unit: TemporalUnit) -> String {
        match (self, unit) {
            (Self::Postgres, TemporalUnit::Second) => format!("DATE_TRUNC('second', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Minute) => format!("DATE_TRUNC('minute', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Hour) => format!("DATE_TRUNC('hour', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Day) => format!("DATE_TRUNC('day', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Week) => format!("DATE_TRUNC('week', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Month) => format!("DATE_TRUNC('month', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Quarter) => format!("DATE_TRUNC('quarter', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Year) => format!("DATE_TRUNC('year', {expr_sql})"),

            (Self::Sqlite, TemporalUnit::Second) => {
                format!("strftime('%Y-%m-%d %H:%M:%S', {expr_sql})")
            }
            (Self::Sqlite, TemporalUnit::Minute) => {
                format!("strftime('%Y-%m-%d %H:%M:00', {expr_sql})")
            }
            (Self::Sqlite, TemporalUnit::Hour) => {
                format!("strftime('%Y-%m-%d %H:00:00', {expr_sql})")
            }
            (Self::Sqlite, TemporalUnit::Day) => format!("strftime('%Y-%m-%d', {expr_sql})"),
            (Self::Sqlite, TemporalUnit::Week) => format!(
                "date({expr_sql}, '-' || ((CAST(strftime('%w', {expr_sql}) AS INTEGER) + 6) % 7) || ' days')"
            ),
            (Self::Sqlite, TemporalUnit::Month) => format!("strftime('%Y-%m-01', {expr_sql})"),
            (Self::Sqlite, TemporalUnit::Quarter) => format!(
                "strftime('%Y', {expr_sql}) || '-Q' || ((CAST(strftime('%m', {expr_sql}) AS INTEGER) - 1) / 3 + 1)"
            ),
            (Self::Sqlite, TemporalUnit::Year) => format!("strftime('%Y-01-01', {expr_sql})"),

            (Self::Mysql, TemporalUnit::Second) => {
                format!("DATE_FORMAT({expr_sql}, '%Y-%m-%d %H:%i:%s')")
            }
            (Self::Mysql, TemporalUnit::Minute) => {
                format!("DATE_FORMAT({expr_sql}, '%Y-%m-%d %H:%i:00')")
            }
            (Self::Mysql, TemporalUnit::Hour) => {
                format!("DATE_FORMAT({expr_sql}, '%Y-%m-%d %H:00:00')")
            }
            (Self::Mysql, TemporalUnit::Day) => format!("DATE({expr_sql})"),
            (Self::Mysql, TemporalUnit::Week) => {
                format!("DATE_SUB(DATE({expr_sql}), INTERVAL WEEKDAY({expr_sql}) DAY)")
            }
            (Self::Mysql, TemporalUnit::Month) => format!("DATE_FORMAT({expr_sql}, '%Y-%m-01')"),
            (Self::Mysql, TemporalUnit::Quarter) => {
                format!("CONCAT(YEAR({expr_sql}), '-Q', QUARTER({expr_sql}))")
            }
            (Self::Mysql, TemporalUnit::Year) => format!("DATE_FORMAT({expr_sql}, '%Y-01-01')"),

            (Self::ClickHouse, TemporalUnit::Second) => format!("toStartOfSecond({expr_sql})"),
            (Self::ClickHouse, TemporalUnit::Minute) => format!("toStartOfMinute({expr_sql})"),
            (Self::ClickHouse, TemporalUnit::Hour) => format!("toStartOfHour({expr_sql})"),
            (Self::ClickHouse, TemporalUnit::Day) => format!("toStartOfDay({expr_sql})"),
            (Self::ClickHouse, TemporalUnit::Week) => format!("toStartOfWeek({expr_sql}, 1)"),
            (Self::ClickHouse, TemporalUnit::Month) => format!("toStartOfMonth({expr_sql})"),
            (Self::ClickHouse, TemporalUnit::Quarter) => format!("toStartOfQuarter({expr_sql})"),
            (Self::ClickHouse, TemporalUnit::Year) => format!("toStartOfYear({expr_sql})"),

            (Self::Snowflake, unit) => {
                format!("DATE_TRUNC('{}', {expr_sql})", pg_unit_name(unit))
            }

            (Self::BigQuery, TemporalUnit::Second) => {
                format!("TIMESTAMP_TRUNC({expr_sql}, SECOND)")
            }
            (Self::BigQuery, TemporalUnit::Minute) => {
                format!("TIMESTAMP_TRUNC({expr_sql}, MINUTE)")
            }
            (Self::BigQuery, TemporalUnit::Hour) => format!("TIMESTAMP_TRUNC({expr_sql}, HOUR)"),
            (Self::BigQuery, TemporalUnit::Day) => format!("DATE_TRUNC({expr_sql}, DAY)"),
            (Self::BigQuery, TemporalUnit::Week) => format!("DATE_TRUNC({expr_sql}, WEEK)"),
            (Self::BigQuery, TemporalUnit::Month) => format!("DATE_TRUNC({expr_sql}, MONTH)"),
            (Self::BigQuery, TemporalUnit::Quarter) => format!("DATE_TRUNC({expr_sql}, QUARTER)"),
            (Self::BigQuery, TemporalUnit::Year) => format!("DATE_TRUNC({expr_sql}, YEAR)"),
        }
    }

    pub fn like_expr(self, expr_sql: &str, placeholder: &str, case_sensitive: bool) -> String {
        match (self, case_sensitive) {
            (Self::Postgres | Self::ClickHouse | Self::Snowflake, true) => {
                format!("{expr_sql} LIKE {placeholder}")
            }
            (Self::Postgres | Self::ClickHouse | Self::Snowflake, false) => {
                format!("{expr_sql} ILIKE {placeholder}")
            }
            (Self::Sqlite | Self::Mysql | Self::BigQuery, true) => {
                format!("{expr_sql} LIKE {placeholder}")
            }
            (Self::Sqlite | Self::Mysql | Self::BigQuery, false) => {
                format!("LOWER({expr_sql}) LIKE LOWER({placeholder})")
            }
        }
    }

    pub fn concat_expr(self, parts: &[String]) -> String {
        match self {
            Self::Postgres | Self::Mysql | Self::Sqlite | Self::Snowflake | Self::BigQuery => {
                format!("CONCAT({})", parts.join(", "))
            }
            Self::ClickHouse => format!("concat({})", parts.join(", ")),
        }
    }

    pub fn substring_expr(self, expr_sql: &str, start_sql: &str, len_sql: Option<&str>) -> String {
        match (self, len_sql) {
            (Self::Sqlite | Self::BigQuery, Some(len)) => {
                format!("SUBSTR({expr_sql}, {start_sql}, {len})")
            }
            (Self::Sqlite | Self::BigQuery, None) => format!("SUBSTR({expr_sql}, {start_sql})"),
            (Self::Postgres | Self::Mysql | Self::Snowflake, Some(len)) => {
                format!("SUBSTRING({expr_sql}, {start_sql}, {len})")
            }
            (Self::Postgres | Self::Mysql | Self::Snowflake, None) => {
                format!("SUBSTRING({expr_sql}, {start_sql})")
            }
            (Self::ClickHouse, Some(len)) => {
                format!("substring({expr_sql}, {start_sql}, {len})")
            }
            (Self::ClickHouse, None) => format!("substring({expr_sql}, {start_sql})"),
        }
    }

    pub fn regex_match_first_expr(self, expr_sql: &str, pattern_placeholder: &str) -> String {
        match self {
            Self::Postgres => format!("SUBSTRING({expr_sql} FROM {pattern_placeholder})"),
            Self::Mysql | Self::Sqlite | Self::Snowflake => {
                format!("REGEXP_SUBSTR({expr_sql}, {pattern_placeholder})")
            }
            Self::ClickHouse => format!("extract({expr_sql}, {pattern_placeholder})"),
            Self::BigQuery => format!("REGEXP_EXTRACT({expr_sql}, {pattern_placeholder})"),
        }
    }

    /// Dialect-specific boolean regex filter predicate (`~` / `~*` in PostgreSQL,
    /// `REGEXP_LIKE(..., 'c'|'i')` in MySQL 8+ & Snowflake, `REGEXP_MATCH(..., 1|0)` in SQLite,
    /// `match(...)` in ClickHouse, and `REGEXP_CONTAINS(...)` in BigQuery).
    pub fn regex_match_filter_expr(
        self,
        expr_sql: &str,
        pattern_placeholder: &str,
        case_sensitive: bool,
    ) -> String {
        match (self, case_sensitive) {
            (Self::Postgres, true) => format!("{expr_sql} ~ {pattern_placeholder}"),
            (Self::Postgres, false) => format!("{expr_sql} ~* {pattern_placeholder}"),
            (Self::Mysql | Self::Snowflake, true) => {
                format!("REGEXP_LIKE({expr_sql}, {pattern_placeholder}, 'c')")
            }
            (Self::Mysql | Self::Snowflake, false) => {
                format!("REGEXP_LIKE({expr_sql}, {pattern_placeholder}, 'i')")
            }
            (Self::Sqlite, true) => format!("REGEXP_MATCH({expr_sql}, {pattern_placeholder}, 1)"),
            (Self::Sqlite, false) => format!("REGEXP_MATCH({expr_sql}, {pattern_placeholder}, 0)"),
            (Self::ClickHouse, true) => format!("match({expr_sql}, {pattern_placeholder})"),
            (Self::ClickHouse, false) => {
                format!("match({expr_sql}, concat('(?i)', {pattern_placeholder}))")
            }
            (Self::BigQuery, true) => format!("REGEXP_CONTAINS({expr_sql}, {pattern_placeholder})"),
            (Self::BigQuery, false) => {
                format!("REGEXP_CONTAINS({expr_sql}, CONCAT('(?i)', {pattern_placeholder}))")
            }
        }
    }

    /// Dialect-specific `LIMIT` / `OFFSET` clause.
    ///
    /// SQLite (`LIMIT -1 OFFSET N`), MySQL (`LIMIT 18446744073709551615 OFFSET N`), and
    /// BigQuery (`LIMIT 9223372036854775807 OFFSET N`) require an explicit `LIMIT` before `OFFSET`,
    /// whereas PostgreSQL, ClickHouse, and Snowflake allow standalone `OFFSET N`.
    pub fn limit_offset_clause(self, limit: Option<u64>, offset: Option<u64>) -> String {
        match (limit, offset) {
            (Some(l), Some(o)) => format!(" LIMIT {l} OFFSET {o}"),
            (Some(l), None) => format!(" LIMIT {l}"),
            (None, Some(o)) => match self {
                Self::Postgres | Self::ClickHouse | Self::Snowflake => format!(" OFFSET {o}"),
                Self::Sqlite => format!(" LIMIT -1 OFFSET {o}"),
                Self::Mysql => format!(" LIMIT 18446744073709551615 OFFSET {o}"),
                Self::BigQuery => format!(" LIMIT 9223372036854775807 OFFSET {o}"),
            },
            (None, None) => String::new(),
        }
    }

    pub fn percentile_expr(self, expr_sql: &str, percentile: f64) -> String {
        let p_str = format_percentile_literal(percentile);
        match self {
            Self::Postgres | Self::Mysql | Self::Snowflake => {
                format!("PERCENTILE_CONT({p_str}) WITHIN GROUP (ORDER BY {expr_sql})")
            }
            Self::Sqlite => format!("PERCENTILE({expr_sql}, {p_str})"),
            Self::ClickHouse => format!("quantileExact({p_str})({expr_sql})"),
            Self::BigQuery => {
                let clamped = percentile.clamp(0.0, 1.0);
                let scaled_100 = clamped * 100.0;
                if (scaled_100 - scaled_100.round()).abs() < 1e-9 {
                    let offset = (scaled_100.round() as usize).min(100);
                    format!("APPROX_QUANTILES({expr_sql}, 100)[OFFSET({offset})]")
                } else {
                    let offset = ((clamped * 1000.0).round() as usize).min(1000);
                    format!("APPROX_QUANTILES({expr_sql}, 1000)[OFFSET({offset})]")
                }
            }
        }
    }

    pub fn datetime_add_expr(self, expr_sql: &str, amount: i64, unit: TemporalUnit) -> String {
        match self {
            Self::Postgres => {
                if amount == 0 {
                    return format!("CAST({expr_sql} AS TIMESTAMP)");
                }
                let (sign, abs_d) = if amount < 0 {
                    ("-", amount.unsigned_abs())
                } else {
                    ("+", amount.unsigned_abs())
                };
                match unit {
                    TemporalUnit::Quarter => format!(
                        "(CAST({expr_sql} AS TIMESTAMP) {sign} INTERVAL '{} month')",
                        abs_d.saturating_mul(3)
                    ),
                    TemporalUnit::Week => format!(
                        "(CAST({expr_sql} AS TIMESTAMP) {sign} INTERVAL '{} day')",
                        abs_d.saturating_mul(7)
                    ),
                    other => format!(
                        "(CAST({expr_sql} AS TIMESTAMP) {sign} INTERVAL '{abs_d} {}')",
                        pg_unit_name(other)
                    ),
                }
            }
            Self::Sqlite => {
                let modifier = match unit {
                    TemporalUnit::Day => format!("{amount:+} days"),
                    TemporalUnit::Week => format!("{:+} days", amount.saturating_mul(7)),
                    TemporalUnit::Month => format!("{amount:+} months"),
                    TemporalUnit::Quarter => format!("{:+} months", amount.saturating_mul(3)),
                    TemporalUnit::Year => format!("{amount:+} years"),
                    TemporalUnit::Hour => format!("{amount:+} hours"),
                    TemporalUnit::Minute => format!("{amount:+} minutes"),
                    TemporalUnit::Second => format!("{amount:+} seconds"),
                };
                format!("datetime({expr_sql}, '{modifier}')")
            }
            Self::Mysql => {
                let (fn_name, abs_d) = if amount < 0 {
                    ("DATE_SUB", amount.unsigned_abs())
                } else {
                    ("DATE_ADD", amount.unsigned_abs())
                };
                let (qty, u) = match unit {
                    TemporalUnit::Quarter => (abs_d.saturating_mul(3), "MONTH"),
                    TemporalUnit::Week => (abs_d.saturating_mul(7), "DAY"),
                    TemporalUnit::Day => (abs_d, "DAY"),
                    TemporalUnit::Month => (abs_d, "MONTH"),
                    TemporalUnit::Year => (abs_d, "YEAR"),
                    TemporalUnit::Hour => (abs_d, "HOUR"),
                    TemporalUnit::Minute => (abs_d, "MINUTE"),
                    TemporalUnit::Second => (abs_d, "SECOND"),
                };
                format!("{fn_name}({expr_sql}, INTERVAL {qty} {u})")
            }
            Self::ClickHouse => {
                if amount == 0 {
                    return format!("toDateTime({expr_sql})");
                }
                let (fn_name, abs_d) = if amount < 0 {
                    ("dateSub", amount.unsigned_abs())
                } else {
                    ("dateAdd", amount.unsigned_abs())
                };
                format!("{fn_name}({}, {abs_d}, {expr_sql})", pg_unit_name(unit))
            }
            Self::Snowflake => {
                format!("DATEADD({}, {amount}, {expr_sql})", pg_unit_name(unit))
            }
            Self::BigQuery => {
                let (is_sub, abs_d) = if amount < 0 {
                    (true, amount.unsigned_abs())
                } else {
                    (false, amount.unsigned_abs())
                };
                match unit {
                    TemporalUnit::Second | TemporalUnit::Minute | TemporalUnit::Hour => {
                        let fn_name = if is_sub {
                            "TIMESTAMP_SUB"
                        } else {
                            "TIMESTAMP_ADD"
                        };
                        format!(
                            "{fn_name}(CAST({expr_sql} AS TIMESTAMP), INTERVAL {abs_d} {})",
                            upper_unit_name(unit)
                        )
                    }
                    _ => {
                        let fn_name = if is_sub { "DATE_SUB" } else { "DATE_ADD" };
                        format!(
                            "{fn_name}(CAST({expr_sql} AS DATE), INTERVAL {abs_d} {})",
                            upper_unit_name(unit)
                        )
                    }
                }
            }
        }
    }

    pub fn datetime_add_dynamic_expr(
        self,
        expr_sql: &str,
        amount_sql: &str,
        unit: TemporalUnit,
    ) -> String {
        match self {
            Self::Postgres => match unit {
                TemporalUnit::Quarter => {
                    format!(
                        "(CAST({expr_sql} AS TIMESTAMP) + (({amount_sql}) * INTERVAL '3 month'))"
                    )
                }
                TemporalUnit::Week => {
                    format!("(CAST({expr_sql} AS TIMESTAMP) + (({amount_sql}) * INTERVAL '7 day'))")
                }
                other => format!(
                    "(CAST({expr_sql} AS TIMESTAMP) + (({amount_sql}) * INTERVAL '1 {}'))",
                    pg_unit_name(other)
                ),
            },
            Self::Sqlite => match unit {
                TemporalUnit::Quarter => {
                    format!("datetime({expr_sql}, CAST(({amount_sql}) * 3 AS TEXT) || ' months')")
                }
                TemporalUnit::Week => {
                    format!("datetime({expr_sql}, CAST(({amount_sql}) * 7 AS TEXT) || ' days')")
                }
                other => {
                    let plural = format!("{}s", pg_unit_name(other));
                    format!("datetime({expr_sql}, CAST({amount_sql} AS TEXT) || ' {plural}')")
                }
            },
            Self::Mysql => match unit {
                TemporalUnit::Quarter => {
                    format!("DATE_ADD({expr_sql}, INTERVAL (({amount_sql}) * 3) MONTH)")
                }
                TemporalUnit::Week => {
                    format!("DATE_ADD({expr_sql}, INTERVAL (({amount_sql}) * 7) DAY)")
                }
                other => {
                    let upper = pg_unit_name(other).to_ascii_uppercase();
                    format!("DATE_ADD({expr_sql}, INTERVAL ({amount_sql}) {upper})")
                }
            },
            Self::ClickHouse => {
                format!(
                    "dateAdd({}, ({amount_sql}), {expr_sql})",
                    pg_unit_name(unit)
                )
            }
            Self::Snowflake => {
                format!(
                    "DATEADD({}, ({amount_sql}), {expr_sql})",
                    pg_unit_name(unit)
                )
            }
            Self::BigQuery => match unit {
                TemporalUnit::Second | TemporalUnit::Minute | TemporalUnit::Hour => {
                    format!(
                        "TIMESTAMP_ADD(CAST({expr_sql} AS TIMESTAMP), INTERVAL ({amount_sql}) {})",
                        upper_unit_name(unit)
                    )
                }
                _ => format!(
                    "DATE_ADD(CAST({expr_sql} AS DATE), INTERVAL ({amount_sql}) {})",
                    upper_unit_name(unit)
                ),
            },
        }
    }

    pub fn datetime_diff_expr(self, start_sql: &str, end_sql: &str, unit: TemporalUnit) -> String {
        match (self, unit) {
            (Self::Postgres, TemporalUnit::Day) => {
                format!("(CAST({end_sql} AS DATE) - CAST({start_sql} AS DATE))")
            }
            (Self::Postgres, TemporalUnit::Week) => format!(
                "CAST(FLOOR((CAST({end_sql} AS DATE) - CAST({start_sql} AS DATE)) / 7.0) AS INTEGER)"
            ),
            (Self::Postgres, TemporalUnit::Month) => format!(
                "CAST(((EXTRACT(YEAR FROM CAST({end_sql} AS TIMESTAMP)) - EXTRACT(YEAR FROM CAST({start_sql} AS TIMESTAMP))) * 12 + (EXTRACT(MONTH FROM CAST({end_sql} AS TIMESTAMP)) - EXTRACT(MONTH FROM CAST({start_sql} AS TIMESTAMP)))) AS INTEGER)"
            ),
            (Self::Postgres, TemporalUnit::Quarter) => format!(
                "CAST(FLOOR(((EXTRACT(YEAR FROM CAST({end_sql} AS TIMESTAMP)) - EXTRACT(YEAR FROM CAST({start_sql} AS TIMESTAMP))) * 12 + (EXTRACT(MONTH FROM CAST({end_sql} AS TIMESTAMP)) - EXTRACT(MONTH FROM CAST({start_sql} AS TIMESTAMP)))) / 3.0) AS INTEGER)"
            ),
            (Self::Postgres, TemporalUnit::Year) => format!(
                "CAST((EXTRACT(YEAR FROM CAST({end_sql} AS TIMESTAMP)) - EXTRACT(YEAR FROM CAST({start_sql} AS TIMESTAMP))) AS INTEGER)"
            ),
            (Self::Postgres, TemporalUnit::Hour) => format!(
                "CAST(FLOOR(EXTRACT(EPOCH FROM (CAST({end_sql} AS TIMESTAMP) - CAST({start_sql} AS TIMESTAMP))) / 3600.0) AS BIGINT)"
            ),
            (Self::Postgres, TemporalUnit::Minute) => format!(
                "CAST(FLOOR(EXTRACT(EPOCH FROM (CAST({end_sql} AS TIMESTAMP) - CAST({start_sql} AS TIMESTAMP))) / 60.0) AS BIGINT)"
            ),
            (Self::Postgres, TemporalUnit::Second) => format!(
                "CAST(FLOOR(EXTRACT(EPOCH FROM (CAST({end_sql} AS TIMESTAMP) - CAST({start_sql} AS TIMESTAMP)))) AS BIGINT)"
            ),

            (Self::Sqlite, TemporalUnit::Day) => {
                format!("CAST(julianday({end_sql}) - julianday({start_sql}) AS INTEGER)")
            }
            (Self::Sqlite, TemporalUnit::Week) => {
                format!("CAST((julianday({end_sql}) - julianday({start_sql})) / 7 AS INTEGER)")
            }
            (Self::Sqlite, TemporalUnit::Month) => format!(
                "((CAST(strftime('%Y', {end_sql}) AS INTEGER) - CAST(strftime('%Y', {start_sql}) AS INTEGER)) * 12 + (CAST(strftime('%m', {end_sql}) AS INTEGER) - CAST(strftime('%m', {start_sql}) AS INTEGER)))"
            ),
            (Self::Sqlite, TemporalUnit::Quarter) => format!(
                "(((CAST(strftime('%Y', {end_sql}) AS INTEGER) - CAST(strftime('%Y', {start_sql}) AS INTEGER)) * 12 + (CAST(strftime('%m', {end_sql}) AS INTEGER) - CAST(strftime('%m', {start_sql}) AS INTEGER))) / 3)"
            ),
            (Self::Sqlite, TemporalUnit::Year) => format!(
                "(CAST(strftime('%Y', {end_sql}) AS INTEGER) - CAST(strftime('%Y', {start_sql}) AS INTEGER))"
            ),
            (Self::Sqlite, TemporalUnit::Hour) => {
                format!("CAST((julianday({end_sql}) - julianday({start_sql})) * 24 AS INTEGER)")
            }
            (Self::Sqlite, TemporalUnit::Minute) => {
                format!("CAST((julianday({end_sql}) - julianday({start_sql})) * 1440 AS INTEGER)")
            }
            (Self::Sqlite, TemporalUnit::Second) => {
                format!("CAST((julianday({end_sql}) - julianday({start_sql})) * 86400 AS INTEGER)")
            }

            (Self::Mysql, unit) => {
                let mysql_unit = match unit {
                    TemporalUnit::Second => "SECOND",
                    TemporalUnit::Minute => "MINUTE",
                    TemporalUnit::Hour => "HOUR",
                    TemporalUnit::Day => "DAY",
                    TemporalUnit::Week => "WEEK",
                    TemporalUnit::Month => "MONTH",
                    TemporalUnit::Quarter => "QUARTER",
                    TemporalUnit::Year => "YEAR",
                };
                format!("TIMESTAMPDIFF({mysql_unit}, {start_sql}, {end_sql})")
            }
            (Self::ClickHouse, unit) => {
                format!("dateDiff('{}', {start_sql}, {end_sql})", pg_unit_name(unit))
            }
            (Self::Snowflake, unit) => {
                format!("DATEDIFF('{}', {start_sql}, {end_sql})", pg_unit_name(unit))
            }
            (Self::BigQuery, unit) => match unit {
                TemporalUnit::Second | TemporalUnit::Minute | TemporalUnit::Hour => format!(
                    "TIMESTAMP_DIFF(CAST({end_sql} AS TIMESTAMP), CAST({start_sql} AS TIMESTAMP), {})",
                    upper_unit_name(unit)
                ),
                _ => format!(
                    "DATE_DIFF(CAST({end_sql} AS DATE), CAST({start_sql} AS DATE), {})",
                    upper_unit_name(unit)
                ),
            },
        }
    }

    pub fn time_interval_filter<F>(
        self,
        field_sql: &str,
        amount: i64,
        unit: TemporalUnit,
        include_current: bool,
        is_current: bool,
        mut bind_as_of: Option<F>,
    ) -> String
    where
        F: FnMut() -> String,
    {
        let (lower, upper) = if is_current {
            let l = self.current_period_start(unit, bind_as_of.as_mut());
            let u = self.shift_period_start(unit, 1, bind_as_of.as_mut());
            (l, u)
        } else if amount < 0 {
            let upper_shift = if include_current { 1 } else { 0 };
            let l = self.shift_period_start(unit, amount, bind_as_of.as_mut());
            let u = self.shift_period_start(unit, upper_shift, bind_as_of.as_mut());
            (l, u)
        } else {
            let lower_shift = if include_current { 0 } else { 1 };
            let upper_shift = amount.saturating_add(1);
            let l = self.shift_period_start(unit, lower_shift, bind_as_of.as_mut());
            let u = self.shift_period_start(unit, upper_shift, bind_as_of.as_mut());
            (l, u)
        };
        format!("({field_sql} >= {lower} AND {field_sql} < {upper})")
    }

    fn current_period_start<F>(self, unit: TemporalUnit, mut bind_as_of: Option<&mut F>) -> String
    where
        F: FnMut() -> String,
    {
        match self {
            Self::Postgres => {
                let base = match bind_as_of.as_mut() {
                    Some(f) => format!("CAST({} AS DATE)", f()),
                    None => "CURRENT_DATE".to_string(),
                };
                let u = pg_unit_name(unit);
                format!("DATE_TRUNC('{u}', {base})")
            }
            Self::Sqlite => match unit {
                TemporalUnit::Day => {
                    let b = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!("date({b})")
                }
                TemporalUnit::Week => {
                    let b1 = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    let b2 = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!(
                        "date({b1}, '-' || ((CAST(strftime('%w', {b2}) AS INTEGER) + 6) % 7) || ' days')"
                    )
                }
                TemporalUnit::Month => {
                    let b = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!("date({b}, 'start of month')")
                }
                TemporalUnit::Quarter => {
                    let b1 = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    let b2 = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!(
                        "date({b1}, 'start of month', '-' || ((CAST(strftime('%m', {b2}) AS INTEGER) - 1) % 3) || ' months')"
                    )
                }
                TemporalUnit::Year => {
                    let b = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!("date({b}, 'start of year')")
                }
                TemporalUnit::Hour => {
                    let b = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!("strftime('%Y-%m-%d %H:00:00', {b})")
                }
                TemporalUnit::Minute => {
                    let b = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!("strftime('%Y-%m-%d %H:%M:00', {b})")
                }
                TemporalUnit::Second => {
                    let b = bind_as_of
                        .as_mut()
                        .map_or_else(|| "'now'".to_string(), |f| f());
                    format!("strftime('%Y-%m-%d %H:%M:%S', {b})")
                }
            },
            Self::Mysql => match unit {
                TemporalUnit::Day => {
                    let b = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE({b})")
                }
                TemporalUnit::Week => {
                    let b1 = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    let b2 = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE_SUB(DATE({b1}), INTERVAL WEEKDAY({b2}) DAY)")
                }
                TemporalUnit::Month => {
                    let b = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE_FORMAT({b}, '%Y-%m-01')")
                }
                TemporalUnit::Quarter => {
                    let b1 = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    let b2 = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("MAKEDATE(YEAR({b1}), 1) + INTERVAL ((QUARTER({b2}) - 1) * 3) MONTH")
                }
                TemporalUnit::Year => {
                    let b = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE_FORMAT({b}, '%Y-01-01')")
                }
                TemporalUnit::Hour => {
                    let b = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE_FORMAT({b}, '%Y-%m-%d %H:00:00')")
                }
                TemporalUnit::Minute => {
                    let b = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE_FORMAT({b}, '%Y-%m-%d %H:%i:00')")
                }
                TemporalUnit::Second => {
                    let b = bind_as_of.as_mut().map_or_else(
                        || "CURDATE()".to_string(),
                        |f| format!("CAST({} AS DATE)", f()),
                    );
                    format!("DATE_FORMAT({b}, '%Y-%m-%d %H:%i:%s')")
                }
            },
            Self::ClickHouse => {
                let base = match bind_as_of.as_mut() {
                    Some(f) => format!("toDateTime({})", f()),
                    None => "today()".to_string(),
                };
                self.temporal_bucket(&base, unit)
            }
            Self::Snowflake => {
                let base = match bind_as_of.as_mut() {
                    Some(f) => format!("CAST({} AS DATE)", f()),
                    None => "CURRENT_DATE()".to_string(),
                };
                format!("DATE_TRUNC('{}', {base})", pg_unit_name(unit))
            }
            Self::BigQuery => {
                let is_subday = matches!(
                    unit,
                    TemporalUnit::Hour | TemporalUnit::Minute | TemporalUnit::Second
                );
                let base = match (bind_as_of.as_mut(), is_subday) {
                    (Some(f), true) => format!("CAST({} AS TIMESTAMP)", f()),
                    (Some(f), false) => format!("CAST({} AS DATE)", f()),
                    (None, true) => "CURRENT_TIMESTAMP()".to_string(),
                    (None, false) => "CURRENT_DATE()".to_string(),
                };
                self.temporal_bucket(&base, unit)
            }
        }
    }

    fn shift_period_start<F>(
        self,
        unit: TemporalUnit,
        delta: i64,
        bind_as_of: Option<&mut F>,
    ) -> String
    where
        F: FnMut() -> String,
    {
        let start = self.current_period_start(unit, bind_as_of);
        if delta == 0 {
            return start;
        }
        match self {
            Self::Postgres => {
                let (sign, abs_d) = if delta < 0 {
                    ("-", delta.unsigned_abs())
                } else {
                    ("+", delta.unsigned_abs())
                };
                match unit {
                    TemporalUnit::Quarter => {
                        format!("({start} {sign} INTERVAL '{} month')", abs_d * 3)
                    }
                    TemporalUnit::Week => format!("({start} {sign} INTERVAL '{} day')", abs_d * 7),
                    other => format!(
                        "({start} {sign} INTERVAL '{abs_d} {}')",
                        pg_unit_name(other)
                    ),
                }
            }
            Self::Sqlite => {
                let modifier = match unit {
                    TemporalUnit::Day => format!("{delta:+} days"),
                    TemporalUnit::Week => format!("{:+} days", delta.saturating_mul(7)),
                    TemporalUnit::Month => format!("{delta:+} months"),
                    TemporalUnit::Quarter => format!("{:+} months", delta.saturating_mul(3)),
                    TemporalUnit::Year => format!("{delta:+} years"),
                    TemporalUnit::Hour => format!("{delta:+} hours"),
                    TemporalUnit::Minute => format!("{delta:+} minutes"),
                    TemporalUnit::Second => format!("{delta:+} seconds"),
                };
                match unit {
                    TemporalUnit::Hour | TemporalUnit::Minute | TemporalUnit::Second => {
                        format!("datetime({start}, '{modifier}')")
                    }
                    _ => format!("date({start}, '{modifier}')"),
                }
            }
            Self::Mysql => {
                let (fn_name, abs_d) = if delta < 0 {
                    ("DATE_SUB", delta.unsigned_abs())
                } else {
                    ("DATE_ADD", delta.unsigned_abs())
                };
                let (qty, u) = match unit {
                    TemporalUnit::Quarter => (abs_d * 3, "MONTH"),
                    TemporalUnit::Week => (abs_d * 7, "DAY"),
                    TemporalUnit::Day => (abs_d, "DAY"),
                    TemporalUnit::Month => (abs_d, "MONTH"),
                    TemporalUnit::Year => (abs_d, "YEAR"),
                    TemporalUnit::Hour => (abs_d, "HOUR"),
                    TemporalUnit::Minute => (abs_d, "MINUTE"),
                    TemporalUnit::Second => (abs_d, "SECOND"),
                };
                format!("{fn_name}({start}, INTERVAL {qty} {u})")
            }
            Self::ClickHouse => {
                let (fn_name, abs_d) = if delta < 0 {
                    ("dateSub", delta.unsigned_abs())
                } else {
                    ("dateAdd", delta.unsigned_abs())
                };
                format!("{fn_name}({}, {abs_d}, {start})", pg_unit_name(unit))
            }
            Self::Snowflake => {
                format!("DATEADD({}, {delta}, {start})", pg_unit_name(unit))
            }
            Self::BigQuery => {
                let (is_sub, abs_d) = if delta < 0 {
                    (true, delta.unsigned_abs())
                } else {
                    (false, delta.unsigned_abs())
                };
                match unit {
                    TemporalUnit::Second | TemporalUnit::Minute | TemporalUnit::Hour => {
                        let fn_name = if is_sub {
                            "TIMESTAMP_SUB"
                        } else {
                            "TIMESTAMP_ADD"
                        };
                        format!(
                            "{fn_name}({start}, INTERVAL {abs_d} {})",
                            upper_unit_name(unit)
                        )
                    }
                    _ => {
                        let fn_name = if is_sub { "DATE_SUB" } else { "DATE_ADD" };
                        format!(
                            "{fn_name}({start}, INTERVAL {abs_d} {})",
                            upper_unit_name(unit)
                        )
                    }
                }
            }
        }
    }
}

fn format_percentile_literal(p: f64) -> String {
    let clamped = p.clamp(0.0, 1.0);
    if (clamped - 0.5).abs() < f64::EPSILON {
        "0.5".to_string()
    } else if clamped == 0.0 {
        "0.0".to_string()
    } else if clamped == 1.0 {
        "1.0".to_string()
    } else {
        format!("{clamped}")
    }
}

fn pg_unit_name(unit: TemporalUnit) -> &'static str {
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

fn upper_unit_name(unit: TemporalUnit) -> &'static str {
    match unit {
        TemporalUnit::Second => "SECOND",
        TemporalUnit::Minute => "MINUTE",
        TemporalUnit::Hour => "HOUR",
        TemporalUnit::Day => "DAY",
        TemporalUnit::Week => "WEEK",
        TemporalUnit::Month => "MONTH",
        TemporalUnit::Quarter => "QUARTER",
        TemporalUnit::Year => "YEAR",
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Postgres => f.write_str("postgres"),
            Self::Sqlite => f.write_str("sqlite"),
            Self::Mysql => f.write_str("mysql"),
            Self::ClickHouse => f.write_str("clickhouse"),
            Self::Snowflake => f.write_str("snowflake"),
            Self::BigQuery => f.write_str("bigquery"),
        }
    }
}

impl TemporalUnit {
    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "second" | "seconds" => Ok(Self::Second),
            "minute" | "minutes" => Ok(Self::Minute),
            "hour" | "hours" => Ok(Self::Hour),
            "day" | "days" => Ok(Self::Day),
            "week" | "weeks" => Ok(Self::Week),
            "month" | "months" => Ok(Self::Month),
            "quarter" | "quarters" => Ok(Self::Quarter),
            "year" | "years" => Ok(Self::Year),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported temporal-unit: {other}"
            ))),
        }
    }
}
