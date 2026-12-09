use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    Postgres,
    Sqlite,
    Mysql,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemporalUnit {
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

impl Dialect {
    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Ok(Self::Postgres),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "mysql" | "mariadb" => Ok(Self::Mysql),
            other => Err(QueryError::UnsupportedDialect(other.to_string())),
        }
    }

    pub fn quote_ident(self, ident: &str) -> String {
        match self {
            Self::Postgres | Self::Sqlite => {
                format!("\"{}\"", ident.replace('"', "\"\""))
            }
            Self::Mysql => {
                format!("`{}`", ident.replace('`', "``"))
            }
        }
    }

    pub fn placeholder(self, one_based_index: usize) -> String {
        match self {
            Self::Postgres => format!("${one_based_index}"),
            Self::Sqlite | Self::Mysql => "?".to_string(),
        }
    }

    pub fn temporal_bucket(self, expr_sql: &str, unit: TemporalUnit) -> String {
        match (self, unit) {
            (Self::Postgres, TemporalUnit::Day) => format!("DATE_TRUNC('day', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Week) => format!("DATE_TRUNC('week', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Month) => format!("DATE_TRUNC('month', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Quarter) => format!("DATE_TRUNC('quarter', {expr_sql})"),
            (Self::Postgres, TemporalUnit::Year) => format!("DATE_TRUNC('year', {expr_sql})"),

            (Self::Sqlite, TemporalUnit::Day) => format!("strftime('%Y-%m-%d', {expr_sql})"),
            (Self::Sqlite, TemporalUnit::Week) => format!(
                "date({expr_sql}, '-' || ((CAST(strftime('%w', {expr_sql}) AS INTEGER) + 6) % 7) || ' days')"
            ),
            (Self::Sqlite, TemporalUnit::Month) => format!("strftime('%Y-%m-01', {expr_sql})"),
            (Self::Sqlite, TemporalUnit::Quarter) => format!(
                "strftime('%Y', {expr_sql}) || '-Q' || ((CAST(strftime('%m', {expr_sql}) AS INTEGER) - 1) / 3 + 1)"
            ),
            (Self::Sqlite, TemporalUnit::Year) => format!("strftime('%Y-01-01', {expr_sql})"),

            (Self::Mysql, TemporalUnit::Day) => format!("DATE({expr_sql})"),
            (Self::Mysql, TemporalUnit::Week) => {
                format!("DATE_SUB(DATE({expr_sql}), INTERVAL WEEKDAY({expr_sql}) DAY)")
            }
            (Self::Mysql, TemporalUnit::Month) => format!("DATE_FORMAT({expr_sql}, '%Y-%m-01')"),
            (Self::Mysql, TemporalUnit::Quarter) => {
                format!("CONCAT(YEAR({expr_sql}), '-Q', QUARTER({expr_sql}))")
            }
            (Self::Mysql, TemporalUnit::Year) => format!("DATE_FORMAT({expr_sql}, '%Y-01-01')"),
        }
    }

    pub fn like_expr(self, expr_sql: &str, placeholder: &str, case_sensitive: bool) -> String {
        match (self, case_sensitive) {
            (Self::Postgres, true) => format!("{expr_sql} LIKE {placeholder}"),
            (Self::Postgres, false) => format!("{expr_sql} ILIKE {placeholder}"),
            (Self::Sqlite | Self::Mysql, true) => format!("{expr_sql} LIKE {placeholder}"),
            (Self::Sqlite | Self::Mysql, false) => {
                format!("LOWER({expr_sql}) LIKE LOWER({placeholder})")
            }
        }
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Postgres => f.write_str("postgres"),
            Self::Sqlite => f.write_str("sqlite"),
            Self::Mysql => f.write_str("mysql"),
        }
    }
}

impl TemporalUnit {
    pub fn from_name(name: &str) -> Result<Self, QueryError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "day" => Ok(Self::Day),
            "week" => Ok(Self::Week),
            "month" => Ok(Self::Month),
            "quarter" => Ok(Self::Quarter),
            "year" => Ok(Self::Year),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported temporal-unit: {other}"
            ))),
        }
    }
}
