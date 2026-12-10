use crate::catalog::{Catalog, UserRecord};
use crate::embed::base64_encode;
use crate::engine::{dataset_to_csv, dataset_to_json, DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::masking::{mask_value_in_rust, MaskingStrategy};
use crate::xlsx::dataset_to_xlsx;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertConditionType {
    #[serde(alias = "has_rows")]
    Rows,
    #[serde(alias = "threshold", alias = "goal_value")]
    Goal,
    #[serde(alias = "crossing", alias = "goal-crossing")]
    GoalCrossing,
    #[serde(alias = "zscore", alias = "z_score", alias = "iqr", alias = "outlier")]
    Anomaly,
}

impl AlertConditionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rows => "rows",
            Self::Goal => "goal",
            Self::GoalCrossing => "goal_crossing",
            Self::Anomaly => "anomaly",
        }
    }

    pub fn from_str_kind(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rows" | "has_rows" => Ok(Self::Rows),
            "goal" | "goal_value" | "threshold" => Ok(Self::Goal),
            "goal_crossing" | "goal-crossing" | "crossing" => Ok(Self::GoalCrossing),
            "anomaly" | "zscore" | "z_score" | "iqr" | "outlier" => Ok(Self::Anomaly),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported alert condition: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalComparison {
    #[serde(alias = "gt")]
    Above,
    #[serde(alias = "gte")]
    AboveOrEqual,
    #[serde(alias = "lt")]
    Below,
    #[serde(alias = "lte")]
    BelowOrEqual,
    #[serde(alias = "eq")]
    Equal,
    #[serde(alias = "range")]
    Between,
}

impl GoalComparison {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Above => "above",
            Self::AboveOrEqual => "above_or_equal",
            Self::Below => "below",
            Self::BelowOrEqual => "below_or_equal",
            Self::Equal => "equal",
            Self::Between => "between",
        }
    }

    pub fn from_str_cmp(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "above" | "gt" | ">" => Ok(Self::Above),
            "above_or_equal" | "gte" | ">=" => Ok(Self::AboveOrEqual),
            "below" | "lt" | "<" => Ok(Self::Below),
            "below_or_equal" | "lte" | "<=" => Ok(Self::BelowOrEqual),
            "equal" | "eq" | "=" | "==" => Ok(Self::Equal),
            "between" | "range" => Ok(Self::Between),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported goal comparison: {other}"
            ))),
        }
    }

    pub fn matches(self, observed: f64, threshold: f64) -> bool {
        match self {
            Self::Above => observed > threshold,
            Self::AboveOrEqual => observed >= threshold,
            Self::Below => observed < threshold,
            Self::BelowOrEqual => observed <= threshold,
            Self::Equal => (observed - threshold).abs() < 1e-9,
            Self::Between => false,
        }
    }

    pub fn matches_with_bounds(
        self,
        observed: f64,
        lower: f64,
        upper: Option<f64>,
    ) -> Result<bool, QueryError> {
        match self {
            Self::Between => {
                let hi = upper.ok_or_else(|| {
                    QueryError::InvalidMbql(
                        "'between' threshold comparison requires 'goal_upper_value'".into(),
                    )
                })?;
                if !lower.is_finite() || !hi.is_finite() || lower > hi {
                    return Err(QueryError::InvalidMbql(format!(
                        "invalid 'between' bounds [{lower}, {hi}]: expected finite lower <= upper"
                    )));
                }
                Ok(observed >= lower && observed <= hi)
            }
            other => Ok(other.matches(observed, lower)),
        }
    }
}

/// Statistical detector used when `condition == AlertConditionType::Anomaly`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyMethod {
    #[default]
    #[serde(alias = "zscore", alias = "rolling_zscore")]
    ZScore,
    #[serde(alias = "tukey", alias = "interquartile")]
    Iqr,
    #[serde(alias = "both", alias = "zscore_or_iqr")]
    Auto,
}

impl AnomalyMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZScore => "z_score",
            Self::Iqr => "iqr",
            Self::Auto => "auto",
        }
    }

    pub fn from_str_method(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "z_score" | "zscore" | "rolling_zscore" => Ok(Self::ZScore),
            "iqr" | "tukey" | "interquartile" => Ok(Self::Iqr),
            "auto" | "both" | "zscore_or_iqr" => Ok(Self::Auto),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported anomaly detection method: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannelType {
    Webhook,
    Email,
}

impl AlertChannelType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Email => "email",
        }
    }

    pub fn from_str_channel(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "webhook" | "http" | "slack" => Ok(Self::Webhook),
            "email" | "mail" => Ok(Self::Email),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported alert channel type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAttachmentFormat {
    Json,
    Csv,
    Xlsx,
}

impl AlertAttachmentFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Xlsx => "xlsx",
        }
    }

    pub fn from_str_format(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            "xlsx" | "excel" => Ok(Self::Xlsx),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported alert attachment format: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertAttachment {
    pub format: AlertAttachmentFormat,
    pub filename: String,
    pub content_type: String,
    pub encoding: String,
    pub content: String,
    pub byte_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertRecord {
    pub id: i64,
    pub name: String,
    pub card_id: i64,
    pub condition: AlertConditionType,
    pub goal_value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_upper_value: Option<f64>,
    pub goal_comparison: GoalComparison,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anomaly_method: Option<AnomalyMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolling_window: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_column: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pii_columns: Vec<String>,
    pub channel_type: AlertChannelType,
    pub channel_target: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_format: Option<AlertAttachmentFormat>,
    pub creator_id: Option<i64>,
    pub created_at: i64,
    pub last_triggered_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_value: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateAlertInput {
    pub name: String,
    pub card_id: i64,
    #[serde(default = "default_alert_condition")]
    pub condition: AlertConditionType,
    #[serde(default)]
    pub goal_value: Option<f64>,
    #[serde(default)]
    pub goal_upper_value: Option<f64>,
    #[serde(default = "default_goal_comparison")]
    pub goal_comparison: GoalComparison,
    #[serde(default)]
    pub anomaly_method: Option<AnomalyMethod>,
    #[serde(default)]
    pub rolling_window: Option<usize>,
    #[serde(default)]
    pub cooldown_secs: Option<i64>,
    #[serde(default)]
    pub group_by_column: Option<String>,
    #[serde(default)]
    pub metric_column: Option<String>,
    #[serde(default)]
    pub pii_columns: Vec<String>,
    #[serde(default = "default_channel_type")]
    pub channel_type: AlertChannelType,
    pub channel_target: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub cron_schedule: Option<String>,
    #[serde(default)]
    pub attachment_format: Option<AlertAttachmentFormat>,
}

impl Default for CreateAlertInput {
    fn default() -> Self {
        Self {
            name: String::new(),
            card_id: 0,
            condition: default_alert_condition(),
            goal_value: None,
            goal_upper_value: None,
            goal_comparison: default_goal_comparison(),
            anomaly_method: None,
            rolling_window: None,
            cooldown_secs: None,
            group_by_column: None,
            metric_column: None,
            pii_columns: Vec::new(),
            channel_type: default_channel_type(),
            channel_target: String::new(),
            enabled: default_enabled(),
            cron_schedule: None,
            attachment_format: None,
        }
    }
}

fn default_alert_condition() -> AlertConditionType {
    AlertConditionType::Rows
}

fn default_goal_comparison() -> GoalComparison {
    GoalComparison::AboveOrEqual
}

fn default_channel_type() -> AlertChannelType {
    AlertChannelType::Webhook
}

fn default_enabled() -> bool {
    true
}

/// Deterministic trace step emitted during alert evaluation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertTraceStep {
    pub step: String,
    pub outcome: String,
    pub detail: String,
}

/// Per-group statistical evaluation details in deterministic `BTreeMap` key order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroupEvaluationTrace {
    pub group_key: String,
    pub series_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<f64>,
    pub triggered: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub z_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_mean: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_stddev: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iqr_lower_fence: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iqr_upper_fence: Option<f64>,
}

/// Complete deterministic audit trace of an alert evaluation run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertEvaluationTrace {
    pub condition: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anomaly_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolling_window: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_secs: Option<i64>,
    pub cooldown_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_remaining_secs: Option<i64>,
    pub condition_matched: bool,
    pub groups_evaluated: Vec<GroupEvaluationTrace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pii_fields_redacted: Vec<String>,
    pub evaluated_at: i64,
    pub steps: Vec<AlertTraceStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertNotification {
    pub alert_id: i64,
    pub alert_name: String,
    pub card_id: i64,
    pub card_name: String,
    pub condition: AlertConditionType,
    pub channel_type: AlertChannelType,
    pub channel_target: String,
    pub triggered: bool,
    pub reason: String,
    pub row_count: usize,
    pub observed_value: Option<f64>,
    pub goal_value: Option<f64>,
    pub evaluated_at: i64,
    pub sample_rows: Vec<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<AlertAttachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pii_fields_redacted: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<AlertEvaluationTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertEvaluationResult {
    pub alert_id: i64,
    pub triggered: bool,
    pub delivered: bool,
    #[serde(default)]
    pub suppressed_by_cooldown: bool,
    pub reason: String,
    pub row_count: usize,
    pub observed_value: Option<f64>,
    pub notification: Option<AlertNotification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<AlertEvaluationTrace>,
}

// -----------------------------------------------------------------------------
// Deterministic 5-field UTC Cron Scheduler
// -----------------------------------------------------------------------------

/// Deterministic 5-field UTC cron schedule (`minute hour day_of_month month day_of_week`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    pub expr: String,
    minutes: BTreeSet<u8>,
    hours: BTreeSet<u8>,
    days_of_month: BTreeSet<u8>,
    months: BTreeSet<u8>,
    days_of_week: BTreeSet<u8>,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, QueryError> {
        let trimmed = expr.trim();
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            "@every_minute" => "* * * * *",
            _ => trimmed,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(QueryError::InvalidMbql(format!(
                "invalid cron schedule '{expr}': expected 5 fields (min hour dom month dow)"
            )));
        }
        let minutes = parse_cron_field(fields.first().copied().unwrap_or(""), 0, 59, false)?;
        let hours = parse_cron_field(fields.get(1).copied().unwrap_or(""), 0, 23, false)?;
        let days_of_month = parse_cron_field(fields.get(2).copied().unwrap_or(""), 1, 31, false)?;
        let months = parse_cron_field(fields.get(3).copied().unwrap_or(""), 1, 12, false)?;
        let days_of_week = parse_cron_field(fields.get(4).copied().unwrap_or(""), 0, 7, true)?;

        Ok(Self {
            expr: trimmed.to_string(),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
        })
    }

    /// Return `true` if the UTC minute containing `unix_secs` matches this cron schedule.
    pub fn matches_unix(&self, unix_secs: i64) -> bool {
        let dt = utc_datetime_from_unix(unix_secs);
        self.minutes.contains(&dt.minute)
            && self.hours.contains(&dt.hour)
            && self.days_of_month.contains(&dt.day)
            && self.months.contains(&dt.month)
            && self.days_of_week.contains(&dt.weekday)
    }

    /// Return `true` if this schedule is due at `now_unix` without double-firing in the same UTC minute.
    pub fn is_due(&self, now_unix: i64, last_fired_at: Option<i64>) -> bool {
        let now_min = now_unix.div_euclid(60);
        if let Some(last) = last_fired_at {
            if last.div_euclid(60) >= now_min {
                return false;
            }
        }
        if self.matches_unix(now_unix) {
            return true;
        }
        // Check if any scheduled tick fell strictly between last_fired_at and now_unix (up to 24h window).
        if let Some(last) = last_fired_at {
            let start_min = last.div_euclid(60).saturating_add(1);
            let capped_start = start_min.max(now_min.saturating_sub(24 * 60));
            for m in capped_start..=now_min {
                if self.matches_unix(m.saturating_mul(60)) {
                    return true;
                }
            }
        }
        false
    }

    /// Deterministically compute the next UTC Unix timestamp (on a minute boundary) strictly after
    /// `after_unix` that matches this schedule (within 366 days).
    pub fn next_fire_after(&self, after_unix: i64) -> Option<i64> {
        let start_min = after_unix.div_euclid(60).saturating_add(1);
        let max_steps: i64 = 366 * 24 * 60;
        let mut cur_min = start_min;
        let limit_min = start_min.saturating_add(max_steps);
        while cur_min <= limit_min {
            let ts = cur_min.saturating_mul(60);
            let dt = utc_datetime_from_unix(ts);
            if !self.months.contains(&dt.month)
                || !self.days_of_month.contains(&dt.day)
                || !self.days_of_week.contains(&dt.weekday)
            {
                // Skip ahead to 00:00 of the next UTC day.
                let mins_into_day = i64::from(dt.hour) * 60 + i64::from(dt.minute);
                cur_min = cur_min.saturating_add(1440 - mins_into_day);
                continue;
            }
            if !self.hours.contains(&dt.hour) {
                cur_min = cur_min.saturating_add(60 - i64::from(dt.minute));
                continue;
            }
            if self.minutes.contains(&dt.minute) {
                return Some(ts);
            }
            cur_min = cur_min.saturating_add(1);
        }
        None
    }
}

fn parse_cron_field(
    field: &str,
    min: u8,
    max: u8,
    map_seven_to_zero: bool,
) -> Result<BTreeSet<u8>, QueryError> {
    if field.is_empty() {
        return Err(QueryError::InvalidMbql("empty cron field".to_string()));
    }
    let mut out = BTreeSet::new();
    for part in field.split(',') {
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => {
                let st: u8 = s.parse().map_err(|_| {
                    QueryError::InvalidMbql(format!("invalid cron step '{s}' in '{field}'"))
                })?;
                if st == 0 {
                    return Err(QueryError::InvalidMbql(format!(
                        "cron step cannot be 0 in '{field}'"
                    )));
                }
                (b, st)
            }
            None => (part, 1u8),
        };
        let (lo, hi) = if base == "*" {
            (min, if map_seven_to_zero { 6 } else { max })
        } else if let Some((a, b)) = base.split_once('-') {
            let start: u8 = a.parse().map_err(|_| {
                QueryError::InvalidMbql(format!("invalid cron range start '{a}' in '{field}'"))
            })?;
            let end: u8 = b.parse().map_err(|_| {
                QueryError::InvalidMbql(format!("invalid cron range end '{b}' in '{field}'"))
            })?;
            if start < min || end > max || start > end {
                return Err(QueryError::InvalidMbql(format!(
                    "cron range '{base}' out of bounds [{min}..={max}]"
                )));
            }
            (start, end)
        } else {
            let val: u8 = base.parse().map_err(|_| {
                QueryError::InvalidMbql(format!("invalid cron value '{base}' in '{field}'"))
            })?;
            if val < min || val > max {
                return Err(QueryError::InvalidMbql(format!(
                    "cron value '{val}' out of bounds [{min}..={max}]"
                )));
            }
            if part.contains('/') {
                (val, if map_seven_to_zero { 6 } else { max })
            } else {
                (val, val)
            }
        };

        let mut v = lo;
        while v <= hi {
            let norm = if map_seven_to_zero && v == 7 { 0 } else { v };
            out.insert(norm);
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }
    if out.is_empty() {
        return Err(QueryError::InvalidMbql(format!(
            "cron field '{field}' matched no values"
        )));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// 0 = Sunday, 1 = Monday, ..., 6 = Saturday.
    pub weekday: u8,
}

/// Pure-Rust deterministic UTC breakdown from Unix seconds (Howard Hinnant's civil-from-days algorithm).
pub fn utc_datetime_from_unix(unix_secs: i64) -> UtcDateTime {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = u8::try_from(secs_of_day / 3600).unwrap_or(0);
    let minute = u8::try_from((secs_of_day % 3600) / 60).unwrap_or(0);
    let second = u8::try_from(secs_of_day % 60).unwrap_or(0);
    // 1970-01-01 was Thursday (4).
    let weekday = u8::try_from((days + 4).rem_euclid(7)).unwrap_or(0);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    UtcDateTime {
        year: i32::try_from(year).unwrap_or(1970),
        month: u8::try_from(m).unwrap_or(1),
        day: u8::try_from(d).unwrap_or(1),
        hour,
        minute,
        second,
        weekday,
    }
}

// -----------------------------------------------------------------------------
// SSRF Guard & Secret Redaction for Webhook Delivery
// -----------------------------------------------------------------------------

/// Policy governing outbound HTTP webhook SSRF protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookSsrfPolicy {
    /// Whether loopback targets (`127.0.0.0/8`, `::1`, `localhost`) are allowed.
    /// Production deployments should keep this `false` (`WebhookSsrfPolicy::strict()`).
    pub allow_loopback: bool,
    /// Whether RFC1918 private network addresses are allowed (default: `false`).
    pub allow_private_networks: bool,
}

impl WebhookSsrfPolicy {
    /// Strict production SSRF policy blocking loopback, RFC1918 private networks, CGNAT,
    /// cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), link-local,
    /// IPv6 unique-local/link-local, non-HTTP schemes, embedded credentials, and CRLF smuggling.
    pub const fn strict() -> Self {
        Self {
            allow_loopback: false,
            allow_private_networks: false,
        }
    }

    /// Testing/local-mock policy blocking all cloud metadata & private RFC1918/link-local targets
    /// while permitting local `127.0.0.1` / `[::1]` mock webhook sinks.
    pub const fn loopback_only_for_tests() -> Self {
        Self {
            allow_loopback: true,
            allow_private_networks: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWebhookUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub host_port: String,
    pub path_and_query: String,
}

fn is_forbidden_ip(ip: IpAddr, policy: &WebhookSsrfPolicy) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4, policy),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped, policy);
            }
            if v6.is_unspecified() {
                return Some("unspecified IPv6 address (::)");
            }
            if v6.is_loopback() {
                return if policy.allow_loopback {
                    None
                } else {
                    Some("loopback IPv6 address (::1)")
                };
            }
            if v6.is_multicast() {
                return Some("multicast IPv6 address");
            }
            let seg0 = v6.segments()[0];
            // fe80::/10 link-local
            if (seg0 & 0xffc0) == 0xfe80 {
                return Some("link-local IPv6 address (fe80::/10)");
            }
            // fc00::/7 unique local (includes fd00:ec2::254 AWS IMDSv2 IPv6)
            if (seg0 & 0xfe00) == 0xfc00 {
                return if policy.allow_private_networks {
                    None
                } else {
                    Some("unique-local/private IPv6 address (fc00::/7)")
                };
            }
            None
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr, policy: &WebhookSsrfPolicy) -> Option<&'static str> {
    let o = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if o[0] == 0 {
        return Some("unspecified IPv4 range (0.0.0.0/8)");
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure cloud metadata 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return Some("link-local / cloud metadata IPv4 range (169.254.0.0/16)");
    }
    // 127.0.0.0/8 loopback
    if o[0] == 127 {
        return if policy.allow_loopback {
            None
        } else {
            Some("loopback IPv4 range (127.0.0.0/8)")
        };
    }
    // RFC1918 private ranges + CGNAT 100.64.0.0/10 (includes Alibaba metadata 100.100.100.200)
    let is_private = o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]));
    if is_private && !policy.allow_private_networks {
        return Some("private / CGNAT IPv4 range");
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Some("multicast or broadcast IPv4 address");
    }
    // 240.0.0.0/4 reserved
    if o[0] >= 240 {
        return Some("reserved IPv4 address");
    }
    None
}

/// Detect obfuscated IPv4 literals (single decimal integer like `2130706433`, hex `0x7f000001`,
/// or octal/short dotted forms like `0177.0.0.1` or `127.1`) and decode them to `Ipv4Addr`.
fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if let Some(hex) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")) {
        if let Ok(n) = u32::from_str_radix(hex, 16) {
            return Some(Ipv4Addr::from(n));
        }
    }
    if !host.is_empty() && host.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = host.parse::<u32>() {
            return Some(Ipv4Addr::from(n));
        }
    }
    let parts: Vec<&str> = host.split('.').collect();
    if (2..=4).contains(&parts.len()) {
        let mut parsed = Vec::with_capacity(parts.len());
        for p in &parts {
            let val = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()?
            } else if p.len() > 1 && p.starts_with('0') {
                u32::from_str_radix(p, 8).ok()?
            } else {
                p.parse::<u32>().ok()?
            };
            parsed.push(val);
        }
        let addr_u32 = match parsed.as_slice() {
            [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
            [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
            [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
                (*a << 24) | (*b << 16) | (*c << 8) | *d
            }
            _ => return None,
        };
        return Some(Ipv4Addr::from(addr_u32));
    }
    None
}

/// Validate a webhook target URL against SSRF, scheme smuggling, embedded credentials, and
/// HTTP header injection (`\r`/`\n`/NUL).
pub fn validate_webhook_url(
    raw_url: &str,
    policy: &WebhookSsrfPolicy,
) -> Result<ValidatedWebhookUrl, QueryError> {
    let url = raw_url.trim();
    if url.is_empty() {
        return Err(QueryError::Forbidden(
            "webhook URL cannot be empty".to_string(),
        ));
    }
    if url
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20)
    {
        return Err(QueryError::Forbidden(
            "webhook URL contains forbidden control characters".to_string(),
        ));
    }

    let (scheme, default_port, rest) = if let Some(r) = url.strip_prefix("http://") {
        ("http", 80u16, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        ("https", 443u16, r)
    } else {
        return Err(QueryError::Forbidden(format!(
            "SSRF guard blocked unsupported webhook scheme in '{}'",
            redact_webhook_url(url)
        )));
    };

    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let auth = rest.get(..idx).unwrap_or("");
            let tail = rest.get(idx..).unwrap_or("/");
            let clean_tail = tail.split('#').next().unwrap_or("/");
            let pq = if clean_tail.starts_with('/') {
                clean_tail.to_string()
            } else {
                format!("/{clean_tail}")
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(QueryError::Forbidden(
            "webhook URL missing authority host".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(QueryError::Forbidden(
            "webhook URL must not contain embedded userinfo credentials".to_string(),
        ));
    }

    let (host, port) = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(QueryError::Forbidden(
                "malformed IPv6 host in webhook URL".to_string(),
            ));
        };
        let inner = authority.get(1..end_bracket).unwrap_or("");
        let after = authority.get(end_bracket + 1..).unwrap_or("");
        let port = if after.is_empty() {
            default_port
        } else if let Some(pstr) = after.strip_prefix(':') {
            pstr.parse::<u16>()
                .map_err(|_| QueryError::Forbidden("invalid port in webhook URL".to_string()))?
        } else {
            return Err(QueryError::Forbidden(
                "malformed IPv6 authority in webhook URL".to_string(),
            ));
        };
        (inner.to_string(), port)
    } else if let Some((h, pstr)) = authority.rsplit_once(':') {
        let port = pstr
            .parse::<u16>()
            .map_err(|_| QueryError::Forbidden("invalid port in webhook URL".to_string()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(QueryError::Forbidden(
            "webhook URL missing hostname".to_string(),
        ));
    }

    // Explicitly block cloud metadata hostnames and internal suffixes.
    if matches!(
        host_lower.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "169.254.169.254"
            | "169.254.170.2"
            | "100.100.100.200"
    ) || host_lower.ends_with(".internal")
        || host_lower.ends_with(".localdomain")
    {
        return Err(QueryError::Forbidden(format!(
            "SSRF guard blocked internal/metadata host '{host_lower}'"
        )));
    }

    if (host_lower == "localhost" || host_lower.ends_with(".localhost")) && !policy.allow_loopback {
        return Err(QueryError::Forbidden(format!(
            "SSRF guard blocked loopback host '{host_lower}'"
        )));
    }

    // Check literal IPv6 / IPv4 (including decimal/hex/octal obfuscated IPv4).
    if let Ok(v6) = host_lower.parse::<Ipv6Addr>() {
        if let Some(reason) = is_forbidden_ip(IpAddr::V6(v6), policy) {
            return Err(QueryError::Forbidden(format!(
                "SSRF guard blocked webhook target: {reason}"
            )));
        }
    } else if let Some(v4) = parse_obfuscated_ipv4(&host_lower) {
        if let Some(reason) = is_forbidden_ip(IpAddr::V4(v4), policy) {
            return Err(QueryError::Forbidden(format!(
                "SSRF guard blocked webhook target: {reason}"
            )));
        }
    }

    let host_port = if host_lower.contains(':') {
        format!("[{host_lower}]:{port}")
    } else {
        format!("{host_lower}:{port}")
    };

    Ok(ValidatedWebhookUrl {
        scheme: scheme.to_string(),
        host: host_lower,
        port,
        host_port,
        path_and_query,
    })
}

/// Redact embedded credentials and sensitive query-string parameters (`token`, `secret`, `key`,
/// `api_key`, `password`, `auth`, `sig`, `signature`) from a webhook target URL so secrets are
/// NEVER emitted in notifications, audit logs, or YAML exports.
pub fn redact_webhook_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let (scheme_prefix, after_scheme) = if let Some(idx) = trimmed.find("://") {
        (
            trimmed.get(..idx + 3).unwrap_or(""),
            trimmed.get(idx + 3..).unwrap_or(""),
        )
    } else {
        ("", trimmed)
    };

    let (authority, rest) = match after_scheme.find(['/', '?']) {
        Some(idx) => (
            after_scheme.get(..idx).unwrap_or(""),
            after_scheme.get(idx..).unwrap_or(""),
        ),
        None => (after_scheme, ""),
    };

    let clean_authority = match authority.rsplit_once('@') {
        Some((_, host_part)) => format!("[REDACTED]@{host_part}"),
        None => authority.to_string(),
    };

    let clean_rest = match rest.split_once('?') {
        Some((path, query)) => {
            let redacted_pairs: Vec<String> = query
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((k, v)) => {
                        let kl = k.trim().to_ascii_lowercase();
                        if kl.contains("token")
                            || kl.contains("secret")
                            || kl.contains("password")
                            || kl.contains("passwd")
                            || kl.contains("api_key")
                            || kl.contains("apikey")
                            || kl.contains("auth")
                            || kl.contains("key")
                            || kl.contains("sig")
                            || kl.contains("credential")
                        {
                            format!("{k}=[REDACTED]")
                        } else {
                            format!("{k}={v}")
                        }
                    }
                    None => pair.to_string(),
                })
                .collect();
            format!("{path}?{}", redacted_pairs.join("&"))
        }
        None => rest.to_string(),
    };

    format!("{scheme_prefix}{clean_authority}{clean_rest}")
}

/// Sink for alert/pulse notification delivery (recording mock sink or real HTTP webhook sink).
pub trait NotificationSink {
    fn deliver(&self, notification: &AlertNotification) -> Result<(), QueryError>;
}

/// Thread-safe in-memory recording sink used for deterministic parity tests, email mocks, and
/// local server notification capture. Redacts sensitive URL credentials/query tokens automatically.
#[derive(Default)]
pub struct RecordingSink {
    delivered: Mutex<Vec<AlertNotification>>,
}

impl RecordingSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded(&self) -> Vec<AlertNotification> {
        self.delivered.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.delivered.lock() {
            g.clear();
        }
    }
}

impl NotificationSink for RecordingSink {
    fn deliver(&self, notification: &AlertNotification) -> Result<(), QueryError> {
        let mut sanitized = notification.clone();
        sanitized.channel_target = redact_webhook_url(&sanitized.channel_target);
        let mut guard = self
            .delivered
            .lock()
            .map_err(|_| QueryError::Io("recording sink lock poisoned".into()))?;
        guard.push(sanitized);
        Ok(())
    }
}

/// Pure-std HTTP/1.1 JSON POST webhook delivery sink with SSRF guard & outbound secret redaction.
pub struct HttpWebhookSink {
    pub timeout: Duration,
    pub ssrf_policy: WebhookSsrfPolicy,
}

impl Default for HttpWebhookSink {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            ssrf_policy: WebhookSsrfPolicy::loopback_only_for_tests(),
        }
    }
}

impl HttpWebhookSink {
    /// Create a strict production webhook sink that blocks loopback (`127.0.0.1`/`localhost`),
    /// RFC1918 private networks, and cloud metadata IPs.
    pub fn strict() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            ssrf_policy: WebhookSsrfPolicy::strict(),
        }
    }

    pub fn with_policy(policy: WebhookSsrfPolicy) -> Self {
        Self {
            timeout: Duration::from_secs(5),
            ssrf_policy: policy,
        }
    }
}

impl NotificationSink for HttpWebhookSink {
    fn deliver(&self, notification: &AlertNotification) -> Result<(), QueryError> {
        let validated = validate_webhook_url(&notification.channel_target, &self.ssrf_policy)?;
        if validated.scheme != "http" {
            return Err(QueryError::Io(format!(
                "HttpWebhookSink supports plain http:// endpoints (got {}://)",
                validated.scheme
            )));
        }

        // Resolve DNS / socket addresses and verify EVERY resolved IP against the SSRF policy
        // (defending against DNS rebinding to internal/metadata/loopback IPs).
        let addrs: Vec<SocketAddr> = validated
            .host_port
            .to_socket_addrs()
            .map_err(|e| {
                QueryError::Io(format!(
                    "webhook DNS resolution failed ({}): {e}",
                    validated.host
                ))
            })?
            .collect();
        let Some(&target_addr) = addrs.first() else {
            return Err(QueryError::Io(format!(
                "webhook host '{}' resolved to no addresses",
                validated.host
            )));
        };
        for addr in &addrs {
            if let Some(reason) = is_forbidden_ip(addr.ip(), &self.ssrf_policy) {
                return Err(QueryError::Forbidden(format!(
                    "SSRF guard blocked resolved webhook IP ({reason})"
                )));
            }
        }

        // Redact any secrets from `channel_target` inside the outbound JSON body.
        let mut outbound_notif = notification.clone();
        outbound_notif.channel_target = redact_webhook_url(&outbound_notif.channel_target);

        let payload = serde_json::to_vec(&outbound_notif)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            validated.path_and_query,
            validated.host_port,
            payload.len()
        );

        let mut wire = Vec::with_capacity(req.len() + payload.len());
        wire.extend_from_slice(req.as_bytes());
        wire.extend_from_slice(&payload);

        let mut stream = TcpStream::connect_timeout(&target_addr, self.timeout)
            .map_err(|e| QueryError::Io(format!("webhook connect failed ({target_addr}): {e}")))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(&wire)
            .and_then(|()| stream.flush())
            .map_err(|e| QueryError::Io(format!("webhook write failed: {e}")))?;

        let mut resp_buf = [0u8; 256];
        let n = stream
            .read(&mut resp_buf)
            .map_err(|e| QueryError::Io(format!("webhook read failed: {e}")))?;
        let status_line = String::from_utf8_lossy(resp_buf.get(..n).unwrap_or(&[]));
        let status_code = status_line
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(QueryError::Io(format!(
                "webhook endpoint returned non-2xx HTTP status {status_code}"
            )));
        }
        Ok(())
    }
}

/// Extract the first finite numeric scalar from the first row of a `DatasetResponse` for goal
/// comparison (preferring the last numeric column in case the first column is a dimension label).
pub fn extract_goal_observed_value(dataset: &DatasetResponse) -> Option<f64> {
    let first_row = dataset.data.rows.first()?;
    let mut last_num = None;
    for cell in first_row {
        if let Some(n) = cell.as_f64() {
            if n.is_finite() {
                last_num = Some(n);
            }
        }
    }
    last_num
}

/// Extract the numeric metric series across all rows (specified `metric_col` or last finite
/// numeric column per row) for deterministic anomaly detection.
pub fn extract_metric_series(dataset: &DatasetResponse) -> Vec<f64> {
    extract_metric_series_for_column(dataset, None)
}

fn find_col_index(dataset: &DatasetResponse, name: &str) -> Option<usize> {
    let target = name.trim();
    if target.is_empty() {
        return None;
    }
    dataset.data.cols.iter().position(|c| {
        c.name.eq_ignore_ascii_case(target) || c.display_name.eq_ignore_ascii_case(target)
    })
}

fn extract_row_metric(
    row: &[Value],
    metric_idx: Option<usize>,
    exclude_idx: Option<usize>,
) -> Option<f64> {
    if let Some(idx) = metric_idx {
        return row
            .get(idx)
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite());
    }
    let mut last_num = None;
    for (idx, cell) in row.iter().enumerate() {
        if exclude_idx == Some(idx) {
            continue;
        }
        if let Some(n) = cell.as_f64() {
            if n.is_finite() {
                last_num = Some(n);
            }
        }
    }
    last_num
}

pub fn extract_metric_series_for_column(
    dataset: &DatasetResponse,
    metric_col: Option<&str>,
) -> Vec<f64> {
    let metric_idx = metric_col.and_then(|c| find_col_index(dataset, c));
    let mut series = Vec::with_capacity(dataset.data.rows.len());
    for row in &dataset.data.rows {
        if let Some(v) = extract_row_metric(row, metric_idx, None) {
            series.push(v);
        }
    }
    series
}

/// Partition a grouped query `DatasetResponse` into deterministic `BTreeMap<group_key, Vec<f64>>`
/// metric time-series for per-group anomaly/threshold/goal-crossing evaluation.
pub fn extract_grouped_metric_series(
    dataset: &DatasetResponse,
    group_col: Option<&str>,
    metric_col: Option<&str>,
) -> BTreeMap<String, Vec<f64>> {
    let mut grouped: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let metric_idx = metric_col.and_then(|c| find_col_index(dataset, c));
    let Some(g_name) = group_col.map(str::trim).filter(|s| !s.is_empty()) else {
        let series = extract_metric_series_for_column(dataset, metric_col);
        grouped.insert("__all__".to_string(), series);
        return grouped;
    };
    let Some(group_idx) = find_col_index(dataset, g_name) else {
        let series = extract_metric_series_for_column(dataset, metric_col);
        grouped.insert("__all__".to_string(), series);
        return grouped;
    };
    for row in &dataset.data.rows {
        let key = match row.get(group_idx) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => "null".to_string(),
            Some(other) => other.to_string(),
        };
        if let Some(v) = extract_row_metric(row, metric_idx, Some(group_idx)) {
            grouped.entry(key).or_default().push(v);
        }
    }
    grouped
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyAssessment {
    pub observed: f64,
    pub baseline_mean: f64,
    pub baseline_stddev: f64,
    pub z_score: f64,
    pub threshold: f64,
    pub is_anomaly: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IqrAssessment {
    pub observed: f64,
    pub q1: f64,
    pub median: f64,
    pub q3: f64,
    pub iqr: f64,
    pub lower_fence: f64,
    pub upper_fence: f64,
    pub multiplier: f64,
    pub baseline_len: usize,
    pub is_anomaly: bool,
    pub direction: String,
}

/// Deterministic Z-score anomaly detector comparing the latest series observation against all
/// prior baseline observations (`series.len() >= 3`).
pub fn detect_series_anomaly(series: &[f64], z_threshold: f64) -> Option<AnomalyAssessment> {
    detect_rolling_zscore_anomaly(series, None, z_threshold)
}

/// Deterministic rolling-window Z-score anomaly detector comparing the latest series observation
/// against the trailing `window` prior baseline observations (or all prior observations when
/// `window` is `None`). Requires `series.len() >= 3`.
pub fn detect_rolling_zscore_anomaly(
    series: &[f64],
    window: Option<usize>,
    z_threshold: f64,
) -> Option<AnomalyAssessment> {
    if series.len() < 3 {
        return None;
    }
    let observed = *series.last()?;
    if !observed.is_finite() {
        return None;
    }
    let prior = series.get(..series.len().saturating_sub(1))?;
    let baseline = match window {
        Some(w) if w >= 2 && prior.len() > w => prior.get(prior.len().saturating_sub(w)..)?,
        _ => prior,
    };
    if baseline.len() < 2 || baseline.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let n = baseline.len() as f64;
    let mean = baseline.iter().sum::<f64>() / n;
    let variance = baseline
        .iter()
        .map(|x| {
            let d = x - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let stddev = variance.sqrt();
    let z_score = if stddev > 1e-12 {
        (observed - mean).abs() / stddev
    } else if (observed - mean).abs() > 1e-12 {
        f64::INFINITY
    } else {
        0.0
    };
    let thresh = if z_threshold.is_finite() && z_threshold > 0.0 {
        z_threshold
    } else {
        2.0
    };
    Some(AnomalyAssessment {
        observed,
        baseline_mean: mean,
        baseline_stddev: stddev,
        z_score,
        threshold: thresh,
        is_anomaly: z_score >= thresh,
    })
}

fn sorted_linear_percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    if sorted.len() == 1 {
        return sorted.first().copied();
    }
    let clamped = p.clamp(0.0, 1.0);
    let pos = clamped * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let lo_v = *sorted.get(lo)?;
    let hi_v = *sorted.get(hi)?;
    let frac = pos - (lo as f64);
    Some(lo_v + (hi_v - lo_v) * frac)
}

/// Deterministic Tukey Interquartile Range (IQR) outlier detector over a trailing rolling window.
/// Requires `series.len() >= 4` (at least 3 baseline observations plus the latest observation).
pub fn detect_iqr_anomaly(
    series: &[f64],
    window: Option<usize>,
    multiplier: f64,
) -> Option<IqrAssessment> {
    if series.len() < 4 {
        return None;
    }
    let observed = *series.last()?;
    if !observed.is_finite() {
        return None;
    }
    let prior = series.get(..series.len().saturating_sub(1))?;
    let baseline = match window {
        Some(w) if w >= 3 && prior.len() > w => prior.get(prior.len().saturating_sub(w)..)?,
        _ => prior,
    };
    if baseline.len() < 3 || baseline.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let mut sorted = baseline.to_vec();
    sorted.sort_by(f64::total_cmp);
    let q1 = sorted_linear_percentile(&sorted, 0.25)?;
    let median = sorted_linear_percentile(&sorted, 0.50)?;
    let q3 = sorted_linear_percentile(&sorted, 0.75)?;
    let iqr = (q3 - q1).max(0.0);
    let mult = if multiplier.is_finite() && multiplier > 0.0 {
        multiplier
    } else {
        1.5
    };
    let lower_fence = q1 - mult * iqr;
    let upper_fence = q3 + mult * iqr;
    let is_anomaly = if iqr > 1e-12 {
        observed < lower_fence || observed > upper_fence
    } else {
        (observed - median).abs() > 1e-12
    };
    let direction = if !is_anomaly {
        "normal".to_string()
    } else if observed > upper_fence {
        "high".to_string()
    } else {
        "low".to_string()
    };
    Some(IqrAssessment {
        observed,
        q1,
        median,
        q3,
        iqr,
        lower_fence,
        upper_fence,
        multiplier: mult,
        baseline_len: baseline.len(),
        is_anomaly,
        direction,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertPiiKind {
    Email,
    Last4,
    Secret,
}

fn classify_pii_column_name(col_name: &str, extra_pii: &BTreeSet<String>) -> Option<AlertPiiKind> {
    let lower = col_name.trim().to_ascii_lowercase();
    if lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.contains("credential")
        || lower.contains("access_token")
        || lower.contains("refresh_token")
        || lower == "token"
    {
        return Some(AlertPiiKind::Secret);
    }
    if lower.contains("email") || lower.contains("e_mail") {
        return Some(AlertPiiKind::Email);
    }
    if lower.contains("phone")
        || lower.contains("mobile")
        || lower.contains("ssn")
        || lower.contains("social_security")
        || lower.contains("credit_card")
        || lower.contains("card_number")
        || lower.contains("iban")
        || lower.contains("tax_id")
    {
        return Some(AlertPiiKind::Last4);
    }
    if extra_pii.contains(&lower) {
        return Some(AlertPiiKind::Secret);
    }
    None
}

fn mask_inline_pii_text(raw: &str) -> (String, bool) {
    // Scrub inline email addresses and US SSNs (NNN-NN-NNNN) embedded inside free-text cells.
    let mut changed = false;
    let mut out_tokens: Vec<String> = Vec::new();
    for token in raw.split_inclusive(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let trimmed_end =
            token.trim_end_matches(|c: char| c.is_whitespace() || c == ',' || c == ';');
        let suffix = token.get(trimmed_end.len()..).unwrap_or("");
        let stripped =
            trimmed_end.trim_matches(|c: char| matches!(c, '<' | '>' | '(' | ')' | '"' | '\''));
        if looks_like_email(stripped) {
            let masked = mask_value_in_rust(Some(stripped), MaskingStrategy::EmailMask, None);
            let replacement = masked.as_deref().unwrap_or("***");
            let replaced_word = trimmed_end.replace(stripped, replacement);
            out_tokens.push(format!("{replaced_word}{suffix}"));
            changed = true;
        } else if looks_like_us_ssn(stripped) {
            let tail = stripped
                .get(stripped.len().saturating_sub(4)..)
                .unwrap_or("****");
            let replacement = format!("***-**-{tail}");
            let replaced_word = trimmed_end.replace(stripped, &replacement);
            out_tokens.push(format!("{replaced_word}{suffix}"));
            changed = true;
        } else {
            out_tokens.push(token.to_string());
        }
    }
    (out_tokens.concat(), changed)
}

fn looks_like_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn looks_like_us_ssn(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 11
        && b.get(3) == Some(&b'-')
        && b.get(6) == Some(&b'-')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 3 || i == 6 || c.is_ascii_digit())
}

/// Redact PII columns (and inline email/SSN values) from a `DatasetResponse` before embedding
/// sample rows or attachments into outbound alert notifications.
pub fn redact_alert_dataset(
    dataset: &DatasetResponse,
    extra_pii_columns: &[String],
) -> (DatasetResponse, Vec<String>) {
    let extra_set: BTreeSet<String> = extra_pii_columns
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut col_kinds: Vec<Option<AlertPiiKind>> = Vec::with_capacity(dataset.data.cols.len());
    let mut redacted_cols: BTreeSet<String> = BTreeSet::new();

    for col in &dataset.data.cols {
        let kind = classify_pii_column_name(&col.name, &extra_set)
            .or_else(|| classify_pii_column_name(&col.display_name, &extra_set));
        if kind.is_some() {
            redacted_cols.insert(col.name.clone());
        }
        col_kinds.push(kind);
    }

    let mut cloned = dataset.clone();
    for row in &mut cloned.data.rows {
        for (idx, cell) in row.iter_mut().enumerate() {
            if cell.is_null() {
                continue;
            }
            match col_kinds.get(idx).copied().flatten() {
                Some(AlertPiiKind::Email) => {
                    let raw = cell
                        .as_str()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| cell.to_string());
                    *cell = mask_value_in_rust(Some(&raw), MaskingStrategy::EmailMask, None)
                        .map_or(Value::Null, Value::String);
                }
                Some(AlertPiiKind::Last4) => {
                    let raw = cell
                        .as_str()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| cell.to_string());
                    *cell = mask_value_in_rust(Some(&raw), MaskingStrategy::Last4, None)
                        .map_or(Value::Null, Value::String);
                }
                Some(AlertPiiKind::Secret) => {
                    *cell = Value::String("[REDACTED]".to_string());
                }
                None => {
                    if let Value::String(s) = cell {
                        let (scrubbed, changed) = mask_inline_pii_text(s);
                        if changed {
                            *s = scrubbed;
                            if let Some(col) = dataset.data.cols.get(idx) {
                                redacted_cols.insert(col.name.clone());
                            } else {
                                redacted_cols.insert(format!("col_{idx}"));
                            }
                        }
                    }
                }
            }
        }
    }

    (cloned, redacted_cols.into_iter().collect())
}

/// Extract up to `max_rows` PII-redacted sample rows from a `DatasetResponse` for alert payloads.
pub fn redact_alert_sample_rows(
    dataset: &DatasetResponse,
    extra_pii_columns: &[String],
    max_rows: usize,
) -> (Vec<Vec<Value>>, Vec<String>) {
    let (redacted_ds, redacted_cols) = redact_alert_dataset(dataset, extra_pii_columns);
    let rows = redacted_ds.data.rows.into_iter().take(max_rows).collect();
    (rows, redacted_cols)
}

fn sanitize_attachment_slug(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "pulse_report".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Render a `DatasetResponse` as a formatted JSON, formula-safe CSV, or base64-encoded OpenXML XLSX
/// attachment for pulse/alert webhook delivery.
pub fn build_alert_attachment(
    alert_name: &str,
    dataset: &DatasetResponse,
    format: AlertAttachmentFormat,
) -> Result<AlertAttachment, QueryError> {
    let slug = sanitize_attachment_slug(alert_name);
    match format {
        AlertAttachmentFormat::Json => {
            let content = dataset_to_json(dataset)?;
            let byte_len = content.len();
            Ok(AlertAttachment {
                format,
                filename: format!("{slug}.json"),
                content_type: "application/json; charset=utf-8".to_string(),
                encoding: "utf8".to_string(),
                content,
                byte_len,
            })
        }
        AlertAttachmentFormat::Csv => {
            let content = dataset_to_csv(dataset)?;
            let byte_len = content.len();
            Ok(AlertAttachment {
                format,
                filename: format!("{slug}.csv"),
                content_type: "text/csv; charset=utf-8".to_string(),
                encoding: "utf8".to_string(),
                content,
                byte_len,
            })
        }
        AlertAttachmentFormat::Xlsx => {
            let bytes = dataset_to_xlsx(dataset)?;
            let byte_len = bytes.len();
            let content = base64_encode(&bytes);
            Ok(AlertAttachment {
                format,
                filename: format!("{slug}.xlsx"),
                content_type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    .to_string(),
                encoding: "base64".to_string(),
                content,
                byte_len,
            })
        }
    }
}

/// Evaluate a saved alert rule against a freshly executed `DatasetResponse`, delivering a
/// structured JSON notification (with optional JSON/CSV/XLSX attachment) to `sink` whenever
/// the rule triggers.
pub fn evaluate_alert(
    alert: &AlertRecord,
    card_name: &str,
    dataset: &DatasetResponse,
    sink: &dyn NotificationSink,
) -> Result<AlertEvaluationResult, QueryError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    evaluate_alert_at(alert, card_name, dataset, sink, now)
}

/// Deterministic alert evaluation at an explicit Unix timestamp `evaluated_at`, producing a
/// complete evaluation trace, supporting threshold (`gt`/`lt`/`between`), goal-line crossing,
/// rolling Z-score & Tukey IQR anomaly detection over grouped results, cooldown suppression,
/// and PII-redacted outbound alert payloads.
pub fn evaluate_alert_at(
    alert: &AlertRecord,
    card_name: &str,
    dataset: &DatasetResponse,
    sink: &dyn NotificationSink,
    evaluated_at: i64,
) -> Result<AlertEvaluationResult, QueryError> {
    let mut steps = Vec::new();
    let method_opt = (alert.condition == AlertConditionType::Anomaly)
        .then_some(alert.anomaly_method.unwrap_or_default());

    if !alert.enabled {
        steps.push(AlertTraceStep {
            step: "enabled_check".to_string(),
            outcome: "skipped".to_string(),
            detail: "alert rule is disabled".to_string(),
        });
        let trace = AlertEvaluationTrace {
            condition: alert.condition.as_str().to_string(),
            anomaly_method: method_opt.map(|m| m.as_str().to_string()),
            rolling_window: alert.rolling_window,
            cooldown_secs: alert.cooldown_secs,
            cooldown_active: false,
            cooldown_remaining_secs: None,
            condition_matched: false,
            groups_evaluated: Vec::new(),
            pii_fields_redacted: Vec::new(),
            evaluated_at,
            steps,
        };
        return Ok(AlertEvaluationResult {
            alert_id: alert.id,
            triggered: false,
            delivered: false,
            suppressed_by_cooldown: false,
            reason: "alert is disabled".to_string(),
            row_count: dataset.row_count,
            observed_value: None,
            notification: None,
            trace: Some(trace),
        });
    }

    steps.push(AlertTraceStep {
        step: "enabled_check".to_string(),
        outcome: "pass".to_string(),
        detail: format!("alert '{}' enabled", alert.name),
    });

    let mut groups_evaluated: Vec<GroupEvaluationTrace> = Vec::new();

    let (condition_matched, reason, observed_value) = match alert.condition {
        AlertConditionType::Rows => {
            let obs = extract_goal_observed_value(dataset);
            let matched = dataset.row_count > 0;
            let r = if matched {
                format!("query returned {} rows (> 0)", dataset.row_count)
            } else {
                "query returned 0 rows".to_string()
            };
            groups_evaluated.push(GroupEvaluationTrace {
                group_key: "__all__".to_string(),
                series_len: dataset.row_count,
                observed: obs,
                previous: None,
                triggered: matched,
                reason: r.clone(),
                z_score: None,
                baseline_mean: None,
                baseline_stddev: None,
                iqr_lower_fence: None,
                iqr_upper_fence: None,
            });
            (matched, r, obs)
        }
        AlertConditionType::Goal => {
            let threshold = alert.goal_value.ok_or_else(|| {
                QueryError::InvalidMbql("goal alert requires 'goal_value'".into())
            })?;
            if alert.group_by_column.is_some() {
                let grouped = extract_grouped_metric_series(
                    dataset,
                    alert.group_by_column.as_deref(),
                    alert.metric_column.as_deref(),
                );
                let mut any_triggered = false;
                let mut first_obs = None;
                let mut trig_reasons = Vec::new();
                for (gk, series) in &grouped {
                    let obs = series.last().copied();
                    if first_obs.is_none() {
                        first_obs = obs;
                    }
                    let (g_trig, g_reason) = match obs {
                        Some(v) => {
                            let matched = alert.goal_comparison.matches_with_bounds(
                                v,
                                threshold,
                                alert.goal_upper_value,
                            )?;
                            let msg = format_threshold_reason(
                                v,
                                threshold,
                                alert.goal_upper_value,
                                alert.goal_comparison,
                                matched,
                            );
                            (matched, msg)
                        }
                        None => (
                            false,
                            "group returned no numeric value for threshold evaluation".to_string(),
                        ),
                    };
                    if g_trig {
                        any_triggered = true;
                        first_obs = obs;
                        trig_reasons.push(format!("[{gk}] {g_reason}"));
                    }
                    groups_evaluated.push(GroupEvaluationTrace {
                        group_key: gk.clone(),
                        series_len: series.len(),
                        observed: obs,
                        previous: series
                            .len()
                            .checked_sub(2)
                            .and_then(|idx| series.get(idx).copied()),
                        triggered: g_trig,
                        reason: g_reason,
                        z_score: None,
                        baseline_mean: None,
                        baseline_stddev: None,
                        iqr_lower_fence: None,
                        iqr_upper_fence: None,
                    });
                }
                let final_reason = if any_triggered {
                    trig_reasons.join("; ")
                } else {
                    format!(
                        "no group met {} threshold {threshold}",
                        alert.goal_comparison.as_str()
                    )
                };
                (any_triggered, final_reason, first_obs)
            } else {
                let obs = if alert.metric_column.is_some() {
                    extract_metric_series_for_column(dataset, alert.metric_column.as_deref())
                        .first()
                        .copied()
                } else {
                    extract_goal_observed_value(dataset)
                };
                let (matched, r) = match obs {
                    Some(v) => {
                        let m = alert.goal_comparison.matches_with_bounds(
                            v,
                            threshold,
                            alert.goal_upper_value,
                        )?;
                        (
                            m,
                            format_threshold_reason(
                                v,
                                threshold,
                                alert.goal_upper_value,
                                alert.goal_comparison,
                                m,
                            ),
                        )
                    }
                    None => (
                        false,
                        "query returned no numeric value for goal evaluation".to_string(),
                    ),
                };
                groups_evaluated.push(GroupEvaluationTrace {
                    group_key: "__all__".to_string(),
                    series_len: dataset.row_count,
                    observed: obs,
                    previous: alert.last_observed_value,
                    triggered: matched,
                    reason: r.clone(),
                    z_score: None,
                    baseline_mean: None,
                    baseline_stddev: None,
                    iqr_lower_fence: None,
                    iqr_upper_fence: None,
                });
                (matched, r, obs)
            }
        }
        AlertConditionType::GoalCrossing => {
            let threshold = alert.goal_value.ok_or_else(|| {
                QueryError::InvalidMbql("goal_crossing alert requires 'goal_value'".into())
            })?;
            let grouped = extract_grouped_metric_series(
                dataset,
                alert.group_by_column.as_deref(),
                alert.metric_column.as_deref(),
            );
            let mut any_crossed = false;
            let mut first_obs = None;
            let mut trig_reasons = Vec::new();
            let mut fallback_reason = "no goal-line crossing detected".to_string();

            for (gk, series) in &grouped {
                let latest = series.last().copied();
                let previous = if series.len() >= 2 {
                    series.get(series.len().saturating_sub(2)).copied()
                } else if alert.group_by_column.is_none() {
                    alert.last_observed_value
                } else {
                    None
                };
                if first_obs.is_none() {
                    first_obs = latest;
                }
                let (crossed, g_reason) = match (previous, latest) {
                    (Some(prev), Some(curr)) => {
                        let prev_met = alert.goal_comparison.matches_with_bounds(
                            prev,
                            threshold,
                            alert.goal_upper_value,
                        )?;
                        let curr_met = alert.goal_comparison.matches_with_bounds(
                            curr,
                            threshold,
                            alert.goal_upper_value,
                        )?;
                        let did_cross = !prev_met && curr_met;
                        let msg = if did_cross {
                            format!(
                                "goal line crossed: {prev} -> {curr} entered {} threshold {threshold}",
                                alert.goal_comparison.as_str()
                            )
                        } else if prev_met && curr_met {
                            format!(
                                "no goal-line crossing: remained in {} region ({prev} -> {curr}, threshold {threshold})",
                                alert.goal_comparison.as_str()
                            )
                        } else {
                            format!(
                                "no goal-line crossing: {prev} -> {curr} did not enter {} threshold {threshold}",
                                alert.goal_comparison.as_str()
                            )
                        };
                        (did_cross, msg)
                    }
                    (_, Some(curr)) => (
                        false,
                        format!(
                            "baseline recorded at {curr}; goal crossing requires a prior observation"
                        ),
                    ),
                    _ => (
                        false,
                        "query returned no numeric value for goal-line crossing evaluation"
                            .to_string(),
                    ),
                };
                if crossed {
                    any_crossed = true;
                    first_obs = latest;
                    if alert.group_by_column.is_some() {
                        trig_reasons.push(format!("[{gk}] {g_reason}"));
                    } else {
                        trig_reasons.push(g_reason.clone());
                    }
                } else if fallback_reason == "no goal-line crossing detected" {
                    fallback_reason = g_reason.clone();
                }
                groups_evaluated.push(GroupEvaluationTrace {
                    group_key: gk.clone(),
                    series_len: series.len(),
                    observed: latest,
                    previous,
                    triggered: crossed,
                    reason: g_reason,
                    z_score: None,
                    baseline_mean: None,
                    baseline_stddev: None,
                    iqr_lower_fence: None,
                    iqr_upper_fence: None,
                });
            }
            let final_reason = if any_crossed {
                trig_reasons.join("; ")
            } else {
                fallback_reason
            };
            (any_crossed, final_reason, first_obs)
        }
        AlertConditionType::Anomaly => {
            let method = alert.anomaly_method.unwrap_or_default();
            let grouped = extract_grouped_metric_series(
                dataset,
                alert.group_by_column.as_deref(),
                alert.metric_column.as_deref(),
            );
            let mut any_anomaly = false;
            let mut chosen_obs = None;
            let mut trig_reasons = Vec::new();
            let mut non_trig_reason = None;

            for (gk, series) in &grouped {
                let latest = series.last().copied();
                let prev = series
                    .len()
                    .checked_sub(2)
                    .and_then(|idx| series.get(idx).copied());
                if chosen_obs.is_none() {
                    chosen_obs = latest;
                }
                let (g_trig, g_reason, z_opt, mean_opt, std_opt, iqr_lo, iqr_hi) = match method {
                    AnomalyMethod::ZScore => {
                        let z_thresh = alert.goal_value.unwrap_or(2.0);
                        match detect_rolling_zscore_anomaly(series, alert.rolling_window, z_thresh)
                        {
                            Some(a) if a.is_anomaly => (
                                true,
                                format!(
                                    "anomaly detected: latest={} vs baseline mean={:.2} stddev={:.2} (z={:.2} >= {:.2})",
                                    a.observed, a.baseline_mean, a.baseline_stddev, a.z_score, a.threshold
                                ),
                                Some(a.z_score),
                                Some(a.baseline_mean),
                                Some(a.baseline_stddev),
                                None,
                                None,
                            ),
                            Some(a) => (
                                false,
                                format!(
                                    "no anomaly: latest={} within baseline mean={:.2} stddev={:.2} (z={:.2} < {:.2})",
                                    a.observed, a.baseline_mean, a.baseline_stddev, a.z_score, a.threshold
                                ),
                                Some(a.z_score),
                                Some(a.baseline_mean),
                                Some(a.baseline_stddev),
                                None,
                                None,
                            ),
                            None => (
                                false,
                                format!(
                                    "insufficient data points for anomaly detection ({} < 3)",
                                    series.len()
                                ),
                                None,
                                None,
                                None,
                                None,
                                None,
                            ),
                        }
                    }
                    AnomalyMethod::Iqr => {
                        let mult = alert.goal_value.unwrap_or(1.5);
                        match detect_iqr_anomaly(series, alert.rolling_window, mult) {
                            Some(q) if q.is_anomaly => (
                                true,
                                format!(
                                    "IQR anomaly detected ({}): latest={} outside [{:.2}, {:.2}] (Q1={:.2}, Q3={:.2}, IQR={:.2}, k={:.2})",
                                    q.direction, q.observed, q.lower_fence, q.upper_fence, q.q1, q.q3, q.iqr, q.multiplier
                                ),
                                None,
                                Some(q.median),
                                None,
                                Some(q.lower_fence),
                                Some(q.upper_fence),
                            ),
                            Some(q) => (
                                false,
                                format!(
                                    "no IQR anomaly: latest={} inside [{:.2}, {:.2}] (Q1={:.2}, Q3={:.2}, IQR={:.2})",
                                    q.observed, q.lower_fence, q.upper_fence, q.q1, q.q3, q.iqr
                                ),
                                None,
                                Some(q.median),
                                None,
                                Some(q.lower_fence),
                                Some(q.upper_fence),
                            ),
                            None => (
                                false,
                                format!(
                                    "insufficient data points for IQR anomaly detection ({} < 4)",
                                    series.len()
                                ),
                                None,
                                None,
                                None,
                                None,
                                None,
                            ),
                        }
                    }
                    AnomalyMethod::Auto => {
                        let z_thresh = alert.goal_value.unwrap_or(2.0);
                        let z_res =
                            detect_rolling_zscore_anomaly(series, alert.rolling_window, z_thresh);
                        let iqr_res = detect_iqr_anomaly(series, alert.rolling_window, 1.5);
                        let z_hit = z_res.as_ref().is_some_and(|a| a.is_anomaly);
                        let iqr_hit = iqr_res.as_ref().is_some_and(|q| q.is_anomaly);
                        let triggered = z_hit || iqr_hit;
                        let msg = match (&z_res, &iqr_res) {
                            (Some(a), Some(q)) if triggered => format!(
                                "auto anomaly detected (z_hit={z_hit}, iqr_hit={iqr_hit}): latest={}, z={:.2}, iqr=[{:.2}, {:.2}]",
                                a.observed, a.z_score, q.lower_fence, q.upper_fence
                            ),
                            (Some(a), Some(q)) => format!(
                                "no auto anomaly: latest={} within z={:.2} (< {:.2}) and iqr=[{:.2}, {:.2}]",
                                a.observed, a.z_score, a.threshold, q.lower_fence, q.upper_fence
                            ),
                            (Some(a), None) if z_hit => format!(
                                "anomaly detected: latest={} vs baseline mean={:.2} stddev={:.2} (z={:.2} >= {:.2})",
                                a.observed, a.baseline_mean, a.baseline_stddev, a.z_score, a.threshold
                            ),
                            (Some(a), None) => format!(
                                "no anomaly: latest={} within baseline mean={:.2} stddev={:.2} (z={:.2} < {:.2})",
                                a.observed, a.baseline_mean, a.baseline_stddev, a.z_score, a.threshold
                            ),
                            _ => format!(
                                "insufficient data points for anomaly detection ({} < 3)",
                                series.len()
                            ),
                        };
                        (
                            triggered,
                            msg,
                            z_res.as_ref().map(|a| a.z_score),
                            z_res.as_ref().map(|a| a.baseline_mean),
                            z_res.as_ref().map(|a| a.baseline_stddev),
                            iqr_res.as_ref().map(|q| q.lower_fence),
                            iqr_res.as_ref().map(|q| q.upper_fence),
                        )
                    }
                };
                if g_trig {
                    any_anomaly = true;
                    chosen_obs = latest;
                    if alert.group_by_column.is_some() {
                        trig_reasons.push(format!("[{gk}] {g_reason}"));
                    } else {
                        trig_reasons.push(g_reason.clone());
                    }
                } else if non_trig_reason.is_none() {
                    non_trig_reason = Some(g_reason.clone());
                }
                groups_evaluated.push(GroupEvaluationTrace {
                    group_key: gk.clone(),
                    series_len: series.len(),
                    observed: latest,
                    previous: prev,
                    triggered: g_trig,
                    reason: g_reason,
                    z_score: z_opt,
                    baseline_mean: mean_opt,
                    baseline_stddev: std_opt,
                    iqr_lower_fence: iqr_lo,
                    iqr_upper_fence: iqr_hi,
                });
            }

            let final_reason = if any_anomaly {
                trig_reasons.join("; ")
            } else {
                non_trig_reason
                    .unwrap_or_else(|| "no numeric observations for anomaly detection".to_string())
            };
            (any_anomaly, final_reason, chosen_obs)
        }
    };

    steps.push(AlertTraceStep {
        step: "condition_eval".to_string(),
        outcome: if condition_matched {
            "matched".to_string()
        } else {
            "not_matched".to_string()
        },
        detail: reason.clone(),
    });

    // Check cooldown suppression window.
    let (cooldown_active, cooldown_remaining_secs) =
        match (alert.cooldown_secs, alert.last_triggered_at) {
            (Some(cd), Some(last)) if cd > 0 => {
                let elapsed = evaluated_at.saturating_sub(last);
                if elapsed >= 0 && elapsed < cd {
                    (true, Some(cd.saturating_sub(elapsed)))
                } else {
                    (false, Some(0))
                }
            }
            (Some(cd), None) if cd > 0 => (false, Some(0)),
            _ => (false, None),
        };

    if !condition_matched {
        let trace = AlertEvaluationTrace {
            condition: alert.condition.as_str().to_string(),
            anomaly_method: method_opt.map(|m| m.as_str().to_string()),
            rolling_window: alert.rolling_window,
            cooldown_secs: alert.cooldown_secs,
            cooldown_active,
            cooldown_remaining_secs,
            condition_matched: false,
            groups_evaluated,
            pii_fields_redacted: Vec::new(),
            evaluated_at,
            steps,
        };
        return Ok(AlertEvaluationResult {
            alert_id: alert.id,
            triggered: false,
            delivered: false,
            suppressed_by_cooldown: false,
            reason,
            row_count: dataset.row_count,
            observed_value,
            notification: None,
            trace: Some(trace),
        });
    }

    if cooldown_active {
        let rem = cooldown_remaining_secs.unwrap_or(0);
        let cd = alert.cooldown_secs.unwrap_or(0);
        let suppressed_reason = format!(
            "suppressed by cooldown ({rem}s remaining of {cd}s); underlying condition matched: {reason}"
        );
        steps.push(AlertTraceStep {
            step: "cooldown_check".to_string(),
            outcome: "suppressed".to_string(),
            detail: suppressed_reason.clone(),
        });
        let trace = AlertEvaluationTrace {
            condition: alert.condition.as_str().to_string(),
            anomaly_method: method_opt.map(|m| m.as_str().to_string()),
            rolling_window: alert.rolling_window,
            cooldown_secs: alert.cooldown_secs,
            cooldown_active: true,
            cooldown_remaining_secs: Some(rem),
            condition_matched: true,
            groups_evaluated,
            pii_fields_redacted: Vec::new(),
            evaluated_at,
            steps,
        };
        return Ok(AlertEvaluationResult {
            alert_id: alert.id,
            triggered: false,
            delivered: false,
            suppressed_by_cooldown: true,
            reason: suppressed_reason,
            row_count: dataset.row_count,
            observed_value,
            notification: None,
            trace: Some(trace),
        });
    }

    steps.push(AlertTraceStep {
        step: "cooldown_check".to_string(),
        outcome: "pass".to_string(),
        detail: "no active cooldown window".to_string(),
    });

    // Redact PII columns & inline emails/SSNs before constructing outbound payloads/attachments.
    let (redacted_ds, pii_fields_redacted) = redact_alert_dataset(dataset, &alert.pii_columns);
    steps.push(AlertTraceStep {
        step: "pii_redaction".to_string(),
        outcome: if pii_fields_redacted.is_empty() {
            "clean".to_string()
        } else {
            "redacted".to_string()
        },
        detail: if pii_fields_redacted.is_empty() {
            "no PII fields detected".to_string()
        } else {
            format!("redacted fields: {}", pii_fields_redacted.join(", "))
        },
    });

    let attachment = match alert.attachment_format {
        Some(fmt) => Some(build_alert_attachment(&alert.name, &redacted_ds, fmt)?),
        None => None,
    };

    steps.push(AlertTraceStep {
        step: "delivery".to_string(),
        outcome: "dispatching".to_string(),
        detail: format!(
            "channel={} target={}",
            alert.channel_type.as_str(),
            redact_webhook_url(&alert.channel_target)
        ),
    });

    let trace = AlertEvaluationTrace {
        condition: alert.condition.as_str().to_string(),
        anomaly_method: method_opt.map(|m| m.as_str().to_string()),
        rolling_window: alert.rolling_window,
        cooldown_secs: alert.cooldown_secs,
        cooldown_active: false,
        cooldown_remaining_secs,
        condition_matched: true,
        groups_evaluated,
        pii_fields_redacted: pii_fields_redacted.clone(),
        evaluated_at,
        steps,
    };

    let notification = AlertNotification {
        alert_id: alert.id,
        alert_name: alert.name.clone(),
        card_id: alert.card_id,
        card_name: card_name.to_string(),
        condition: alert.condition,
        channel_type: alert.channel_type,
        channel_target: alert.channel_target.clone(),
        triggered: true,
        reason: reason.clone(),
        row_count: dataset.row_count,
        observed_value,
        goal_value: alert.goal_value,
        evaluated_at,
        sample_rows: redacted_ds.data.rows.iter().take(5).cloned().collect(),
        attachment,
        pii_fields_redacted,
        trace: Some(trace.clone()),
    };

    sink.deliver(&notification)?;

    let mut returned_notif = notification;
    returned_notif.channel_target = redact_webhook_url(&returned_notif.channel_target);

    Ok(AlertEvaluationResult {
        alert_id: alert.id,
        triggered: true,
        delivered: true,
        suppressed_by_cooldown: false,
        reason,
        row_count: dataset.row_count,
        observed_value,
        notification: Some(returned_notif),
        trace: Some(trace),
    })
}

fn format_threshold_reason(
    observed: f64,
    lower: f64,
    upper: Option<f64>,
    cmp: GoalComparison,
    matched: bool,
) -> String {
    let verb = if matched { "met" } else { "did not meet" };
    match (cmp, upper) {
        (GoalComparison::Between, Some(hi)) => {
            format!("observed value {observed} {verb} between threshold [{lower}, {hi}]")
        }
        _ => format!(
            "observed value {observed} {verb} {} threshold {lower}",
            cmp.as_str()
        ),
    }
}

/// Summary of one scheduled pulse/alert tick.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScheduledAlertRun {
    pub alert_id: i64,
    pub alert_name: String,
    pub cron_schedule: Option<String>,
    pub due: bool,
    pub result: Option<AlertEvaluationResult>,
}

/// Evaluate all due scheduled alerts in `catalog` at `now_unix` against `driver`, honoring
/// RBAC/sandboxing for `user`, attaching formatted JSON/CSV/XLSX payloads, and delivering via `sink`.
pub fn evaluate_due_alerts_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    user: Option<&UserRecord>,
    now_unix: i64,
    sink: &dyn NotificationSink,
) -> Result<Vec<ScheduledAlertRun>, QueryError> {
    let alerts = catalog.list_alerts()?;
    let mut runs = Vec::with_capacity(alerts.len());

    for alert in alerts {
        if !alert.enabled {
            runs.push(ScheduledAlertRun {
                alert_id: alert.id,
                alert_name: alert.name,
                cron_schedule: alert.cron_schedule,
                due: false,
                result: None,
            });
            continue;
        }
        let is_due = match &alert.cron_schedule {
            Some(expr) if !expr.trim().is_empty() => {
                let sched = CronSchedule::parse(expr)?;
                sched.is_due(now_unix, alert.last_triggered_at)
            }
            _ => true,
        };
        if !is_due {
            runs.push(ScheduledAlertRun {
                alert_id: alert.id,
                alert_name: alert.name,
                cron_schedule: alert.cron_schedule,
                due: false,
                result: None,
            });
            continue;
        }

        let card = catalog.get_card(alert.card_id)?;
        let prepared = catalog.authorize_and_prepare_query(
            user,
            card.database_id,
            &card.dataset_query,
            driver.dialect(),
        )?;
        let dataset = driver.execute_compiled(&prepared.compiled)?;
        let eval = evaluate_alert_at(&alert, &card.name, &dataset, sink, now_unix)?;
        if let Some(obs) = eval.observed_value {
            let _ = catalog.update_alert_observed_value(alert.id, obs);
        }
        if eval.triggered {
            let _ = catalog.mark_alert_triggered_at(alert.id, now_unix);
        }
        runs.push(ScheduledAlertRun {
            alert_id: alert.id,
            alert_name: alert.name,
            cron_schedule: alert.cron_schedule,
            due: true,
            result: Some(eval),
        });
    }

    Ok(runs)
}

/// Format an alert notification as a concise, secret-redacted JSON summary for audit logging.
pub fn notification_audit_summary(n: &AlertNotification) -> Value {
    json!({
        "alert_id": n.alert_id,
        "card_id": n.card_id,
        "condition": n.condition.as_str(),
        "channel_type": n.channel_type.as_str(),
        "channel_target": redact_webhook_url(&n.channel_target),
        "row_count": n.row_count,
        "observed_value": n.observed_value,
        "pii_fields_redacted": n.pii_fields_redacted,
        "attachment_format": n.attachment.as_ref().map(|a| a.format.as_str()),
        "attachment_bytes": n.attachment.as_ref().map(|a| a.byte_len),
        "reason": n.reason,
    })
}
