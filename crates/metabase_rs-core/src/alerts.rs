use crate::catalog::{Catalog, UserRecord};
use crate::embed::base64_encode;
use crate::engine::{dataset_to_csv, dataset_to_json, DatasetResponse, QueryDriver};
use crate::error::QueryError;
use crate::xlsx::dataset_to_xlsx;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertConditionType {
    Rows,
    Goal,
    Anomaly,
}

impl AlertConditionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rows => "rows",
            Self::Goal => "goal",
            Self::Anomaly => "anomaly",
        }
    }

    pub fn from_str_kind(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rows" | "has_rows" => Ok(Self::Rows),
            "goal" | "goal_value" | "threshold" => Ok(Self::Goal),
            "anomaly" | "zscore" | "z_score" => Ok(Self::Anomaly),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported alert condition: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalComparison {
    Above,
    AboveOrEqual,
    Below,
    BelowOrEqual,
    Equal,
}

impl GoalComparison {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Above => "above",
            Self::AboveOrEqual => "above_or_equal",
            Self::Below => "below",
            Self::BelowOrEqual => "below_or_equal",
            Self::Equal => "equal",
        }
    }

    pub fn from_str_cmp(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "above" | "gt" | ">" => Ok(Self::Above),
            "above_or_equal" | "gte" | ">=" => Ok(Self::AboveOrEqual),
            "below" | "lt" | "<" => Ok(Self::Below),
            "below_or_equal" | "lte" | "<=" => Ok(Self::BelowOrEqual),
            "equal" | "eq" | "=" | "==" => Ok(Self::Equal),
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
    pub goal_comparison: GoalComparison,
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
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateAlertInput {
    pub name: String,
    pub card_id: i64,
    #[serde(default = "default_alert_condition")]
    pub condition: AlertConditionType,
    #[serde(default)]
    pub goal_value: Option<f64>,
    #[serde(default = "default_goal_comparison")]
    pub goal_comparison: GoalComparison,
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
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertEvaluationResult {
    pub alert_id: i64,
    pub triggered: bool,
    pub delivered: bool,
    pub reason: String,
    pub row_count: usize,
    pub observed_value: Option<f64>,
    pub notification: Option<AlertNotification>,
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

/// Extract the numeric metric series across all rows (last finite numeric column per row)
/// for deterministic anomaly detection.
pub fn extract_metric_series(dataset: &DatasetResponse) -> Vec<f64> {
    let mut series = Vec::with_capacity(dataset.data.rows.len());
    for row in &dataset.data.rows {
        let mut last_num = None;
        for cell in row {
            if let Some(n) = cell.as_f64() {
                if n.is_finite() {
                    last_num = Some(n);
                }
            }
        }
        if let Some(v) = last_num {
            series.push(v);
        }
    }
    series
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyAssessment {
    pub observed: f64,
    pub baseline_mean: f64,
    pub baseline_stddev: f64,
    pub z_score: f64,
    pub threshold: f64,
    pub is_anomaly: bool,
}

/// Deterministic Z-score anomaly detector comparing the latest series observation against all
/// prior baseline observations (`series.len() >= 3`).
pub fn detect_series_anomaly(series: &[f64], z_threshold: f64) -> Option<AnomalyAssessment> {
    if series.len() < 3 {
        return None;
    }
    let observed = *series.last()?;
    let baseline = series.get(..series.len().saturating_sub(1))?;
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

/// Deterministic alert evaluation at an explicit Unix timestamp `evaluated_at`.
pub fn evaluate_alert_at(
    alert: &AlertRecord,
    card_name: &str,
    dataset: &DatasetResponse,
    sink: &dyn NotificationSink,
    evaluated_at: i64,
) -> Result<AlertEvaluationResult, QueryError> {
    if !alert.enabled {
        return Ok(AlertEvaluationResult {
            alert_id: alert.id,
            triggered: false,
            delivered: false,
            reason: "alert is disabled".to_string(),
            row_count: dataset.row_count,
            observed_value: None,
            notification: None,
        });
    }

    let (triggered, reason, observed_value) = match alert.condition {
        AlertConditionType::Rows => {
            let obs = extract_goal_observed_value(dataset);
            if dataset.row_count > 0 {
                (
                    true,
                    format!("query returned {} rows (> 0)", dataset.row_count),
                    obs,
                )
            } else {
                (false, "query returned 0 rows".to_string(), obs)
            }
        }
        AlertConditionType::Goal => {
            let obs = extract_goal_observed_value(dataset);
            let threshold = alert.goal_value.ok_or_else(|| {
                QueryError::InvalidMbql("goal alert requires 'goal_value'".into())
            })?;
            match obs {
                Some(v) => {
                    if alert.goal_comparison.matches(v, threshold) {
                        (
                            true,
                            format!(
                                "observed value {v} met {} threshold {threshold}",
                                alert.goal_comparison.as_str()
                            ),
                            Some(v),
                        )
                    } else {
                        (
                            false,
                            format!(
                                "observed value {v} did not meet {} threshold {threshold}",
                                alert.goal_comparison.as_str()
                            ),
                            Some(v),
                        )
                    }
                }
                None => (
                    false,
                    "query returned no numeric value for goal evaluation".to_string(),
                    None,
                ),
            }
        }
        AlertConditionType::Anomaly => {
            let series = extract_metric_series(dataset);
            let z_thresh = alert.goal_value.unwrap_or(2.0);
            match detect_series_anomaly(&series, z_thresh) {
                Some(a) if a.is_anomaly => (
                    true,
                    format!(
                        "anomaly detected: latest={} vs baseline mean={:.2} stddev={:.2} (z={:.2} >= {:.2})",
                        a.observed, a.baseline_mean, a.baseline_stddev, a.z_score, a.threshold
                    ),
                    Some(a.observed),
                ),
                Some(a) => (
                    false,
                    format!(
                        "no anomaly: latest={} within baseline mean={:.2} stddev={:.2} (z={:.2} < {:.2})",
                        a.observed, a.baseline_mean, a.baseline_stddev, a.z_score, a.threshold
                    ),
                    Some(a.observed),
                ),
                None => (
                    false,
                    format!(
                        "insufficient data points for anomaly detection ({} < 3)",
                        series.len()
                    ),
                    series.last().copied(),
                ),
            }
        }
    };

    if !triggered {
        return Ok(AlertEvaluationResult {
            alert_id: alert.id,
            triggered: false,
            delivered: false,
            reason,
            row_count: dataset.row_count,
            observed_value,
            notification: None,
        });
    }

    let attachment = match alert.attachment_format {
        Some(fmt) => Some(build_alert_attachment(&alert.name, dataset, fmt)?),
        None => None,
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
        sample_rows: dataset.data.rows.iter().take(5).cloned().collect(),
        attachment,
    };

    sink.deliver(&notification)?;

    let mut returned_notif = notification;
    returned_notif.channel_target = redact_webhook_url(&returned_notif.channel_target);

    Ok(AlertEvaluationResult {
        alert_id: alert.id,
        triggered: true,
        delivered: true,
        reason,
        row_count: dataset.row_count,
        observed_value,
        notification: Some(returned_notif),
    })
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
        "channel_type": n.channel_type.as_str(),
        "channel_target": redact_webhook_url(&n.channel_target),
        "row_count": n.row_count,
        "observed_value": n.observed_value,
        "attachment_format": n.attachment.as_ref().map(|a| a.format.as_str()),
        "attachment_bytes": n.attachment.as_ref().map(|a| a.byte_len),
        "reason": n.reason,
    })
}
