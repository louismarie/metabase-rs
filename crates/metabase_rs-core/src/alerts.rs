use crate::engine::DatasetResponse;
use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertConditionType {
    Rows,
    Goal,
}

impl AlertConditionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rows => "rows",
            Self::Goal => "goal",
        }
    }

    pub fn from_str_kind(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rows" | "has_rows" => Ok(Self::Rows),
            "goal" | "goal_value" | "threshold" => Ok(Self::Goal),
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

/// Sink for alert/pulse notification delivery (recording mock sink or real HTTP webhook sink).
pub trait NotificationSink {
    fn deliver(&self, notification: &AlertNotification) -> Result<(), QueryError>;
}

/// Thread-safe in-memory recording sink used for deterministic parity tests, email mocks, and
/// local server notification capture.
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
        let mut guard = self
            .delivered
            .lock()
            .map_err(|_| QueryError::Io("recording sink lock poisoned".into()))?;
        guard.push(notification.clone());
        Ok(())
    }
}

/// Pure-std HTTP/1.1 JSON POST webhook delivery sink (zero external HTTP client dependencies).
pub struct HttpWebhookSink {
    pub timeout: Duration,
}

impl Default for HttpWebhookSink {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
        }
    }
}

impl NotificationSink for HttpWebhookSink {
    fn deliver(&self, notification: &AlertNotification) -> Result<(), QueryError> {
        let url = notification.channel_target.trim();
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            QueryError::Io(format!(
                "HttpWebhookSink expects an http:// URL, got '{url}'"
            ))
        })?;
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };

        let payload = serde_json::to_vec(notification)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );

        let mut wire = Vec::with_capacity(req.len() + payload.len());
        wire.extend_from_slice(req.as_bytes());
        wire.extend_from_slice(&payload);

        let mut stream = TcpStream::connect(host_port)
            .map_err(|e| QueryError::Io(format!("webhook connect failed ({host_port}): {e}")))?;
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

/// Evaluate a saved alert rule against a freshly executed `DatasetResponse`, delivering a
/// structured JSON notification to `sink` whenever the rule triggers.
pub fn evaluate_alert(
    alert: &AlertRecord,
    card_name: &str,
    dataset: &DatasetResponse,
    sink: &dyn NotificationSink,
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

    let observed_value = extract_goal_observed_value(dataset);
    let (triggered, reason) = match alert.condition {
        AlertConditionType::Rows => {
            if dataset.row_count > 0 {
                (
                    true,
                    format!("query returned {} rows (> 0)", dataset.row_count),
                )
            } else {
                (false, "query returned 0 rows".to_string())
            }
        }
        AlertConditionType::Goal => {
            let threshold = alert.goal_value.ok_or_else(|| {
                QueryError::InvalidMbql("goal alert requires 'goal_value'".into())
            })?;
            match observed_value {
                Some(obs) => {
                    if alert.goal_comparison.matches(obs, threshold) {
                        (
                            true,
                            format!(
                                "observed value {obs} met {} threshold {threshold}",
                                alert.goal_comparison.as_str()
                            ),
                        )
                    } else {
                        (
                            false,
                            format!(
                                "observed value {obs} did not meet {} threshold {threshold}",
                                alert.goal_comparison.as_str()
                            ),
                        )
                    }
                }
                None => (
                    false,
                    "query returned no numeric value for goal evaluation".to_string(),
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

    let evaluated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);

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
    };

    sink.deliver(&notification)?;

    Ok(AlertEvaluationResult {
        alert_id: alert.id,
        triggered: true,
        delivered: true,
        reason,
        row_count: dataset.row_count,
        observed_value,
        notification: Some(notification),
    })
}

/// Format an alert notification as a concise JSON summary for audit logging.
pub fn notification_audit_summary(n: &AlertNotification) -> Value {
    json!({
        "alert_id": n.alert_id,
        "card_id": n.card_id,
        "channel_type": n.channel_type.as_str(),
        "channel_target": n.channel_target,
        "row_count": n.row_count,
        "observed_value": n.observed_value,
        "reason": n.reason,
    })
}
