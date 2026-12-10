use crate::catalog::{CardRecord, DashboardRecord, DashcardRecord};
use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Entity kind tracked in the immutable revision log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevisionEntityType {
    Card,
    Dashboard,
}

impl RevisionEntityType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Dashboard => "dashboard",
        }
    }

    pub fn from_str_entity(raw: &str) -> Result<Self, QueryError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "card" => Ok(Self::Card),
            "dashboard" => Ok(Self::Dashboard),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported revision entity type '{other}'"
            ))),
        }
    }
}

/// Immutable persisted revision snapshot of a Card or Dashboard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RevisionRecord {
    pub id: i64,
    pub entity_type: RevisionEntityType,
    pub entity_id: i64,
    pub revision_number: i64,
    pub user_id: Option<i64>,
    pub user_email: Option<String>,
    pub is_creation: bool,
    pub is_reversion: bool,
    pub reverted_from_revision: Option<i64>,
    pub message: Option<String>,
    pub diff_summary: String,
    pub changed_fields: Vec<String>,
    pub snapshot: Value,
    pub created_at: i64,
}

/// Patch payload for updating an existing Saved Question / Model (`PUT /api/card/:id`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateCardInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub collection_id: Option<Option<i64>>,
    #[serde(default)]
    pub database_id: Option<i64>,
    #[serde(default)]
    pub dataset_query: Option<Value>,
    #[serde(default)]
    pub display: Option<String>,
    #[serde(default)]
    pub visualization_settings: Option<Value>,
    #[serde(default)]
    pub is_model: Option<bool>,
    #[serde(default)]
    pub revision_message: Option<String>,
}

/// Patch payload for updating an existing Dashboard (`PUT /api/dashboard/:id`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateDashboardInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub collection_id: Option<Option<i64>>,
    #[serde(default)]
    pub parameters: Option<Vec<Value>>,
    #[serde(default)]
    pub revision_message: Option<String>,
}

/// Request payload for `POST /api/card/:id/revert` or `POST /api/dashboard/:id/revert`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct RevertEntityInput {
    /// Target revision row ID (from `RevisionRecord.id`).
    #[serde(default)]
    pub revision_id: Option<i64>,
    /// Target revision sequence number (1-based `RevisionRecord.revision_number`).
    #[serde(default)]
    pub revision_number: Option<i64>,
    /// Optional human note attached to the newly appended reversion snapshot.
    #[serde(default)]
    pub message: Option<String>,
}

/// Build a canonical, deterministic JSON snapshot of a `CardRecord` suitable for immutable storage
/// and lossless one-click rollback.
pub fn snapshot_card(card: &CardRecord) -> Value {
    json!({
        "name": card.name,
        "description": card.description,
        "collection_id": card.collection_id,
        "database_id": card.database_id,
        "dataset_query": card.dataset_query,
        "display": card.display,
        "visualization_settings": card.visualization_settings,
        "is_model": card.is_model,
    })
}

/// Build a canonical, deterministic JSON snapshot of a `DashboardRecord` (including its dashcards)
/// suitable for immutable storage and lossless one-click rollback.
pub fn snapshot_dashboard(dash: &DashboardRecord) -> Value {
    let dashcards: Vec<Value> = dash
        .dashcards
        .iter()
        .map(|dc| {
            json!({
                "card_id": dc.card_id,
                "row": dc.row,
                "col": dc.col,
                "size_x": dc.size_x,
                "size_y": dc.size_y,
                "parameter_mappings": dc.parameter_mappings,
                "visualization_settings": dc.visualization_settings,
            })
        })
        .collect();
    json!({
        "name": dash.name,
        "description": dash.description,
        "collection_id": dash.collection_id,
        "parameters": dash.parameters,
        "dashcards": dashcards,
    })
}

/// Compute a deterministic field-level diff summary and sorted list of changed fields between two
/// card snapshots.
pub fn diff_card_snapshots(before: &Value, after: &Value) -> (Vec<String>, String) {
    const FIELDS: [&str; 8] = [
        "collection_id",
        "database_id",
        "dataset_query",
        "description",
        "display",
        "is_model",
        "name",
        "visualization_settings",
    ];
    diff_named_fields(before, after, &FIELDS)
}

/// Compute a deterministic field-level diff summary and sorted list of changed fields between two
/// dashboard snapshots.
pub fn diff_dashboard_snapshots(before: &Value, after: &Value) -> (Vec<String>, String) {
    const FIELDS: [&str; 5] = [
        "collection_id",
        "dashcards",
        "description",
        "name",
        "parameters",
    ];
    diff_named_fields(before, after, &FIELDS)
}

fn diff_named_fields(before: &Value, after: &Value, fields: &[&str]) -> (Vec<String>, String) {
    let mut changed = Vec::new();
    let mut parts = Vec::new();
    for &field in fields {
        let old_v = before.get(field).unwrap_or(&Value::Null);
        let new_v = after.get(field).unwrap_or(&Value::Null);
        if old_v != new_v {
            changed.push(field.to_string());
            match (old_v, new_v) {
                (Value::String(a), Value::String(b)) if a.len() <= 64 && b.len() <= 64 => {
                    parts.push(format!("{field} ('{a}' -> '{b}')"));
                }
                (Value::Bool(a), Value::Bool(b)) => {
                    parts.push(format!("{field} ({a} -> {b})"));
                }
                (Value::Number(a), Value::Number(b)) => {
                    parts.push(format!("{field} ({a} -> {b})"));
                }
                (Value::Array(a), Value::Array(b)) if field == "dashcards" => {
                    parts.push(format!("dashcards ({} -> {} cards)", a.len(), b.len()));
                }
                _ => {
                    parts.push(field.to_string());
                }
            }
        }
    }
    let summary = if parts.is_empty() {
        "No changes".to_string()
    } else {
        format!("Updated {}", parts.join(", "))
    };
    (changed, summary)
}

/// Parse dashcards back out of an immutable dashboard revision snapshot during rollback.
pub fn parse_snapshot_dashcards(snapshot: &Value) -> Result<Vec<DashcardRecord>, QueryError> {
    let Some(arr) = snapshot.get("dashcards").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let card_id = item
            .get("card_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| QueryError::Serialization("revision dashcard missing card_id".into()))?;
        let row = item.get("row").and_then(Value::as_i64).unwrap_or(0);
        let col = item.get("col").and_then(Value::as_i64).unwrap_or(0);
        let size_x = item.get("size_x").and_then(Value::as_i64).unwrap_or(6);
        let size_y = item.get("size_y").and_then(Value::as_i64).unwrap_or(4);
        let parameter_mappings = item
            .get("parameter_mappings")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| QueryError::Serialization(e.to_string()))?
            .unwrap_or_default();
        let visualization_settings = item
            .get("visualization_settings")
            .cloned()
            .unwrap_or_else(|| json!({}));
        out.push(DashcardRecord {
            id: 0,
            dashboard_id: 0,
            card_id,
            row,
            col,
            size_x,
            size_y,
            parameter_mappings,
            visualization_settings,
        });
    }
    Ok(out)
}
