use crate::dialect::Dialect;
use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum SqlValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
}

impl SqlValue {
    pub fn from_json(value: &Value) -> Result<Self, QueryError> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        Ok(Self::Int(i))
                    } else {
                        Ok(Self::Float(u as f64))
                    }
                } else if let Some(f) = n.as_f64() {
                    if f.is_finite() {
                        Ok(Self::Float(f))
                    } else {
                        Err(QueryError::InvalidMbql(
                            "non-finite numeric value is not supported".to_string(),
                        ))
                    }
                } else {
                    Err(QueryError::InvalidMbql(format!(
                        "unsupported numeric literal: {n}"
                    )))
                }
            }
            Value::String(s) => Ok(Self::Text(s.clone())),
            Value::Array(_) | Value::Object(_) => Err(QueryError::InvalidMbql(
                "complex JSON value cannot be bound directly as a scalar SQL parameter".to_string(),
            )),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => Value::Number((*i).into()),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            Self::Text(s) => Value::String(s.clone()),
        }
    }

    pub fn to_rusqlite_value(&self) -> rusqlite::types::Value {
        match self {
            Self::Null => rusqlite::types::Value::Null,
            Self::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
            Self::Int(i) => rusqlite::types::Value::Integer(*i),
            Self::Float(f) => rusqlite::types::Value::Real(*f),
            Self::Text(s) => rusqlite::types::Value::Text(s.clone()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompiledSql {
    pub dialect: Dialect,
    pub sql: String,
    pub params: Vec<SqlValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeParamType {
    Number,
    Text,
    Date,
    Dimension,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TemplateTag {
    pub name: String,
    #[serde(rename = "type", default)]
    pub param_type: Option<NativeParamType>,
    #[serde(default)]
    pub required: Option<bool>,
    #[serde(default)]
    pub default: Option<Value>,
    /// Optional Metabase Field Filter dimension reference, e.g. `["field", "status"]` or `"status"`.
    #[serde(default)]
    pub dimension: Option<Value>,
    /// Optional explicit table qualifier for Field Filter dimension tags.
    #[serde(default)]
    pub table: Option<String>,
}
