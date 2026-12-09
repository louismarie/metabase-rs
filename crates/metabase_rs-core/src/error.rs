use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QueryError {
    #[error("invalid MBQL query: {0}")]
    InvalidMbql(String),

    #[error("unsupported SQL dialect: {0}")]
    UnsupportedDialect(String),

    #[error("invalid native SQL template: {0}")]
    InvalidNativeTemplate(String),

    #[error("missing required template parameter: {0}")]
    MissingRequiredParam(String),

    #[error("invalid parameter '{name}': expected {expected}, got '{value}'")]
    InvalidParamType {
        name: String,
        expected: String,
        value: String,
    },

    #[error("database execution error: {0}")]
    Database(String),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}
