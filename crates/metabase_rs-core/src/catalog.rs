use crate::alerts::{
    AlertAttachmentFormat, AlertChannelType, AlertConditionType, AlertRecord, AnomalyMethod,
    CreateAlertInput, CronSchedule, GoalComparison,
};
use crate::cache::build_scoped_cache_key;
use crate::dialect::Dialect;
use crate::engine::{
    compile_dataset_request, extract_native_request_with_params, introspect_sqlite_connection,
    IntrospectedTable, QueryDriver,
};
use crate::error::QueryError;
use crate::masking::{
    attach_masking_ctes_to_native_sql, build_native_masking_ctes, check_native_mask_schema_bypass,
    resolve_strictest_masks, ActiveColumnMask, ColumnMaskingPolicy, MaskingStrategy,
};
use crate::mbql::{
    compile_mbql_with_ctes_and_masks, compile_pivot_mbql_with_ctes_and_masks, extract_mbql_tables,
    resolve_mbql_ids, ModelCte, ModelCteSource,
};
use crate::metrics_layer::{
    expand_semantic_mbql_with_model_tables, validate_and_normalize_metric_definition,
    validate_and_normalize_segment_definition, validate_semantic_name,
    validate_semantic_table_name, CreateMetricInput, CreateSegmentInput, ExpandedSemanticQuery,
    MetricRecord, SegmentRecord, UpdateMetricInput, UpdateSegmentInput,
};
use crate::model_persistence::{persisted_view_supports_sandboxes, PersistedModelRecord};
use crate::native::compile_native_sql_with_offset;
use crate::postgres_driver::{PostgresConfig, PostgresDriver};
use crate::revisions::{
    diff_card_snapshots, diff_dashboard_snapshots, parse_snapshot_dashcards, snapshot_card,
    snapshot_dashboard, RevertEntityInput, RevisionEntityType, RevisionRecord, UpdateCardInput,
    UpdateDashboardInput,
};
use crate::sandbox::{
    apply_mbql_sandboxes, parse_attribute_sql_value, wrap_native_sql_with_sandboxes_offset,
    ActiveSandbox, TableSandboxPolicy,
};
use crate::security::{
    analyze_native_sql, dummy_password_verify, extract_sql_identifiers, generate_session_token,
    hash_password, hash_session_token, sanitize_audit_detail, verify_password,
    verify_session_token_hash,
};
use crate::snippets::{
    expand_sql_snippets_with, validate_snippet_content, CreateSnippetInput, SqlSnippetRecord,
    UpdateSnippetInput,
};
use crate::types::CompiledSql;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ALL_USERS_GROUP_ID: i64 = 1;
pub const ADMIN_GROUP_ID: i64 = 2;
pub const NATIVE_PERMISSION_TARGET: &str = "__native__";
pub const DEFAULT_SESSION_TTL_SECS: i64 = 14 * 24 * 3600;

pub type IdNameMaps = (BTreeMap<i64, String>, BTreeMap<i64, String>);

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn title_case_ident(name: &str) -> String {
    name.split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionLevel {
    Deny,
    Read,
    Write,
}

impl PermissionLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    pub fn from_str_level(s: &str) -> Result<Self, QueryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" | "none" | "block" => Ok(Self::Deny),
            "read" | "all" | "query" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            other => Err(QueryError::InvalidMbql(format!(
                "unsupported permission level: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TablePermissionRule {
    pub group_id: i64,
    pub database_id: i64,
    pub table_name: String,
    pub access: PermissionLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabaseRecord {
    pub id: i64,
    pub name: String,
    pub engine: String,
    pub details: Value,
    pub path: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldMetadata {
    pub id: i64,
    pub table_id: i64,
    pub name: String,
    pub display_name: String,
    pub database_type: String,
    pub base_type: String,
    pub effective_type: String,
    pub semantic_type: Option<String>,
    pub fk_target_field_id: Option<i64>,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TableMetadata {
    pub id: i64,
    pub db_id: i64,
    pub schema: Option<String>,
    pub name: String,
    pub display_name: String,
    pub active: bool,
    pub row_count: i64,
    pub fields: Vec<FieldMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabaseMetadata {
    pub id: i64,
    pub name: String,
    pub engine: String,
    pub tables: Vec<TableMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserRecord {
    pub id: i64,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
    pub common_name: String,
    pub is_superuser: bool,
    pub is_active: bool,
    pub group_ids: Vec<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRecord {
    pub id: String,
    pub user_id: i64,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionGroup {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionRecord {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub color: String,
    pub parent_id: Option<i64>,
    #[serde(default)]
    pub owner_id: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CardRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub collection_id: Option<i64>,
    pub database_id: i64,
    pub dataset_query: Value,
    pub display: String,
    pub visualization_settings: Value,
    #[serde(default)]
    pub is_model: bool,
    pub creator_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateCardInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub collection_id: Option<i64>,
    #[serde(default)]
    pub database_id: Option<i64>,
    pub dataset_query: Value,
    #[serde(default = "default_display")]
    pub display: String,
    #[serde(default = "default_empty_obj")]
    pub visualization_settings: Value,
    #[serde(default)]
    pub is_model: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditLogEntry {
    pub id: i64,
    pub user_id: Option<i64>,
    pub action: String,
    pub database_id: Option<i64>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub detail: Value,
    pub status: String,
    pub duration_ms: i64,
    pub created_at: i64,
}

/// Fully authorized, ID/model-resolved, sandbox- and PII-masking-injected, and compiled query ready for execution.
#[derive(Debug, Clone)]
pub struct PreparedQuery {
    pub resolved_query: Value,
    pub compiled: CompiledSql,
    pub sandboxes: Vec<ActiveSandbox>,
    pub masks: Vec<ActiveColumnMask>,
    pub cache_key: String,
    pub sandbox_policy_hash: String,
    pub pii_mask_hash: String,
    pub referenced_tables: Vec<String>,
    pub used_persisted_models: Vec<i64>,
}

fn default_display() -> String {
    "table".to_string()
}

fn default_empty_obj() -> Value {
    json!({})
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParameterMapping {
    pub parameter_id: String,
    #[serde(default)]
    pub card_id: Option<i64>,
    pub target: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashcardRecord {
    pub id: i64,
    pub dashboard_id: i64,
    pub card_id: i64,
    pub row: i64,
    pub col: i64,
    pub size_x: i64,
    pub size_y: i64,
    pub parameter_mappings: Vec<ParameterMapping>,
    pub visualization_settings: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AddDashcardInput {
    #[serde(alias = "cardId")]
    pub card_id: i64,
    #[serde(default)]
    pub row: i64,
    #[serde(default)]
    pub col: i64,
    #[serde(default = "default_size_x", alias = "sizeX")]
    pub size_x: i64,
    #[serde(default = "default_size_y", alias = "sizeY")]
    pub size_y: i64,
    #[serde(default)]
    pub parameter_mappings: Vec<ParameterMapping>,
    #[serde(default = "default_empty_obj")]
    pub visualization_settings: Value,
}

fn default_size_x() -> i64 {
    6
}

fn default_size_y() -> i64 {
    4
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashboardRecord {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub collection_id: Option<i64>,
    pub parameters: Vec<Value>,
    pub creator_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub dashcards: Vec<DashcardRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateDashboardInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub collection_id: Option<i64>,
    #[serde(default)]
    pub parameters: Vec<Value>,
}

/// SQLite-backed Metabase metadata catalog storing attached databases, introspected schemas,
/// users, sessions, RBAC permission groups, collections, cards, and dashboards.
pub struct Catalog {
    conn: Connection,
}

impl Catalog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QueryError> {
        let conn = Connection::open(path).map_err(|e| QueryError::Database(e.to_string()))?;
        let catalog = Self { conn };
        catalog.init_schema()?;
        Ok(catalog)
    }

    pub fn in_memory() -> Result<Self, QueryError> {
        let conn = Connection::open_in_memory().map_err(|e| QueryError::Database(e.to_string()))?;
        let catalog = Self { conn };
        catalog.init_schema()?;
        Ok(catalog)
    }

    fn init_schema(&self) -> Result<(), QueryError> {
        self.conn
            .execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;
                PRAGMA foreign_keys = ON;

                BEGIN IMMEDIATE;

                CREATE TABLE IF NOT EXISTS databases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    engine TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    path TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tables (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    db_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    schema_name TEXT,
                    name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    row_count INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(db_id, name)
                );

                CREATE TABLE IF NOT EXISTS fields (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    table_id INTEGER NOT NULL REFERENCES tables(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    database_type TEXT NOT NULL,
                    base_type TEXT NOT NULL,
                    effective_type TEXT NOT NULL,
                    semantic_type TEXT,
                    fk_target_field_id INTEGER,
                    position INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(table_id, name)
                );

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    is_superuser INTEGER NOT NULL DEFAULT 0,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS permission_groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE
                );

                CREATE TABLE IF NOT EXISTS user_group_memberships (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,
                    PRIMARY KEY (user_id, group_id)
                );

                CREATE TABLE IF NOT EXISTS table_permissions (
                    group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    table_name TEXT NOT NULL,
                    access TEXT NOT NULL,
                    PRIMARY KEY (group_id, database_id, table_name)
                );

                CREATE TABLE IF NOT EXISTS collections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    slug TEXT NOT NULL UNIQUE,
                    description TEXT,
                    color TEXT NOT NULL DEFAULT '#509EE3',
                    parent_id INTEGER REFERENCES collections(id) ON DELETE SET NULL,
                    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS collection_permissions (
                    group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,
                    collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
                    access TEXT NOT NULL,
                    PRIMARY KEY (group_id, collection_id)
                );

                CREATE TABLE IF NOT EXISTS cards (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    description TEXT,
                    collection_id INTEGER REFERENCES collections(id) ON DELETE SET NULL,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    dataset_query_json TEXT NOT NULL,
                    display TEXT NOT NULL DEFAULT 'table',
                    visualization_settings_json TEXT NOT NULL DEFAULT '{}',
                    is_model INTEGER NOT NULL DEFAULT 0,
                    creator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS dashboards (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    description TEXT,
                    collection_id INTEGER REFERENCES collections(id) ON DELETE SET NULL,
                    parameters_json TEXT NOT NULL DEFAULT '[]',
                    creator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS dashboard_cards (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dashboard_id INTEGER NOT NULL REFERENCES dashboards(id) ON DELETE CASCADE,
                    card_id INTEGER NOT NULL REFERENCES cards(id) ON DELETE CASCADE,
                    row INTEGER NOT NULL DEFAULT 0,
                    col INTEGER NOT NULL DEFAULT 0,
                    size_x INTEGER NOT NULL DEFAULT 6,
                    size_y INTEGER NOT NULL DEFAULT 4,
                    parameter_mappings_json TEXT NOT NULL DEFAULT '[]',
                    visualization_settings_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS user_attributes (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    attr_key TEXT NOT NULL,
                    attr_value TEXT NOT NULL,
                    PRIMARY KEY (user_id, attr_key)
                );

                CREATE TABLE IF NOT EXISTS table_sandboxes (
                    group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    table_name TEXT NOT NULL,
                    column_name TEXT NOT NULL,
                    attribute_key TEXT NOT NULL,
                    allowed_fields_json TEXT,
                    PRIMARY KEY (group_id, database_id, table_name)
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    card_id INTEGER NOT NULL REFERENCES cards(id) ON DELETE CASCADE,
                    condition_type TEXT NOT NULL DEFAULT 'rows',
                    goal_value REAL,
                    goal_upper_value REAL,
                    goal_comparison TEXT NOT NULL DEFAULT 'above_or_equal',
                    anomaly_method TEXT,
                    rolling_window INTEGER,
                    cooldown_secs INTEGER,
                    group_by_column TEXT,
                    metric_column TEXT,
                    pii_columns_json TEXT,
                    channel_type TEXT NOT NULL DEFAULT 'webhook',
                    channel_target TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    cron_schedule TEXT,
                    attachment_format TEXT,
                    creator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL,
                    last_triggered_at INTEGER,
                    last_observed_value REAL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    action TEXT NOT NULL,
                    database_id INTEGER,
                    target_type TEXT,
                    target_id TEXT,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'ok',
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS persisted_models (
                    card_id INTEGER PRIMARY KEY REFERENCES cards(id) ON DELETE CASCADE,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    schema_name TEXT NOT NULL,
                    view_name TEXT NOT NULL,
                    state TEXT NOT NULL,
                    definition_sql TEXT NOT NULL,
                    underlying_tables_json TEXT NOT NULL DEFAULT '[]',
                    output_columns_json TEXT NOT NULL DEFAULT '[]',
                    row_count INTEGER NOT NULL DEFAULT 0,
                    persisted_at INTEGER NOT NULL,
                    refreshed_at INTEGER NOT NULL,
                    last_error TEXT,
                    storage_kind TEXT NOT NULL DEFAULT 'materialized_view',
                    refresh_count INTEGER NOT NULL DEFAULT 1,
                    duration_ms INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS sql_snippets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT,
                    content TEXT NOT NULL,
                    collection_id INTEGER REFERENCES collections(id) ON DELETE SET NULL,
                    archived INTEGER NOT NULL DEFAULT 0,
                    creator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS catalog_meta (
                    meta_key TEXT PRIMARY KEY,
                    meta_value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS column_masking_policies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    table_name TEXT NOT NULL,
                    column_name TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    salt TEXT,
                    created_at INTEGER NOT NULL,
                    UNIQUE(group_id, database_id, table_name, column_name)
                );

                CREATE TABLE IF NOT EXISTS entity_revisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_type TEXT NOT NULL,
                    entity_id INTEGER NOT NULL,
                    revision_number INTEGER NOT NULL,
                    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    user_email TEXT,
                    is_creation INTEGER NOT NULL DEFAULT 0,
                    is_reversion INTEGER NOT NULL DEFAULT 0,
                    reverted_from_revision INTEGER,
                    message TEXT,
                    diff_summary TEXT NOT NULL,
                    changed_fields_json TEXT NOT NULL DEFAULT '[]',
                    snapshot_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    UNIQUE(entity_type, entity_id, revision_number)
                );
                CREATE INDEX IF NOT EXISTS idx_entity_revisions_lookup
                    ON entity_revisions (entity_type, entity_id, revision_number DESC);

                CREATE TABLE IF NOT EXISTS semantic_segments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    description TEXT,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    table_name TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    archived INTEGER NOT NULL DEFAULT 0,
                    creator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(database_id, name)
                );

                CREATE TABLE IF NOT EXISTS semantic_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    description TEXT,
                    database_id INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
                    table_name TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    archived INTEGER NOT NULL DEFAULT 0,
                    creator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(database_id, name)
                );

                INSERT OR IGNORE INTO permission_groups (id, name) VALUES (1, 'All Users');
                INSERT OR IGNORE INTO permission_groups (id, name) VALUES (2, 'Administrators');
                INSERT OR IGNORE INTO catalog_meta (meta_key, meta_value) VALUES ('permission_graph_revision', '0');

                COMMIT;
                "#,
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        // Forward-compatible migrations for existing metadata catalogs.
        let _ = self.conn.execute(
            "ALTER TABLE cards ADD COLUMN is_model INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE collections ADD COLUMN owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL",
            [],
        );
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN cron_schedule TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN attachment_format TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN goal_upper_value REAL", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN anomaly_method TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN rolling_window INTEGER", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN cooldown_secs INTEGER", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN group_by_column TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN metric_column TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN pii_columns_json TEXT", []);
        let _ = self
            .conn
            .execute("ALTER TABLE alerts ADD COLUMN last_observed_value REAL", []);
        let _ = self.conn.execute(
            "ALTER TABLE persisted_models ADD COLUMN storage_kind TEXT NOT NULL DEFAULT 'materialized_view'",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE persisted_models ADD COLUMN refresh_count INTEGER NOT NULL DEFAULT 1",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE persisted_models ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0",
            [],
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Databases & Schema Introspection
    // -------------------------------------------------------------------------

    pub fn register_sqlite_database(
        &self,
        name: &str,
        path: &str,
    ) -> Result<DatabaseRecord, QueryError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidMbql(
                "database name cannot be empty".to_string(),
            ));
        }
        let now = now_unix_secs();
        let details = json!({ "db": path });
        let details_json = serde_json::to_string(&details)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;

        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM databases WHERE name = ?1",
                params![trimmed],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            self.conn
                .execute(
                    "UPDATE databases SET path = ?1, details_json = ?2, updated_at = ?3 WHERE id = ?4",
                    params![path, details_json, now, existing_id],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return self.get_database(existing_id);
        }

        self.conn
            .execute(
                "INSERT INTO databases (name, engine, details_json, path, created_at, updated_at)
                 VALUES (?1, 'sqlite', ?2, ?3, ?4, ?5)",
                params![trimmed, details_json, path, now, now],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        self.get_database(id)
    }

    /// Register (or update) a PostgreSQL analytics database in the metadata catalog.
    pub fn register_postgres_database(
        &self,
        name: &str,
        config: &PostgresConfig,
    ) -> Result<DatabaseRecord, QueryError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidMbql(
                "database name cannot be empty".to_string(),
            ));
        }
        let now = now_unix_secs();
        let details = config.to_details_json();
        let details_json = serde_json::to_string(&details)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let display_path = format!(
            "postgres://{}@{}:{}/{}",
            config.user, config.host, config.port, config.dbname
        );

        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM databases WHERE name = ?1",
                params![trimmed],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            self.conn
                .execute(
                    "UPDATE databases SET engine = 'postgres', path = ?1, details_json = ?2, updated_at = ?3 WHERE id = ?4",
                    params![display_path, details_json, now, existing_id],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return self.get_database(existing_id);
        }

        self.conn
            .execute(
                "INSERT INTO databases (name, engine, details_json, path, created_at, updated_at)
                 VALUES (?1, 'postgres', ?2, ?3, ?4, ?5)",
                params![trimmed, details_json, display_path, now, now],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        self.get_database(id)
    }

    /// Register (or update) any supported warehouse database (`postgres`, `sqlite`, `mysql`,
    /// `clickhouse`, `snowflake`, `bigquery`) in the metadata catalog.
    pub fn register_warehouse_database(
        &self,
        name: &str,
        engine: &str,
        path: &str,
        details: &Value,
    ) -> Result<DatabaseRecord, QueryError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(QueryError::InvalidMbql(
                "database name cannot be empty".to_string(),
            ));
        }
        let dialect = Dialect::from_name(engine)?;
        let norm_engine = dialect.to_string();
        let now = now_unix_secs();
        let details_json =
            serde_json::to_string(details).map_err(|e| QueryError::Serialization(e.to_string()))?;

        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM databases WHERE name = ?1",
                params![trimmed_name],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            self.conn
                .execute(
                    "UPDATE databases SET engine = ?1, path = ?2, details_json = ?3, updated_at = ?4 WHERE id = ?5",
                    params![norm_engine, path, details_json, now, existing_id],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return self.get_database(existing_id);
        }

        self.conn
            .execute(
                "INSERT INTO databases (name, engine, details_json, path, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![trimmed_name, norm_engine, details_json, path, now, now],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        self.get_database(id)
    }

    /// Execute `f` inside a SQLite `SAVEPOINT` for guaranteed atomic rollback on error or dry-run.
    pub fn with_savepoint<T, F>(
        &self,
        savepoint_name: &str,
        rollback_always: bool,
        f: F,
    ) -> Result<T, QueryError>
    where
        F: FnOnce() -> Result<T, QueryError>,
    {
        if savepoint_name.is_empty()
            || !savepoint_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(QueryError::InvalidMbql(format!(
                "invalid savepoint name '{savepoint_name}'"
            )));
        }
        self.conn
            .execute_batch(&format!("SAVEPOINT {savepoint_name};"))
            .map_err(|e| QueryError::Database(e.to_string()))?;

        match f() {
            Ok(val) => {
                if rollback_always {
                    self.conn
                        .execute_batch(&format!(
                            "ROLLBACK TO SAVEPOINT {savepoint_name}; RELEASE SAVEPOINT {savepoint_name};"
                        ))
                        .map_err(|e| QueryError::Database(e.to_string()))?;
                } else {
                    self.conn
                        .execute_batch(&format!("RELEASE SAVEPOINT {savepoint_name};"))
                        .map_err(|e| QueryError::Database(e.to_string()))?;
                }
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {savepoint_name}; RELEASE SAVEPOINT {savepoint_name};"
                ));
                Err(err)
            }
        }
    }

    pub fn get_database(&self, db_id: i64) -> Result<DatabaseRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name, engine, details_json, path, created_at, updated_at
                 FROM databases WHERE id = ?1",
                params![db_id],
                |row| {
                    let details_str: String = row.get(3)?;
                    let details = serde_json::from_str(&details_str).unwrap_or_else(|_| json!({}));
                    Ok(DatabaseRecord {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        engine: row.get(2)?,
                        details,
                        path: row.get(4)?,
                        created_at: row.get(5)?,
                        updated_at: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("database {db_id} not found")))
    }

    pub fn list_databases(&self) -> Result<Vec<DatabaseRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, engine, details_json, path, created_at, updated_at
                 FROM databases ORDER BY id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                let details_str: String = row.get(3)?;
                let details = serde_json::from_str(&details_str).unwrap_or_else(|_| json!({}));
                Ok(DatabaseRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    engine: row.get(2)?,
                    details,
                    path: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Auto-introspect an attached SQLite or PostgreSQL database into the metadata catalog.
    pub fn sync_database_schema(&self, db_id: i64) -> Result<DatabaseMetadata, QueryError> {
        let db = self.get_database(db_id)?;
        match db.engine.to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => {
                let target_conn =
                    Connection::open(&db.path).map_err(|e| QueryError::Database(e.to_string()))?;
                self.sync_sqlite_connection(db_id, &target_conn)
            }
            "postgres" | "postgresql" => {
                let pg_cfg = PostgresConfig::from_details(&db.details)?;
                let driver = PostgresDriver::connect_config(&pg_cfg)?;
                self.sync_postgres_driver(db_id, &driver)
            }
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported database engine for schema sync: {other}"
            ))),
        }
    }

    /// Auto-introspect an open SQLite `Connection` (file or in-memory) into the catalog.
    pub fn sync_sqlite_connection(
        &self,
        db_id: i64,
        target_conn: &Connection,
    ) -> Result<DatabaseMetadata, QueryError> {
        let tables = introspect_sqlite_connection(target_conn)?;
        self.sync_introspected_tables(db_id, &tables)
    }

    /// Auto-introspect an active `PostgresDriver` via `information_schema` + `pg_catalog`.
    pub fn sync_postgres_driver(
        &self,
        db_id: i64,
        driver: &PostgresDriver,
    ) -> Result<DatabaseMetadata, QueryError> {
        let tables = driver.introspect_tables()?;
        self.sync_introspected_tables(db_id, &tables)
    }

    /// Auto-introspect any `QueryDriver` (SQLite or PostgreSQL) into the catalog.
    pub fn sync_driver_schema(
        &self,
        db_id: i64,
        driver: &dyn QueryDriver,
    ) -> Result<DatabaseMetadata, QueryError> {
        let tables = driver.introspect_tables()?;
        self.sync_introspected_tables(db_id, &tables)
    }

    /// Persist driver-agnostic `IntrospectedTable` metadata into the catalog, resolving PK/FK
    /// relationships and Metabase semantic types (`type/PK`, `type/FK`, `type/Currency`, etc.).
    pub fn sync_introspected_tables(
        &self,
        db_id: i64,
        discovered: &[IntrospectedTable],
    ) -> Result<DatabaseMetadata, QueryError> {
        let _ = self.get_database(db_id)?;

        let table_name_set: BTreeSet<String> = discovered
            .iter()
            .map(|t| t.name.to_ascii_lowercase())
            .collect();

        let mut field_lookup: BTreeMap<(String, String), i64> = BTreeMap::new();
        let mut fk_links: Vec<(i64, String, String)> = Vec::new();

        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let sync_res: Result<(), QueryError> = (|| {
            for tbl in discovered {
                let schema_name = tbl.schema.as_deref().unwrap_or("main");
                let display_name = title_case_ident(&tbl.name);

                self.conn
                    .execute(
                        "INSERT INTO tables (db_id, schema_name, name, display_name, active, row_count)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5)
                         ON CONFLICT(db_id, name) DO UPDATE SET
                            schema_name = excluded.schema_name,
                            display_name = excluded.display_name,
                            active = 1,
                            row_count = excluded.row_count",
                        params![db_id, schema_name, tbl.name, display_name, tbl.row_count],
                    )
                    .map_err(|e| QueryError::Database(e.to_string()))?;

                let table_id: i64 = self
                    .conn
                    .query_row(
                        "SELECT id FROM tables WHERE db_id = ?1 AND name = ?2",
                        params![db_id, tbl.name],
                        |r| r.get(0),
                    )
                    .map_err(|e| QueryError::Database(e.to_string()))?;

                for col in &tbl.columns {
                    let col_display = title_case_ident(&col.name);
                    let fk_target = col
                        .fk_target
                        .clone()
                        .or_else(|| infer_implicit_fk(&col.name, &table_name_set));

                    let sample_stats = if col.base_type == "type/Text" {
                        compute_text_sample_stats(&col.sample_values)
                    } else {
                        TextSampleStats::default()
                    };

                    let semantic_type = infer_semantic_type(
                        &col.name,
                        &col.base_type,
                        col.is_pk,
                        fk_target.is_some(),
                        &sample_stats,
                    );

                    self.conn
                        .execute(
                            "INSERT INTO fields
                                (table_id, name, display_name, database_type, base_type, effective_type, semantic_type, fk_target_field_id, position)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)
                             ON CONFLICT(table_id, name) DO UPDATE SET
                                display_name = excluded.display_name,
                                database_type = excluded.database_type,
                                base_type = excluded.base_type,
                                effective_type = excluded.effective_type,
                                semantic_type = excluded.semantic_type,
                                position = excluded.position",
                            params![
                                table_id,
                                col.name,
                                col_display,
                                col.database_type,
                                col.base_type,
                                col.base_type,
                                semantic_type,
                                col.position
                            ],
                        )
                        .map_err(|e| QueryError::Database(e.to_string()))?;

                    let field_id: i64 = self
                        .conn
                        .query_row(
                            "SELECT id FROM fields WHERE table_id = ?1 AND name = ?2",
                            params![table_id, col.name],
                            |r| r.get(0),
                        )
                        .map_err(|e| QueryError::Database(e.to_string()))?;

                    field_lookup.insert(
                        (tbl.name.to_ascii_lowercase(), col.name.to_ascii_lowercase()),
                        field_id,
                    );
                    if let Some((ref_tbl, ref_col)) = fk_target {
                        fk_links.push((
                            field_id,
                            ref_tbl.to_ascii_lowercase(),
                            ref_col.to_ascii_lowercase(),
                        ));
                    }
                }
            }

            // Resolve foreign key target field IDs.
            for (field_id, ref_tbl, ref_col) in fk_links {
                if let Some(target_id) = field_lookup.get(&(ref_tbl, ref_col)) {
                    self.conn
                        .execute(
                            "UPDATE fields SET fk_target_field_id = ?1 WHERE id = ?2",
                            params![target_id, field_id],
                        )
                        .map_err(|e| QueryError::Database(e.to_string()))?;
                }
            }
            Ok(())
        })();

        match sync_res {
            Ok(()) => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| QueryError::Database(e.to_string()))?;
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        }

        self.get_database_metadata(db_id)
    }

    pub fn get_database_metadata(&self, db_id: i64) -> Result<DatabaseMetadata, QueryError> {
        let db = self.get_database(db_id)?;
        let mut tbl_stmt = self
            .conn
            .prepare(
                "SELECT id, db_id, schema_name, name, display_name, active, row_count
                 FROM tables WHERE db_id = ?1 AND active = 1 ORDER BY name ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let tbl_rows = tbl_stmt
            .query_map(params![db_id], |r| {
                Ok(TableMetadata {
                    id: r.get(0)?,
                    db_id: r.get(1)?,
                    schema: r.get(2)?,
                    name: r.get(3)?,
                    display_name: r.get(4)?,
                    active: r.get::<_, i64>(5)? != 0,
                    row_count: r.get(6)?,
                    fields: Vec::new(),
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let mut tables = Vec::new();
        for tbl_res in tbl_rows {
            let mut tbl = tbl_res.map_err(|e| QueryError::Database(e.to_string()))?;
            let mut fld_stmt = self
                .conn
                .prepare(
                    "SELECT id, table_id, name, display_name, database_type, base_type, effective_type,
                            semantic_type, fk_target_field_id, position
                     FROM fields WHERE table_id = ?1 ORDER BY position ASC, id ASC",
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let fld_rows = fld_stmt
                .query_map(params![tbl.id], |r| {
                    Ok(FieldMetadata {
                        id: r.get(0)?,
                        table_id: r.get(1)?,
                        name: r.get(2)?,
                        display_name: r.get(3)?,
                        database_type: r.get(4)?,
                        base_type: r.get(5)?,
                        effective_type: r.get(6)?,
                        semantic_type: r.get(7)?,
                        fk_target_field_id: r.get(8)?,
                        position: r.get(9)?,
                    })
                })
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for f in fld_rows {
                tbl.fields
                    .push(f.map_err(|e| QueryError::Database(e.to_string()))?);
            }
            tables.push(tbl);
        }

        Ok(DatabaseMetadata {
            id: db.id,
            name: db.name,
            engine: db.engine,
            tables,
        })
    }

    /// Retrieve full metadata (including introspected fields & semantic types) for a single table by ID.
    pub fn get_table_metadata(&self, table_id: i64) -> Result<TableMetadata, QueryError> {
        let mut tbl = self
            .conn
            .query_row(
                "SELECT id, db_id, schema_name, name, display_name, active, row_count
                 FROM tables WHERE id = ?1 AND active = 1",
                params![table_id],
                |r| {
                    Ok(TableMetadata {
                        id: r.get(0)?,
                        db_id: r.get(1)?,
                        schema: r.get(2)?,
                        name: r.get(3)?,
                        display_name: r.get(4)?,
                        active: r.get::<_, i64>(5)? != 0,
                        row_count: r.get(6)?,
                        fields: Vec::new(),
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("table {table_id} not found")))?;

        let mut fld_stmt = self
            .conn
            .prepare(
                "SELECT id, table_id, name, display_name, database_type, base_type, effective_type,
                        semantic_type, fk_target_field_id, position
                 FROM fields WHERE table_id = ?1 ORDER BY position ASC, id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let fld_rows = fld_stmt
            .query_map(params![tbl.id], |r| {
                Ok(FieldMetadata {
                    id: r.get(0)?,
                    table_id: r.get(1)?,
                    name: r.get(2)?,
                    display_name: r.get(3)?,
                    database_type: r.get(4)?,
                    base_type: r.get(5)?,
                    effective_type: r.get(6)?,
                    semantic_type: r.get(7)?,
                    fk_target_field_id: r.get(8)?,
                    position: r.get(9)?,
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        for f in fld_rows {
            tbl.fields
                .push(f.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(tbl)
    }

    /// Return `(table_id -> table_name, field_id -> field_name)` lookup maps for resolving numeric
    /// Metabase MBQL IDs against the introspected catalog.
    pub fn id_maps_for_database(&self, db_id: i64) -> Result<IdNameMaps, QueryError> {
        let meta = self.get_database_metadata(db_id)?;
        let mut table_names = BTreeMap::new();
        let mut field_names = BTreeMap::new();
        for t in meta.tables {
            table_names.insert(t.id, t.name);
            for f in t.fields {
                field_names.insert(f.id, f.name);
            }
        }
        Ok((table_names, field_names))
    }

    // -------------------------------------------------------------------------
    // Users & Sessions
    // -------------------------------------------------------------------------

    pub fn create_user(
        &self,
        email: &str,
        first_name: &str,
        last_name: &str,
        password: &str,
        is_superuser: bool,
    ) -> Result<UserRecord, QueryError> {
        let norm_email = email.trim().to_ascii_lowercase();
        if norm_email.is_empty() || !norm_email.contains('@') {
            return Err(QueryError::InvalidMbql(
                "valid email address is required".to_string(),
            ));
        }
        let hash = hash_password(password)?;
        let now = now_unix_secs();

        let insert_res = self.conn.execute(
            "INSERT INTO users (email, first_name, last_name, password_hash, is_superuser, is_active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![
                norm_email,
                first_name.trim(),
                last_name.trim(),
                hash,
                if is_superuser { 1i64 } else { 0i64 },
                now
            ],
        );
        if let Err(err) = insert_res {
            let msg = err.to_string();
            if msg.contains("UNIQUE") {
                return Err(QueryError::Conflict(format!(
                    "user '{norm_email}' already exists"
                )));
            }
            return Err(QueryError::Database(msg));
        }

        let user_id = self.conn.last_insert_rowid();
        self.add_user_to_group(user_id, ALL_USERS_GROUP_ID)?;
        if is_superuser {
            self.add_user_to_group(user_id, ADMIN_GROUP_ID)?;
        }
        self.get_user(user_id)
    }

    pub fn ensure_admin_user(&self, email: &str, password: &str) -> Result<UserRecord, QueryError> {
        let norm_email = email.trim().to_ascii_lowercase();
        if let Some(id) = self
            .conn
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![norm_email],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            return self.get_user(id);
        }
        self.create_user(&norm_email, "Admin", "User", password, true)
    }

    pub fn get_user(&self, user_id: i64) -> Result<UserRecord, QueryError> {
        let row_opt = self
            .conn
            .query_row(
                "SELECT id, email, first_name, last_name, is_superuser, is_active, created_at
                 FROM users WHERE id = ?1",
                params![user_id],
                |r| {
                    let first: String = r.get(2)?;
                    let last: String = r.get(3)?;
                    let common = format!("{first} {last}").trim().to_string();
                    Ok(UserRecord {
                        id: r.get(0)?,
                        email: r.get(1)?,
                        first_name: first,
                        last_name: last,
                        common_name: common,
                        is_superuser: r.get::<_, i64>(4)? != 0,
                        is_active: r.get::<_, i64>(5)? != 0,
                        group_ids: Vec::new(),
                        created_at: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let mut user =
            row_opt.ok_or_else(|| QueryError::NotFound(format!("user {user_id} not found")))?;
        user.group_ids = self.get_user_group_ids(user.id)?;
        Ok(user)
    }

    pub fn list_users(&self) -> Result<Vec<UserRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM users ORDER BY id ASC")
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for id in ids {
            let uid = id.map_err(|e| QueryError::Database(e.to_string()))?;
            out.push(self.get_user(uid)?);
        }
        Ok(out)
    }

    pub fn authenticate(
        &self,
        email: &str,
        password: &str,
        ttl_secs: i64,
    ) -> Result<SessionRecord, QueryError> {
        self.authenticate_with_exact_ttl(email, password, ttl_secs.max(60))
    }

    /// Authenticate with an exact session TTL in seconds (useful for short-lived tokens and
    /// deterministic expiration testing). Runs constant-time PBKDF2 even when the email does not
    /// exist to prevent user-enumeration timing leaks, and persists only the SHA-256 token hash.
    pub fn authenticate_with_exact_ttl(
        &self,
        email: &str,
        password: &str,
        ttl_secs: i64,
    ) -> Result<SessionRecord, QueryError> {
        let norm_email = email.trim().to_ascii_lowercase();
        let found: Option<(i64, String, i64)> = self
            .conn
            .query_row(
                "SELECT id, password_hash, is_active FROM users WHERE email = ?1",
                params![norm_email],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let Some((user_id, stored_hash, is_active)) = found else {
            dummy_password_verify(password);
            return Err(QueryError::Unauthorized(
                "invalid email or password".to_string(),
            ));
        };
        if is_active == 0 {
            dummy_password_verify(password);
            return Err(QueryError::Unauthorized(
                "invalid email or password".to_string(),
            ));
        }
        if !verify_password(password, &stored_hash) {
            return Err(QueryError::Unauthorized(
                "invalid email or password".to_string(),
            ));
        }

        let token = generate_session_token();
        let token_hash = hash_session_token(&token);
        let now = now_unix_secs();
        let expires_at = now.saturating_add(ttl_secs);
        self.conn
            .execute(
                "INSERT INTO sessions (id, user_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![token_hash, user_id, now, expires_at],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        Ok(SessionRecord {
            id: token,
            user_id,
            created_at: now,
            expires_at,
        })
    }

    pub fn get_session_with_user(&self, token: &str) -> Result<(UserRecord, i64), QueryError> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(QueryError::Unauthorized(
                "missing session token".to_string(),
            ));
        }
        let token_hash = hash_session_token(trimmed);
        let row_opt: Option<(String, i64, i64)> = self
            .conn
            .query_row(
                "SELECT id, user_id, expires_at FROM sessions WHERE id = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let Some((stored_hash, user_id, expires_at)) = row_opt else {
            return Err(QueryError::Unauthorized(
                "invalid session token".to_string(),
            ));
        };
        if !verify_session_token_hash(trimmed, &stored_hash) {
            return Err(QueryError::Unauthorized(
                "invalid session token".to_string(),
            ));
        }
        if now_unix_secs() >= expires_at {
            let _ = self.revoke_session(trimmed);
            return Err(QueryError::Unauthorized("session expired".to_string()));
        }
        let user = self.get_user(user_id)?;
        if !user.is_active {
            return Err(QueryError::Unauthorized(
                "user account disabled".to_string(),
            ));
        }
        Ok((user, expires_at))
    }

    pub fn get_user_by_session(&self, token: &str) -> Result<UserRecord, QueryError> {
        let (user, _) = self.get_session_with_user(token)?;
        Ok(user)
    }

    pub fn revoke_session(&self, token: &str) -> Result<(), QueryError> {
        let token_hash = hash_session_token(token);
        self.conn
            .execute("DELETE FROM sessions WHERE id = ?1", params![token_hash])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn revoke_all_user_sessions(&self, user_id: i64) -> Result<usize, QueryError> {
        let n = self
            .conn
            .execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(n)
    }

    pub fn purge_expired_sessions(&self) -> Result<usize, QueryError> {
        let now = now_unix_secs();
        let n = self
            .conn
            .execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(n)
    }

    pub fn count_active_sessions(&self) -> Result<u64, QueryError> {
        let now = now_unix_secs();
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE expires_at > ?1",
                params![now],
                |r| r.get(0),
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(u64::try_from(count.max(0)).unwrap_or(0))
    }

    pub fn set_user_active(&self, user_id: i64, active: bool) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute(
                "UPDATE users SET is_active = ?1 WHERE id = ?2",
                params![if active { 1i64 } else { 0i64 }, user_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("user {user_id} not found")));
        }
        if !active {
            let _ = self.revoke_all_user_sessions(user_id);
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Permission Groups & RBAC Enforcement
    // -------------------------------------------------------------------------

    pub fn create_group(&self, name: &str) -> Result<PermissionGroup, QueryError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidMbql(
                "group name cannot be empty".to_string(),
            ));
        }
        let res = self.conn.execute(
            "INSERT INTO permission_groups (name) VALUES (?1)",
            params![trimmed],
        );
        if let Err(err) = res {
            let msg = err.to_string();
            if msg.contains("UNIQUE") {
                return Err(QueryError::Conflict(format!(
                    "group '{trimmed}' already exists"
                )));
            }
            return Err(QueryError::Database(msg));
        }
        let id = self.conn.last_insert_rowid();
        Ok(PermissionGroup {
            id,
            name: trimmed.to_string(),
        })
    }

    pub fn list_groups(&self) -> Result<Vec<PermissionGroup>, QueryError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name FROM permission_groups ORDER BY id ASC")
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PermissionGroup {
                    id: r.get(0)?,
                    name: r.get(1)?,
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn add_user_to_group(&self, user_id: i64, group_id: i64) -> Result<(), QueryError> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO user_group_memberships (user_id, group_id) VALUES (?1, ?2)",
                params![user_id, group_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn remove_user_from_group(&self, user_id: i64, group_id: i64) -> Result<(), QueryError> {
        self.conn
            .execute(
                "DELETE FROM user_group_memberships WHERE user_id = ?1 AND group_id = ?2",
                params![user_id, group_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn get_user_group_ids(&self, user_id: i64) -> Result<Vec<i64>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT group_id FROM user_group_memberships WHERE user_id = ?1 ORDER BY group_id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id], |r| r.get::<_, i64>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Grant or deny table-level permission for a group on a database (`table_name` can be `"*"`
    /// for all tables, a specific table name, or `NATIVE_PERMISSION_TARGET`).
    pub fn set_table_permission(
        &self,
        group_id: i64,
        database_id: i64,
        table_name: &str,
        level: PermissionLevel,
    ) -> Result<(), QueryError> {
        let norm_table = table_name.trim().to_ascii_lowercase();
        self.conn
            .execute(
                "INSERT INTO table_permissions (group_id, database_id, table_name, access)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(group_id, database_id, table_name) DO UPDATE SET access = excluded.access",
                params![group_id, database_id, norm_table, level.as_str()],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn set_native_permission(
        &self,
        group_id: i64,
        database_id: i64,
        level: PermissionLevel,
    ) -> Result<(), QueryError> {
        self.set_table_permission(group_id, database_id, NATIVE_PERMISSION_TARGET, level)
    }

    /// Resolve the effective permission of `user` for `(database_id, target_table)`.
    /// Precedence:
    /// 1. Superusers / `Administrators` group -> `Write`
    /// 2. Explicit `Deny` on exact table across any user group -> `Deny`
    /// 3. Highest explicit permission on exact table (`Write` > `Read`)
    /// 4. Explicit `Deny` on `"*"` wildcard -> `Deny`
    /// 5. Highest wildcard permission (`Write` > `Read`)
    /// 6. Default -> `Deny`
    pub fn effective_table_permission(
        &self,
        user: &UserRecord,
        database_id: i64,
        table_name: &str,
    ) -> Result<PermissionLevel, QueryError> {
        if user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID) {
            return Ok(PermissionLevel::Write);
        }
        if user.group_ids.is_empty() {
            return Ok(PermissionLevel::Deny);
        }

        let norm_table = table_name.trim().to_ascii_lowercase();
        let mut exact_levels = Vec::new();
        let mut wildcard_levels = Vec::new();

        for &gid in &user.group_ids {
            if let Some(level_str) = self
                .conn
                .query_row(
                    "SELECT access FROM table_permissions
                     WHERE group_id = ?1 AND database_id = ?2 AND table_name = ?3",
                    params![gid, database_id, norm_table],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| QueryError::Database(e.to_string()))?
            {
                exact_levels.push(PermissionLevel::from_str_level(&level_str)?);
            }

            if norm_table != NATIVE_PERMISSION_TARGET {
                if let Some(level_str) = self
                    .conn
                    .query_row(
                        "SELECT access FROM table_permissions
                         WHERE group_id = ?1 AND database_id = ?2 AND table_name = '*'",
                        params![gid, database_id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(|e| QueryError::Database(e.to_string()))?
                {
                    wildcard_levels.push(PermissionLevel::from_str_level(&level_str)?);
                }
            }
        }

        if !exact_levels.is_empty() {
            if exact_levels.contains(&PermissionLevel::Deny) {
                return Ok(PermissionLevel::Deny);
            }
            if exact_levels.contains(&PermissionLevel::Write) {
                return Ok(PermissionLevel::Write);
            }
            return Ok(PermissionLevel::Read);
        }

        if !wildcard_levels.is_empty() {
            if wildcard_levels.contains(&PermissionLevel::Deny) {
                return Ok(PermissionLevel::Deny);
            }
            if wildcard_levels.contains(&PermissionLevel::Write) {
                return Ok(PermissionLevel::Write);
            }
            return Ok(PermissionLevel::Read);
        }

        Ok(PermissionLevel::Deny)
    }

    /// Enforce table-level RBAC (and SQL write/multi-statement safety) BEFORE executing any MBQL
    /// or native SQL query. Returns the ID-resolved query JSON ready for compilation.
    pub fn authorize_and_resolve_query(
        &self,
        user: &UserRecord,
        database_id: i64,
        query_req: &Value,
    ) -> Result<Value, QueryError> {
        let (table_ids, field_ids) = self.id_maps_for_database(database_id)?;
        let resolved = resolve_mbql_ids(query_req, &table_ids, &field_ids);

        let obj = resolved.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("dataset query payload must be a JSON object".into())
        })?;
        let is_native = obj.get("type").and_then(Value::as_str) == Some("native")
            || obj.contains_key("native")
            || obj.contains_key("native_sql");

        if is_native {
            let expanded_req = self.expand_snippets_in_native_request(&resolved, Some(user))?;
            let compiled = compile_dataset_request(&expanded_req, Dialect::Sqlite)?;
            let analysis = analyze_native_sql(&compiled.sql);

            if analysis.has_multiple_statements {
                return Err(QueryError::Forbidden(
                    "multiple SQL statements are not allowed".to_string(),
                ));
            }

            if user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID) {
                return Ok(resolved);
            }

            let native_perm =
                self.effective_table_permission(user, database_id, NATIVE_PERMISSION_TARGET)?;
            if native_perm == PermissionLevel::Deny {
                return Err(QueryError::Forbidden(format!(
                    "user '{}' does not have native SQL permission on database {database_id}",
                    user.email
                )));
            }
            if analysis.is_write_or_ddl && native_perm != PermissionLevel::Write {
                return Err(QueryError::Forbidden(
                    "write/DDL SQL statements require write permission".to_string(),
                ));
            }

            let required = if analysis.is_write_or_ddl {
                PermissionLevel::Write
            } else {
                PermissionLevel::Read
            };

            for tbl in &analysis.tables {
                let perm = self.effective_table_permission(user, database_id, tbl)?;
                if perm < required {
                    return Err(QueryError::Forbidden(format!(
                        "user '{}' denied {} access to table '{tbl}'",
                        user.email,
                        required.as_str()
                    )));
                }
            }
            Ok(resolved)
        } else {
            if user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID) {
                return Ok(resolved);
            }
            let tables = extract_mbql_tables(&resolved);
            if tables.is_empty() {
                return Err(QueryError::Forbidden(
                    "MBQL query does not reference an authorized table".to_string(),
                ));
            }
            for tbl in &tables {
                let perm = self.effective_table_permission(user, database_id, tbl)?;
                if perm < PermissionLevel::Read {
                    return Err(QueryError::Forbidden(format!(
                        "user '{}' denied read access to table '{tbl}'",
                        user.email
                    )));
                }
            }
            Ok(resolved)
        }
    }

    // -------------------------------------------------------------------------
    // Collections
    // -------------------------------------------------------------------------

    pub fn create_collection(
        &self,
        name: &str,
        description: Option<&str>,
        color: Option<&str>,
        parent_id: Option<i64>,
    ) -> Result<CollectionRecord, QueryError> {
        self.create_collection_with_owner(name, description, color, parent_id, None)
    }

    pub fn create_personal_collection(
        &self,
        owner_id: i64,
        name: &str,
        description: Option<&str>,
        color: Option<&str>,
    ) -> Result<CollectionRecord, QueryError> {
        let _ = self.get_user(owner_id)?;
        self.create_collection_with_owner(name, description, color, None, Some(owner_id))
    }

    pub fn create_collection_with_owner(
        &self,
        name: &str,
        description: Option<&str>,
        color: Option<&str>,
        parent_id: Option<i64>,
        owner_id: Option<i64>,
    ) -> Result<CollectionRecord, QueryError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidMbql(
                "collection name cannot be empty".to_string(),
            ));
        }
        let slug: String = trimmed
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let now = now_unix_secs();
        let col_color = color.unwrap_or("#509EE3");

        let res = self.conn.execute(
            "INSERT INTO collections (name, slug, description, color, parent_id, owner_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![trimmed, slug, description, col_color, parent_id, owner_id, now],
        );
        if let Err(err) = res {
            let msg = err.to_string();
            if msg.contains("UNIQUE") {
                return Err(QueryError::Conflict(format!(
                    "collection '{trimmed}' already exists"
                )));
            }
            return Err(QueryError::Database(msg));
        }
        let id = self.conn.last_insert_rowid();
        self.get_collection(id)
    }

    pub fn get_collection(&self, id: i64) -> Result<CollectionRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name, slug, description, color, parent_id, owner_id, created_at
                 FROM collections WHERE id = ?1",
                params![id],
                |r| {
                    Ok(CollectionRecord {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        slug: r.get(2)?,
                        description: r.get(3)?,
                        color: r.get(4)?,
                        parent_id: r.get(5)?,
                        owner_id: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("collection {id} not found")))
    }

    pub fn list_collections(&self) -> Result<Vec<CollectionRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, slug, description, color, parent_id, owner_id, created_at
                 FROM collections ORDER BY id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(CollectionRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    slug: r.get(2)?,
                    description: r.get(3)?,
                    color: r.get(4)?,
                    parent_id: r.get(5)?,
                    owner_id: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Grant or deny a permission group access to a collection (`none`/`deny`, `read`, `write`).
    /// Once any group permission is configured on a collection (or an ancestor), groups without an
    /// explicit grant fail closed (`Deny`), turning the collection hierarchy into a private tree.
    pub fn set_collection_permission(
        &self,
        group_id: i64,
        collection_id: i64,
        level: PermissionLevel,
    ) -> Result<(), QueryError> {
        let _ = self.get_collection(collection_id)?;
        self.conn
            .execute(
                "INSERT INTO collection_permissions (group_id, collection_id, access)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(group_id, collection_id) DO UPDATE SET access = excluded.access",
                params![group_id, collection_id, level.as_str()],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        self.bump_permission_graph_revision()?;
        Ok(())
    }

    pub fn permission_graph_revision(&self) -> Result<i64, QueryError> {
        let val: Option<String> = self
            .conn
            .query_row(
                "SELECT meta_value FROM catalog_meta WHERE meta_key = 'permission_graph_revision'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(val.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0))
    }

    fn bump_permission_graph_revision(&self) -> Result<i64, QueryError> {
        let next = self.permission_graph_revision()?.saturating_add(1);
        self.conn
            .execute(
                "INSERT INTO catalog_meta (meta_key, meta_value) VALUES ('permission_graph_revision', ?1)
                 ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
                params![next.to_string()],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(next)
    }

    pub fn list_all_collection_permissions(
        &self,
    ) -> Result<Vec<(i64, i64, PermissionLevel)>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT group_id, collection_id, access
                 FROM collection_permissions
                 ORDER BY group_id ASC, collection_id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let (gid, cid, acc) = r.map_err(|e| QueryError::Database(e.to_string()))?;
            out.push((gid, cid, PermissionLevel::from_str_level(&acc)?));
        }
        Ok(out)
    }

    /// Atomically apply Collection Permission Graph updates with optimistic revision locking.
    pub fn apply_collection_permission_graph(
        &self,
        expected_revision: i64,
        entries: &[(i64, i64, PermissionLevel)],
    ) -> Result<i64, QueryError> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let apply_res: Result<i64, QueryError> = (|| {
            let current = self.permission_graph_revision()?;
            if current != expected_revision {
                return Err(QueryError::Conflict(format!(
                    "permission graph revision mismatch: expected {expected_revision}, current is {current}"
                )));
            }
            for &(gid, cid, level) in entries {
                self.conn
                    .execute(
                        "INSERT INTO collection_permissions (group_id, collection_id, access)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(group_id, collection_id) DO UPDATE SET access = excluded.access",
                        params![gid, cid, level.as_str()],
                    )
                    .map_err(|e| QueryError::Database(e.to_string()))?;
            }
            self.bump_permission_graph_revision()
        })();

        match apply_res {
            Ok(new_rev) => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| QueryError::Database(e.to_string()))?;
                Ok(new_rev)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// Resolve a single group's hierarchical permission on `collection_id`, walking parent
    /// collections (`collection -> parent -> ...`) with explicit child overrides and fail-closed
    /// inheritance whenever any collection in the ancestry chain has explicit permissions.
    pub fn effective_group_collection_permission(
        &self,
        group_id: i64,
        collection_id: i64,
    ) -> Result<PermissionLevel, QueryError> {
        if group_id == ADMIN_GROUP_ID {
            return Ok(PermissionLevel::Write);
        }
        let mut cur_id = Some(collection_id);
        let mut visited = BTreeSet::new();
        let mut restricted_in_chain = false;
        let mut depth = 0usize;

        while let Some(cid) = cur_id {
            if depth >= 32 || !visited.insert(cid) {
                break;
            }
            depth += 1;
            let col = self.get_collection(cid)?;
            if let Some(level_str) = self
                .conn
                .query_row(
                    "SELECT access FROM collection_permissions
                     WHERE group_id = ?1 AND collection_id = ?2",
                    params![group_id, cid],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| QueryError::Database(e.to_string()))?
            {
                return PermissionLevel::from_str_level(&level_str);
            }
            let total_rules: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM collection_permissions WHERE collection_id = ?1",
                    params![cid],
                    |r| r.get(0),
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            if total_rules > 0 {
                restricted_in_chain = true;
            }
            cur_id = col.parent_id;
        }

        if restricted_in_chain {
            Ok(PermissionLevel::Deny)
        } else {
            Ok(PermissionLevel::Write)
        }
    }

    pub fn effective_collection_permission(
        &self,
        user: &UserRecord,
        collection_id: i64,
    ) -> Result<PermissionLevel, QueryError> {
        if user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID) {
            return Ok(PermissionLevel::Write);
        }

        // Check personal collection ownership across the entire ancestry chain.
        let mut cur_id = Some(collection_id);
        let mut visited = BTreeSet::new();
        let mut depth = 0usize;
        while let Some(cid) = cur_id {
            if depth >= 32 || !visited.insert(cid) {
                break;
            }
            depth += 1;
            let col = self.get_collection(cid)?;
            if let Some(owner_id) = col.owner_id {
                return if owner_id == user.id {
                    Ok(PermissionLevel::Write)
                } else {
                    Ok(PermissionLevel::Deny)
                };
            }
            cur_id = col.parent_id;
        }

        if user.group_ids.is_empty() {
            return Ok(PermissionLevel::Deny);
        }

        // Additive across groups (Write > Read > Deny/None), matching Metabase's Permission Graph
        // where `All Users` may be `none` while a team group grants `read` or `write`.
        let mut best = PermissionLevel::Deny;
        for &gid in &user.group_ids {
            let level = self.effective_group_collection_permission(gid, collection_id)?;
            if level > best {
                best = level;
            }
        }
        Ok(best)
    }

    pub fn authorize_collection_access(
        &self,
        user: Option<&UserRecord>,
        collection_id: Option<i64>,
        required: PermissionLevel,
    ) -> Result<(), QueryError> {
        let (Some(u), Some(cid)) = (user, collection_id) else {
            return Ok(());
        };
        let perm = self.effective_collection_permission(u, cid)?;
        if perm < required {
            return Err(QueryError::Forbidden(format!(
                "user '{}' denied {} access to private collection {cid}",
                u.email,
                required.as_str()
            )));
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Cards (Saved Questions)
    // -------------------------------------------------------------------------

    pub fn create_card(
        &self,
        input: &CreateCardInput,
        creator_id: Option<i64>,
    ) -> Result<CardRecord, QueryError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidMbql(
                "card name cannot be empty".to_string(),
            ));
        }
        let database_id = input
            .database_id
            .or_else(|| input.dataset_query.get("database").and_then(Value::as_i64))
            .unwrap_or(1);
        let _ = self.get_database(database_id)?;

        let dq_json = serde_json::to_string(&input.dataset_query)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let viz_json = serde_json::to_string(&input.visualization_settings)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO cards
                    (name, description, collection_id, database_id, dataset_query_json, display, visualization_settings_json, is_model, creator_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    name,
                    input.description,
                    input.collection_id,
                    database_id,
                    dq_json,
                    input.display,
                    viz_json,
                    if input.is_model { 1i64 } else { 0i64 },
                    creator_id,
                    now,
                    now
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        let card = self.get_card(id)?;
        let actor_email = creator_id.and_then(|uid| self.get_user(uid).ok().map(|u| u.email));
        let snap = snapshot_card(&card);
        let _ = self.insert_revision_snapshot(
            RevisionEntityType::Card,
            card.id,
            creator_id,
            actor_email.as_deref(),
            true,
            false,
            None,
            None,
            &format!("Created card '{}'", card.name),
            &[
                "database_id".to_string(),
                "dataset_query".to_string(),
                "display".to_string(),
                "name".to_string(),
            ],
            &snap,
        )?;
        Ok(card)
    }

    pub fn get_card(&self, id: i64) -> Result<CardRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name, description, collection_id, database_id, dataset_query_json,
                        display, visualization_settings_json, is_model, creator_id, created_at, updated_at
                 FROM cards WHERE id = ?1",
                params![id],
                |r| {
                    let dq_str: String = r.get(5)?;
                    let viz_str: String = r.get(7)?;
                    Ok(CardRecord {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        collection_id: r.get(3)?,
                        database_id: r.get(4)?,
                        dataset_query: serde_json::from_str(&dq_str).unwrap_or_else(|_| json!({})),
                        display: r.get(6)?,
                        visualization_settings: serde_json::from_str(&viz_str)
                            .unwrap_or_else(|_| json!({})),
                        is_model: r.get::<_, i64>(8)? != 0,
                        creator_id: r.get(9)?,
                        created_at: r.get(10)?,
                        updated_at: r.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("card {id} not found")))
    }

    pub fn list_models(&self) -> Result<Vec<CardRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM cards WHERE is_model = 1 ORDER BY id ASC")
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for id in ids {
            out.push(self.get_card(id.map_err(|e| QueryError::Database(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn list_cards(&self, collection_id: Option<i64>) -> Result<Vec<CardRecord>, QueryError> {
        let mut out = Vec::new();
        if let Some(cid) = collection_id {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM cards WHERE collection_id = ?1 ORDER BY id ASC")
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ids = stmt
                .query_map(params![cid], |r| r.get::<_, i64>(0))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for id in ids {
                out.push(self.get_card(id.map_err(|e| QueryError::Database(e.to_string()))?)?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM cards ORDER BY id ASC")
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ids = stmt
                .query_map([], |r| r.get::<_, i64>(0))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for id in ids {
                out.push(self.get_card(id.map_err(|e| QueryError::Database(e.to_string()))?)?);
            }
        }
        Ok(out)
    }

    pub fn delete_card(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM cards WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("card {id} not found")));
        }
        Ok(())
    }

    /// Update an existing Saved Question / Model and append an immutable revision snapshot with
    /// deterministic field-level diff summary and audit log entry.
    pub fn update_card(
        &self,
        id: i64,
        input: &UpdateCardInput,
        actor: Option<&UserRecord>,
    ) -> Result<(CardRecord, RevisionRecord), QueryError> {
        let existing = self.get_card(id)?;
        let is_admin =
            actor.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));

        if let Some(u) = actor {
            if !is_admin {
                let allowed = match existing.collection_id {
                    Some(cid) => {
                        self.effective_collection_permission(u, cid)? >= PermissionLevel::Write
                    }
                    None => existing.creator_id == Some(u.id),
                };
                if !allowed {
                    let _ = self.record_audit_event(
                        Some(u.id),
                        "card.update.denied",
                        Some(existing.database_id),
                        Some("card"),
                        Some(&id.to_string()),
                        &json!({"collection_id": existing.collection_id}),
                        "forbidden",
                        0,
                    );
                    return Err(QueryError::Forbidden(format!(
                        "user '{}' does not have write permission to update card {id}",
                        u.email
                    )));
                }
                if let Some(Some(target_cid)) = input.collection_id {
                    let target_perm = self.effective_collection_permission(u, target_cid)?;
                    if target_perm < PermissionLevel::Write {
                        let _ = self.record_audit_event(
                            Some(u.id),
                            "card.update.denied",
                            Some(existing.database_id),
                            Some("card"),
                            Some(&id.to_string()),
                            &json!({"target_collection_id": target_cid}),
                            "forbidden",
                            0,
                        );
                        return Err(QueryError::Forbidden(format!(
                            "user '{}' does not have write permission on target collection {target_cid}",
                            u.email
                        )));
                    }
                }
            }
        }

        let new_name = match &input.name {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.is_empty() {
                    return Err(QueryError::InvalidMbql(
                        "card name cannot be empty".to_string(),
                    ));
                }
                trimmed.to_string()
            }
            None => existing.name.clone(),
        };
        let new_description = match &input.description {
            Some(d) => d.clone(),
            None => existing.description.clone(),
        };
        let new_collection_id = match input.collection_id {
            Some(cid) => cid,
            None => existing.collection_id,
        };
        let new_database_id = match input.database_id {
            Some(db_id) => {
                let _ = self.get_database(db_id)?;
                db_id
            }
            None => existing.database_id,
        };
        let new_dataset_query = input
            .dataset_query
            .clone()
            .unwrap_or_else(|| existing.dataset_query.clone());
        let new_display = input
            .display
            .clone()
            .unwrap_or_else(|| existing.display.clone());
        let new_viz = input
            .visualization_settings
            .clone()
            .unwrap_or_else(|| existing.visualization_settings.clone());
        let new_is_model = input.is_model.unwrap_or(existing.is_model);

        let before_snap = snapshot_card(&existing);
        let dq_json = serde_json::to_string(&new_dataset_query)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let viz_json = serde_json::to_string(&new_viz)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "UPDATE cards
                 SET name = ?1, description = ?2, collection_id = ?3, database_id = ?4,
                     dataset_query_json = ?5, display = ?6, visualization_settings_json = ?7,
                     is_model = ?8, updated_at = ?9
                 WHERE id = ?10",
                params![
                    new_name,
                    new_description,
                    new_collection_id,
                    new_database_id,
                    dq_json,
                    new_display,
                    viz_json,
                    if new_is_model { 1i64 } else { 0i64 },
                    now,
                    id
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let updated = self.get_card(id)?;
        let after_snap = snapshot_card(&updated);
        let (changed_fields, diff_summary) = diff_card_snapshots(&before_snap, &after_snap);

        let rev = self.insert_revision_snapshot(
            RevisionEntityType::Card,
            id,
            actor.map(|u| u.id),
            actor.map(|u| u.email.as_str()),
            false,
            false,
            None,
            input.revision_message.as_deref(),
            &diff_summary,
            &changed_fields,
            &after_snap,
        )?;

        let _ = self.record_audit_event(
            actor.map(|u| u.id),
            "card.update",
            Some(updated.database_id),
            Some("card"),
            Some(&id.to_string()),
            &json!({
                "revision_number": rev.revision_number,
                "changed_fields": changed_fields,
                "diff_summary": diff_summary,
            }),
            "ok",
            0,
        );

        Ok((updated, rev))
    }

    /// List immutable revision snapshots for a card (newest first), enforcing collection read RBAC.
    pub fn list_card_revisions(
        &self,
        card_id: i64,
        actor: Option<&UserRecord>,
    ) -> Result<Vec<RevisionRecord>, QueryError> {
        let card = self.get_card(card_id)?;
        if let Some(u) = actor {
            self.authorize_collection_access(Some(u), card.collection_id, PermissionLevel::Read)?;
        }
        self.list_entity_revisions(RevisionEntityType::Card, card_id)
    }

    /// Revert a card to an earlier immutable revision snapshot (by `revision_id` or `revision_number`),
    /// enforcing collection write RBAC on both current and target collections, appending a new
    /// immutable reversion revision, and writing an audit log entry.
    pub fn revert_card(
        &self,
        card_id: i64,
        input: &RevertEntityInput,
        actor: Option<&UserRecord>,
    ) -> Result<(CardRecord, RevisionRecord), QueryError> {
        let existing = self.get_card(card_id)?;
        let is_admin =
            actor.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));

        if let Some(u) = actor {
            if !is_admin {
                let allowed = match existing.collection_id {
                    Some(cid) => {
                        self.effective_collection_permission(u, cid)? >= PermissionLevel::Write
                    }
                    None => existing.creator_id == Some(u.id),
                };
                if !allowed {
                    let _ = self.record_audit_event(
                        Some(u.id),
                        "card.revert.denied",
                        Some(existing.database_id),
                        Some("card"),
                        Some(&card_id.to_string()),
                        &json!({"collection_id": existing.collection_id}),
                        "forbidden",
                        0,
                    );
                    return Err(QueryError::Forbidden(format!(
                        "user '{}' does not have write permission to revert card {card_id}",
                        u.email
                    )));
                }
            }
        }

        let target_rev = self.resolve_target_revision(RevisionEntityType::Card, card_id, input)?;
        let snap = &target_rev.snapshot;

        let target_collection_id = snap.get("collection_id").and_then(Value::as_i64);
        if let Some(u) = actor {
            if !is_admin && target_collection_id != existing.collection_id {
                if let Some(target_cid) = target_collection_id {
                    let target_perm = self.effective_collection_permission(u, target_cid)?;
                    if target_perm < PermissionLevel::Write {
                        let _ = self.record_audit_event(
                            Some(u.id),
                            "card.revert.denied",
                            Some(existing.database_id),
                            Some("card"),
                            Some(&card_id.to_string()),
                            &json!({"target_collection_id": target_cid}),
                            "forbidden",
                            0,
                        );
                        return Err(QueryError::Forbidden(format!(
                            "user '{}' does not have write permission on target collection {target_cid}",
                            u.email
                        )));
                    }
                }
            }
        }

        let restored_name = snap
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| QueryError::Serialization("revision snapshot missing card name".into()))?
            .to_string();
        let restored_description = snap
            .get("description")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let restored_db_id = snap
            .get("database_id")
            .and_then(Value::as_i64)
            .unwrap_or(existing.database_id);
        let _ = self.get_database(restored_db_id)?;
        let restored_dq = snap
            .get("dataset_query")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let restored_display = snap
            .get("display")
            .and_then(Value::as_str)
            .unwrap_or("table")
            .to_string();
        let restored_viz = snap
            .get("visualization_settings")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let restored_is_model = snap
            .get("is_model")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let before_snap = snapshot_card(&existing);
        let dq_json = serde_json::to_string(&restored_dq)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let viz_json = serde_json::to_string(&restored_viz)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "UPDATE cards
                 SET name = ?1, description = ?2, collection_id = ?3, database_id = ?4,
                     dataset_query_json = ?5, display = ?6, visualization_settings_json = ?7,
                     is_model = ?8, updated_at = ?9
                 WHERE id = ?10",
                params![
                    restored_name,
                    restored_description,
                    target_collection_id,
                    restored_db_id,
                    dq_json,
                    restored_display,
                    viz_json,
                    if restored_is_model { 1i64 } else { 0i64 },
                    now,
                    card_id
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let restored = self.get_card(card_id)?;
        let after_snap = snapshot_card(&restored);
        let (changed_fields, field_diff) = diff_card_snapshots(&before_snap, &after_snap);
        let diff_summary = format!(
            "Reverted card to revision #{} ({field_diff})",
            target_rev.revision_number
        );

        let rev = self.insert_revision_snapshot(
            RevisionEntityType::Card,
            card_id,
            actor.map(|u| u.id),
            actor.map(|u| u.email.as_str()),
            false,
            true,
            Some(target_rev.revision_number),
            input.message.as_deref(),
            &diff_summary,
            &changed_fields,
            &after_snap,
        )?;

        let _ = self.record_audit_event(
            actor.map(|u| u.id),
            "card.revert",
            Some(restored.database_id),
            Some("card"),
            Some(&card_id.to_string()),
            &json!({
                "reverted_from_revision": target_rev.revision_number,
                "new_revision_number": rev.revision_number,
                "changed_fields": changed_fields,
                "diff_summary": diff_summary,
            }),
            "ok",
            0,
        );

        Ok((restored, rev))
    }

    // -------------------------------------------------------------------------
    // Dashboards & Dashcards
    // -------------------------------------------------------------------------

    pub fn create_dashboard(
        &self,
        input: &CreateDashboardInput,
        creator_id: Option<i64>,
    ) -> Result<DashboardRecord, QueryError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidMbql(
                "dashboard name cannot be empty".to_string(),
            ));
        }
        let params_json = serde_json::to_string(&input.parameters)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO dashboards (name, description, collection_id, parameters_json, creator_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    name,
                    input.description,
                    input.collection_id,
                    params_json,
                    creator_id,
                    now,
                    now
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        let dash = self.get_dashboard(id)?;
        let actor_email = creator_id.and_then(|uid| self.get_user(uid).ok().map(|u| u.email));
        let snap = snapshot_dashboard(&dash);
        let _ = self.insert_revision_snapshot(
            RevisionEntityType::Dashboard,
            dash.id,
            creator_id,
            actor_email.as_deref(),
            true,
            false,
            None,
            None,
            &format!("Created dashboard '{}'", dash.name),
            &["name".to_string(), "parameters".to_string()],
            &snap,
        )?;
        Ok(dash)
    }

    pub fn get_dashboard(&self, id: i64) -> Result<DashboardRecord, QueryError> {
        let mut dash = self
            .conn
            .query_row(
                "SELECT id, name, description, collection_id, parameters_json, creator_id, created_at, updated_at
                 FROM dashboards WHERE id = ?1",
                params![id],
                |r| {
                    let params_str: String = r.get(4)?;
                    let parameters: Vec<Value> =
                        serde_json::from_str(&params_str).unwrap_or_default();
                    Ok(DashboardRecord {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        collection_id: r.get(3)?,
                        parameters,
                        creator_id: r.get(5)?,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                        dashcards: Vec::new(),
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("dashboard {id} not found")))?;

        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, dashboard_id, card_id, row, col, size_x, size_y,
                        parameter_mappings_json, visualization_settings_json
                 FROM dashboard_cards WHERE dashboard_id = ?1
                 ORDER BY row ASC, col ASC, id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![id], |r| {
                let mappings_str: String = r.get(7)?;
                let viz_str: String = r.get(8)?;
                Ok(DashcardRecord {
                    id: r.get(0)?,
                    dashboard_id: r.get(1)?,
                    card_id: r.get(2)?,
                    row: r.get(3)?,
                    col: r.get(4)?,
                    size_x: r.get(5)?,
                    size_y: r.get(6)?,
                    parameter_mappings: serde_json::from_str(&mappings_str).unwrap_or_default(),
                    visualization_settings: serde_json::from_str(&viz_str)
                        .unwrap_or_else(|_| json!({})),
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;

        for row in rows {
            dash.dashcards
                .push(row.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(dash)
    }

    pub fn list_dashboards(&self) -> Result<Vec<DashboardRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM dashboards ORDER BY id ASC")
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for id in ids {
            out.push(self.get_dashboard(id.map_err(|e| QueryError::Database(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn add_card_to_dashboard(
        &self,
        dashboard_id: i64,
        input: &AddDashcardInput,
    ) -> Result<DashcardRecord, QueryError> {
        let _ = self.get_dashboard(dashboard_id)?;
        let _ = self.get_card(input.card_id)?;

        let mappings_json = serde_json::to_string(&input.parameter_mappings)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let viz_json = serde_json::to_string(&input.visualization_settings)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;

        self.conn
            .execute(
                "INSERT INTO dashboard_cards
                    (dashboard_id, card_id, row, col, size_x, size_y, parameter_mappings_json, visualization_settings_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    dashboard_id,
                    input.card_id,
                    input.row,
                    input.col,
                    input.size_x,
                    input.size_y,
                    mappings_json,
                    viz_json
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let id = self.conn.last_insert_rowid();
        let dashcard = DashcardRecord {
            id,
            dashboard_id,
            card_id: input.card_id,
            row: input.row,
            col: input.col,
            size_x: input.size_x,
            size_y: input.size_y,
            parameter_mappings: input.parameter_mappings.clone(),
            visualization_settings: input.visualization_settings.clone(),
        };
        if let Ok(updated_dash) = self.get_dashboard(dashboard_id) {
            let snap = snapshot_dashboard(&updated_dash);
            let _ = self.insert_revision_snapshot(
                RevisionEntityType::Dashboard,
                dashboard_id,
                None,
                None,
                false,
                false,
                None,
                None,
                &format!(
                    "Added card #{} to dashboard ({} total cards)",
                    input.card_id,
                    updated_dash.dashcards.len()
                ),
                &["dashcards".to_string()],
                &snap,
            );
        }
        Ok(dashcard)
    }

    /// Update dashboard metadata and append an immutable revision snapshot + audit log entry.
    pub fn update_dashboard(
        &self,
        id: i64,
        input: &UpdateDashboardInput,
        actor: Option<&UserRecord>,
    ) -> Result<(DashboardRecord, RevisionRecord), QueryError> {
        let existing = self.get_dashboard(id)?;
        let is_admin =
            actor.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));

        if let Some(u) = actor {
            if !is_admin {
                let allowed = match existing.collection_id {
                    Some(cid) => {
                        self.effective_collection_permission(u, cid)? >= PermissionLevel::Write
                    }
                    None => existing.creator_id == Some(u.id),
                };
                if !allowed {
                    let _ = self.record_audit_event(
                        Some(u.id),
                        "dashboard.update.denied",
                        None,
                        Some("dashboard"),
                        Some(&id.to_string()),
                        &json!({"collection_id": existing.collection_id}),
                        "forbidden",
                        0,
                    );
                    return Err(QueryError::Forbidden(format!(
                        "user '{}' does not have write permission to update dashboard {id}",
                        u.email
                    )));
                }
                if let Some(Some(target_cid)) = input.collection_id {
                    let target_perm = self.effective_collection_permission(u, target_cid)?;
                    if target_perm < PermissionLevel::Write {
                        return Err(QueryError::Forbidden(format!(
                            "user '{}' does not have write permission on target collection {target_cid}",
                            u.email
                        )));
                    }
                }
            }
        }

        let new_name = match &input.name {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.is_empty() {
                    return Err(QueryError::InvalidMbql(
                        "dashboard name cannot be empty".to_string(),
                    ));
                }
                trimmed.to_string()
            }
            None => existing.name.clone(),
        };
        let new_description = match &input.description {
            Some(d) => d.clone(),
            None => existing.description.clone(),
        };
        let new_collection_id = match input.collection_id {
            Some(cid) => cid,
            None => existing.collection_id,
        };
        let new_parameters = input
            .parameters
            .clone()
            .unwrap_or_else(|| existing.parameters.clone());

        let before_snap = snapshot_dashboard(&existing);
        let params_json = serde_json::to_string(&new_parameters)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "UPDATE dashboards
                 SET name = ?1, description = ?2, collection_id = ?3, parameters_json = ?4, updated_at = ?5
                 WHERE id = ?6",
                params![
                    new_name,
                    new_description,
                    new_collection_id,
                    params_json,
                    now,
                    id
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let updated = self.get_dashboard(id)?;
        let after_snap = snapshot_dashboard(&updated);
        let (changed_fields, diff_summary) = diff_dashboard_snapshots(&before_snap, &after_snap);

        let rev = self.insert_revision_snapshot(
            RevisionEntityType::Dashboard,
            id,
            actor.map(|u| u.id),
            actor.map(|u| u.email.as_str()),
            false,
            false,
            None,
            input.revision_message.as_deref(),
            &diff_summary,
            &changed_fields,
            &after_snap,
        )?;

        let _ = self.record_audit_event(
            actor.map(|u| u.id),
            "dashboard.update",
            None,
            Some("dashboard"),
            Some(&id.to_string()),
            &json!({
                "revision_number": rev.revision_number,
                "changed_fields": changed_fields,
                "diff_summary": diff_summary,
            }),
            "ok",
            0,
        );

        Ok((updated, rev))
    }

    /// List immutable revision snapshots for a dashboard (newest first), enforcing collection read RBAC.
    pub fn list_dashboard_revisions(
        &self,
        dashboard_id: i64,
        actor: Option<&UserRecord>,
    ) -> Result<Vec<RevisionRecord>, QueryError> {
        let dash = self.get_dashboard(dashboard_id)?;
        if let Some(u) = actor {
            self.authorize_collection_access(Some(u), dash.collection_id, PermissionLevel::Read)?;
        }
        self.list_entity_revisions(RevisionEntityType::Dashboard, dashboard_id)
    }

    /// Revert a dashboard (metadata + dashcards) to an immutable revision snapshot, enforcing write RBAC.
    pub fn revert_dashboard(
        &self,
        dashboard_id: i64,
        input: &RevertEntityInput,
        actor: Option<&UserRecord>,
    ) -> Result<(DashboardRecord, RevisionRecord), QueryError> {
        let existing = self.get_dashboard(dashboard_id)?;
        let is_admin =
            actor.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));

        if let Some(u) = actor {
            if !is_admin {
                let allowed = match existing.collection_id {
                    Some(cid) => {
                        self.effective_collection_permission(u, cid)? >= PermissionLevel::Write
                    }
                    None => existing.creator_id == Some(u.id),
                };
                if !allowed {
                    let _ = self.record_audit_event(
                        Some(u.id),
                        "dashboard.revert.denied",
                        None,
                        Some("dashboard"),
                        Some(&dashboard_id.to_string()),
                        &json!({"collection_id": existing.collection_id}),
                        "forbidden",
                        0,
                    );
                    return Err(QueryError::Forbidden(format!(
                        "user '{}' does not have write permission to revert dashboard {dashboard_id}",
                        u.email
                    )));
                }
            }
        }

        let target_rev =
            self.resolve_target_revision(RevisionEntityType::Dashboard, dashboard_id, input)?;
        let snap = &target_rev.snapshot;

        let target_collection_id = snap.get("collection_id").and_then(Value::as_i64);
        if let Some(u) = actor {
            if !is_admin && target_collection_id != existing.collection_id {
                if let Some(target_cid) = target_collection_id {
                    let target_perm = self.effective_collection_permission(u, target_cid)?;
                    if target_perm < PermissionLevel::Write {
                        return Err(QueryError::Forbidden(format!(
                            "user '{}' does not have write permission on target collection {target_cid}",
                            u.email
                        )));
                    }
                }
            }
        }

        let restored_name = snap
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                QueryError::Serialization("revision snapshot missing dashboard name".into())
            })?
            .to_string();
        let restored_description = snap
            .get("description")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let restored_parameters: Vec<Value> = snap
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let restored_dashcards = parse_snapshot_dashcards(snap)?;

        let before_snap = snapshot_dashboard(&existing);
        let params_json = serde_json::to_string(&restored_parameters)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "UPDATE dashboards
                 SET name = ?1, description = ?2, collection_id = ?3, parameters_json = ?4, updated_at = ?5
                 WHERE id = ?6",
                params![
                    restored_name,
                    restored_description,
                    target_collection_id,
                    params_json,
                    now,
                    dashboard_id
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        self.conn
            .execute(
                "DELETE FROM dashboard_cards WHERE dashboard_id = ?1",
                params![dashboard_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        for dc in &restored_dashcards {
            if self.get_card(dc.card_id).is_ok() {
                let mappings_json = serde_json::to_string(&dc.parameter_mappings)
                    .map_err(|e| QueryError::Serialization(e.to_string()))?;
                let viz_json = serde_json::to_string(&dc.visualization_settings)
                    .map_err(|e| QueryError::Serialization(e.to_string()))?;
                self.conn
                    .execute(
                        "INSERT INTO dashboard_cards
                            (dashboard_id, card_id, row, col, size_x, size_y, parameter_mappings_json, visualization_settings_json)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            dashboard_id,
                            dc.card_id,
                            dc.row,
                            dc.col,
                            dc.size_x,
                            dc.size_y,
                            mappings_json,
                            viz_json
                        ],
                    )
                    .map_err(|e| QueryError::Database(e.to_string()))?;
            }
        }

        let restored = self.get_dashboard(dashboard_id)?;
        let after_snap = snapshot_dashboard(&restored);
        let (changed_fields, field_diff) = diff_dashboard_snapshots(&before_snap, &after_snap);
        let diff_summary = format!(
            "Reverted dashboard to revision #{} ({field_diff})",
            target_rev.revision_number
        );

        let rev = self.insert_revision_snapshot(
            RevisionEntityType::Dashboard,
            dashboard_id,
            actor.map(|u| u.id),
            actor.map(|u| u.email.as_str()),
            false,
            true,
            Some(target_rev.revision_number),
            input.message.as_deref(),
            &diff_summary,
            &changed_fields,
            &after_snap,
        )?;

        let _ = self.record_audit_event(
            actor.map(|u| u.id),
            "dashboard.revert",
            None,
            Some("dashboard"),
            Some(&dashboard_id.to_string()),
            &json!({
                "reverted_from_revision": target_rev.revision_number,
                "new_revision_number": rev.revision_number,
                "changed_fields": changed_fields,
                "diff_summary": diff_summary,
            }),
            "ok",
            0,
        );

        Ok((restored, rev))
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_revision_snapshot(
        &self,
        entity_type: RevisionEntityType,
        entity_id: i64,
        user_id: Option<i64>,
        user_email: Option<&str>,
        is_creation: bool,
        is_reversion: bool,
        reverted_from_revision: Option<i64>,
        message: Option<&str>,
        diff_summary: &str,
        changed_fields: &[String],
        snapshot: &Value,
    ) -> Result<RevisionRecord, QueryError> {
        let next_num: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(revision_number), 0) + 1
                 FROM entity_revisions
                 WHERE entity_type = ?1 AND entity_id = ?2",
                params![entity_type.as_str(), entity_id],
                |r| r.get(0),
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let changed_json = serde_json::to_string(changed_fields)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let snap_json = serde_json::to_string(snapshot)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO entity_revisions
                    (entity_type, entity_id, revision_number, user_id, user_email, is_creation,
                     is_reversion, reverted_from_revision, message, diff_summary, changed_fields_json,
                     snapshot_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    entity_type.as_str(),
                    entity_id,
                    next_num,
                    user_id,
                    user_email,
                    if is_creation { 1i64 } else { 0i64 },
                    if is_reversion { 1i64 } else { 0i64 },
                    reverted_from_revision,
                    message,
                    diff_summary,
                    changed_json,
                    snap_json,
                    now
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let id = self.conn.last_insert_rowid();
        Ok(RevisionRecord {
            id,
            entity_type,
            entity_id,
            revision_number: next_num,
            user_id,
            user_email: user_email.map(ToString::to_string),
            is_creation,
            is_reversion,
            reverted_from_revision,
            message: message.map(ToString::to_string),
            diff_summary: diff_summary.to_string(),
            changed_fields: changed_fields.to_vec(),
            snapshot: snapshot.clone(),
            created_at: now,
        })
    }

    fn list_entity_revisions(
        &self,
        entity_type: RevisionEntityType,
        entity_id: i64,
    ) -> Result<Vec<RevisionRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, entity_type, entity_id, revision_number, user_id, user_email,
                        is_creation, is_reversion, reverted_from_revision, message,
                        diff_summary, changed_fields_json, snapshot_json, created_at
                 FROM entity_revisions
                 WHERE entity_type = ?1 AND entity_id = ?2
                 ORDER BY revision_number DESC, id DESC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let rows = stmt
            .query_map(params![entity_type.as_str(), entity_id], |r| {
                let et_str: String = r.get(1)?;
                let changed_str: String = r.get(11)?;
                let snap_str: String = r.get(12)?;
                Ok((
                    r.get::<_, i64>(0)?,
                    et_str,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, i64>(6)? != 0,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, String>(10)?,
                    changed_str,
                    snap_str,
                    r.get::<_, i64>(13)?,
                ))
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                et_str,
                eid,
                rev_num,
                uid,
                uemail,
                is_creation,
                is_reversion,
                reverted_from,
                message,
                diff_summary,
                changed_str,
                snap_str,
                created_at,
            ) = row.map_err(|e| QueryError::Database(e.to_string()))?;
            let et = RevisionEntityType::from_str_entity(&et_str)?;
            let changed_fields: Vec<String> =
                serde_json::from_str(&changed_str).unwrap_or_default();
            let snapshot: Value = serde_json::from_str(&snap_str).unwrap_or_else(|_| json!({}));
            out.push(RevisionRecord {
                id,
                entity_type: et,
                entity_id: eid,
                revision_number: rev_num,
                user_id: uid,
                user_email: uemail,
                is_creation,
                is_reversion,
                reverted_from_revision: reverted_from,
                message,
                diff_summary,
                changed_fields,
                snapshot,
                created_at,
            });
        }
        Ok(out)
    }

    fn resolve_target_revision(
        &self,
        entity_type: RevisionEntityType,
        entity_id: i64,
        input: &RevertEntityInput,
    ) -> Result<RevisionRecord, QueryError> {
        let revisions = self.list_entity_revisions(entity_type, entity_id)?;
        if let Some(rev_id) = input.revision_id {
            return revisions
                .into_iter()
                .find(|r| r.id == rev_id)
                .ok_or_else(|| {
                    QueryError::NotFound(format!(
                        "revision id {rev_id} not found for {} {entity_id}",
                        entity_type.as_str()
                    ))
                });
        }
        if let Some(rev_num) = input.revision_number {
            return revisions
                .into_iter()
                .find(|r| r.revision_number == rev_num)
                .ok_or_else(|| {
                    QueryError::NotFound(format!(
                        "revision #{rev_num} not found for {} {entity_id}",
                        entity_type.as_str()
                    ))
                });
        }
        Err(QueryError::InvalidMbql(
            "revert requires 'revision_id' or 'revision_number'".into(),
        ))
    }

    // -------------------------------------------------------------------------
    // User Attributes & Field/Row-Level Sandboxing
    // -------------------------------------------------------------------------

    pub fn set_user_attribute(
        &self,
        user_id: i64,
        key: &str,
        value: &str,
    ) -> Result<(), QueryError> {
        let norm_key = key.trim();
        if norm_key.is_empty() {
            return Err(QueryError::InvalidMbql(
                "user attribute key cannot be empty".to_string(),
            ));
        }
        let _ = self.get_user(user_id)?;
        self.conn
            .execute(
                "INSERT INTO user_attributes (user_id, attr_key, attr_value)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(user_id, attr_key) DO UPDATE SET attr_value = excluded.attr_value",
                params![user_id, norm_key, value],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn get_user_attributes(
        &self,
        user_id: i64,
    ) -> Result<BTreeMap<String, String>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT attr_key, attr_value FROM user_attributes
                 WHERE user_id = ?1 ORDER BY attr_key ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (k, v) = r.map_err(|e| QueryError::Database(e.to_string()))?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn set_table_sandbox(&self, policy: &TableSandboxPolicy) -> Result<(), QueryError> {
        let norm_table = policy.table_name.trim().to_ascii_lowercase();
        let col_name = policy.column_name.trim();
        let attr_key = policy.attribute_key.trim();
        if norm_table.is_empty() || col_name.is_empty() || attr_key.is_empty() {
            return Err(QueryError::InvalidMbql(
                "table_name, column_name, and attribute_key are required for sandbox policy"
                    .to_string(),
            ));
        }
        let allowed_json = match &policy.allowed_fields {
            Some(fields) => Some(
                serde_json::to_string(fields)
                    .map_err(|e| QueryError::Serialization(e.to_string()))?,
            ),
            None => None,
        };
        self.conn
            .execute(
                "INSERT INTO table_sandboxes
                    (group_id, database_id, table_name, column_name, attribute_key, allowed_fields_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(group_id, database_id, table_name) DO UPDATE SET
                    column_name = excluded.column_name,
                    attribute_key = excluded.attribute_key,
                    allowed_fields_json = excluded.allowed_fields_json",
                params![
                    policy.group_id,
                    policy.database_id,
                    norm_table,
                    col_name,
                    attr_key,
                    allowed_json
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn list_table_sandboxes(
        &self,
        database_id: Option<i64>,
    ) -> Result<Vec<TableSandboxPolicy>, QueryError> {
        let mut out = Vec::new();
        let mut stmt = if database_id.is_some() {
            self.conn
                .prepare(
                    "SELECT group_id, database_id, table_name, column_name, attribute_key, allowed_fields_json
                     FROM table_sandboxes WHERE database_id = ?1
                     ORDER BY group_id ASC, table_name ASC",
                )
                .map_err(|e| QueryError::Database(e.to_string()))?
        } else {
            self.conn
                .prepare(
                    "SELECT group_id, database_id, table_name, column_name, attribute_key, allowed_fields_json
                     FROM table_sandboxes
                     ORDER BY database_id ASC, group_id ASC, table_name ASC",
                )
                .map_err(|e| QueryError::Database(e.to_string()))?
        };

        let parse_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<TableSandboxPolicy> {
            let allowed_str: Option<String> = r.get(5)?;
            let allowed_fields = allowed_str
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok());
            Ok(TableSandboxPolicy {
                group_id: r.get(0)?,
                database_id: r.get(1)?,
                table_name: r.get(2)?,
                column_name: r.get(3)?,
                attribute_key: r.get(4)?,
                allowed_fields,
            })
        };

        if let Some(db_id) = database_id {
            let rows = stmt
                .query_map(params![db_id], parse_row)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for r in rows {
                out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
            }
        } else {
            let rows = stmt
                .query_map([], parse_row)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for r in rows {
                out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
            }
        }
        Ok(out)
    }

    /// Resolve all active row/field-level sandbox predicates for `user` on `database_id` covering
    /// any of `referenced_tables`. Fails closed (`QueryError::Forbidden`) if a sandbox policy
    /// applies to the user but the required user attribute is missing.
    pub fn active_sandboxes_for_user(
        &self,
        user: &UserRecord,
        database_id: i64,
        referenced_tables: &BTreeSet<String>,
    ) -> Result<Vec<ActiveSandbox>, QueryError> {
        if user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID) {
            return Ok(Vec::new());
        }
        if user.group_ids.is_empty() || referenced_tables.is_empty() {
            return Ok(Vec::new());
        }

        let all_policies = self.list_table_sandboxes(Some(database_id))?;
        let user_groups: BTreeSet<i64> = user.group_ids.iter().copied().collect();
        let ref_lower: BTreeSet<String> = referenced_tables
            .iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();

        let matching: Vec<&TableSandboxPolicy> = all_policies
            .iter()
            .filter(|p| {
                user_groups.contains(&p.group_id)
                    && (p.table_name == "*" || ref_lower.contains(&p.table_name))
            })
            .collect();

        if matching.is_empty() {
            return Ok(Vec::new());
        }

        let attrs = self.get_user_attributes(user.id)?;
        let mut active = Vec::new();
        for policy in matching {
            let Some(raw_val) = attrs.get(&policy.attribute_key) else {
                return Err(QueryError::Forbidden(format!(
                    "user '{}' missing required sandbox attribute '{}'",
                    user.email, policy.attribute_key
                )));
            };
            let sql_val = parse_attribute_sql_value(raw_val);
            if policy.table_name == "*" {
                for tbl in &ref_lower {
                    active.push(ActiveSandbox {
                        table_name: tbl.clone(),
                        column_name: policy.column_name.clone(),
                        attribute_value: sql_val.clone(),
                        allowed_fields: policy.allowed_fields.clone(),
                    });
                }
            } else {
                active.push(ActiveSandbox {
                    table_name: policy.table_name.clone(),
                    column_name: policy.column_name.clone(),
                    attribute_value: sql_val,
                    allowed_fields: policy.allowed_fields.clone(),
                });
            }
        }
        Ok(active)
    }

    // -------------------------------------------------------------------------
    // Saved Model Reference Expansion (`source-table: "card__<id>"`)
    // -------------------------------------------------------------------------

    /// Expand any Metabase Saved Model / Question references (`"source-table": "card__<id>"`)
    /// into nested `"source-query"` blocks recursively with cycle detection.
    pub fn resolve_model_references(&self, query: &Value) -> Result<Value, QueryError> {
        let mut visiting = BTreeSet::new();
        self.resolve_model_refs_inner(query, &mut visiting, 0)
    }

    fn resolve_model_refs_inner(
        &self,
        node: &Value,
        visiting: &mut BTreeSet<i64>,
        depth: usize,
    ) -> Result<Value, QueryError> {
        if depth >= 12 {
            return Err(QueryError::InvalidMbql(
                "maximum saved model nesting depth exceeded".to_string(),
            ));
        }
        match node {
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if k == "source-table" {
                        if let Some(s) = v.as_str() {
                            if let Some(id_str) = s.strip_prefix("card__") {
                                if let Ok(card_id) = id_str.parse::<i64>() {
                                    if !visiting.insert(card_id) {
                                        return Err(QueryError::InvalidMbql(format!(
                                            "cyclic saved model reference 'card__{card_id}'"
                                        )));
                                    }
                                    let card = self.get_card(card_id)?;
                                    let inner_q = card
                                        .dataset_query
                                        .get("query")
                                        .cloned()
                                        .unwrap_or_else(|| card.dataset_query.clone());
                                    let expanded = self.resolve_model_refs_inner(
                                        &inner_q,
                                        visiting,
                                        depth + 1,
                                    )?;
                                    visiting.remove(&card_id);
                                    out.insert("source-query".to_string(), expanded);
                                    continue;
                                }
                            }
                        }
                    }
                    out.insert(
                        k.clone(),
                        self.resolve_model_refs_inner(v, visiting, depth + 1)?,
                    );
                }
                Ok(Value::Object(out))
            }
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(self.resolve_model_refs_inner(item, visiting, depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            other => Ok(other.clone()),
        }
    }

    fn collect_model_cards_topo(
        &self,
        node: &Value,
        database_id: i64,
        user: Option<&UserRecord>,
        state: &mut ModelCollectState,
        depth: usize,
    ) -> Result<(), QueryError> {
        if depth >= 12 {
            return Err(QueryError::InvalidMbql(
                "maximum saved model nesting depth exceeded".to_string(),
            ));
        }
        match node {
            Value::Object(map) => {
                if let Some(s) = map.get("source-table").and_then(Value::as_str) {
                    if let Some(id_str) = s.strip_prefix("card__") {
                        if let Ok(card_id) = id_str.parse::<i64>() {
                            if state.visiting.contains(&card_id) {
                                return Err(QueryError::InvalidMbql(format!(
                                    "cyclic saved model reference 'card__{card_id}'"
                                )));
                            }
                            if !state.visited.contains(&card_id) {
                                state.visiting.insert(card_id);
                                let card = self.get_card(card_id)?;
                                if card.database_id != database_id {
                                    return Err(QueryError::Forbidden(format!(
                                        "cannot reference saved model 'card__{card_id}' from a different database"
                                    )));
                                }
                                self.authorize_collection_access(
                                    user,
                                    card.collection_id,
                                    PermissionLevel::Read,
                                )?;
                                self.collect_model_cards_topo(
                                    &card.dataset_query,
                                    database_id,
                                    user,
                                    state,
                                    depth + 1,
                                )?;
                                state.visiting.remove(&card_id);
                                state.visited.insert(card_id);
                                state.ordered.push(card);
                            }
                        }
                    }
                }
                for (k, v) in map {
                    if k != "source-table" {
                        self.collect_model_cards_topo(v, database_id, user, state, depth + 1)?;
                    }
                }
                Ok(())
            }
            Value::Array(arr) => {
                for item in arr {
                    self.collect_model_cards_topo(item, database_id, user, state, depth + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    // -------------------------------------------------------------------------
    // Dynamic Column-Level PII Masking & Redaction Policies
    // -------------------------------------------------------------------------

    pub fn set_column_masking_policy(
        &self,
        policy: &ColumnMaskingPolicy,
    ) -> Result<ColumnMaskingPolicy, QueryError> {
        let table = policy.table_name.trim();
        let col = policy.column_name.trim();
        if table.is_empty() || col.is_empty() {
            return Err(QueryError::InvalidMbql(
                "masking policy table_name and column_name cannot be empty".into(),
            ));
        }
        if table.contains('\0') || col.contains('\0') {
            return Err(QueryError::InvalidMbql(
                "masking policy identifiers cannot contain NUL bytes".into(),
            ));
        }
        let _ = self.get_database(policy.database_id)?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO column_masking_policies
                    (group_id, database_id, table_name, column_name, strategy, salt, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(group_id, database_id, table_name, column_name)
                 DO UPDATE SET strategy = excluded.strategy, salt = excluded.salt, created_at = excluded.created_at",
                params![
                    policy.group_id,
                    policy.database_id,
                    table,
                    col,
                    policy.strategy.as_str(),
                    policy.salt,
                    now
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        Ok(ColumnMaskingPolicy {
            group_id: policy.group_id,
            database_id: policy.database_id,
            table_name: table.to_string(),
            column_name: col.to_string(),
            strategy: policy.strategy,
            salt: policy.salt.clone(),
        })
    }

    pub fn delete_column_masking_policy(
        &self,
        group_id: i64,
        database_id: i64,
        table_name: &str,
        column_name: &str,
    ) -> Result<bool, QueryError> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM column_masking_policies
                 WHERE group_id = ?1 AND database_id = ?2
                   AND LOWER(table_name) = LOWER(?3) AND LOWER(column_name) = LOWER(?4)",
                params![group_id, database_id, table_name.trim(), column_name.trim()],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(affected > 0)
    }

    pub fn list_column_masking_policies(
        &self,
        database_id: Option<i64>,
    ) -> Result<Vec<ColumnMaskingPolicy>, QueryError> {
        type MaskRow = (i64, i64, String, String, String, Option<String>);
        let extract_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<MaskRow> {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        };

        let raw_rows: Vec<MaskRow> = if let Some(db_id) = database_id {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT group_id, database_id, table_name, column_name, strategy, salt
                     FROM column_masking_policies
                     WHERE database_id = ?1
                     ORDER BY database_id ASC, group_id ASC, table_name ASC, column_name ASC",
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let rows = stmt
                .query_map(params![db_id], extract_row)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let mut acc = Vec::new();
            for r in rows {
                acc.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
            }
            acc
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT group_id, database_id, table_name, column_name, strategy, salt
                     FROM column_masking_policies
                     ORDER BY database_id ASC, group_id ASC, table_name ASC, column_name ASC",
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let rows = stmt
                .query_map([], extract_row)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let mut acc = Vec::new();
            for r in rows {
                acc.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
            }
            acc
        };

        let mut out = Vec::with_capacity(raw_rows.len());
        for (gid, dbid, tbl, col, strat_str, salt) in raw_rows {
            let strategy = MaskingStrategy::from_str_strategy(&strat_str)?;
            out.push(ColumnMaskingPolicy {
                group_id: gid,
                database_id: dbid,
                table_name: tbl,
                column_name: col,
                strategy,
                salt,
            });
        }
        Ok(out)
    }

    /// Resolve all active column-level PII masking policies applicable to `user` on `tables` in
    /// `database_id`. Administrators bypass masking; multi-group non-admin users receive the
    /// strictest policy per `(table, column)`.
    pub fn active_masks_for_user(
        &self,
        user: &UserRecord,
        database_id: i64,
        tables: &BTreeSet<String>,
    ) -> Result<Vec<ActiveColumnMask>, QueryError> {
        if user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID) || tables.is_empty() {
            return Ok(Vec::new());
        }
        let table_set_lower: BTreeSet<String> = tables
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let user_groups: BTreeSet<i64> = user.group_ids.iter().copied().collect();
        let all_policies = self.list_column_masking_policies(Some(database_id))?;
        let matching: Vec<ColumnMaskingPolicy> = all_policies
            .into_iter()
            .filter(|p| {
                user_groups.contains(&p.group_id)
                    && table_set_lower.contains(&p.table_name.trim().to_ascii_lowercase())
            })
            .collect();
        Ok(resolve_strictest_masks(&matching))
    }

    fn table_columns_map(&self, database_id: i64) -> BTreeMap<String, BTreeSet<String>> {
        let mut map = BTreeMap::new();
        if let Ok(meta) = self.get_database_metadata(database_id) {
            for tbl in meta.tables {
                let cols: BTreeSet<String> = tbl
                    .fields
                    .into_iter()
                    .map(|f| f.name.to_ascii_lowercase())
                    .collect();
                map.insert(tbl.name.to_ascii_lowercase(), cols);
            }
        }
        map
    }

    fn table_ordered_columns_and_schemas(
        &self,
        database_id: i64,
    ) -> (
        BTreeMap<String, Vec<String>>,
        BTreeMap<String, Option<String>>,
    ) {
        let mut cols_map = BTreeMap::new();
        let mut schemas_map = BTreeMap::new();
        if let Ok(meta) = self.get_database_metadata(database_id) {
            for tbl in meta.tables {
                let key = tbl.name.to_ascii_lowercase();
                let ordered: Vec<String> = tbl.fields.into_iter().map(|f| f.name).collect();
                cols_map.insert(key.clone(), ordered);
                schemas_map.insert(key, tbl.schema);
            }
        }
        (cols_map, schemas_map)
    }

    /// Full authorization + CTE saved-model compilation + ID resolution + transitive row/field
    /// sandboxing + tenant-isolated cache key pipeline for executing a query against `database_id`.
    pub fn authorize_and_prepare_query(
        &self,
        user: Option<&UserRecord>,
        database_id: i64,
        query_req: &Value,
        dialect: Dialect,
    ) -> Result<PreparedQuery, QueryError> {
        let (table_ids, field_ids) = self.id_maps_for_database(database_id)?;
        let resolved = resolve_mbql_ids(query_req, &table_ids, &field_ids);

        let obj = resolved.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("dataset query payload must be a JSON object".into())
        })?;
        let is_native = is_native_query_obj(obj);

        let is_admin = user.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));
        let group_ids: Vec<i64> = user.map(|u| u.group_ids.clone()).unwrap_or_default();

        if is_native {
            let expanded_req = self.expand_snippets_in_native_request(&resolved, user)?;
            let compiled_base = compile_dataset_request(&expanded_req, dialect)?;
            let analysis = analyze_native_sql(&compiled_base.sql);

            if analysis.has_multiple_statements {
                return Err(QueryError::Forbidden(
                    "multiple SQL statements are not allowed".to_string(),
                ));
            }

            let (sandboxes, masks) = if let Some(u) = user {
                if !is_admin {
                    let native_perm =
                        self.effective_table_permission(u, database_id, NATIVE_PERMISSION_TARGET)?;
                    if native_perm == PermissionLevel::Deny {
                        return Err(QueryError::Forbidden(format!(
                            "user '{}' does not have native SQL permission on database {database_id}",
                            u.email
                        )));
                    }
                    if analysis.is_write_or_ddl && native_perm != PermissionLevel::Write {
                        return Err(QueryError::Forbidden(
                            "write/DDL SQL statements require write permission".to_string(),
                        ));
                    }
                    let required = if analysis.is_write_or_ddl {
                        PermissionLevel::Write
                    } else {
                        PermissionLevel::Read
                    };
                    for tbl in &analysis.tables {
                        let perm = self.effective_table_permission(u, database_id, tbl)?;
                        if perm < required {
                            return Err(QueryError::Forbidden(format!(
                                "user '{}' denied {} access to table '{tbl}'",
                                u.email,
                                required.as_str()
                            )));
                        }
                    }
                    let sbs = self.active_sandboxes_for_user(u, database_id, &analysis.tables)?;
                    let mks = self.active_masks_for_user(u, database_id, &analysis.tables)?;
                    (sbs, mks)
                } else {
                    (Vec::new(), Vec::new())
                }
            } else {
                (Vec::new(), Vec::new())
            };

            if !sandboxes.is_empty() {
                let table_cols = self.table_columns_map(database_id);
                validate_native_field_sandboxes(&compiled_base.sql, &table_cols, &sandboxes)?;
            }

            let compiled = if !masks.is_empty() {
                check_native_mask_schema_bypass(&compiled_base.sql, &masks)?;
                let (ordered_cols, table_schemas) =
                    self.table_ordered_columns_and_schemas(database_id);
                let (mask_ctes, mask_params) =
                    build_native_masking_ctes(&masks, &ordered_cols, &table_schemas, dialect, 0)?;
                let expanded_obj = expanded_req.as_object().ok_or_else(|| {
                    QueryError::InvalidMbql("native query payload must be a JSON object".into())
                })?;
                let parsed = extract_native_request_with_params(expanded_obj)?;
                let native_offset = mask_params.len();
                let recompiled = compile_native_sql_with_offset(
                    &parsed.template,
                    &parsed.vars,
                    &parsed.tags,
                    dialect,
                    native_offset,
                )?;
                let sandboxed =
                    wrap_native_sql_with_sandboxes_offset(&recompiled, &sandboxes, native_offset);
                attach_masking_ctes_to_native_sql(&mask_ctes, mask_params, sandboxed)
            } else {
                wrap_native_sql_with_sandboxes_offset(&compiled_base, &sandboxes, 0)
            };

            let native_tables: Vec<String> = analysis.tables.into_iter().collect();
            let scoped_key = build_scoped_cache_key(
                database_id,
                dialect,
                &compiled,
                &group_ids,
                is_admin,
                &sandboxes,
                &masks,
                &native_tables,
            );
            Ok(PreparedQuery {
                resolved_query: expanded_req,
                compiled,
                sandboxes,
                masks,
                cache_key: scoped_key.key,
                sandbox_policy_hash: scoped_key.sandbox_policy_hash,
                pii_mask_hash: scoped_key.pii_mask_hash,
                referenced_tables: scoped_key.referenced_tables,
                used_persisted_models: Vec::new(),
            })
        } else {
            // 1. Recursively collect all referenced Saved Models (`card__<id>`) in topological order,
            //    enforcing database boundaries, cycle detection, and private collection permissions.
            let mut collect_state = ModelCollectState::default();
            self.collect_model_cards_topo(&resolved, database_id, user, &mut collect_state, 0)?;
            let ordered_models = collect_state.ordered;

            let cte_names: BTreeSet<String> = ordered_models
                .iter()
                .map(|c| format!("card__{}", c.id))
                .collect();

            // 2. Collect ALL transitive underlying physical tables across outer query + all models.
            let mut physical_tables: BTreeSet<String> = extract_mbql_tables(&resolved)
                .into_iter()
                .filter(|t| !cte_names.contains(t))
                .collect();

            enum ParsedModelBody {
                Mbql(Value),
                Native {
                    template: String,
                    vars: BTreeMap<String, Value>,
                    tags: BTreeMap<String, crate::types::TemplateTag>,
                    tables: BTreeSet<String>,
                    base_sql: String,
                },
            }

            let mut parsed_models: Vec<(i64, String, BTreeSet<String>, ParsedModelBody)> =
                Vec::with_capacity(ordered_models.len());
            let mut transitive_tables_by_cte: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

            for card in &ordered_models {
                let cte_name = format!("card__{}", card.id);
                let resolved_card = resolve_mbql_ids(&card.dataset_query, &table_ids, &field_ids);
                let card_obj = resolved_card.as_object().ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "saved model '{cte_name}' has invalid dataset_query"
                    ))
                })?;
                if is_native_query_obj(card_obj) {
                    let expanded_card =
                        self.expand_snippets_in_native_request(&resolved_card, user)?;
                    let expanded_obj = expanded_card.as_object().ok_or_else(|| {
                        QueryError::InvalidMbql(format!(
                            "saved model '{cte_name}' has invalid expanded dataset_query"
                        ))
                    })?;
                    let parsed = extract_native_request_with_params(expanded_obj)?;
                    let compiled_base = compile_dataset_request(&expanded_card, dialect)?;
                    let analysis = analyze_native_sql(&compiled_base.sql);
                    if analysis.has_multiple_statements {
                        return Err(QueryError::Forbidden(
                            "saved model contains multiple SQL statements".to_string(),
                        ));
                    }
                    if analysis.is_write_or_ddl && !is_admin {
                        return Err(QueryError::Forbidden(
                            "saved model write/DDL statements are not permitted".to_string(),
                        ));
                    }
                    let mut model_phys = BTreeSet::new();
                    for t in &analysis.tables {
                        if let Some(inner_phys) = transitive_tables_by_cte.get(t) {
                            model_phys.extend(inner_phys.iter().cloned());
                        } else if !cte_names.contains(t) {
                            model_phys.insert(t.clone());
                            physical_tables.insert(t.clone());
                        }
                    }
                    transitive_tables_by_cte.insert(cte_name.clone(), model_phys.clone());
                    parsed_models.push((
                        card.id,
                        cte_name,
                        model_phys,
                        ParsedModelBody::Native {
                            template: parsed.template,
                            vars: parsed.vars,
                            tags: parsed.tags,
                            tables: analysis.tables,
                            base_sql: compiled_base.sql,
                        },
                    ));
                } else {
                    let mut model_phys = BTreeSet::new();
                    for t in extract_mbql_tables(&resolved_card) {
                        if let Some(inner_phys) = transitive_tables_by_cte.get(&t) {
                            model_phys.extend(inner_phys.iter().cloned());
                        } else if !cte_names.contains(&t) {
                            model_phys.insert(t.clone());
                            physical_tables.insert(t);
                        }
                    }
                    transitive_tables_by_cte.insert(cte_name.clone(), model_phys.clone());
                    parsed_models.push((
                        card.id,
                        cte_name,
                        model_phys,
                        ParsedModelBody::Mbql(resolved_card),
                    ));
                }
            }

            // 3. Enforce table-level RBAC and resolve transitive sandboxes & PII masks on ALL physical tables.
            let (sandboxes, masks) = if let Some(u) = user {
                if !is_admin {
                    if physical_tables.is_empty() {
                        return Err(QueryError::Forbidden(
                            "MBQL query does not reference an authorized table".to_string(),
                        ));
                    }
                    for tbl in &physical_tables {
                        let perm = self.effective_table_permission(u, database_id, tbl)?;
                        if perm < PermissionLevel::Read {
                            return Err(QueryError::Forbidden(format!(
                                "user '{}' denied read access to table '{tbl}'",
                                u.email
                            )));
                        }
                    }
                    let sbs = self.active_sandboxes_for_user(u, database_id, &physical_tables)?;
                    let mks = self.active_masks_for_user(u, database_id, &physical_tables)?;
                    (sbs, mks)
                } else {
                    (Vec::new(), Vec::new())
                }
            } else {
                (Vec::new(), Vec::new())
            };

            let table_cols = if !sandboxes.is_empty() {
                self.table_columns_map(database_id)
            } else {
                BTreeMap::new()
            };
            let (ordered_cols, table_schemas) = if !masks.is_empty() {
                self.table_ordered_columns_and_schemas(database_id)
            } else {
                (BTreeMap::new(), BTreeMap::new())
            };

            // 4. Build sandbox- and PII-mask-enforced SQL CTEs for every referenced Saved Model,
            //    automatically routing to materialized views/tables when persisted AND strictly
            //    enforcing row-level, field-level sandboxes, and column PII masks on top.
            let mut model_ctes: Vec<ModelCte> = Vec::with_capacity(parsed_models.len());
            let mut used_persisted_models: Vec<i64> = Vec::new();
            for (card_id, cte_name, model_phys, body) in parsed_models {
                if let Ok(persisted) = self.get_persisted_model(card_id) {
                    if persisted.state == "persisted" && persisted.database_id == database_id {
                        let mut relevant_tables: BTreeSet<String> =
                            model_phys.iter().map(|t| t.to_ascii_lowercase()).collect();
                        for ut in &persisted.underlying_tables {
                            relevant_tables.insert(ut.to_ascii_lowercase());
                        }
                        let model_sbs: Vec<ActiveSandbox> = sandboxes
                            .iter()
                            .filter(|sb| {
                                relevant_tables.contains(&sb.table_name.to_ascii_lowercase())
                            })
                            .cloned()
                            .collect();
                        let model_masks: Vec<ActiveColumnMask> = masks
                            .iter()
                            .filter(|m| {
                                relevant_tables.contains(&m.table_name.to_ascii_lowercase())
                            })
                            .cloned()
                            .collect();
                        if persisted_view_supports_sandboxes(&persisted.output_columns, &model_sbs)
                        {
                            used_persisted_models.push(card_id);
                            model_ctes.push(ModelCte {
                                name: cte_name,
                                source: ModelCteSource::PersistedView {
                                    schema: Some(persisted.schema_name),
                                    view_name: persisted.view_name,
                                    output_columns: persisted.output_columns,
                                    sandboxes: model_sbs,
                                    masks: model_masks,
                                },
                            });
                            continue;
                        }
                    }
                }

                match body {
                    ParsedModelBody::Mbql(model_mbql) => {
                        let expanded_model = self.expand_semantics_for_database(
                            database_id,
                            &model_mbql,
                            &transitive_tables_by_cte,
                        )?;
                        let resolved_model =
                            resolve_mbql_ids(&expanded_model.query, &table_ids, &field_ids);
                        let sandboxed_model = apply_mbql_sandboxes(&resolved_model, &sandboxes)?;
                        model_ctes.push(ModelCte {
                            name: cte_name,
                            source: ModelCteSource::Mbql(sandboxed_model),
                        });
                    }
                    ParsedModelBody::Native {
                        template,
                        vars,
                        tags,
                        tables,
                        base_sql,
                    } => {
                        let tables_lower: BTreeSet<String> =
                            tables.iter().map(|t| t.to_ascii_lowercase()).collect();
                        let model_sbs: Vec<ActiveSandbox> = sandboxes
                            .iter()
                            .filter(|sb| tables_lower.contains(&sb.table_name.to_ascii_lowercase()))
                            .cloned()
                            .collect();
                        let model_masks: Vec<ActiveColumnMask> = masks
                            .iter()
                            .filter(|m| tables_lower.contains(&m.table_name.to_ascii_lowercase()))
                            .cloned()
                            .collect();
                        if !model_sbs.is_empty() {
                            validate_native_field_sandboxes(&base_sql, &table_cols, &model_sbs)?;
                        }
                        if !model_masks.is_empty() {
                            check_native_mask_schema_bypass(&base_sql, &model_masks)?;
                        }
                        model_ctes.push(ModelCte {
                            name: cte_name,
                            source: ModelCteSource::Native {
                                template,
                                vars,
                                tags,
                                sandboxes: model_sbs,
                                masks: model_masks,
                                table_columns: ordered_cols.clone(),
                                table_schemas: table_schemas.clone(),
                            },
                        });
                    }
                }
            }

            // 5. Expand governed Semantic Metrics & Segments BEFORE sandboxing so every column
            //    introduced by a metric or segment is strictly subject to row/field sandboxes & PII masks.
            let expanded_outer = self.expand_semantics_for_database(
                database_id,
                &resolved,
                &transitive_tables_by_cte,
            )?;
            let semantic_resolved = resolve_mbql_ids(&expanded_outer.query, &table_ids, &field_ids);

            // 6. Apply sandboxes to outer query + transitive field-level enforcement across models.
            let sandboxed_query = apply_mbql_sandboxes(&semantic_resolved, &sandboxes)?;
            if !model_ctes.is_empty() && !sandboxes.is_empty() {
                validate_transitive_model_disallowed_fields(
                    &sandboxed_query,
                    &table_cols,
                    &sandboxes,
                )?;
            }

            // 7. Compile outer query + masked physical CTEs + model CTEs in a single pass.
            let compiled = compile_mbql_with_ctes_and_masks(
                &sandboxed_query,
                dialect,
                &model_ctes,
                &masks,
                &ordered_cols,
            )?;
            let mut ref_tables: Vec<String> = physical_tables.iter().cloned().collect();
            for mid in &used_persisted_models {
                if let Ok(pm) = self.get_persisted_model(*mid) {
                    ref_tables.push(pm.view_name);
                }
            }
            let scoped_key = build_scoped_cache_key(
                database_id,
                dialect,
                &compiled,
                &group_ids,
                is_admin,
                &sandboxes,
                &masks,
                &ref_tables,
            );
            Ok(PreparedQuery {
                resolved_query: sandboxed_query,
                compiled,
                sandboxes,
                masks,
                cache_key: scoped_key.key,
                sandbox_policy_hash: scoped_key.sandbox_policy_hash,
                pii_mask_hash: scoped_key.pii_mask_hash,
                referenced_tables: scoped_key.referenced_tables,
                used_persisted_models,
            })
        }
    }

    /// Full authorization + Saved Model CTEs + transitive row/field sandboxing + Pivot Table
    /// SQL compilation (`GROUP BY GROUPING SETS` on PostgreSQL, `UNION ALL` on SQLite/MySQL).
    pub fn authorize_and_prepare_pivot_query(
        &self,
        user: Option<&UserRecord>,
        database_id: i64,
        query_req: &Value,
        pivot_rows: &[usize],
        pivot_cols: &[usize],
        dialect: Dialect,
    ) -> Result<PreparedQuery, QueryError> {
        let (table_ids, field_ids) = self.id_maps_for_database(database_id)?;
        let resolved = resolve_mbql_ids(query_req, &table_ids, &field_ids);
        let obj = resolved.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("pivot query payload must be a JSON object".into())
        })?;
        if is_native_query_obj(obj) {
            return Err(QueryError::InvalidMbql(
                "pivot queries require an MBQL structured query (not native SQL)".into(),
            ));
        }

        let is_admin = user.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));
        let group_ids: Vec<i64> = user.map(|u| u.group_ids.clone()).unwrap_or_default();

        let mut collect_state = ModelCollectState::default();
        self.collect_model_cards_topo(&resolved, database_id, user, &mut collect_state, 0)?;
        let ordered_models = collect_state.ordered;
        let cte_names: BTreeSet<String> = ordered_models
            .iter()
            .map(|c| format!("card__{}", c.id))
            .collect();

        let mut physical_tables: BTreeSet<String> = extract_mbql_tables(&resolved)
            .into_iter()
            .filter(|t| !cte_names.contains(t))
            .collect();

        enum ParsedPivotModel {
            Mbql(Value),
            Native {
                template: String,
                vars: BTreeMap<String, Value>,
                tags: BTreeMap<String, crate::types::TemplateTag>,
                tables: BTreeSet<String>,
                base_sql: String,
            },
        }
        let mut parsed_models: Vec<(i64, String, BTreeSet<String>, ParsedPivotModel)> =
            Vec::with_capacity(ordered_models.len());
        let mut transitive_tables_by_cte: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for card in &ordered_models {
            let cte_name = format!("card__{}", card.id);
            let resolved_card = resolve_mbql_ids(&card.dataset_query, &table_ids, &field_ids);
            let card_obj = resolved_card.as_object().ok_or_else(|| {
                QueryError::InvalidMbql(format!(
                    "saved model '{cte_name}' has invalid dataset_query"
                ))
            })?;
            if is_native_query_obj(card_obj) {
                let expanded_card = self.expand_snippets_in_native_request(&resolved_card, user)?;
                let expanded_obj = expanded_card.as_object().ok_or_else(|| {
                    QueryError::InvalidMbql(format!(
                        "saved model '{cte_name}' has invalid expanded dataset_query"
                    ))
                })?;
                let parsed = extract_native_request_with_params(expanded_obj)?;
                let compiled_base = compile_dataset_request(&expanded_card, dialect)?;
                let analysis = analyze_native_sql(&compiled_base.sql);
                if analysis.has_multiple_statements {
                    return Err(QueryError::Forbidden(
                        "saved model contains multiple SQL statements".to_string(),
                    ));
                }
                if analysis.is_write_or_ddl && !is_admin {
                    return Err(QueryError::Forbidden(
                        "saved model write/DDL statements are not permitted".to_string(),
                    ));
                }
                let mut model_phys = BTreeSet::new();
                for t in &analysis.tables {
                    if let Some(inner_phys) = transitive_tables_by_cte.get(t) {
                        model_phys.extend(inner_phys.iter().cloned());
                    } else if !cte_names.contains(t) {
                        model_phys.insert(t.clone());
                        physical_tables.insert(t.clone());
                    }
                }
                transitive_tables_by_cte.insert(cte_name.clone(), model_phys.clone());
                parsed_models.push((
                    card.id,
                    cte_name,
                    model_phys,
                    ParsedPivotModel::Native {
                        template: parsed.template,
                        vars: parsed.vars,
                        tags: parsed.tags,
                        tables: analysis.tables,
                        base_sql: compiled_base.sql,
                    },
                ));
            } else {
                let mut model_phys = BTreeSet::new();
                for t in extract_mbql_tables(&resolved_card) {
                    if let Some(inner_phys) = transitive_tables_by_cte.get(&t) {
                        model_phys.extend(inner_phys.iter().cloned());
                    } else if !cte_names.contains(&t) {
                        model_phys.insert(t.clone());
                        physical_tables.insert(t);
                    }
                }
                transitive_tables_by_cte.insert(cte_name.clone(), model_phys.clone());
                parsed_models.push((
                    card.id,
                    cte_name,
                    model_phys,
                    ParsedPivotModel::Mbql(resolved_card),
                ));
            }
        }

        let (sandboxes, masks) = if let Some(u) = user {
            if !is_admin {
                if physical_tables.is_empty() {
                    return Err(QueryError::Forbidden(
                        "pivot query does not reference an authorized table".to_string(),
                    ));
                }
                for tbl in &physical_tables {
                    let perm = self.effective_table_permission(u, database_id, tbl)?;
                    if perm < PermissionLevel::Read {
                        return Err(QueryError::Forbidden(format!(
                            "user '{}' denied read access to table '{tbl}'",
                            u.email
                        )));
                    }
                }
                let sbs = self.active_sandboxes_for_user(u, database_id, &physical_tables)?;
                let mks = self.active_masks_for_user(u, database_id, &physical_tables)?;
                (sbs, mks)
            } else {
                (Vec::new(), Vec::new())
            }
        } else {
            (Vec::new(), Vec::new())
        };

        let table_cols = if !sandboxes.is_empty() {
            self.table_columns_map(database_id)
        } else {
            BTreeMap::new()
        };
        let (ordered_cols, table_schemas) = if !masks.is_empty() {
            self.table_ordered_columns_and_schemas(database_id)
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };

        let mut model_ctes: Vec<ModelCte> = Vec::with_capacity(parsed_models.len());
        let mut used_persisted_models: Vec<i64> = Vec::new();
        for (card_id, cte_name, model_phys, body) in parsed_models {
            if let Ok(persisted) = self.get_persisted_model(card_id) {
                if persisted.state == "persisted" && persisted.database_id == database_id {
                    let mut relevant_tables: BTreeSet<String> =
                        model_phys.iter().map(|t| t.to_ascii_lowercase()).collect();
                    for ut in &persisted.underlying_tables {
                        relevant_tables.insert(ut.to_ascii_lowercase());
                    }
                    let model_sbs: Vec<ActiveSandbox> = sandboxes
                        .iter()
                        .filter(|sb| relevant_tables.contains(&sb.table_name.to_ascii_lowercase()))
                        .cloned()
                        .collect();
                    let model_masks: Vec<ActiveColumnMask> = masks
                        .iter()
                        .filter(|m| relevant_tables.contains(&m.table_name.to_ascii_lowercase()))
                        .cloned()
                        .collect();
                    if persisted_view_supports_sandboxes(&persisted.output_columns, &model_sbs) {
                        used_persisted_models.push(card_id);
                        model_ctes.push(ModelCte {
                            name: cte_name,
                            source: ModelCteSource::PersistedView {
                                schema: Some(persisted.schema_name),
                                view_name: persisted.view_name,
                                output_columns: persisted.output_columns,
                                sandboxes: model_sbs,
                                masks: model_masks,
                            },
                        });
                        continue;
                    }
                }
            }

            match body {
                ParsedPivotModel::Mbql(model_mbql) => {
                    let expanded_model = self.expand_semantics_for_database(
                        database_id,
                        &model_mbql,
                        &transitive_tables_by_cte,
                    )?;
                    let resolved_model =
                        resolve_mbql_ids(&expanded_model.query, &table_ids, &field_ids);
                    let sandboxed_model = apply_mbql_sandboxes(&resolved_model, &sandboxes)?;
                    model_ctes.push(ModelCte {
                        name: cte_name,
                        source: ModelCteSource::Mbql(sandboxed_model),
                    });
                }
                ParsedPivotModel::Native {
                    template,
                    vars,
                    tags,
                    tables,
                    base_sql,
                } => {
                    let tables_lower: BTreeSet<String> =
                        tables.iter().map(|t| t.to_ascii_lowercase()).collect();
                    let model_sbs: Vec<ActiveSandbox> = sandboxes
                        .iter()
                        .filter(|sb| tables_lower.contains(&sb.table_name.to_ascii_lowercase()))
                        .cloned()
                        .collect();
                    let model_masks: Vec<ActiveColumnMask> = masks
                        .iter()
                        .filter(|m| tables_lower.contains(&m.table_name.to_ascii_lowercase()))
                        .cloned()
                        .collect();
                    if !model_sbs.is_empty() {
                        validate_native_field_sandboxes(&base_sql, &table_cols, &model_sbs)?;
                    }
                    if !model_masks.is_empty() {
                        check_native_mask_schema_bypass(&base_sql, &model_masks)?;
                    }
                    model_ctes.push(ModelCte {
                        name: cte_name,
                        source: ModelCteSource::Native {
                            template,
                            vars,
                            tags,
                            sandboxes: model_sbs,
                            masks: model_masks,
                            table_columns: ordered_cols.clone(),
                            table_schemas: table_schemas.clone(),
                        },
                    });
                }
            }
        }

        let expanded_outer =
            self.expand_semantics_for_database(database_id, &resolved, &transitive_tables_by_cte)?;
        let semantic_resolved = resolve_mbql_ids(&expanded_outer.query, &table_ids, &field_ids);
        let sandboxed_query = apply_mbql_sandboxes(&semantic_resolved, &sandboxes)?;
        if !model_ctes.is_empty() && !sandboxes.is_empty() {
            validate_transitive_model_disallowed_fields(&sandboxed_query, &table_cols, &sandboxes)?;
        }

        let compiled = compile_pivot_mbql_with_ctes_and_masks(
            &sandboxed_query,
            pivot_rows,
            pivot_cols,
            dialect,
            &model_ctes,
            &masks,
            &ordered_cols,
        )?;
        let mut ref_tables: Vec<String> = physical_tables.iter().cloned().collect();
        for mid in &used_persisted_models {
            if let Ok(pm) = self.get_persisted_model(*mid) {
                ref_tables.push(pm.view_name);
            }
        }
        let scoped_key = build_scoped_cache_key(
            database_id,
            dialect,
            &compiled,
            &group_ids,
            is_admin,
            &sandboxes,
            &masks,
            &ref_tables,
        );
        Ok(PreparedQuery {
            resolved_query: sandboxed_query,
            compiled,
            sandboxes,
            masks,
            cache_key: scoped_key.key,
            sandbox_policy_hash: scoped_key.sandbox_policy_hash,
            pii_mask_hash: scoped_key.pii_mask_hash,
            referenced_tables: scoped_key.referenced_tables,
            used_persisted_models,
        })
    }

    // -------------------------------------------------------------------------
    // Model Persistence / Materialization Metadata
    // -------------------------------------------------------------------------

    /// Compile an unsandboxed Saved Model definition ready for materialization (`CREATE MATERIALIZED VIEW`)
    /// along with all transitive physical underlying tables (required for downstream RBAC & sandboxing).
    pub fn prepare_model_for_persistence(
        &self,
        card_id: i64,
        dialect: Dialect,
    ) -> Result<(CardRecord, CompiledSql, Vec<String>), QueryError> {
        let card = self.get_card(card_id)?;
        if !card.is_model {
            return Err(QueryError::InvalidMbql(format!(
                "card {card_id} ('{}') is not a saved model (set is_model = true)",
                card.name
            )));
        }

        let prepared =
            self.authorize_and_prepare_query(None, card.database_id, &card.dataset_query, dialect)?;
        let analysis = analyze_native_sql(&prepared.compiled.sql);
        if analysis.has_multiple_statements || analysis.is_write_or_ddl {
            return Err(QueryError::Forbidden(
                "cannot materialize a model containing write, DDL, or multi-statement SQL".into(),
            ));
        }

        let (table_ids, field_ids) = self.id_maps_for_database(card.database_id)?;
        let resolved = resolve_mbql_ids(&card.dataset_query, &table_ids, &field_ids);
        let mut phys: BTreeSet<String> = BTreeSet::new();

        if resolved.as_object().is_some_and(is_native_query_obj) {
            for t in analysis.tables {
                phys.insert(t.to_ascii_lowercase());
            }
        } else {
            let mut collect_state = ModelCollectState::default();
            self.collect_model_cards_topo(
                &resolved,
                card.database_id,
                None,
                &mut collect_state,
                0,
            )?;
            let cte_names: BTreeSet<String> = collect_state
                .ordered
                .iter()
                .map(|c| format!("card__{}", c.id))
                .collect();
            for t in extract_mbql_tables(&resolved) {
                if !cte_names.contains(&t) {
                    phys.insert(t.to_ascii_lowercase());
                }
            }
            for dep in &collect_state.ordered {
                let dep_res = resolve_mbql_ids(&dep.dataset_query, &table_ids, &field_ids);
                if dep_res.as_object().is_some_and(is_native_query_obj) {
                    let expanded = self.expand_snippets_in_native_request(&dep_res, None)?;
                    let c_base = compile_dataset_request(&expanded, dialect)?;
                    let dep_analysis = analyze_native_sql(&c_base.sql);
                    for t in dep_analysis.tables {
                        if !cte_names.contains(&t) {
                            phys.insert(t.to_ascii_lowercase());
                        }
                    }
                } else {
                    for t in extract_mbql_tables(&dep_res) {
                        if !cte_names.contains(&t) {
                            phys.insert(t.to_ascii_lowercase());
                        }
                    }
                }
            }
        }

        Ok((card, prepared.compiled, phys.into_iter().collect()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_persisted_model(
        &self,
        card_id: i64,
        database_id: i64,
        schema_name: &str,
        view_name: &str,
        state: &str,
        definition_sql: &str,
        underlying_tables: &[String],
        output_columns: &[String],
        row_count: i64,
        last_error: Option<&str>,
    ) -> Result<PersistedModelRecord, QueryError> {
        self.save_persisted_model_with_meta(
            card_id,
            database_id,
            schema_name,
            view_name,
            state,
            definition_sql,
            underlying_tables,
            output_columns,
            row_count,
            last_error,
            "materialized_view",
            1,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_persisted_model_with_meta(
        &self,
        card_id: i64,
        database_id: i64,
        schema_name: &str,
        view_name: &str,
        state: &str,
        definition_sql: &str,
        underlying_tables: &[String],
        output_columns: &[String],
        row_count: i64,
        last_error: Option<&str>,
        storage_kind: &str,
        refresh_count: i64,
        duration_ms: i64,
    ) -> Result<PersistedModelRecord, QueryError> {
        let now = now_unix_secs();
        let tables_json = serde_json::to_string(underlying_tables)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let cols_json = serde_json::to_string(output_columns)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO persisted_models
                    (card_id, database_id, schema_name, view_name, state, definition_sql,
                     underlying_tables_json, output_columns_json, row_count, persisted_at, refreshed_at,
                     last_error, storage_kind, refresh_count, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(card_id) DO UPDATE SET
                    database_id = excluded.database_id,
                    schema_name = excluded.schema_name,
                    view_name = excluded.view_name,
                    state = excluded.state,
                    definition_sql = excluded.definition_sql,
                    underlying_tables_json = excluded.underlying_tables_json,
                    output_columns_json = excluded.output_columns_json,
                    row_count = excluded.row_count,
                    refreshed_at = excluded.refreshed_at,
                    last_error = excluded.last_error,
                    storage_kind = excluded.storage_kind,
                    refresh_count = excluded.refresh_count,
                    duration_ms = excluded.duration_ms",
                params![
                    card_id,
                    database_id,
                    schema_name,
                    view_name,
                    state,
                    definition_sql,
                    tables_json,
                    cols_json,
                    row_count,
                    now,
                    now,
                    last_error,
                    storage_kind,
                    refresh_count.max(1),
                    duration_ms.max(0),
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        self.get_persisted_model(card_id)
    }

    pub fn update_persisted_model_refresh(
        &self,
        card_id: i64,
        output_columns: &[String],
        row_count: i64,
        last_error: Option<&str>,
    ) -> Result<PersistedModelRecord, QueryError> {
        self.update_persisted_model_refresh_with_duration(
            card_id,
            output_columns,
            row_count,
            last_error,
            0,
        )
    }

    pub fn update_persisted_model_refresh_with_duration(
        &self,
        card_id: i64,
        output_columns: &[String],
        row_count: i64,
        last_error: Option<&str>,
        duration_ms: i64,
    ) -> Result<PersistedModelRecord, QueryError> {
        let now = now_unix_secs();
        let cols_json = serde_json::to_string(output_columns)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let affected = self
            .conn
            .execute(
                "UPDATE persisted_models
                 SET output_columns_json = ?1, row_count = ?2, refreshed_at = ?3, last_error = ?4,
                     state = 'persisted', refresh_count = refresh_count + 1, duration_ms = ?5
                 WHERE card_id = ?6",
                params![
                    cols_json,
                    row_count,
                    now,
                    last_error,
                    duration_ms.max(0),
                    card_id
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!(
                "persisted model for card {card_id} not found"
            )));
        }
        self.get_persisted_model(card_id)
    }

    pub fn get_persisted_model(&self, card_id: i64) -> Result<PersistedModelRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT card_id, database_id, schema_name, view_name, state, definition_sql,
                        underlying_tables_json, output_columns_json, row_count, persisted_at,
                        refreshed_at, last_error, storage_kind, refresh_count, duration_ms
                 FROM persisted_models WHERE card_id = ?1",
                params![card_id],
                |r| {
                    let tbls_str: String = r.get(6)?;
                    let cols_str: String = r.get(7)?;
                    Ok(PersistedModelRecord {
                        card_id: r.get(0)?,
                        database_id: r.get(1)?,
                        schema_name: r.get(2)?,
                        view_name: r.get(3)?,
                        state: r.get(4)?,
                        definition_sql: r.get(5)?,
                        underlying_tables: serde_json::from_str(&tbls_str).unwrap_or_default(),
                        output_columns: serde_json::from_str(&cols_str).unwrap_or_default(),
                        row_count: r.get(8)?,
                        persisted_at: r.get(9)?,
                        refreshed_at: r.get(10)?,
                        last_error: r.get(11)?,
                        storage_kind: r.get(12)?,
                        refresh_count: r.get(13)?,
                        duration_ms: r.get(14)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| {
                QueryError::NotFound(format!("persisted model for card {card_id} not found"))
            })
    }

    pub fn list_persisted_models(
        &self,
        database_id: Option<i64>,
    ) -> Result<Vec<PersistedModelRecord>, QueryError> {
        let mut out = Vec::new();
        if let Some(db_id) = database_id {
            let mut stmt = self
                .conn
                .prepare("SELECT card_id FROM persisted_models WHERE database_id = ?1 ORDER BY card_id ASC")
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ids = stmt
                .query_map(params![db_id], |r| r.get::<_, i64>(0))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for id in ids {
                out.push(
                    self.get_persisted_model(id.map_err(|e| QueryError::Database(e.to_string()))?)?,
                );
            }
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT card_id FROM persisted_models ORDER BY card_id ASC")
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ids = stmt
                .query_map([], |r| r.get::<_, i64>(0))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            for id in ids {
                out.push(
                    self.get_persisted_model(id.map_err(|e| QueryError::Database(e.to_string()))?)?,
                );
            }
        }
        Ok(out)
    }

    pub fn delete_persisted_model(&self, card_id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM persisted_models WHERE card_id = ?1",
                params![card_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!(
                "persisted model for card {card_id} not found"
            )));
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Reusable SQL Snippets (`{{snippet: Name}}`)
    // -------------------------------------------------------------------------

    pub fn create_snippet(
        &self,
        input: &CreateSnippetInput,
        creator_id: Option<i64>,
    ) -> Result<SqlSnippetRecord, QueryError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidNativeTemplate(
                "SQL snippet name cannot be empty".into(),
            ));
        }
        if name.contains('\0') || name.contains('|') {
            return Err(QueryError::InvalidNativeTemplate(
                "SQL snippet name cannot contain NUL or '|' characters".into(),
            ));
        }
        validate_snippet_content(name, &input.content)?;
        if let Some(cid) = input.collection_id {
            let _ = self.get_collection(cid)?;
        }
        let now = now_unix_secs();
        let res = self.conn.execute(
            "INSERT INTO sql_snippets (name, description, content, collection_id, archived, creator_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7)",
            params![name, input.description, input.content, input.collection_id, creator_id, now, now],
        );
        if let Err(err) = res {
            let msg = err.to_string();
            if msg.contains("UNIQUE") {
                return Err(QueryError::Conflict(format!(
                    "SQL snippet '{name}' already exists"
                )));
            }
            return Err(QueryError::Database(msg));
        }
        let id = self.conn.last_insert_rowid();
        self.get_snippet(id)
    }

    pub fn get_snippet(&self, id: i64) -> Result<SqlSnippetRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name, description, content, collection_id, archived, creator_id, created_at, updated_at
                 FROM sql_snippets WHERE id = ?1",
                params![id],
                |r| {
                    Ok(SqlSnippetRecord {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        content: r.get(3)?,
                        collection_id: r.get(4)?,
                        archived: r.get::<_, i64>(5)? != 0,
                        creator_id: r.get(6)?,
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("SQL snippet {id} not found")))
    }

    pub fn get_snippet_by_name(&self, name: &str) -> Result<SqlSnippetRecord, QueryError> {
        let trimmed = name.trim();
        let id_opt: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM sql_snippets WHERE LOWER(name) = LOWER(?1)",
                params![trimmed],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let Some(id) = id_opt else {
            return Err(QueryError::NotFound(format!(
                "SQL snippet '{trimmed}' not found"
            )));
        };
        self.get_snippet(id)
    }

    pub fn list_snippets(
        &self,
        include_archived: bool,
    ) -> Result<Vec<SqlSnippetRecord>, QueryError> {
        let sql = if include_archived {
            "SELECT id FROM sql_snippets ORDER BY id ASC"
        } else {
            "SELECT id FROM sql_snippets WHERE archived = 0 ORDER BY id ASC"
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for id in ids {
            out.push(self.get_snippet(id.map_err(|e| QueryError::Database(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn update_snippet(
        &self,
        id: i64,
        input: &UpdateSnippetInput,
    ) -> Result<SqlSnippetRecord, QueryError> {
        let existing = self.get_snippet(id)?;
        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .unwrap_or(&existing.name);
        if name.is_empty() || name.contains('\0') || name.contains('|') {
            return Err(QueryError::InvalidNativeTemplate(
                "invalid SQL snippet name".into(),
            ));
        }
        let content = input.content.as_deref().unwrap_or(&existing.content);
        validate_snippet_content(name, content)?;
        let description = input
            .description
            .as_deref()
            .or(existing.description.as_deref());
        let collection_id = input.collection_id.unwrap_or(existing.collection_id);
        if let Some(cid) = collection_id {
            let _ = self.get_collection(cid)?;
        }
        let archived = input.archived.unwrap_or(existing.archived);
        let now = now_unix_secs();

        let res = self.conn.execute(
            "UPDATE sql_snippets
             SET name = ?1, description = ?2, content = ?3, collection_id = ?4, archived = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                name,
                description,
                content,
                collection_id,
                if archived { 1i64 } else { 0i64 },
                now,
                id
            ],
        );
        if let Err(err) = res {
            let msg = err.to_string();
            if msg.contains("UNIQUE") {
                return Err(QueryError::Conflict(format!(
                    "SQL snippet '{name}' already exists"
                )));
            }
            return Err(QueryError::Database(msg));
        }
        self.get_snippet(id)
    }

    pub fn delete_snippet(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM sql_snippets WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("SQL snippet {id} not found")));
        }
        Ok(())
    }

    /// Recursively expand `{{snippet: Name}}` tags in a native SQL string using catalog snippets,
    /// enforcing cycle detection, archive status, and collection-level `Read` permissions.
    pub fn expand_native_sql_snippets(
        &self,
        sql: &str,
        user: Option<&UserRecord>,
    ) -> Result<String, QueryError> {
        if !sql.contains("{{") {
            return Ok(sql.to_string());
        }
        expand_sql_snippets_with(sql, &mut |snippet_name| {
            let snip = self
                .get_snippet_by_name(snippet_name)
                .map_err(|err| match err {
                    QueryError::NotFound(_) => QueryError::InvalidNativeTemplate(format!(
                        "unknown SQL snippet '{snippet_name}'"
                    )),
                    other => other,
                })?;
            if snip.archived {
                return Err(QueryError::InvalidNativeTemplate(format!(
                    "SQL snippet '{}' is archived",
                    snip.name
                )));
            }
            self.authorize_collection_access(user, snip.collection_id, PermissionLevel::Read)?;
            Ok(snip.content)
        })
    }

    fn expand_snippets_in_native_request(
        &self,
        resolved: &Value,
        user: Option<&UserRecord>,
    ) -> Result<Value, QueryError> {
        let mut out = resolved.clone();
        if let Some(native_obj) = out.get_mut("native").and_then(Value::as_object_mut) {
            if let Some(q) = native_obj.get("query").and_then(Value::as_str) {
                if q.contains("{{") {
                    let expanded = self.expand_native_sql_snippets(q, user)?;
                    native_obj.insert("query".to_string(), Value::String(expanded));
                }
            }
        } else if let Some(q) = out.get("native_sql").and_then(Value::as_str) {
            if q.contains("{{") {
                let expanded = self.expand_native_sql_snippets(q, user)?;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("native_sql".to_string(), Value::String(expanded));
                }
            }
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Alerts / Pulses
    // -------------------------------------------------------------------------

    fn validate_alert_input(input: &CreateAlertInput) -> Result<(), QueryError> {
        let name = input.name.trim();
        let target = input.channel_target.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidMbql(
                "alert name cannot be empty".to_string(),
            ));
        }
        if target.is_empty() {
            return Err(QueryError::InvalidMbql(
                "alert channel_target cannot be empty".to_string(),
            ));
        }
        if matches!(
            input.condition,
            AlertConditionType::Goal | AlertConditionType::GoalCrossing
        ) && input.goal_value.is_none()
        {
            return Err(QueryError::InvalidMbql(format!(
                "{} alert requires 'goal_value'",
                input.condition.as_str()
            )));
        }
        if input.goal_comparison == GoalComparison::Between {
            let lo = input.goal_value.ok_or_else(|| {
                QueryError::InvalidMbql(
                    "'between' comparison requires 'goal_value' and 'goal_upper_value'".to_string(),
                )
            })?;
            let hi = input.goal_upper_value.ok_or_else(|| {
                QueryError::InvalidMbql(
                    "'between' comparison requires 'goal_upper_value'".to_string(),
                )
            })?;
            if !lo.is_finite() || !hi.is_finite() || lo > hi {
                return Err(QueryError::InvalidMbql(format!(
                    "invalid 'between' threshold bounds [{lo}, {hi}]"
                )));
            }
        }
        if let Some(w) = input.rolling_window {
            if w < 2 {
                return Err(QueryError::InvalidMbql(
                    "rolling_window must be at least 2".to_string(),
                ));
            }
        }
        if let Some(cd) = input.cooldown_secs {
            if cd < 0 {
                return Err(QueryError::InvalidMbql(
                    "cooldown_secs cannot be negative".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn create_alert(
        &self,
        input: &CreateAlertInput,
        creator_id: Option<i64>,
    ) -> Result<AlertRecord, QueryError> {
        Self::validate_alert_input(input)?;
        let name = input.name.trim();
        let target = input.channel_target.trim();
        let normalized_cron = match &input.cron_schedule {
            Some(expr) if !expr.trim().is_empty() => {
                let parsed = CronSchedule::parse(expr)?;
                Some(parsed.expr)
            }
            _ => None,
        };
        let attach_fmt_str = input.attachment_format.map(|f| f.as_str().to_string());
        let anomaly_method_str = input.anomaly_method.map(|m| m.as_str().to_string());
        let rolling_window_i64 = input
            .rolling_window
            .map(|w| i64::try_from(w).unwrap_or(i64::MAX));
        let group_by_col = input
            .group_by_column
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let metric_col = input
            .metric_column
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let pii_cols_json = if input.pii_columns.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&input.pii_columns)
                    .map_err(|e| QueryError::Serialization(e.to_string()))?,
            )
        };
        let _ = self.get_card(input.card_id)?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO alerts
                    (name, card_id, condition_type, goal_value, goal_upper_value, goal_comparison,
                     anomaly_method, rolling_window, cooldown_secs, group_by_column, metric_column,
                     pii_columns_json, channel_type, channel_target, enabled, cron_schedule,
                     attachment_format, creator_id, created_at, last_triggered_at, last_observed_value)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, NULL, NULL)",
                params![
                    name,
                    input.card_id,
                    input.condition.as_str(),
                    input.goal_value,
                    input.goal_upper_value,
                    input.goal_comparison.as_str(),
                    anomaly_method_str,
                    rolling_window_i64,
                    input.cooldown_secs,
                    group_by_col,
                    metric_col,
                    pii_cols_json,
                    input.channel_type.as_str(),
                    target,
                    if input.enabled { 1i64 } else { 0i64 },
                    normalized_cron,
                    attach_fmt_str,
                    creator_id,
                    now
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        self.get_alert(id)
    }

    pub fn get_alert(&self, id: i64) -> Result<AlertRecord, QueryError> {
        let row_opt = self
            .conn
            .query_row(
                "SELECT id, name, card_id, condition_type, goal_value, goal_upper_value,
                        goal_comparison, anomaly_method, rolling_window, cooldown_secs,
                        group_by_column, metric_column, pii_columns_json,
                        channel_type, channel_target, enabled, cron_schedule, attachment_format,
                        creator_id, created_at, last_triggered_at, last_observed_value
                 FROM alerts WHERE id = ?1",
                params![id],
                |r| {
                    let cond_str = r.get::<_, String>(3)?;
                    let cmp_str = r.get::<_, String>(6)?;
                    let method_str = r.get::<_, Option<String>>(7)?;
                    let rolling_i64 = r.get::<_, Option<i64>>(8)?;
                    let pii_json = r.get::<_, Option<String>>(12)?;
                    let chan_str = r.get::<_, String>(13)?;
                    let attach_str = r.get::<_, Option<String>>(17)?;
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        cond_str,
                        r.get::<_, Option<f64>>(4)?,
                        r.get::<_, Option<f64>>(5)?,
                        cmp_str,
                        method_str,
                        rolling_i64,
                        r.get::<_, Option<i64>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        pii_json,
                        chan_str,
                        r.get::<_, String>(14)?,
                        r.get::<_, i64>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        attach_str,
                        r.get::<_, Option<i64>>(18)?,
                        r.get::<_, i64>(19)?,
                        r.get::<_, Option<i64>>(20)?,
                        r.get::<_, Option<f64>>(21)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let Some((
            id,
            name,
            card_id,
            cond_str,
            goal_value,
            goal_upper_value,
            cmp_str,
            method_str,
            rolling_i64,
            cooldown_secs,
            group_by_column,
            metric_column,
            pii_json,
            chan_str,
            channel_target,
            enabled,
            cron_schedule,
            attach_str,
            creator_id,
            created_at,
            last_triggered_at,
            last_observed_value,
        )) = row_opt
        else {
            return Err(QueryError::NotFound(format!("alert {id} not found")));
        };

        let attachment_format = match attach_str.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(AlertAttachmentFormat::from_str_format(s)?),
            _ => None,
        };
        let anomaly_method = match method_str.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(AnomalyMethod::from_str_method(s)?),
            _ => None,
        };
        let rolling_window = rolling_i64.and_then(|v| usize::try_from(v).ok());
        let pii_columns: Vec<String> = match pii_json.as_deref() {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).unwrap_or_default(),
            _ => Vec::new(),
        };

        Ok(AlertRecord {
            id,
            name,
            card_id,
            condition: AlertConditionType::from_str_kind(&cond_str)?,
            goal_value,
            goal_upper_value,
            goal_comparison: GoalComparison::from_str_cmp(&cmp_str)?,
            anomaly_method,
            rolling_window,
            cooldown_secs,
            group_by_column,
            metric_column,
            pii_columns,
            channel_type: AlertChannelType::from_str_channel(&chan_str)?,
            channel_target,
            enabled: enabled != 0,
            cron_schedule,
            attachment_format,
            creator_id,
            created_at,
            last_triggered_at,
            last_observed_value,
        })
    }

    pub fn list_alerts(&self) -> Result<Vec<AlertRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM alerts ORDER BY id ASC")
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for id in ids {
            out.push(self.get_alert(id.map_err(|e| QueryError::Database(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn delete_alert(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM alerts WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("alert {id} not found")));
        }
        Ok(())
    }

    pub fn mark_alert_triggered(&self, id: i64) -> Result<(), QueryError> {
        self.mark_alert_triggered_at(id, now_unix_secs())
    }

    pub fn mark_alert_triggered_at(&self, id: i64, unix_secs: i64) -> Result<(), QueryError> {
        self.conn
            .execute(
                "UPDATE alerts SET last_triggered_at = ?1 WHERE id = ?2",
                params![unix_secs, id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn update_alert_observed_value(&self, id: i64, observed: f64) -> Result<(), QueryError> {
        if !observed.is_finite() {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE alerts SET last_observed_value = ?1 WHERE id = ?2",
                params![observed, id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Idempotent GitOps Catalog Upsert Helpers
    // -------------------------------------------------------------------------

    pub fn list_all_table_permissions(&self) -> Result<Vec<TablePermissionRule>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT group_id, database_id, table_name, access
                 FROM table_permissions
                 ORDER BY group_id ASC, database_id ASC, table_name ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let access_s: String = r.get(3)?;
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    access_s,
                ))
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (group_id, database_id, table_name, access_s) =
                row.map_err(|e| QueryError::Database(e.to_string()))?;
            let access = PermissionLevel::from_str_level(&access_s)?;
            out.push(TablePermissionRule {
                group_id,
                database_id,
                table_name,
                access,
            });
        }
        Ok(out)
    }

    pub fn delete_table_permission(
        &self,
        group_id: i64,
        database_id: i64,
        table_name: &str,
    ) -> Result<bool, QueryError> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM table_permissions WHERE group_id = ?1 AND database_id = ?2 AND table_name = ?3",
                params![group_id, database_id, table_name],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(affected > 0)
    }

    pub fn delete_collection_permission(
        &self,
        group_id: i64,
        collection_id: i64,
    ) -> Result<bool, QueryError> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM collection_permissions WHERE group_id = ?1 AND collection_id = ?2",
                params![group_id, collection_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(affected > 0)
    }

    pub fn delete_table_sandbox(
        &self,
        group_id: i64,
        database_id: i64,
        table_name: &str,
    ) -> Result<bool, QueryError> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM table_sandboxes WHERE group_id = ?1 AND database_id = ?2 AND table_name = ?3",
                params![group_id, database_id, table_name],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(affected > 0)
    }

    pub fn delete_dashboard(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM dashboards WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("dashboard {id} not found")));
        }
        Ok(())
    }

    pub fn delete_collection(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM collections WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("collection {id} not found")));
        }
        Ok(())
    }

    pub fn upsert_segment_by_identity(
        &self,
        input: &CreateSegmentInput,
        creator_id: Option<i64>,
    ) -> Result<(SegmentRecord, bool), QueryError> {
        let db_id = input.database_id.unwrap_or(1);
        let name = input.name.trim();
        match self.get_segment_by_name(db_id, name) {
            Ok(existing) => {
                let updated = self.update_segment(
                    existing.id,
                    &UpdateSegmentInput {
                        name: Some(name.to_string()),
                        description: Some(input.description.clone()),
                        table_name: input.table_name.clone(),
                        definition: Some(input.definition.clone()),
                        archived: Some(false),
                    },
                )?;
                return Ok((updated, false));
            }
            Err(QueryError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }
        let created = self.create_segment(input, creator_id)?;
        Ok((created, true))
    }

    pub fn upsert_metric_by_identity(
        &self,
        input: &CreateMetricInput,
        creator_id: Option<i64>,
    ) -> Result<(MetricRecord, bool), QueryError> {
        let db_id = input.database_id.unwrap_or(1);
        let name = input.name.trim();
        match self.get_metric_by_name(db_id, name) {
            Ok(existing) => {
                let updated = self.update_metric(
                    existing.id,
                    &UpdateMetricInput {
                        name: Some(name.to_string()),
                        description: Some(input.description.clone()),
                        table_name: input.table_name.clone(),
                        definition: Some(input.definition.clone()),
                        archived: Some(false),
                    },
                )?;
                return Ok((updated, false));
            }
            Err(QueryError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }
        let created = self.create_metric(input, creator_id)?;
        Ok((created, true))
    }

    pub fn ensure_group(&self, name: &str) -> Result<(PermissionGroup, bool), QueryError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(QueryError::InvalidMbql(
                "group name cannot be empty".to_string(),
            ));
        }
        if let Some(existing) = self
            .conn
            .query_row(
                "SELECT id, name FROM permission_groups WHERE name = ?1",
                params![trimmed],
                |r| {
                    Ok(PermissionGroup {
                        id: r.get(0)?,
                        name: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            return Ok((existing, false));
        }
        let created = self.create_group(trimmed)?;
        Ok((created, true))
    }

    pub fn upsert_collection_by_slug(
        &self,
        name: &str,
        slug: &str,
        description: Option<&str>,
        color: Option<&str>,
        parent_id: Option<i64>,
    ) -> Result<(CollectionRecord, bool), QueryError> {
        let trimmed_name = name.trim();
        let trimmed_slug = slug.trim();
        if trimmed_name.is_empty() || trimmed_slug.is_empty() {
            return Err(QueryError::InvalidMbql(
                "collection name and slug cannot be empty".to_string(),
            ));
        }
        let col_color = color.unwrap_or("#509EE3");
        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM collections WHERE slug = ?1",
                params![trimmed_slug],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            self.conn
                .execute(
                    "UPDATE collections SET name = ?1, description = ?2, color = ?3, parent_id = ?4 WHERE id = ?5",
                    params![trimmed_name, description, col_color, parent_id, existing_id],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return Ok((self.get_collection(existing_id)?, false));
        }
        let now = now_unix_secs();
        self.conn
            .execute(
                "INSERT INTO collections (name, slug, description, color, parent_id, owner_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
                params![trimmed_name, trimmed_slug, description, col_color, parent_id, now],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        Ok((self.get_collection(id)?, true))
    }

    pub fn upsert_card_by_identity(
        &self,
        input: &CreateCardInput,
        creator_id: Option<i64>,
    ) -> Result<(CardRecord, bool), QueryError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidMbql(
                "card name cannot be empty".to_string(),
            ));
        }
        let database_id = input
            .database_id
            .or_else(|| input.dataset_query.get("database").and_then(Value::as_i64))
            .unwrap_or(1);
        let _ = self.get_database(database_id)?;
        let is_model_i = if input.is_model { 1i64 } else { 0i64 };

        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM cards
                 WHERE name = ?1 AND database_id = ?2 AND collection_id IS ?3 AND is_model = ?4
                 ORDER BY id ASC LIMIT 1",
                params![name, database_id, input.collection_id, is_model_i],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            let dq_json = serde_json::to_string(&input.dataset_query)
                .map_err(|e| QueryError::Serialization(e.to_string()))?;
            let viz_json = serde_json::to_string(&input.visualization_settings)
                .map_err(|e| QueryError::Serialization(e.to_string()))?;
            let now = now_unix_secs();
            self.conn
                .execute(
                    "UPDATE cards
                     SET description = ?1, dataset_query_json = ?2, display = ?3,
                         visualization_settings_json = ?4, updated_at = ?5
                     WHERE id = ?6",
                    params![
                        input.description,
                        dq_json,
                        input.display,
                        viz_json,
                        now,
                        existing_id
                    ],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return Ok((self.get_card(existing_id)?, false));
        }

        let created = self.create_card(input, creator_id)?;
        Ok((created, true))
    }

    pub fn upsert_dashboard_by_identity(
        &self,
        input: &CreateDashboardInput,
        creator_id: Option<i64>,
    ) -> Result<(DashboardRecord, bool), QueryError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(QueryError::InvalidMbql(
                "dashboard name cannot be empty".to_string(),
            ));
        }
        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM dashboards
                 WHERE name = ?1 AND collection_id IS ?2
                 ORDER BY id ASC LIMIT 1",
                params![name, input.collection_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            let params_json = serde_json::to_string(&input.parameters)
                .map_err(|e| QueryError::Serialization(e.to_string()))?;
            let now = now_unix_secs();
            self.conn
                .execute(
                    "UPDATE dashboards SET description = ?1, parameters_json = ?2, updated_at = ?3 WHERE id = ?4",
                    params![input.description, params_json, now, existing_id],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return Ok((self.get_dashboard(existing_id)?, false));
        }
        let created = self.create_dashboard(input, creator_id)?;
        Ok((created, true))
    }

    pub fn replace_dashboard_cards(
        &self,
        dashboard_id: i64,
        dashcards: &[AddDashcardInput],
    ) -> Result<Vec<DashcardRecord>, QueryError> {
        let _ = self.get_dashboard(dashboard_id)?;
        self.conn
            .execute(
                "DELETE FROM dashboard_cards WHERE dashboard_id = ?1",
                params![dashboard_id],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut inserted = Vec::with_capacity(dashcards.len());
        for dc in dashcards {
            inserted.push(self.add_card_to_dashboard(dashboard_id, dc)?);
        }
        Ok(inserted)
    }

    pub fn upsert_alert_by_identity(
        &self,
        input: &CreateAlertInput,
        creator_id: Option<i64>,
    ) -> Result<(AlertRecord, bool), QueryError> {
        Self::validate_alert_input(input)?;
        let name = input.name.trim();
        let target = input.channel_target.trim();
        let normalized_cron = match &input.cron_schedule {
            Some(expr) if !expr.trim().is_empty() => Some(CronSchedule::parse(expr)?.expr),
            _ => None,
        };
        let attach_fmt_str = input.attachment_format.map(|f| f.as_str().to_string());
        let anomaly_method_str = input.anomaly_method.map(|m| m.as_str().to_string());
        let rolling_window_i64 = input
            .rolling_window
            .map(|w| i64::try_from(w).unwrap_or(i64::MAX));
        let group_by_col = input
            .group_by_column
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let metric_col = input
            .metric_column
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let pii_cols_json = if input.pii_columns.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&input.pii_columns)
                    .map_err(|e| QueryError::Serialization(e.to_string()))?,
            )
        };
        let _ = self.get_card(input.card_id)?;

        if let Some(existing_id) = self
            .conn
            .query_row(
                "SELECT id FROM alerts WHERE name = ?1 AND card_id = ?2 ORDER BY id ASC LIMIT 1",
                params![name, input.card_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            self.conn
                .execute(
                    "UPDATE alerts
                     SET condition_type = ?1, goal_value = ?2, goal_upper_value = ?3,
                         goal_comparison = ?4, anomaly_method = ?5, rolling_window = ?6,
                         cooldown_secs = ?7, group_by_column = ?8, metric_column = ?9,
                         pii_columns_json = ?10, channel_type = ?11, channel_target = ?12,
                         enabled = ?13, cron_schedule = ?14, attachment_format = ?15
                     WHERE id = ?16",
                    params![
                        input.condition.as_str(),
                        input.goal_value,
                        input.goal_upper_value,
                        input.goal_comparison.as_str(),
                        anomaly_method_str,
                        rolling_window_i64,
                        input.cooldown_secs,
                        group_by_col,
                        metric_col,
                        pii_cols_json,
                        input.channel_type.as_str(),
                        target,
                        if input.enabled { 1i64 } else { 0i64 },
                        normalized_cron,
                        attach_fmt_str,
                        existing_id
                    ],
                )
                .map_err(|e| QueryError::Database(e.to_string()))?;
            return Ok((self.get_alert(existing_id)?, false));
        }

        let created = self.create_alert(input, creator_id)?;
        Ok((created, true))
    }

    // -------------------------------------------------------------------------
    // Audit Log
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_event(
        &self,
        user_id: Option<i64>,
        action: &str,
        database_id: Option<i64>,
        target_type: Option<&str>,
        target_id: Option<&str>,
        detail: &Value,
        status: &str,
        duration_ms: i64,
    ) -> Result<AuditLogEntry, QueryError> {
        let sanitized_detail = sanitize_audit_detail(detail);
        let detail_json = serde_json::to_string(&sanitized_detail)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();
        self.conn
            .execute(
                "INSERT INTO audit_log
                    (user_id, action, database_id, target_type, target_id, detail_json, status, duration_ms, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    user_id,
                    action,
                    database_id,
                    target_type,
                    target_id,
                    detail_json,
                    status,
                    duration_ms,
                    now
                ],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let id = self.conn.last_insert_rowid();
        Ok(AuditLogEntry {
            id,
            user_id,
            action: action.to_string(),
            database_id,
            target_type: target_type.map(ToString::to_string),
            target_id: target_id.map(ToString::to_string),
            detail: sanitized_detail,
            status: status.to_string(),
            duration_ms,
            created_at: now,
        })
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogEntry>, QueryError> {
        self.list_audit_logs_filtered(None, None, limit)
    }

    pub fn list_audit_logs_filtered(
        &self,
        action: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>, QueryError> {
        let capped = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, user_id, action, database_id, target_type, target_id, detail_json, status, duration_ms, created_at
                 FROM audit_log
                 WHERE (?1 IS NULL OR action = ?1)
                   AND (?2 IS NULL OR status = ?2)
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![action, status, capped], |r| {
                let detail_str: String = r.get(6)?;
                Ok(AuditLogEntry {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    action: r.get(2)?,
                    database_id: r.get(3)?,
                    target_type: r.get(4)?,
                    target_id: r.get(5)?,
                    detail: serde_json::from_str(&detail_str).unwrap_or_else(|_| json!({})),
                    status: r.get(7)?,
                    duration_ms: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Governed Semantic Segments & Metrics Layer
    // -------------------------------------------------------------------------

    fn resolve_semantic_table(
        &self,
        database_id: Option<i64>,
        table_name: Option<&str>,
        table_id: Option<i64>,
    ) -> Result<(i64, String), QueryError> {
        if let Some(tid) = table_id {
            let tbl = self.get_table_metadata(tid)?;
            if let Some(db_id) = database_id {
                if db_id != tbl.db_id {
                    return Err(QueryError::InvalidMbql(format!(
                        "table_id {tid} belongs to database {}, not {db_id}",
                        tbl.db_id
                    )));
                }
            }
            return Ok((tbl.db_id, tbl.name));
        }
        let db_id = database_id.ok_or_else(|| {
            QueryError::InvalidMbql("database_id (or table_id) is required".into())
        })?;
        // Verify database exists.
        let _ = self.get_database(db_id)?;
        let raw_table = table_name.ok_or_else(|| {
            QueryError::InvalidMbql("table_name (or table_id) is required".into())
        })?;
        let clean = validate_semantic_table_name(raw_table)?;
        Ok((db_id, clean))
    }

    pub fn create_segment(
        &self,
        input: &CreateSegmentInput,
        creator_id: Option<i64>,
    ) -> Result<SegmentRecord, QueryError> {
        let name = validate_semantic_name(&input.name, "segment")?;
        let (db_id, table_name) = self.resolve_semantic_table(
            input.database_id,
            input.table_name.as_deref(),
            input.table_id,
        )?;
        let normalized_def = validate_and_normalize_segment_definition(&input.definition)?;
        let def_json = serde_json::to_string(&normalized_def)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO semantic_segments
                 (name, description, database_id, table_name, definition_json, archived, creator_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?7)",
                params![name, input.description, db_id, table_name, def_json, creator_id, now],
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE") {
                    QueryError::Conflict(format!(
                        "segment '{name}' already exists on database {db_id}"
                    ))
                } else {
                    QueryError::Database(msg)
                }
            })?;
        let id = self.conn.last_insert_rowid();
        self.get_segment(id)
    }

    pub fn get_segment(&self, id: i64) -> Result<SegmentRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name, description, database_id, table_name, definition_json,
                        archived, creator_id, created_at, updated_at
                 FROM semantic_segments WHERE id = ?1",
                params![id],
                row_to_segment,
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("segment {id} not found")))
    }

    pub fn get_segment_by_name(
        &self,
        database_id: i64,
        name: &str,
    ) -> Result<SegmentRecord, QueryError> {
        let trimmed = name.trim();
        self.conn
            .query_row(
                "SELECT id, name, description, database_id, table_name, definition_json,
                        archived, creator_id, created_at, updated_at
                 FROM semantic_segments
                 WHERE database_id = ?1 AND lower(name) = lower(?2)",
                params![database_id, trimmed],
                row_to_segment,
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "segment '{trimmed}' not found on database {database_id}"
                ))
            })
    }

    pub fn list_segments(
        &self,
        database_id: Option<i64>,
        table_name: Option<&str>,
        include_archived: bool,
    ) -> Result<Vec<SegmentRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, description, database_id, table_name, definition_json,
                        archived, creator_id, created_at, updated_at
                 FROM semantic_segments
                 WHERE (?1 IS NULL OR database_id = ?1)
                   AND (?2 IS NULL OR lower(table_name) = lower(?2))
                   AND (?3 = 1 OR archived = 0)
                 ORDER BY id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(
                params![
                    database_id,
                    table_name,
                    if include_archived { 1 } else { 0 }
                ],
                row_to_segment,
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn update_segment(
        &self,
        id: i64,
        input: &UpdateSegmentInput,
    ) -> Result<SegmentRecord, QueryError> {
        let current = self.get_segment(id)?;
        let new_name = match &input.name {
            Some(n) => validate_semantic_name(n, "segment")?,
            None => current.name,
        };
        let new_desc = match &input.description {
            Some(d) => d.clone(),
            None => current.description,
        };
        let new_table = match &input.table_name {
            Some(t) => validate_semantic_table_name(t)?,
            None => current.table_name,
        };
        let new_def = match &input.definition {
            Some(d) => validate_and_normalize_segment_definition(d)?,
            None => current.definition,
        };
        let new_archived = input.archived.unwrap_or(current.archived);
        let def_json = serde_json::to_string(&new_def)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "UPDATE semantic_segments
                 SET name = ?1, description = ?2, table_name = ?3, definition_json = ?4,
                     archived = ?5, updated_at = ?6
                 WHERE id = ?7",
                params![
                    new_name,
                    new_desc,
                    new_table,
                    def_json,
                    if new_archived { 1 } else { 0 },
                    now,
                    id
                ],
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE") {
                    QueryError::Conflict(format!("segment '{new_name}' already exists"))
                } else {
                    QueryError::Database(msg)
                }
            })?;
        self.get_segment(id)
    }

    pub fn delete_segment(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM semantic_segments WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("segment {id} not found")));
        }
        Ok(())
    }

    pub fn create_metric(
        &self,
        input: &CreateMetricInput,
        creator_id: Option<i64>,
    ) -> Result<MetricRecord, QueryError> {
        let name = validate_semantic_name(&input.name, "metric")?;
        let (db_id, table_name) = self.resolve_semantic_table(
            input.database_id,
            input.table_name.as_deref(),
            input.table_id,
        )?;
        let normalized_def = validate_and_normalize_metric_definition(&input.definition)?;
        let def_json = serde_json::to_string(&normalized_def)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "INSERT INTO semantic_metrics
                 (name, description, database_id, table_name, definition_json, archived, creator_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?7)",
                params![name, input.description, db_id, table_name, def_json, creator_id, now],
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE") {
                    QueryError::Conflict(format!(
                        "metric '{name}' already exists on database {db_id}"
                    ))
                } else {
                    QueryError::Database(msg)
                }
            })?;
        let id = self.conn.last_insert_rowid();
        self.get_metric(id)
    }

    pub fn get_metric(&self, id: i64) -> Result<MetricRecord, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name, description, database_id, table_name, definition_json,
                        archived, creator_id, created_at, updated_at
                 FROM semantic_metrics WHERE id = ?1",
                params![id],
                row_to_metric,
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("metric {id} not found")))
    }

    pub fn get_metric_by_name(
        &self,
        database_id: i64,
        name: &str,
    ) -> Result<MetricRecord, QueryError> {
        let trimmed = name.trim();
        self.conn
            .query_row(
                "SELECT id, name, description, database_id, table_name, definition_json,
                        archived, creator_id, created_at, updated_at
                 FROM semantic_metrics
                 WHERE database_id = ?1 AND lower(name) = lower(?2)",
                params![database_id, trimmed],
                row_to_metric,
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "metric '{trimmed}' not found on database {database_id}"
                ))
            })
    }

    pub fn list_metrics(
        &self,
        database_id: Option<i64>,
        table_name: Option<&str>,
        include_archived: bool,
    ) -> Result<Vec<MetricRecord>, QueryError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, description, database_id, table_name, definition_json,
                        archived, creator_id, created_at, updated_at
                 FROM semantic_metrics
                 WHERE (?1 IS NULL OR database_id = ?1)
                   AND (?2 IS NULL OR lower(table_name) = lower(?2))
                   AND (?3 = 1 OR archived = 0)
                 ORDER BY id ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(
                params![
                    database_id,
                    table_name,
                    if include_archived { 1 } else { 0 }
                ],
                row_to_metric,
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| QueryError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn update_metric(
        &self,
        id: i64,
        input: &UpdateMetricInput,
    ) -> Result<MetricRecord, QueryError> {
        let current = self.get_metric(id)?;
        let new_name = match &input.name {
            Some(n) => validate_semantic_name(n, "metric")?,
            None => current.name,
        };
        let new_desc = match &input.description {
            Some(d) => d.clone(),
            None => current.description,
        };
        let new_table = match &input.table_name {
            Some(t) => validate_semantic_table_name(t)?,
            None => current.table_name,
        };
        let new_def = match &input.definition {
            Some(d) => validate_and_normalize_metric_definition(d)?,
            None => current.definition,
        };
        let new_archived = input.archived.unwrap_or(current.archived);
        let def_json = serde_json::to_string(&new_def)
            .map_err(|e| QueryError::Serialization(e.to_string()))?;
        let now = now_unix_secs();

        self.conn
            .execute(
                "UPDATE semantic_metrics
                 SET name = ?1, description = ?2, table_name = ?3, definition_json = ?4,
                     archived = ?5, updated_at = ?6
                 WHERE id = ?7",
                params![
                    new_name,
                    new_desc,
                    new_table,
                    def_json,
                    if new_archived { 1 } else { 0 },
                    now,
                    id
                ],
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UNIQUE") {
                    QueryError::Conflict(format!("metric '{new_name}' already exists"))
                } else {
                    QueryError::Database(msg)
                }
            })?;
        self.get_metric(id)
    }

    pub fn delete_metric(&self, id: i64) -> Result<(), QueryError> {
        let affected = self
            .conn
            .execute("DELETE FROM semantic_metrics WHERE id = ?1", params![id])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if affected == 0 {
            return Err(QueryError::NotFound(format!("metric {id} not found")));
        }
        Ok(())
    }

    /// Expand all governed `["segment", ...]` and `["metric", ...]` references for `database_id`.
    pub fn expand_semantics_for_database(
        &self,
        database_id: i64,
        mbql: &Value,
        model_underlying_tables: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<ExpandedSemanticQuery, QueryError> {
        let segments = self.list_segments(Some(database_id), None, true)?;
        let metrics = self.list_metrics(Some(database_id), None, true)?;
        expand_semantic_mbql_with_model_tables(mbql, &segments, &metrics, model_underlying_tables)
    }

    // -------------------------------------------------------------------------
    // Introspection Helpers for Policy Simulator & Detailed Health
    // -------------------------------------------------------------------------

    pub fn get_group(&self, group_id: i64) -> Result<PermissionGroup, QueryError> {
        self.conn
            .query_row(
                "SELECT id, name FROM permission_groups WHERE id = ?1",
                params![group_id],
                |r| {
                    Ok(PermissionGroup {
                        id: r.get(0)?,
                        name: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?
            .ok_or_else(|| QueryError::NotFound(format!("permission group {group_id} not found")))
    }

    /// Return explicit table permission rule for `(group_id, database_id, table_name)` if configured.
    pub fn get_explicit_table_permission(
        &self,
        group_id: i64,
        database_id: i64,
        table_name: &str,
    ) -> Result<Option<PermissionLevel>, QueryError> {
        let norm_table = table_name.trim().to_ascii_lowercase();
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT access FROM table_permissions
                 WHERE group_id = ?1 AND database_id = ?2 AND table_name = ?3",
                params![group_id, database_id, norm_table],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| QueryError::Database(e.to_string()))?;
        match row {
            Some(s) => Ok(Some(PermissionLevel::from_str_level(&s)?)),
            None => Ok(None),
        }
    }

    /// Return all sandbox policies matching `(group_ids, database_id, tables)` without requiring
    /// user attributes yet (used by the RBAC & Sandbox Policy Simulator to report missing attributes).
    pub fn matching_sandbox_policies(
        &self,
        group_ids: &[i64],
        database_id: i64,
        tables: &BTreeSet<String>,
    ) -> Result<Vec<TableSandboxPolicy>, QueryError> {
        let all = self.list_table_sandboxes(Some(database_id))?;
        let tables_lower: BTreeSet<String> = tables
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let group_set: BTreeSet<i64> = group_ids.iter().copied().collect();
        let mut matched: Vec<TableSandboxPolicy> = all
            .into_iter()
            .filter(|p| {
                group_set.contains(&p.group_id)
                    && tables_lower.contains(&p.table_name.trim().to_ascii_lowercase())
            })
            .collect();
        matched.sort_by(|a, b| {
            a.table_name
                .cmp(&b.table_name)
                .then_with(|| a.group_id.cmp(&b.group_id))
                .then_with(|| a.column_name.cmp(&b.column_name))
        });
        Ok(matched)
    }

    /// Return resolved column masking policies for `(group_ids, database_id, tables)`.
    pub fn active_masks_for_groups(
        &self,
        group_ids: &[i64],
        database_id: i64,
        tables: &BTreeSet<String>,
    ) -> Result<Vec<ActiveColumnMask>, QueryError> {
        if group_ids.is_empty() || tables.is_empty() {
            return Ok(Vec::new());
        }
        let tables_lower: BTreeSet<String> = tables
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let group_set: BTreeSet<i64> = group_ids.iter().copied().collect();
        let matched: Vec<ColumnMaskingPolicy> = self
            .list_column_masking_policies(Some(database_id))?
            .into_iter()
            .filter(|p| {
                group_set.contains(&p.group_id)
                    && tables_lower.contains(&p.table_name.trim().to_ascii_lowercase())
            })
            .collect();
        Ok(resolve_strictest_masks(&matched))
    }

    /// Summary entity counts for `/api/health/detailed`.
    pub fn entity_counts(&self) -> Result<BTreeMap<String, i64>, QueryError> {
        let mut counts = BTreeMap::new();
        for (label, table) in [
            ("databases", "databases"),
            ("tables", "tables"),
            ("users", "users"),
            ("cards", "cards"),
            ("dashboards", "dashboards"),
            ("alerts", "alerts"),
            ("snippets", "sql_snippets"),
            ("segments", "semantic_segments"),
            ("metrics", "semantic_metrics"),
        ] {
            let count: i64 = self
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            counts.insert(label.to_string(), count);
        }
        Ok(counts)
    }
}

fn row_to_segment(r: &rusqlite::Row<'_>) -> rusqlite::Result<SegmentRecord> {
    let def_str: String = r.get(5)?;
    let archived_int: i64 = r.get(6)?;
    Ok(SegmentRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        database_id: r.get(3)?,
        table_name: r.get(4)?,
        definition: serde_json::from_str(&def_str).unwrap_or_else(|_| json!({})),
        archived: archived_int != 0,
        creator_id: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

fn row_to_metric(r: &rusqlite::Row<'_>) -> rusqlite::Result<MetricRecord> {
    let def_str: String = r.get(5)?;
    let archived_int: i64 = r.get(6)?;
    Ok(MetricRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        database_id: r.get(3)?,
        table_name: r.get(4)?,
        definition: serde_json::from_str(&def_str).unwrap_or_else(|_| json!({})),
        archived: archived_int != 0,
        creator_id: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

/// Apply dashboard-level or card-execution `parameters` onto a card's `dataset_query`, honoring
/// optional `ParameterMapping` definitions from a dashboard card (MBQL dimensions, Native SQL
/// `{{template_tag}}` variables, and Native SQL Field Filter `["dimension", ["template-tag", ...]]` targets).
pub fn apply_parameters_to_dataset_query(
    dataset_query: &Value,
    mappings: &[ParameterMapping],
    supplied_params: &[Value],
) -> Result<Value, QueryError> {
    crate::dashboard_exec::apply_parameters_with_defs(
        dataset_query,
        &[],
        mappings,
        supplied_params,
        false,
    )
}

// -----------------------------------------------------------------------------
// Schema Introspection Type & Semantic Type Heuristics
// -----------------------------------------------------------------------------

fn infer_implicit_fk(col_name: &str, tables_lower: &BTreeSet<String>) -> Option<(String, String)> {
    let lower = col_name.to_ascii_lowercase();
    let stem = lower.strip_suffix("_id")?;
    if stem.is_empty() {
        return None;
    }
    let plural = format!("{stem}s");
    if tables_lower.contains(&plural) {
        return Some((plural, "id".to_string()));
    }
    if tables_lower.contains(stem) {
        return Some((stem.to_string(), "id".to_string()));
    }
    None
}

#[derive(Default)]
struct TextSampleStats {
    non_null_count: usize,
    distinct_count: usize,
    all_emails: bool,
    all_iso_dates: bool,
}

fn compute_text_sample_stats(samples: &[String]) -> TextSampleStats {
    let mut distinct = BTreeSet::new();
    let mut non_null_count = 0usize;
    let mut email_hits = 0usize;
    let mut date_hits = 0usize;

    for val in samples {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_null_count += 1;
        distinct.insert(trimmed.to_string());
        if looks_like_email(trimmed) {
            email_hits += 1;
        }
        if looks_like_iso_date(trimmed) {
            date_hits += 1;
        }
    }

    TextSampleStats {
        non_null_count,
        distinct_count: distinct.len(),
        all_emails: non_null_count > 0 && email_hits == non_null_count,
        all_iso_dates: non_null_count > 0 && date_hits == non_null_count,
    }
}

fn looks_like_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.contains(char::is_whitespace)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains(char::is_whitespace)
}

fn looks_like_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && s.get(0..4)
            .is_some_and(|y| y.bytes().all(|b| b.is_ascii_digit()))
        && s.get(5..7)
            .is_some_and(|m| m.bytes().all(|b| b.is_ascii_digit()))
        && s.get(8..10)
            .is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit()))
}

fn infer_semantic_type(
    col_name: &str,
    base_type: &str,
    is_pk: bool,
    is_fk: bool,
    stats: &TextSampleStats,
) -> Option<String> {
    if is_pk {
        return Some("type/PK".to_string());
    }
    if is_fk {
        return Some("type/FK".to_string());
    }

    let lower = col_name.to_ascii_lowercase();

    // Email detection
    if lower == "email" || lower.ends_with("_email") || lower.contains("e_mail") || stats.all_emails
    {
        return Some("type/Email".to_string());
    }

    // Creation & update timestamps
    if matches!(
        lower.as_str(),
        "created_at"
            | "created_on"
            | "created"
            | "inserted_at"
            | "signup_at"
            | "signup_date"
            | "registered_at"
            | "order_date"
    ) || lower.ends_with("_created_at")
    {
        return Some("type/CreationTimestamp".to_string());
    }
    if matches!(
        lower.as_str(),
        "updated_at" | "updated_on" | "modified_at" | "last_login_at"
    ) {
        return Some("type/UpdatedTimestamp".to_string());
    }

    // Currency detection (numeric columns with financial names)
    let is_numeric = matches!(base_type, "type/Float" | "type/Integer" | "type/Decimal");
    if is_numeric
        && (lower.contains("price")
            || lower.contains("cost")
            || lower.contains("revenue")
            || lower.contains("amount")
            || lower.contains("total")
            || lower.contains("salary")
            || lower.contains("tax")
            || lower.contains("margin")
            || lower.contains("subtotal")
            || lower.contains("discount")
            || lower.contains("budget")
            || lower.contains("balance")
            || lower.contains("mrr")
            || lower.contains("arr"))
    {
        return Some("type/Currency".to_string());
    }

    // Quantity
    if base_type == "type/Integer"
        && matches!(lower.as_str(), "quantity" | "qty" | "units" | "count")
    {
        return Some("type/Quantity".to_string());
    }

    // URL
    if base_type == "type/Text"
        && (lower == "url" || lower.ends_with("_url") || lower == "website" || lower == "href")
    {
        return Some("type/URL".to_string());
    }

    // Names
    if base_type == "type/Text"
        && matches!(
            lower.as_str(),
            "name" | "full_name" | "first_name" | "last_name" | "title" | "username"
        )
    {
        return Some("type/Name".to_string());
    }

    // Category detection (named category columns or low-cardinality non-date text columns)
    if base_type == "type/Text" && !stats.all_iso_dates {
        let named_category = matches!(
            lower.as_str(),
            "status"
                | "country"
                | "tier"
                | "category"
                | "type"
                | "kind"
                | "plan"
                | "role"
                | "region"
                | "state"
                | "currency"
                | "segment"
                | "channel"
                | "department"
                | "env"
        );
        let low_cardinality = stats.non_null_count >= 2 && stats.distinct_count <= 20;
        if named_category || low_cardinality {
            return Some("type/Category".to_string());
        }
    }

    None
}

#[derive(Default)]
struct ModelCollectState {
    visiting: BTreeSet<i64>,
    visited: BTreeSet<i64>,
    ordered: Vec<CardRecord>,
}

fn is_native_query_obj(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("type").and_then(Value::as_str) == Some("native")
        || obj.contains_key("native")
        || obj.contains_key("native_sql")
}

fn disallowed_columns_for_sandboxes(
    table_cols: &BTreeMap<String, BTreeSet<String>>,
    sandboxes: &[ActiveSandbox],
) -> BTreeSet<String> {
    let mut disallowed = BTreeSet::new();
    for sb in sandboxes {
        let Some(allowed) = &sb.allowed_fields else {
            continue;
        };
        let allowed_set: BTreeSet<String> = allowed
            .iter()
            .map(|f| f.trim().to_ascii_lowercase())
            .collect();
        if let Some(cols) = table_cols.get(&sb.table_name.to_ascii_lowercase()) {
            for c in cols {
                if !allowed_set.contains(c) {
                    disallowed.insert(c.clone());
                }
            }
        }
    }
    disallowed
}

fn validate_native_field_sandboxes(
    sql: &str,
    table_cols: &BTreeMap<String, BTreeSet<String>>,
    sandboxes: &[ActiveSandbox],
) -> Result<(), QueryError> {
    let disallowed = disallowed_columns_for_sandboxes(table_cols, sandboxes);
    if disallowed.is_empty() {
        return Ok(());
    }
    let idents = extract_sql_identifiers(sql);
    for col in &disallowed {
        if idents.contains(col) {
            return Err(QueryError::Forbidden(format!(
                "field '{col}' is restricted by field-level sandbox policy"
            )));
        }
    }
    Ok(())
}

fn validate_transitive_model_disallowed_fields(
    node: &Value,
    table_cols: &BTreeMap<String, BTreeSet<String>>,
    sandboxes: &[ActiveSandbox],
) -> Result<(), QueryError> {
    let disallowed = disallowed_columns_for_sandboxes(table_cols, sandboxes);
    if disallowed.is_empty() {
        return Ok(());
    }
    check_disallowed_field_nodes(node, &disallowed, 0)
}

fn check_disallowed_field_nodes(
    node: &Value,
    disallowed: &BTreeSet<String>,
    depth: usize,
) -> Result<(), QueryError> {
    if depth >= 32 {
        return Ok(());
    }
    match node {
        Value::Array(arr) => {
            if arr.first().and_then(Value::as_str) == Some("field") {
                if let Some(col_name) = arr.get(1).and_then(Value::as_str) {
                    let lower = col_name.to_ascii_lowercase();
                    if disallowed.contains(&lower) {
                        return Err(QueryError::Forbidden(format!(
                            "field '{col_name}' is restricted by transitive field-level sandbox policy"
                        )));
                    }
                }
            }
            for item in arr {
                check_disallowed_field_nodes(item, disallowed, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_disallowed_field_nodes(v, disallowed, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}
