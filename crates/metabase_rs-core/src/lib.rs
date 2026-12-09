#![forbid(unsafe_code)]

pub mod alerts;
pub mod cache;
pub mod catalog;
pub mod dialect;
pub mod engine;
pub mod error;
pub mod mbql;
pub mod native;
pub mod postgres_driver;
pub mod sandbox;
pub mod security;
pub mod types;
pub mod xlsx;

pub use alerts::{
    evaluate_alert, extract_goal_observed_value, notification_audit_summary, AlertChannelType,
    AlertConditionType, AlertEvaluationResult, AlertNotification, AlertRecord, CreateAlertInput,
    GoalComparison, HttpWebhookSink, NotificationSink, RecordingSink,
};
pub use cache::{CacheStats, QueryCache};
pub use catalog::{
    apply_parameters_to_dataset_query, AddDashcardInput, AuditLogEntry, CardRecord, Catalog,
    CollectionRecord, CreateCardInput, CreateDashboardInput, DashboardRecord, DashcardRecord,
    DatabaseMetadata, DatabaseRecord, FieldMetadata, ParameterMapping, PermissionGroup,
    PermissionLevel, PreparedQuery, SessionRecord, TableMetadata, UserRecord, ADMIN_GROUP_ID,
    ALL_USERS_GROUP_ID, DEFAULT_SESSION_TTL_SECS, NATIVE_PERMISSION_TARGET,
};
pub use dialect::{Dialect, TemporalUnit};
pub use engine::{
    compile_dataset_request, dataset_to_csv, dataset_to_json, introspect_sqlite_connection,
    write_dataset_csv, write_dataset_json, DatasetColumn, DatasetData, DatasetResponse,
    IntrospectedColumn, IntrospectedTable, NativeForm, QueryDriver, SqliteEngine,
};
pub use error::QueryError;
pub use mbql::{
    apply_drill_through, compile_mbql, compile_mbql_to_postgres, extract_mbql_tables,
    resolve_mbql_ids,
};
pub use native::{compile_native_sql, compile_native_template};
pub use postgres_driver::{
    decode_pg_date, decode_pg_numeric, decode_pg_timestamp_micros, decode_pg_uuid, encode_pg_date,
    encode_pg_numeric, encode_pg_timestamp_micros, encode_pg_uuid, pg_type_name_to_base_type,
    pg_type_to_metabase_base_type, PostgresConfig, PostgresDriver,
};
pub use sandbox::{
    apply_mbql_sandboxes, parse_attribute_sql_value, sandbox_cache_fingerprint,
    wrap_native_sql_with_sandboxes, ActiveSandbox, TableSandboxPolicy,
};
pub use security::{
    analyze_native_sql, generate_session_token, hash_password, verify_password, NativeSqlAnalysis,
};
pub use types::{CompiledSql, NativeParamType, SqlValue, TemplateTag};
pub use xlsx::{dataset_to_xlsx, excel_col_letter, write_dataset_xlsx};
