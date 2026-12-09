#![forbid(unsafe_code)]

pub mod alerts;
pub mod cache;
pub mod catalog;
pub mod csv_upload;
pub mod dialect;
pub mod engine;
pub mod error;
pub mod mbql;
pub mod metrics;
pub mod native;
pub mod pivot;
pub mod postgres_driver;
pub mod sandbox;
pub mod security;
pub mod types;
pub mod xlsx;
pub mod xray;

pub use alerts::{
    evaluate_alert, extract_goal_observed_value, notification_audit_summary, AlertChannelType,
    AlertConditionType, AlertEvaluationResult, AlertNotification, AlertRecord, CreateAlertInput,
    GoalComparison, HttpWebhookSink, NotificationSink, RecordingSink,
};
pub use cache::{build_query_cache_key, CacheStats, QueryCache};
pub use catalog::{
    apply_parameters_to_dataset_query, AddDashcardInput, AuditLogEntry, CardRecord, Catalog,
    CollectionRecord, CreateCardInput, CreateDashboardInput, DashboardRecord, DashcardRecord,
    DatabaseMetadata, DatabaseRecord, FieldMetadata, ParameterMapping, PermissionGroup,
    PermissionLevel, PreparedQuery, SessionRecord, TableMetadata, UserRecord, ADMIN_GROUP_ID,
    ALL_USERS_GROUP_ID, DEFAULT_SESSION_TTL_SECS, NATIVE_PERMISSION_TARGET,
};
pub use csv_upload::{
    ingest_csv_postgres, ingest_csv_sqlite, parse_and_infer_csv, sanitize_sql_identifier,
    CsvColumnType, CsvUploadLimits, CsvUploadSummary, InferredCsvColumn, ParsedCsvTable,
    DEFAULT_CSV_MAX_BYTES, DEFAULT_CSV_MAX_COLS, DEFAULT_CSV_MAX_ROWS,
};
pub use dialect::{Dialect, TemporalUnit};
pub use engine::{
    compile_dataset_request, dataset_to_csv, dataset_to_csv_with_options, dataset_to_json,
    introspect_sqlite_connection, register_sqlite_analytical_functions, write_dataset_csv,
    write_dataset_csv_with_options, write_dataset_json, DatasetColumn, DatasetData,
    DatasetResponse, ExportOptions, IntrospectedColumn, IntrospectedTable, NativeForm, QueryDriver,
    SqliteEngine,
};
pub use error::QueryError;
pub use mbql::{
    apply_drill_through, build_drill_through_query, compile_mbql, compile_mbql_to_postgres,
    compile_mbql_with_ctes, compile_pivot_mbql, compile_pivot_mbql_with_ctes,
    compute_pivot_grouping_sets, extract_mbql_tables, resolve_mbql_ids, resolve_pivot_axes,
    DrillThroughAction, ModelCte, ModelCteSource,
};
pub use metrics::{normalize_route_label, MetricsRegistry, QUERY_LATENCY_BUCKETS_SECS};
pub use native::{
    compile_native_sql, compile_native_sql_with_offset, compile_native_template,
    is_valid_iso_date_or_datetime,
};
pub use pivot::{
    build_pivot_response, extract_pivot_axes_from_request, PivotResponse, PivotSummary,
};
pub use postgres_driver::{
    decode_pg_date, decode_pg_numeric, decode_pg_timestamp_micros, decode_pg_uuid, encode_pg_date,
    encode_pg_numeric, encode_pg_timestamp_micros, encode_pg_uuid, pg_type_name_to_base_type,
    pg_type_to_metabase_base_type, PostgresConfig, PostgresDriver,
};
pub use sandbox::{
    apply_mbql_sandboxes, parse_attribute_sql_value, sandbox_cache_fingerprint,
    wrap_native_sql_with_sandboxes, wrap_native_sql_with_sandboxes_offset, ActiveSandbox,
    TableSandboxPolicy,
};
pub use security::{
    analyze_native_sql, constant_time_eq, dummy_password_verify, extract_sql_identifiers,
    generate_session_token, hash_password, hash_session_token, sanitize_audit_detail,
    sanitize_spreadsheet_cell, validate_json_nesting_depth, verify_password,
    verify_session_token_hash, NativeSqlAnalysis, MAX_JSON_NESTING_DEPTH,
};
pub use types::{CompiledSql, NativeParamType, SqlValue, TemplateTag};
pub use xlsx::{
    dataset_to_xlsx, dataset_to_xlsx_with_options, excel_col_letter, write_dataset_xlsx,
    write_dataset_xlsx_with_options,
};
pub use xray::{generate_xray_dashboard, XRayDashboardResponse, XRayExecutedCard, XRayTableStats};
