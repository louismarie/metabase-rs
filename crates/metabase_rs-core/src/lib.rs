#![forbid(unsafe_code)]

pub mod cache;
pub mod catalog;
pub mod dialect;
pub mod engine;
pub mod error;
pub mod mbql;
pub mod native;
pub mod security;
pub mod types;
pub mod xlsx;

pub use cache::{CacheStats, QueryCache};
pub use catalog::{
    apply_parameters_to_dataset_query, AddDashcardInput, CardRecord, Catalog, CollectionRecord,
    CreateCardInput, CreateDashboardInput, DashboardRecord, DashcardRecord, DatabaseMetadata,
    DatabaseRecord, FieldMetadata, ParameterMapping, PermissionGroup, PermissionLevel,
    SessionRecord, TableMetadata, UserRecord, ADMIN_GROUP_ID, ALL_USERS_GROUP_ID,
    DEFAULT_SESSION_TTL_SECS, NATIVE_PERMISSION_TARGET,
};
pub use dialect::{Dialect, TemporalUnit};
pub use engine::{
    compile_dataset_request, dataset_to_csv, dataset_to_json, write_dataset_csv,
    write_dataset_json, DatasetColumn, DatasetData, DatasetResponse, NativeForm, SqliteEngine,
};
pub use error::QueryError;
pub use mbql::{
    apply_drill_through, compile_mbql, compile_mbql_to_postgres, extract_mbql_tables,
    resolve_mbql_ids,
};
pub use native::{compile_native_sql, compile_native_template};
pub use security::{
    analyze_native_sql, generate_session_token, hash_password, verify_password, NativeSqlAnalysis,
};
pub use types::{CompiledSql, NativeParamType, SqlValue, TemplateTag};
pub use xlsx::{dataset_to_xlsx, excel_col_letter, write_dataset_xlsx};
