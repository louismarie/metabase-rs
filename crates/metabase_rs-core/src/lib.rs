#![forbid(unsafe_code)]

pub mod advisor;
pub mod alerts;
pub mod cache;
pub mod catalog;
pub mod charts;
pub mod csv_upload;
pub mod dashboard_exec;
pub mod dialect;
pub mod drill;
pub mod embed;
pub mod engine;
pub mod error;
pub mod explain;
pub mod federation;
pub mod lineage;
pub mod masking;
pub mod mbql;
pub mod metrics;
pub mod metrics_layer;
pub mod model_persistence;
pub mod native;
pub mod nl_query;
pub mod permissions_graph;
pub mod pivot;
pub mod policy_simulator;
pub mod postgres_driver;
pub mod quality;
pub mod query_control;
pub mod regex_lite;
pub mod revisions;
pub mod sandbox;
pub mod security;
pub mod serialize;
pub mod snippets;
pub mod types;
pub mod windows;
pub mod xlsx;
pub mod xray;
pub mod yaml_catalog;

pub use advisor::{
    analyze_postgres_explain_json, analyze_sqlite_explain_findings, AdvisorFinding,
    AdvisorFindingKind, AdvisorIndexRecommendation, AdvisorSeverity, BufferStats,
    IndexRecommendationCategory, MissingJoinIndexFinding, PerformanceAdvisorReport,
    RowEstimateMismatch, SortSpillFinding,
};
pub use alerts::{
    build_alert_attachment, detect_iqr_anomaly, detect_rolling_zscore_anomaly,
    detect_series_anomaly, evaluate_alert, evaluate_alert_at, evaluate_due_alerts_with_driver,
    extract_goal_observed_value, extract_grouped_metric_series, extract_metric_series,
    extract_metric_series_for_column, notification_audit_summary, redact_alert_dataset,
    redact_alert_sample_rows, redact_webhook_url, utc_datetime_from_unix, validate_webhook_url,
    AlertAttachment, AlertAttachmentFormat, AlertChannelType, AlertConditionType,
    AlertEvaluationResult, AlertEvaluationTrace, AlertNotification, AlertRecord, AlertTraceStep,
    AnomalyAssessment, AnomalyMethod, CreateAlertInput, CronSchedule, GoalComparison,
    GroupEvaluationTrace, HttpWebhookSink, IqrAssessment, NotificationSink, RecordingSink,
    ScheduledAlertRun, UtcDateTime, ValidatedWebhookUrl, WebhookSsrfPolicy,
};
pub use cache::{
    build_query_cache_key, build_query_cache_key_with_masks, build_scoped_cache_key,
    normalize_sql_for_cache, pii_mask_policy_hash, sandbox_policy_hash, CacheDetailedStats,
    CacheStats, QueryCache, ScopedCacheKey,
};
pub use catalog::{
    apply_parameters_to_dataset_query, AddDashcardInput, AuditLogEntry, CardRecord, Catalog,
    CollectionRecord, CreateCardInput, CreateDashboardInput, DashboardRecord, DashcardRecord,
    DatabaseMetadata, DatabaseRecord, FieldMetadata, ParameterMapping, PermissionGroup,
    PermissionLevel, PreparedQuery, SessionRecord, TableMetadata, TablePermissionRule, UserRecord,
    ADMIN_GROUP_ID, ALL_USERS_GROUP_ID, DEFAULT_SESSION_TTL_SECS, NATIVE_PERMISSION_TARGET,
};
pub use charts::{
    escape_xml, infer_chart_type, render_dataset_svg, ChartOptions, ChartTheme, ChartType,
    DEFAULT_CHART_HEIGHT, DEFAULT_CHART_WIDTH, MAX_CHART_HEIGHT, MAX_CHART_WIDTH, MIN_CHART_HEIGHT,
    MIN_CHART_WIDTH,
};
pub use csv_upload::{
    ingest_csv_postgres, ingest_csv_sqlite, parse_and_infer_csv, sanitize_sql_identifier,
    CsvColumnType, CsvUploadLimits, CsvUploadSummary, InferredCsvColumn, ParsedCsvTable,
    DEFAULT_CSV_MAX_BYTES, DEFAULT_CSV_MAX_COLS, DEFAULT_CSV_MAX_ROWS,
};
pub use dashboard_exec::{
    apply_parameters_with_defs, build_mbql_filter_from_param, combine_dashboard_inputs,
    execute_dashboard_with_driver, execute_embedded_card_with_driver,
    execute_embedded_dashboard_with_driver, params_for_dashcard, resolve_embed_user,
    CrossFilterSelection, DashboardExecutionResponse, DashcardExecutionResult,
    EmbeddedCardExecutionResponse,
};
pub use dialect::{Dialect, TemporalUnit};
pub use drill::{
    compile_dashboard_drill_for_dialect, compile_drill_action, execute_dashboard_drill_with_driver,
    next_zoom_granularity, normalize_bucket_start, plan_dashboard_drill, DashboardDrillAction,
    DashboardDrillPlan, DashboardDrillRequest, DashboardDrillResponse, DrilledDashcardResult,
    PlannedDashcardDrill, TimeBucketClick, DEFAULT_UNDERLYING_LIMIT, MAX_UNDERLYING_LIMIT,
};
pub use embed::{
    base64_encode, base64url_decode, base64url_encode, embed_params_to_supplied_list,
    now_unix_secs, parse_embed_query_value, resolve_embed_params, sign_embed_token,
    verify_embed_token, verify_embed_token_for_card, verify_embed_token_for_dashboard,
    verify_embed_token_for_resource, EmbedResource, EmbedTokenClaims,
};
pub use engine::{
    compile_dataset_request, dataset_to_csv, dataset_to_csv_with_options, dataset_to_json,
    dataset_to_ndjson, dataset_to_ndjson_with_options, introspect_sqlite_connection,
    register_sqlite_analytical_functions, write_dataset_csv, write_dataset_csv_with_options,
    write_dataset_json, write_dataset_ndjson, write_dataset_ndjson_with_options, DatasetColumn,
    DatasetData, DatasetResponse, ExportOptions, IntrospectedColumn, IntrospectedTable, NativeForm,
    NdjsonExportOptions, NdjsonExportStats, QueryDriver, SqliteEngine, DEFAULT_NDJSON_MAX_BYTES,
    DEFAULT_NDJSON_MAX_ROWS, MAX_NDJSON_ROWS,
};
pub use error::QueryError;
pub use explain::{
    extract_filter_columns, parse_postgres_explain_json, parse_sqlite_explain_plan,
    ExplainPlanSummary, IndexRecommendation, SeqScanFinding,
};
pub use federation::{
    build_federated_cache_key, execute_federated_query, federated_to_dataset_response,
    FederatedDatasetResponse, FederatedJoinSpec, FederatedQueryRequest, FederatedSourceSpec,
    DEFAULT_FEDERATED_MAX_ROWS,
};
pub use lineage::{
    build_lineage_graph, CardLineageReport, ImpactReport, ImpactedAsset, LineageEdge, LineageGraph,
    LineageNode, LineageNodeKind, LineageSummary, TableLineageReport,
};
pub use masking::{
    attach_masking_ctes_to_native_sql, build_masked_table_select, build_native_masking_ctes,
    check_native_mask_schema_bypass, compile_masked_column_expr, group_masks_by_table,
    mask_value_in_rust, masked_cte_name, masking_cache_fingerprint, resolve_strictest_masks,
    ActiveColumnMask, ColumnMaskingPolicy, MaskingStrategy, MASKED_CTE_PREFIX,
};
pub use mbql::{
    apply_drill_through, build_drill_through_query, compile_mbql, compile_mbql_all_dialects,
    compile_mbql_all_dialects_with_ctes_and_masks, compile_mbql_to_postgres,
    compile_mbql_with_ctes, compile_mbql_with_ctes_and_masks, compile_pivot_mbql,
    compile_pivot_mbql_with_ctes, compile_pivot_mbql_with_ctes_and_masks,
    compute_pivot_grouping_sets, extract_mbql_tables, resolve_mbql_ids, resolve_pivot_axes,
    DrillThroughAction, ModelCte, ModelCteSource, MultiDialectCompiledSql,
};
pub use metrics::{
    normalize_route_label, ActiveQueriesHealthSummary, CacheHealthSummary, DatabaseHealthProbe,
    DetailedHealthReport, MetricsRegistry, QUERY_LATENCY_BUCKETS_SECS,
};
pub use metrics_layer::{
    expand_semantic_mbql, expand_semantic_mbql_with_model_tables,
    match_semantic_references_in_text, metric_components, segment_filter_ast,
    validate_and_normalize_metric_definition, validate_and_normalize_segment_definition,
    CreateMetricInput, CreateSegmentInput, ExpandedSemanticQuery, MatchedSemanticSpan,
    MetricComponents, MetricRecord, SegmentRecord, UpdateMetricInput, UpdateSegmentInput,
    MAX_SEMANTIC_DEPTH,
};
pub use model_persistence::{
    build_materialized_model_report, format_sql_literal, format_unix_iso8601,
    inline_sql_literals_for_ddl, materialize_model_postgres, materialize_model_sqlite,
    persist_model_postgres, persist_model_sqlite, persisted_view_name_for_model,
    persisted_view_supports_sandboxes, refresh_model_postgres, refresh_model_sqlite,
    unpersist_model_postgres, unpersist_model_sqlite, validate_persist_schema,
    validate_persist_table_name, MaterializeModelOptions, MaterializedModelReport,
    PersistedModelRecord, DEFAULT_PERSIST_SCHEMA,
};
pub use native::{
    compile_native_sql, compile_native_sql_with_offset, compile_native_template,
    is_valid_iso_date_or_datetime,
};
pub use nl_query::{
    ask_question_with_driver, translate_question_to_mbql,
    translate_question_to_mbql_with_semantics, AskDatasetRequest, AskDatasetResponse,
    NaturalLanguagePlan,
};
pub use permissions_graph::{
    get_collection_permission_graph, level_to_graph_str, parse_graph_level,
    update_collection_permission_graph, CollectionPermissionGraph, UpdatePermissionGraphInput,
};
pub use pivot::{
    build_pivot_response, extract_pivot_axes_from_request, PivotResponse, PivotSummary,
};
pub use policy_simulator::{
    simulate_policy_access, DashboardCardSimulation, PolicyReasonStep, PolicySimulationRequest,
    PolicySimulationResult, SimulatedColumnMask, SimulatedSandboxPredicate, SimulatedSubjectInfo,
    SimulatedTargetInfo,
};
pub use postgres_driver::{
    decode_pg_date, decode_pg_numeric, decode_pg_timestamp_micros, decode_pg_uuid, encode_pg_date,
    encode_pg_numeric, encode_pg_timestamp_micros, encode_pg_uuid, pg_type_name_to_base_type,
    pg_type_to_metabase_base_type, PostgresConfig, PostgresDriver,
};
pub use quality::{
    compute_live_schema_fingerprint, detect_schema_drift_from_snapshot,
    detect_schema_drift_with_driver, live_schema_from_introspected, normalize_db_type_name,
    parse_iso_to_unix_secs, profile_table_with_driver, AssertionEvaluationResult, BrokenAsset,
    BrokenAssetsSummary, ColumnQualityProfile, DataQualityAssertion, DriftChange, DriftKind,
    DriftSeverity, DuplicateKeyReport, FreshnessProfile, LiveColumnSchema, LiveTableSchema,
    SchemaDriftOptions, SchemaDriftReport, TableProfileRequest, TableQualityProfile, TopValueCount,
};
pub use query_control::{
    validate_query_id, validate_statement_timeout_ms, ActiveQueryGuard, ActiveQueryInfo,
    ActiveQueryRegistry, CancelHandle, CancelQueryResult, QueryExecutionOptions,
    DEFAULT_STATEMENT_TIMEOUT_MS, MAX_QUERY_ID_LEN, MAX_STATEMENT_TIMEOUT_MS,
};
pub use regex_lite::{regex_find_first, regex_is_match};
pub use revisions::{
    diff_card_snapshots, diff_dashboard_snapshots, parse_snapshot_dashcards, snapshot_card,
    snapshot_dashboard, RevertEntityInput, RevisionEntityType, RevisionRecord, UpdateCardInput,
    UpdateDashboardInput,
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
pub use serialize::{
    diff_serialization_trees, format_diff_summary, load_serialization_tree_from_dir,
    serialize_apply_from_dir, serialize_diff_catalog_vs_dir, serialize_diff_dirs,
    serialize_export_to_dir, snapshot_catalog_to_tree, stable_slug, validate_serialization_tree,
    write_serialization_tree_to_dir, DiffChangeKind, EntityDiff, EntityKind, FieldDiff,
    SerializationDiffReport, SerializationEntityKey, SerializationTree,
    SerializationValidationError, SerializeApplyOptions, SerializeApplyReport,
    SerializeExportReport, SerializedEntity, GITOPS_SCHEMA_VERSION,
};
pub use snippets::{
    expand_sql_snippets_map, expand_sql_snippets_with, extract_snippet_references,
    parse_snippet_invocation, validate_snippet_content, CreateSnippetInput, SnippetInvocation,
    SqlSnippetRecord, UpdateSnippetInput, MAX_SNIPPET_DEPTH,
};
pub use types::{CompiledSql, NativeParamType, SqlValue, TemplateTag};
pub use windows::{
    build_cohort_base_mbql, build_cohort_matrix_from_dataset,
    compile_cohort_retention_all_dialects, compile_cohort_retention_sql,
    compile_cohort_retention_standalone, compile_window_function,
    execute_cohort_retention_with_driver, extract_cohort_tables, parse_pct_change_period_offset,
    parse_window_frame_bound_json, parse_window_frame_json, validate_cohort_request,
    CohortRetentionCell, CohortRetentionMatrix, CohortRetentionRequest, CohortRetentionRow,
    NullsOrder, WindowFrame, WindowFrameBound, WindowFrameUnits, WindowFunction,
    WindowOrderDirection, WindowOrderItem, WindowSpec, DEFAULT_COHORT_PERIODS, MAX_COHORT_PERIODS,
    MAX_WINDOW_OFFSET,
};
pub use xlsx::{
    dataset_to_xlsx, dataset_to_xlsx_with_options, excel_col_letter, write_dataset_xlsx,
    write_dataset_xlsx_with_options,
};
pub use xray::{generate_xray_dashboard, XRayDashboardResponse, XRayExecutedCard, XRayTableStats};
pub use yaml_catalog::{
    confine_catalog_path, export_catalog_to_yaml_dir, import_catalog_from_yaml_dir,
    scrub_uri_password, strip_secrets_for_yaml, value_to_yaml, yaml_to_value, CatalogExportReport,
    CatalogImportReport,
};
