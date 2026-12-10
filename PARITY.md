# Parity Scoreboard — metabase-rs

Upstream target: `metabase/metabase (Clojure/JVM)`

**Recorded Corpus Score:** `184/184` (100.0%)
**Total Corpus Runtime:** `14626.82 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_mbql_aggregation` | MBQL Compile | PASS | 384 | SELECT "country", COUNT(*) AS "count", SUM("total") AS "sum" FROM "orders" WHERE "status" = $... [params: 1] |
| `02_native_template_tags` | Native SQL | PASS | 70 | SELECT id, amount FROM invoices WHERE 1=1 AND status = $1 [params: 1] |
| `03_mbql_multi_dialect_sqlite_mysql` | Multi-Dialect | PASS | 112 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `04_mbql_joins_all_strategies` | MBQL Joins | PASS | 137 | SELECT "orders"."id", "u"."email", "sub"."plan", "cpn"."code", "reg"."region_name" FROM "orde... [params: 2] |
| `05_mbql_nested_source_query` | MBQL Subqueries | PASS | 184 | dialects OK: postgres(3 params), sqlite(3 params) |
| `06_mbql_filter_operators` | MBQL Filters | PASS | 132 | SELECT "id", "email" FROM "customers" WHERE ("tier" IN ($1, $2) AND "region" != $3 AND "churn... [params: 14] |
| `07_mbql_sqli_safety` | Security / SQLi | PASS | 68 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `08_mbql_temporal_breakouts` | Temporal Bucketing | PASS | 306 | 15 dialect compilations verified |
| `09_mbql_aggregations_cumulative_options` | Aggregations | PASS | 97 | SELECT "country", COUNT(*) AS "Orders", SUM("revenue") AS "Total Revenue", AVG("revenue") AS ... [params: 0] |
| `10_mbql_calculated_expressions` | Expressions | PASS | 309 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `11_native_multi_var_optional_clauses` | Native SQL | PASS | 220 | 4 native template scenarios verified |
| `12_live_sqlite_sales_rollup` | Live Execution | PASS | 820 | status=completed, rows=2, cols=4 |
| `13_live_sqlite_joins_expressions` | Live Execution | PASS | 591 | status=completed, rows=2, cols=3 |
| `14_live_sqlite_nested_temporal_cumulative` | Live Execution | PASS | 568 | status=completed, rows=3, cols=4 |
| `15_live_sqlite_native_optional_coercion` | Live Execution | PASS | 489 | 2 live SQLite checks verified (2 rows) |
| `16_live_sqlite_csv_json_export` | Export Parity | PASS | 472 | status=completed, rows=2, cols=4 |
| `17_mbql_case_coalesce_expressions` | Expressions | PASS | 171 | dialects OK: mysql(6 params), postgres(6 params), sqlite(6 params) |
| `18_mbql_string_expressions_concat_substring` | Expressions | PASS | 109 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `19_mbql_datetime_diff_all_dialects` | Temporal Math | PASS | 126 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `20_mbql_time_interval_relative_dates` | Relative Dates | PASS | 116 | 6 dialect compilations verified |
| `21_mbql_multistage_cte_pipeline` | Multi-Stage CTE | PASS | 236 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `22_mbql_window_cum_sum_cum_count_dialects` | Window Functions | PASS | 138 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `23_mbql_drill_through_filters` | Drill-Through | PASS | 89 | SELECT "plan", COUNT(*) AS "count" FROM "customers" WHERE (("email" IS NOT NULL AND "email" !... [params: 2] |
| `24_live_sqlite_case_coalesce_concat_substring` | Live Execution | PASS | 619 | status=completed, rows=3, cols=5 |
| `25_live_sqlite_time_interval_relative_dates` | Live Execution | PASS | 498 | 2 live SQLite checks verified (4 rows) |
| `26_live_sqlite_multistage_cte_pipeline` | Live Execution | PASS | 577 | status=completed, rows=2, cols=3 |
| `27_live_sqlite_xlsx_export_parity` | Export Parity | PASS | 1392 | status=completed, rows=2, cols=3 |
| `28_catalog_schema_introspection_semantics` | Catalog & Schema | PASS | 5557 | 2 tables introspected, 9 semantic types verified |
| `29_catalog_auth_sessions_pbkdf2` | Auth & Sessions | PASS | 747349 | salted PBKDF2-HMAC-SHA256 + session lifecycle verified |
| `30_rbac_table_level_enforcement` | RBAC Security | PASS | 114074 | 7 RBAC policy checks verified |
| `31_catalog_cards_dashboards_param_mapping` | Cards & Dashboards | PASS | 132339 | collection+card+dashboard persisted, parameterized exec returned 2 rows |
| `32_cache_lru_ttl_and_numeric_mbql_ids` | Cache & ID Resolution | PASS | 3277 | numeric IDs resolved (3 rows), LRU cache hits=2 evictions=1 |
| `33_postgres_type_mapping_and_wire_codecs` | PostgreSQL Driver | PASS | 111 | 30 PostgreSQL type mappings & binary wire codecs verified |
| `34_postgres_config_uri_and_multidb_catalog` | Multi-DB Catalog | PASS | 3370 | PostgresConfig URI/details + SQLite/Postgres multi-DB catalog verified |
| `35_sandbox_row_level_mbql_multitenant` | Row-Level Sandbox | PASS | 465519 | MBQL row-level sandboxing isolated acme/globex/admin + fail-closed missing attribute |
| `36_sandbox_row_level_native_sql_wrap` | Row-Level Sandbox | PASS | 206637 | Wrapped Native SQL ($N & ?) blocked OR 1=1 bypass across tenants |
| `37_sandbox_field_level_column_visibility` | Field-Level Sandbox | PASS | 98404 | Field-level sandbox blocked salary/ssn and narrowed SELECT * to 3 allowed columns |
| `38_alerts_pulse_rows_threshold_webhook` | Alerts & Pulses | PASS | 119133 | rows > 0 alert triggered & delivered (1 notification), 0-row alert suppressed |
| `39_alerts_pulse_goal_value_comparisons` | Alerts & Pulses | PASS | 90924 | goal_value alert verified (observed=Some(11000.0), above=triggered, below=suppressed) |
| `40_saved_models_card_source_expansion` | Saved Models | PASS | 97149 | Saved Model card__1 expanded to nested source-query (3 rows exact) |
| `41_audit_log_lifecycle_and_rbac_denials` | Audit Log | PASS | 111572 | 3 persistent audit events recorded & retrieved in reverse-chronological order |
| `42_postgres_mbql_ilike_date_trunc_interval` | PostgreSQL Dialect | PASS | 130 | SELECT DATE_TRUNC('month', "created_at") AS "created_at", COUNT(*) AS "count", SUM("revenue")... [params: 3] |
| `43_postgres_mbql_cte_window_joins_complex` | PostgreSQL Dialect | PASS | 114 | WITH "stage_0" AS (SELECT DATE_TRUNC('month', "orders"."created_at") AS "created_at", CASE WH... [params: 5] |
| `44_postgres_native_optional_typed_params` | PostgreSQL Dialect | PASS | 103 | 3 native template scenarios verified |
| `45_live_sqlite_sandboxed_exports_parity` | Sandboxed Exports | PASS | 111073 | Sandboxed CSV, JSON, and XLSX exports strictly isolated to acme allowed fields |
| `46_live_sqlite_multidb_card_dashboard_alert_e2e` | End-to-End BI | PASS | 119204 | Model -> Card -> Dashboard param (US=2200.0) -> Goal Alert -> Audit Log verified |
| `47_mbql_regex_match_first_all_dialects` | Expressions | PASS | 115 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `48_mbql_datetime_add_datediff_all_dialects` | Temporal Math | PASS | 181 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `49_mbql_window_offset_lag_lead_dialects` | Window Functions | PASS | 315 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `50_live_sqlite_window_offset_and_datetime_add` | Live Execution | PASS | 862 | 2 live SQLite checks verified (4 rows) |
| `51_native_field_filters_and_optional_clauses` | Native SQL | PASS | 393 | 3 native template scenarios verified |
| `52_live_sqlite_native_field_filters` | Live Execution | PASS | 561 | 2 live SQLite checks verified (3 rows) |
| `53_nested_cte_models_transitive_sandboxing` | Transitive Sandbox | PASS | 289126 | 2-level CTE models (WITH card__1, card__2) enforced transitive row+field sandboxes |
| `54_native_model_cte_transitive_sandboxing` | Transitive Sandbox | PASS | 365977 | Native SQL model CTE card__1 inherited transitive row+field sandbox |
| `55_interactive_drill_through_cell_zoom_underlying` | Drill-Through | PASS | 918 | ZoomTimeBucket (2 days) + CellFilter (2 months) + ViewUnderlying (1 row) verified |
| `56_cross_tenant_cache_isolation_and_invalidation` | Cache Security | PASS | 281008 | SHA-256 tenant cache keys isolated Group A/B + explicit DB invalidation removed 2 entries |
| `57_csv_xlsx_formula_injection_defense` | Export Security | PASS | 879 | CSV & XLSX neutralized =/+/-/@/\t formula payloads while preserving numeric -42.5 |
| `58_sqli_torture_mbql_identifiers_and_native_analyzer` | Security / SQLi | PASS | 86 | NUL-byte, ghost join-alias, SQLi as-of, quoted-alias comma-join & COPY/DO/SET blocked |
| `59_auth_session_hashing_expiry_and_revocation` | Auth Security | PASS | 434326 | SHA-256 constant-time session hash, exact TTL expiry, bulk revocation & disable verified |
| `60_private_collections_horizontal_privilege_escalation` | RBAC Security | PASS | 208213 | Group A blocked from Group B private/personal collections & card__<id> model; Group B OK |
| `61_json_nesting_depth_dos_defense` | DoS Hardening | PASS | 8 | JSON depth 32 accepted, depth 33 rejected pre-parse |
| `62_postgres_mbql_advanced_expressions_windows_cte` | PostgreSQL Dialect | PASS | 94 | SELECT DATE_TRUNC('month', "order_date") AS "order_date", CASE WHEN "revenue" >= $1 THEN $2 E... [params: 4] |
| `63_mbql_conditional_aggs_count_sum_where` | MBQL Conditional Aggs | PASS | 88 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `64_mbql_share_aggregation_and_zero_row_safety` | MBQL Conditional Aggs | PASS | 412 | 2 live SQLite checks verified (3 rows) |
| `65_mbql_median_percentile_distinct_multi_dialect` | MBQL Statistical Aggs | PASS | 118 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `66_live_sqlite_median_percentile_and_having` | MBQL HAVING & Stats | PASS | 354 | 1 live SQLite checks verified (2 rows) |
| `67_mbql_having_with_parameterized_conditional_aggs` | MBQL HAVING & Stats | PASS | 100 | dialects OK: postgres(7 params), sqlite(7 params) |
| `68_mbql_multi_join_chains_left_inner_right_full` | MBQL Multi-Joins | PASS | 116 | dialects OK: postgres(0 params), sqlite(0 params) |
| `69_mbql_multistage_pipeline_conditional_having_window` | MBQL Pipelines | PASS | 468 | 1 live SQLite checks verified (3 rows) |
| `70_pivot_table_2d_subtotals_and_grand_total` | Pivot Tables | PASS | 556 | PG GROUPING SETS + SQLite UNION pivot verified (4 detail, 4 subtotals, bitmasks=[0, 1, 2, 3]) |
| `71_pivot_table_non_additive_distinct_and_median` | Pivot Tables | PASS | 585 | PG GROUPING SETS + SQLite UNION pivot verified (4 detail, 4 subtotals, bitmasks=[0, 1, 2, 3]) |
| `72_pivot_table_row_and_field_sandbox_enforcement` | Pivot Tables | PASS | 97029 | Pivot isolated Acme grand total (600.0) & blocked hidden 'cost' column (403) |
| `73_csv_upload_schema_inference_all_types` | CSV Auto-Ingestion | PASS | 80 | inferred 7 columns & 3 rows deterministically ([String("integer"), String("float"), String("boolean"), String("date"), String("timestamp"), String("text"), String("float")]) |
| `74_csv_upload_identifier_sanitization_and_rfc4180` | CSV Auto-Ingestion | PASS | 40 | sanitized table='t_2025_q1_drop_table_users', cols=[String("order_id"), String("note_special"), String("note_special_2"), String("c_123_metric")], BOM/escaped-quotes/newlines exact |
| `75_csv_upload_size_and_row_caps_413` | CSV Auto-Ingestion | PASS | 11 | byte, row, and column caps all returned PayloadTooLarge (HTTP 413) |
| `76_csv_upload_sqlite_queryable_and_sandboxed` | CSV Auto-Ingestion | PASS | 90985 | CSV ingested (3 rows) -> MBQL (2/650.0) + Native SQL (2 rows) + secret_cost blocked (403) |
| `77_xray_auto_dashboard_generation` | X-Ray Dashboards | PASS | 106766 | X-Ray generated 6 live cards (rows=4, sum=Some(1550.0)) + saved dashboard #1 |
| `78_xray_auto_dashboard_sandbox_enforcement` | X-Ray Dashboards | PASS | 119619 | X-Ray enforced Acme row sandbox (2 rows, sum=500.0) & excluded hidden 'cost' column |
| `79_audit_log_secret_redaction_and_events` | Enterprise Audit | PASS | 226398 | Audit trail recorded HIT/denied/auth_failed & redacted 100% of passwords/tokens |
| `80_prometheus_metrics_exposition_format` | Observability | PASS | 105 | Prometheus 0.0.4 exposition verified (counters, hit_ratio=0.9, active_sessions, latency buckets) |
| `81_having_and_conditional_agg_sandbox_defense` | Security / Sandbox | PASS | 127650 | Field-level sandbox blocked hidden 'cost' in HAVING, count-where, sum-where & share |
| `82_e2e_pass5_csv_to_pivot_xray_audit_metrics` | E2E Pass 5 | PASS | 101032 | E2E Pass 5 verified: CSV(5 rows) -> HAVING(2) -> Pivot(1900.0) -> X-Ray(6 cards) -> Audit/Prom |
| `83_embed_jwt_hs256_sign_and_verify` | Static Embedding | PASS | 300 | HS256 JWT sign+verify OK for dashboard:7 and card:19 |
| `84_embed_jwt_security_alg_none_expired_tamper` | Security / Embed | PASS | 246 | 7 adversarial JWT attacks (expired, wrong secret, alg=none, RS256, tamper, malformed) rejected with 401 |
| `85_embed_jwt_resource_mismatch_and_locked_param_isolation` | Security / Embed | PASS | 221 | Resource mismatch & locked param overrides rejected (403); unlocked params merged cleanly |
| `86_embed_live_sqlite_dashboard_locked_and_sandboxed` | Static Embedding | PASS | 324488 | Embedded dashboard enforced locked tenant_id (acme=650.0), blocked override & denied hidden secret_cost |
| `87_embed_live_sqlite_card_and_formula_safe_exports` | Static Embedding | PASS | 8054 | Embedded card locked to acme (2 rows), formula-safe CSV/XLSX OK, Prometheus route normalized to :jwt |
| `88_dashboard_filter_wiring_date_range_mbql_and_native` | Dashboard Filters | PASS | 194635 | Single date_range '2025-01-01~2025-02-15' filtered both MBQL between & Native Field Filter BETWEEN -> FR=500.0 |
| `89_dashboard_filter_wiring_region_tier_heterogeneous` | Dashboard Filters | PASS | 328031 | 3 heterogeneous cards (MBQL + Native {{tier}} + Native Field Filters) executed in 1 call |
| `90_dashboard_cross_filtering_click_propagation` | Cross-Filtering | PASS | 228622 | Cross-filter click 'US' filtered peer card to US=150.0 while keeping source card unfiltered (3 rows) |
| `91_dashboard_filter_defaults_and_open_ended_ranges` | Dashboard Filters | PASS | 206874 | Dashboard default '2025-02-01~' (1050.0) and override '~2025-02-10' (500.0) verified |
| `92_dashboard_execute_rbac_and_sandbox_isolation` | Security / Dashboard | PASS | 363203 | Dashboard execute enforced Acme sandbox (730.0) & denied private-collection card cleanly |
| `93_yaml_serializer_deterministic_roundtrip` | GitOps YAML | PASS | 247 | Deterministic YAML roundtrip lossless (513 bytes, sorted keys, comments) |
| `94_yaml_catalog_export_secret_redaction` | Security / GitOps | PASS | 4204 | Exported 6 YAML files with 100% DB password, JWT secret & webhook token redaction |
| `95_yaml_catalog_import_idempotent_id_remapping` | GitOps YAML | PASS | 14842 | Remapped model ref -> card__1, dashcards & alerts OK; 2nd import created 0 duplicates |
| `96_yaml_catalog_path_confinement_traversal_defense` | Security / GitOps | PASS | 2805 | Blocked ../ traversal, absolute paths, backslash escapes & malicious manifest.yaml escape |
| `97_scheduled_pulse_cron_parser_and_utc_matching` | Scheduled Pulses | PASS | 96 | UTC 5-field cron (*/15 9-17 * * 1-5, @hourly), anti-double-fire & next_fire_after verified |
| `98_scheduled_pulse_anomaly_zscore_detector` | Scheduled Pulses | PASS | 5 | Z-score anomaly detector: stable z=0.28 (quiet), spike z=197.99 (triggered), flat jump (triggered) |
| `99_scheduled_pulse_attachments_json_csv_xlsx` | Scheduled Pulses | PASS | 477 | Generated JSON (49 B), formula-safe CSV (43 B) & base64 XLSX (3648 B) |
| `100_webhook_ssrf_guard_and_secret_redaction` | Security / SSRF | PASS | 94 | SSRF guard blocked 14 attack vectors & redacted webhook URL secrets |
| `101_scheduled_pulse_live_http_webhook_delivery` | Scheduled Pulses | PASS | 4409 | Cron-due anomaly pulse delivered CSV attachment over HTTP with query token redacted |
| `102_e2e_pass6_embed_dashboard_yaml_pulse_pipeline` | E2E Pass 6 | PASS | 119314 | E2E Pass 6 verified: 3-card dash -> HS256 embed -> YAML (9 files) 2x idempotent import -> XLSX pulse |
| `103_explain_pg_json_plan_seq_scan_advisor` | EXPLAIN Advisor | PASS | 113 | PG JSON plan parsed: cost=512.75, time=6.12ms, rec=CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id"); |
| `104_explain_pg_indexed_plan_no_spurious_advice` | EXPLAIN Advisor | PASS | 26 | Index Scan plan verified: cost=8.31, time=0.14ms, 0 spurious recommendations |
| `105_explain_live_sqlite_query_plan_and_advice` | EXPLAIN Advisor | PASS | 5525 | SQLite EXPLAIN: SCAN -> applied `CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id");` -> Index Scan (0 recs) |
| `106_explain_rbac_sandbox_and_dml_readonly_guard` | Security / EXPLAIN | PASS | 97249 | EXPLAIN enforced table RBAC, field sandbox, and read-only DML rejection (4/4 rows intact) |
| `107_model_persist_ddl_literal_inlining_and_sqli_safety` | Model Persistence | PASS | 69 | persist schema guard, 63-char view naming (model_42_enterprise_revenue_by_region_and_customer_cohort_with), and SQLi-safe DDL literal inlining verified |
| `108_model_persist_sqlite_routing_and_refresh` | Model Persistence | PASS | 106561 | model persisted (__mb_cache_model_1_paid_orders_snapshot), routed card__1, snapshot 1500 -> refreshed 1700 -> unpersisted |
| `109_model_persist_row_and_field_sandbox_zero_bypass` | Security / Model Persistence | PASS | 422318 | persisted model '__mb_cache_model_1_paid_orders_multitenant' strictly enforced row sandbox (acme=650, globex=850) & blocked secret_cost |
| `110_model_persist_aggregated_fallback_sandbox_safety` | Security / Model Persistence | PASS | 489727 | aggregated persisted model '__mb_cache_model_1_status_rollup_agg' served admin (1500.0) & safely fell back to live sandbox CTE for tenant (650.0) |
| `111_lineage_full_dag_table_model_card_dashboard_alert` | Data Lineage | PASS | 100096 | 4-hop DAG built deterministically: 7 nodes, 5 edges, 0 cycles |
| `112_lineage_column_impact_orders_amount_analysis` | Data Lineage | PASS | 106852 | column-level impact isolated: orders.amount -> Finance KPIs (3 assets), orders.status -> Ops Status (2 assets) |
| `113_lineage_cycle_detection_models_and_snippets` | Data Lineage | PASS | 97127 | deterministic cycle detector caught 2 cycles: [["model:1", "model:2", "model:1"], ["snippet:1", "snippet:2", "snippet:1"]] |
| `114_lineage_snippet_dependencies_and_rbac_filtering` | Data Lineage | PASS | 278641 | lineage tracked snippet_to_card edge & hid Team B private card from Team A |
| `115_snippets_expansion_nested_and_live_sqlite` | SQL Snippets | PASS | 142630 | 2-level nested SQL snippets expanded and executed live on SQLite (2 high-value rows) |
| `116_snippets_cycle_guard_and_depth_limit` | Security / SQL Snippets | PASS | 140068 | direct/3-hop cycle guard, archived rejection, missing snippet error & balanced [[ check verified |
| `117_snippets_parameter_scoping_and_optional_clauses` | SQL Snippets | PASS | 163519 | dual-invocation snippet parameter scoping + optional clause drop verified ($1..$3 & live SQLite) |
| `118_snippets_rbac_sandbox_and_collection_isolation` | Security / SQL Snippets | PASS | 295319 | snippet-introduced tables enforced sandbox (acme=2 rows), blocked unauthorized tables & private snippet collections |
| `119_permission_graph_hierarchy_inheritance_and_override` | Permission Graph | PASS | 499432 | 3-level collection hierarchy (Corp->Finance->Board) inheritance, child override & additive group resolution verified |
| `120_permission_graph_revision_conflict_and_admin_guard` | Security / Permission Graph | PASS | 5198 | permission graph revision lock (409 Conflict), admin write lock & level validation verified |
| `121_permission_graph_enforcement_across_cards_dashboards_models` | Permission Graph | PASS | 310968 | collection permission graph enforced across model queries, read-only write denial & child override lockout |
| `122_e2e_pass7_snippet_model_persist_lineage_explain_graph` | E2E Pass 7 | PASS | 196405 | E2E Pass 7 verified: PermGraph -> Snippet -> PersistedModel(__mb_cache_model_1_paid_orders_snippet_model) -> Sandboxed(650.0) -> EXPLAIN(scan) -> Lineage(3 impacted) |
| `pg_01_live_introspection_types_pk_fk` | Live PG16 Oracle | PASS | 20 | 4 tables introspected (row_counts: customers=4, orders=6), UUID/Boolean/Decimal/DateTime/PK/FK verified |
| `pg_02_mbql_aggregation_rollup` | Live PG16 Oracle | PASS | 2178 | 2 tenant rollups exact (acme=950.0, globex=950.0), 2ms |
| `pg_03_mbql_joins_profit_expression` | Live PG16 Oracle | PASS | 1108 | 4 joined country profits exact (DE=560, FR=460, US=240, UK=100), 0ms |
| `pg_04_mbql_three_table_join` | Live PG16 Oracle | PASS | 1199 | 3-table join exact (Enterprise=1200, SaaS=400, Services=300) |
| `pg_05_mbql_date_trunc_and_window_cum_sum` | Live PG16 Oracle | PASS | 1862 | 3 monthly buckets with running totals (400 -> 950 -> 1900) & cum_count (1 -> 3 -> 5) |
| `pg_06_mbql_multistage_cte_pipeline` | Live PG16 Oracle | PASS | 916 | 2-stage CTE filtered high-value customers exact (id=3: 800, id=1: 650) |
| `pg_07_mbql_case_coalesce_ilike_strings` | Live PG16 Oracle | PASS | 1265 | ILIKE matched 2 Acme customers with exact CASE + CONCAT + SUBSTRING output |
| `pg_08_mbql_relative_interval_filter` | Live PG16 Oracle | PASS | 1168 | INTERVAL '30 day' returned exact 3 orders in [2025-02-13, 2025-03-15) |
| `pg_09_mbql_uuid_and_boolean_binding` | Live PG16 Oracle | PASS | 749 | UUID + Boolean binary binding and roundtrip exact |
| `pg_10_native_sql_optional_clauses_coercion` | Live PG16 Oracle | PASS | 1259 | Native SQL bound (2 rows) & dropped optional clause (1 row) verified on PG16 |
| `pg_11_sqli_defense_live_postgres` | Live PG16 Oracle | PASS | 981 | 0 rows leaked, orders table intact (6 rows) under SQLi payload |
| `pg_12_rbac_enforcement_live_postgres` | Live PG16 Oracle | PASS | 119541 | RBAC allowed orders (6 rows), blocked customers & DROP TABLE |
| `pg_13_row_and_field_sandboxing_live_postgres` | Live PG16 Oracle | PASS | 222833 | MBQL + wrapped Native SQL ($2) + field-level sandbox verified live on PG16 |
| `pg_14_streaming_csv_json_xlsx_exports` | Live PG16 Oracle | PASS | 1183 | CSV (38B), JSON, and XLSX (3699B PK zip) exact from live PG16 |
| `pg_15_saved_model_dashboard_alert_live_postgres` | Live PG16 Oracle | PASS | 2010 | Saved Model card__id -> dashboard filter (950.0) -> Goal Alert triggered & delivered |
| `pg_16_numeric_catalog_id_resolution` | Live PG16 Oracle | PASS | 999 | Resolved table_id=3 & field_ids=(18,19) -> paid=1900.0, refunded=100.0 |
| `pg_17_mbql_regex_match_first_datetime_add_datediff` | Live PG16 Oracle | PASS | 1112 | regex-match-first='acme', datetime-add='2024-12-31T09:00:00Z', datediff=62 exact on PG16 |
| `pg_18_mbql_window_offset_lag_lead_and_cumulative` | Live PG16 Oracle | PASS | 940 | LAG (NULL,400,550), LEAD (550,950,NULL) & cum-sum (400,950,1900) exact on PG16 |
| `pg_19_nested_cte_models_transitive_row_and_field_sandbox` | Live PG16 Oracle | PASS | 228361 | 2-level CTE models enforced transitive row (acme=700, globex=800, admin=1500) + blocked cost bypass on PG16 |
| `pg_20_native_sql_model_cte_transitive_sandbox` | Live PG16 Oracle | PASS | 123069 | Native SQL model CTE (WITH card__id) isolated Acme paid orders (3 rows, 950.0) on PG16 |
| `pg_21_cross_tenant_cache_isolation_and_invalidation` | Live PG16 Oracle | PASS | 228953 | Group A (4/1050) & Group B (2/950) strictly cache-isolated + DB invalidation verified on PG16 |
| `pg_22_csv_xlsx_formula_injection_defense_live_postgres` | Live PG16 Oracle | PASS | 1761 | CSV & XLSX neutralized =/+/-/@/\t payloads while preserving numeric -42.5 from PG16 |
| `pg_23_native_field_filters_and_optional_clauses_live_postgres` | Live PG16 Oracle | PASS | 2772 | Field Filters (unbound=6 rows, IN+BETWEEN+ILIKE=1 exact row #103) verified on PG16 |
| `pg_24_interactive_drill_through_live_postgres` | Live PG16 Oracle | PASS | 4782 | ZoomTimeBucket (2 Feb days), CellFilter (globex=950) & ViewUnderlying (order #103) verified on PG16 |
| `pg_25_sqli_torture_rejection_live_postgres` | Live PG16 Oracle | PASS | 155878 | Field Filter SQLi (0 rows), NUL-bytes, COPY/DO/SET blocked; orders intact (6 rows) on PG16 |
| `pg_26_horizontal_privilege_escalation_private_collections_live_postgres` | Live PG16 Oracle | PASS | 269345 | Group A blocked (403) from Group B private model; Group B executed cleanly (950.0) on PG16 |
| `pg_27_mbql_count_where_and_sum_where` | Live PG16 Oracle | PASS | 1428 | count-where & sum-where exact on PG16 (acme: 3/950 + 1/100, globex: 2/950 + 0/0) |
| `pg_28_mbql_share_and_distinct` | Live PG16 Oracle | PASS | 1641 | share (acme=0.75, globex=1.0) & distinct customer_id (2, 2) exact on PG16 |
| `pg_29_mbql_median_and_percentile_cont` | Live PG16 Oracle | PASS | 1797 | PERCENTILE_CONT exact on PG16 (acme: med=275, p75=325; globex: med=475, p75=637.5) |
| `pg_30_mbql_having_post_agg_filter` | Live PG16 Oracle | PASS | 1628 | HAVING filtered exact high-value customers (cust #3=800, cust #1=650) on PG16 |
| `pg_31_mbql_multi_join_left_right_full_chain` | Live PG16 Oracle | PASS | 5180 | 4-table chain (DE=800, FR=650, US=300, UK=150) + RIGHT JOIN (4) + FULL OUTER JOIN (4) exact on PG16 |
| `pg_32_mbql_three_stage_pipeline_conditional_having` | Live PG16 Oracle | PASS | 1739 | 3-stage CTE pipeline exact on PG16 (Feb: 550/prev 400/cum 950, Mar: 950/prev 550/cum 1900) |
| `pg_33_pivot_table_2d_grouping_sets` | Live PG16 Oracle | PASS | 3503 | PG16 GROUPING SETS pivot exact: 3 detail, 4 subtotals, grand total 2000.0 (6 orders) |
| `pg_34_pivot_table_non_additive_distinct_median` | Live PG16 Oracle | PASS | 2833 | PG16 non-additive pivot exact: grand total distinct=4 & median=275.0 |
| `pg_35_pivot_table_tenant_sandbox_isolation` | Live PG16 Oracle | PASS | 286754 | PG16 Pivot isolated Acme (1050/4) & Globex (950/2) and blocked hidden 'cost' (403) |
| `pg_36_csv_auto_ingestion_live_postgres` | Live PG16 Oracle | PASS | 62328 | CSV ingested atomically into PG16 (3 rows) with exact Integer/Float/Boolean/Date/DateTime/Text types |
| `pg_37_csv_ingested_mbql_native_and_sandbox` | Live PG16 Oracle | PASS | 143609 | PG16 CSV table queried via MBQL (2/450.5) & Native SQL (2 rows) with secret_margin blocked |
| `pg_38_csv_ingestion_sqli_identifiers_and_413_caps` | Live PG16 Oracle | PASS | 32035 | Adversarial CSV sanitized to t_2025_drop_table_orders, 413 enforced, orders intact (6 rows) |
| `pg_39_xray_auto_dashboard_live_postgres` | Live PG16 Oracle | PASS | 17728 | PG16 X-Ray generated 6 live cards (rows=6, sum=2000, med=275) + saved dashboard #2 |
| `pg_40_xray_auto_dashboard_sandboxed_live_postgres` | Live PG16 Oracle | PASS | 156442 | PG16 sandboxed X-Ray generated 6 Acme-only cards (rows=4, sum=1050.0, zero cost/globex leak) |
| `pg_41_audit_log_redaction_live_postgres` | Live PG16 Oracle | PASS | 90205 | 2 audit entries persisted with 100% password/token redaction |
| `pg_42_prometheus_metrics_live_postgres_pipeline` | Live PG16 Oracle | PASS | 840 | PG16 Prometheus exposition verified (active_sessions=1, miss=728us, hit_ratio=0.5) |
| `pg_43_embed_jwt_dashboard_locked_param_isolation` | Live PG16 Oracle | PASS | 3792 | PG16 HS256 embed dashboard enforced locked tenant_id=acme (950.0) & blocked ?tenant_id=globex (403) |
| `pg_44_embed_jwt_respects_underlying_pg16_sandboxing` | Live PG16 Oracle | PASS | 90502 | PG16 embedded dashboard & card enforced row sandbox (Acme=1050.0) & blocked restricted `cost` (403) |
| `pg_45_embed_jwt_adversarial_alg_none_expired_mismatch` | Live PG16 Oracle | PASS | 175 | All adversarial JWT attacks (alg=none, expired, wrong secret, card/dashboard mismatch) rejected 401/403 |
| `pg_46_multicard_dashboard_heterogeneous_date_region_tier` | Live PG16 Oracle | PASS | 6823 | PG16 single dashboard execute wired date_range+region+tier across MBQL (650), Native {{tier}} (2/650) & Field Filters (FR=650, US=300) |
| `pg_47_dashboard_cross_filtering_live_postgres` | Live PG16 Oracle | PASS | 5583 | PG16 cross-filter click 'DE' filtered peer Native Field Filter card to DE=800.0 while keeping source card unfiltered (4 countries) |
| `pg_48_gitops_yaml_export_import_pg16_reexecute` | Live PG16 Oracle | PASS | 11550 | YAML export redacted PG password, 2x import created 0 duplicates, remapped CTE model executed live on PG16 (1900.0) |
| `pg_49_yaml_catalog_path_confinement_live_suite` | Live PG16 Oracle | PASS | 2550 | YAML path confinement blocked ../, nested escapes, absolute paths & malicious manifest.yaml |
| `pg_50_scheduled_cron_pulse_live_pg16_csv_xlsx_webhook` | Live PG16 Oracle | PASS | 6296 | PG16 cron pulses delivered CSV + base64 XLSX over HTTP with token redaction & anti-double-fire |
| `pg_51_anomaly_alert_live_pg16_time_series` | Live PG16 Oracle | PASS | 21480 | PG16 anomaly alert triggered on 340.0 spike (anomaly detected: latest=340 vs baseline mean=100.25 stddev=1.48 (z=162.10 >= 2.00)) & suppressed stable series |
| `pg_52_webhook_ssrf_guard_and_e2e_pass6_live_postgres` | Live PG16 Oracle | PASS | 1578 | PG16 Pass 6 E2E verified: strict SSRF guard blocked IMDS/RFC1918/loopback/CRLF across live PG16 alert pipeline |
| `pg_53_explain_analyze_live_pg16_seq_scan_and_index_advisor` | Live PG16 Oracle | PASS | 80608 | PG16 EXPLAIN ANALYZE: Seq Scan (cost=95.00) -> applied `CREATE INDEX "idx_pg53_events_event_code_tenant_id" ON "pg53_events" ("event_code", "tenant_id");` -> ["Index Scan"] (cost=8.30, 0 recs) |
| `pg_54_explain_analyze_readonly_rollback_zero_mutation_live_pg16` | Live PG16 Oracle | PASS | 4296 | PG16 EXPLAIN ANALYZE read-only rollback verified: parameterized SELECT (actual_rows=4), DELETE & UPDATE blocked, orders=6 intact |
| `pg_55_model_materialization_pg16_create_route_and_refresh` | Live PG16 Oracle | PASS | 90683 | PG16 MATERIALIZED VIEW "metabase_cache"."model_22_pg55_paid_sales_model" routed card__22, snapshot 1450 -> REFRESH -> 1800 (4 rows) |
| `pg_56_model_materialization_pg16_sandbox_zero_bypass` | Live PG16 Oracle | PASS | 493050 | PG16 persisted view enforced row sandbox (acme=1000.0, globex=800.0) & blocked secret_margin (zero bypass) |
| `pg_57_model_materialization_pg16_aggregated_sandbox_fallback` | Live PG16 Oracle | PASS | 408647 | PG16 aggregated MV 'model_1_pg57_agg_rollup' served admin (1900.0) & auto-fell back to sandboxed CTE for Acme (950.0) |
| `pg_58_sql_snippets_live_pg16_nested_params_and_cycle_guard` | Live PG16 Oracle | PASS | 3588 | PG16 nested + dual-scoped SQL snippets bound $1..$3 (3 exact rows) & cyclic snippets blocked |
| `pg_59_sql_snippets_live_pg16_rbac_and_sandbox_enforcement` | Live PG16 Oracle | PASS | 239709 | PG16 snippet-introduced table enforced tenant sandbox (3 Acme rows) & blocked private collection snippet |
| `pg_60_lineage_graph_and_column_impact_live_pg16` | Live PG16 Oracle | PASS | 163419 | PG16 lineage graph (15 nodes, 6 edges): orders.revenue impacts 4 assets; products.sku impacts 1 isolated card |
| `pg_61_collection_permission_graph_hierarchy_live_pg16` | Live PG16 Oracle | PASS | 292906 | PG16 3-level Permission Graph enforced live: inherited Read (6 rows), M&A override blocked (403) & stale revision blocked (409) |
| `pg_62_e2e_pass7_live_pg16_full_pipeline` | Live PG16 Oracle | PASS | 363999 | PG16 Pass 7 E2E verified: PermGraph -> Snippet -> MV(model_1_pg62_snippet_mv) -> Sandboxed(950.0) -> EXPLAIN(cost=19.02, time=0.04ms) -> Lineage(3 impacted) |
