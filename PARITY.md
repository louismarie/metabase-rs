# Parity Scoreboard — metabase-rs

Upstream target: `metabase/metabase (Clojure/JVM)`

**Recorded Corpus Score:** `288/288` (100.0%)
**Total Corpus Runtime:** `19824.87 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_mbql_aggregation` | MBQL Compile | PASS | 380 | SELECT "country", COUNT(*) AS "count", SUM("total") AS "sum" FROM "orders" WHERE "status" = $... [params: 1] |
| `02_native_template_tags` | Native SQL | PASS | 50 | SELECT id, amount FROM invoices WHERE 1=1 AND status = $1 [params: 1] |
| `03_mbql_multi_dialect_sqlite_mysql` | Multi-Dialect | PASS | 136 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `04_mbql_joins_all_strategies` | MBQL Joins | PASS | 179 | SELECT "orders"."id", "u"."email", "sub"."plan", "cpn"."code", "reg"."region_name" FROM "orde... [params: 2] |
| `05_mbql_nested_source_query` | MBQL Subqueries | PASS | 214 | dialects OK: postgres(3 params), sqlite(3 params) |
| `06_mbql_filter_operators` | MBQL Filters | PASS | 155 | SELECT "id", "email" FROM "customers" WHERE ("tier" IN ($1, $2) AND "region" != $3 AND "churn... [params: 14] |
| `07_mbql_sqli_safety` | Security / SQLi | PASS | 89 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `08_mbql_temporal_breakouts` | Temporal Bucketing | PASS | 417 | 15 dialect compilations verified |
| `09_mbql_aggregations_cumulative_options` | Aggregations | PASS | 122 | SELECT "country", COUNT(*) AS "Orders", SUM("revenue") AS "Total Revenue", AVG("revenue") AS ... [params: 0] |
| `10_mbql_calculated_expressions` | Expressions | PASS | 198 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `11_native_multi_var_optional_clauses` | Native SQL | PASS | 125 | 4 native template scenarios verified |
| `12_live_sqlite_sales_rollup` | Live Execution | PASS | 596 | status=completed, rows=2, cols=4 |
| `13_live_sqlite_joins_expressions` | Live Execution | PASS | 412 | status=completed, rows=2, cols=3 |
| `14_live_sqlite_nested_temporal_cumulative` | Live Execution | PASS | 395 | status=completed, rows=3, cols=4 |
| `15_live_sqlite_native_optional_coercion` | Live Execution | PASS | 328 | 2 live SQLite checks verified (2 rows) |
| `16_live_sqlite_csv_json_export` | Export Parity | PASS | 318 | status=completed, rows=2, cols=4 |
| `17_mbql_case_coalesce_expressions` | Expressions | PASS | 104 | dialects OK: mysql(6 params), postgres(6 params), sqlite(6 params) |
| `18_mbql_string_expressions_concat_substring` | Expressions | PASS | 71 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `19_mbql_datetime_diff_all_dialects` | Temporal Math | PASS | 134 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `20_mbql_time_interval_relative_dates` | Relative Dates | PASS | 175 | 6 dialect compilations verified |
| `21_mbql_multistage_cte_pipeline` | Multi-Stage CTE | PASS | 158 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `22_mbql_window_cum_sum_cum_count_dialects` | Window Functions | PASS | 86 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `23_mbql_drill_through_filters` | Drill-Through | PASS | 54 | SELECT "plan", COUNT(*) AS "count" FROM "customers" WHERE (("email" IS NOT NULL AND "email" !... [params: 2] |
| `24_live_sqlite_case_coalesce_concat_substring` | Live Execution | PASS | 367 | status=completed, rows=3, cols=5 |
| `25_live_sqlite_time_interval_relative_dates` | Live Execution | PASS | 332 | 2 live SQLite checks verified (4 rows) |
| `26_live_sqlite_multistage_cte_pipeline` | Live Execution | PASS | 443 | status=completed, rows=2, cols=3 |
| `27_live_sqlite_xlsx_export_parity` | Export Parity | PASS | 932 | status=completed, rows=2, cols=3 |
| `28_catalog_schema_introspection_semantics` | Catalog & Schema | PASS | 4369 | 2 tables introspected, 9 semantic types verified |
| `29_catalog_auth_sessions_pbkdf2` | Auth & Sessions | PASS | 604481 | salted PBKDF2-HMAC-SHA256 + session lifecycle verified |
| `30_rbac_table_level_enforcement` | RBAC Security | PASS | 96903 | 7 RBAC policy checks verified |
| `31_catalog_cards_dashboards_param_mapping` | Cards & Dashboards | PASS | 100263 | collection+card+dashboard persisted, parameterized exec returned 2 rows |
| `32_cache_lru_ttl_and_numeric_mbql_ids` | Cache & ID Resolution | PASS | 3857 | numeric IDs resolved (3 rows), LRU cache hits=2 evictions=1 |
| `33_postgres_type_mapping_and_wire_codecs` | PostgreSQL Driver | PASS | 184 | 30 PostgreSQL type mappings & binary wire codecs verified |
| `34_postgres_config_uri_and_multidb_catalog` | Multi-DB Catalog | PASS | 5254 | PostgresConfig URI/details + SQLite/Postgres multi-DB catalog verified |
| `35_sandbox_row_level_mbql_multitenant` | Row-Level Sandbox | PASS | 370218 | MBQL row-level sandboxing isolated acme/globex/admin + fail-closed missing attribute |
| `36_sandbox_row_level_native_sql_wrap` | Row-Level Sandbox | PASS | 192878 | Wrapped Native SQL ($N & ?) blocked OR 1=1 bypass across tenants |
| `37_sandbox_field_level_column_visibility` | Field-Level Sandbox | PASS | 106364 | Field-level sandbox blocked salary/ssn and narrowed SELECT * to 3 allowed columns |
| `38_alerts_pulse_rows_threshold_webhook` | Alerts & Pulses | PASS | 108952 | rows > 0 alert triggered & delivered (1 notification), 0-row alert suppressed |
| `39_alerts_pulse_goal_value_comparisons` | Alerts & Pulses | PASS | 90607 | goal_value alert verified (observed=Some(11000.0), above=triggered, below=suppressed) |
| `40_saved_models_card_source_expansion` | Saved Models | PASS | 91567 | Saved Model card__1 expanded to nested source-query (3 rows exact) |
| `41_audit_log_lifecycle_and_rbac_denials` | Audit Log | PASS | 83649 | 3 persistent audit events recorded & retrieved in reverse-chronological order |
| `42_postgres_mbql_ilike_date_trunc_interval` | PostgreSQL Dialect | PASS | 142 | SELECT DATE_TRUNC('month', "created_at") AS "created_at", COUNT(*) AS "count", SUM("revenue")... [params: 3] |
| `43_postgres_mbql_cte_window_joins_complex` | PostgreSQL Dialect | PASS | 108 | WITH "stage_0" AS (SELECT DATE_TRUNC('month', "orders"."created_at") AS "created_at", CASE WH... [params: 5] |
| `44_postgres_native_optional_typed_params` | PostgreSQL Dialect | PASS | 102 | 3 native template scenarios verified |
| `45_live_sqlite_sandboxed_exports_parity` | Sandboxed Exports | PASS | 83749 | Sandboxed CSV, JSON, and XLSX exports strictly isolated to acme allowed fields |
| `46_live_sqlite_multidb_card_dashboard_alert_e2e` | End-to-End BI | PASS | 88246 | Model -> Card -> Dashboard param (US=2200.0) -> Goal Alert -> Audit Log verified |
| `47_mbql_regex_match_first_all_dialects` | Expressions | PASS | 112 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `48_mbql_datetime_add_datediff_all_dialects` | Temporal Math | PASS | 102 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `49_mbql_window_offset_lag_lead_dialects` | Window Functions | PASS | 172 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `50_live_sqlite_window_offset_and_datetime_add` | Live Execution | PASS | 631 | 2 live SQLite checks verified (4 rows) |
| `51_native_field_filters_and_optional_clauses` | Native SQL | PASS | 145 | 3 native template scenarios verified |
| `52_live_sqlite_native_field_filters` | Live Execution | PASS | 366 | 2 live SQLite checks verified (3 rows) |
| `53_nested_cte_models_transitive_sandboxing` | Transitive Sandbox | PASS | 257776 | 2-level CTE models (WITH card__1, card__2) enforced transitive row+field sandboxes |
| `54_native_model_cte_transitive_sandboxing` | Transitive Sandbox | PASS | 266571 | Native SQL model CTE card__1 inherited transitive row+field sandbox |
| `55_interactive_drill_through_cell_zoom_underlying` | Drill-Through | PASS | 630 | ZoomTimeBucket (2 days) + CellFilter (2 months) + ViewUnderlying (1 row) verified |
| `56_cross_tenant_cache_isolation_and_invalidation` | Cache Security | PASS | 174357 | SHA-256 tenant cache keys isolated Group A/B + explicit DB invalidation removed 2 entries |
| `57_csv_xlsx_formula_injection_defense` | Export Security | PASS | 737 | CSV & XLSX neutralized =/+/-/@/\t formula payloads while preserving numeric -42.5 |
| `58_sqli_torture_mbql_identifiers_and_native_analyzer` | Security / SQLi | PASS | 63 | NUL-byte, ghost join-alias, SQLi as-of, quoted-alias comma-join & COPY/DO/SET blocked |
| `59_auth_session_hashing_expiry_and_revocation` | Auth Security | PASS | 457617 | SHA-256 constant-time session hash, exact TTL expiry, bulk revocation & disable verified |
| `60_private_collections_horizontal_privilege_escalation` | RBAC Security | PASS | 274202 | Group A blocked from Group B private/personal collections & card__<id> model; Group B OK |
| `61_json_nesting_depth_dos_defense` | DoS Hardening | PASS | 13 | JSON depth 32 accepted, depth 33 rejected pre-parse |
| `62_postgres_mbql_advanced_expressions_windows_cte` | PostgreSQL Dialect | PASS | 152 | SELECT DATE_TRUNC('month', "order_date") AS "order_date", CASE WHEN "revenue" >= $1 THEN $2 E... [params: 4] |
| `63_mbql_conditional_aggs_count_sum_where` | MBQL Conditional Aggs | PASS | 168 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `64_mbql_share_aggregation_and_zero_row_safety` | MBQL Conditional Aggs | PASS | 686 | 2 live SQLite checks verified (3 rows) |
| `65_mbql_median_percentile_distinct_multi_dialect` | MBQL Statistical Aggs | PASS | 157 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `66_live_sqlite_median_percentile_and_having` | MBQL HAVING & Stats | PASS | 480 | 1 live SQLite checks verified (2 rows) |
| `67_mbql_having_with_parameterized_conditional_aggs` | MBQL HAVING & Stats | PASS | 215 | dialects OK: postgres(7 params), sqlite(7 params) |
| `68_mbql_multi_join_chains_left_inner_right_full` | MBQL Multi-Joins | PASS | 265 | dialects OK: postgres(0 params), sqlite(0 params) |
| `69_mbql_multistage_pipeline_conditional_having_window` | MBQL Pipelines | PASS | 815 | 1 live SQLite checks verified (3 rows) |
| `70_pivot_table_2d_subtotals_and_grand_total` | Pivot Tables | PASS | 784 | PG GROUPING SETS + SQLite UNION pivot verified (4 detail, 4 subtotals, bitmasks=[0, 1, 2, 3]) |
| `71_pivot_table_non_additive_distinct_and_median` | Pivot Tables | PASS | 1133 | PG GROUPING SETS + SQLite UNION pivot verified (4 detail, 4 subtotals, bitmasks=[0, 1, 2, 3]) |
| `72_pivot_table_row_and_field_sandbox_enforcement` | Pivot Tables | PASS | 111896 | Pivot isolated Acme grand total (600.0) & blocked hidden 'cost' column (403) |
| `73_csv_upload_schema_inference_all_types` | CSV Auto-Ingestion | PASS | 77 | inferred 7 columns & 3 rows deterministically ([String("integer"), String("float"), String("boolean"), String("date"), String("timestamp"), String("text"), String("float")]) |
| `74_csv_upload_identifier_sanitization_and_rfc4180` | CSV Auto-Ingestion | PASS | 42 | sanitized table='t_2025_q1_drop_table_users', cols=[String("order_id"), String("note_special"), String("note_special_2"), String("c_123_metric")], BOM/escaped-quotes/newlines exact |
| `75_csv_upload_size_and_row_caps_413` | CSV Auto-Ingestion | PASS | 11 | byte, row, and column caps all returned PayloadTooLarge (HTTP 413) |
| `76_csv_upload_sqlite_queryable_and_sandboxed` | CSV Auto-Ingestion | PASS | 84938 | CSV ingested (3 rows) -> MBQL (2/650.0) + Native SQL (2 rows) + secret_cost blocked (403) |
| `77_xray_auto_dashboard_generation` | X-Ray Dashboards | PASS | 121265 | X-Ray generated 6 live cards (rows=4, sum=Some(1550.0)) + saved dashboard #1 |
| `78_xray_auto_dashboard_sandbox_enforcement` | X-Ray Dashboards | PASS | 93107 | X-Ray enforced Acme row sandbox (2 rows, sum=500.0) & excluded hidden 'cost' column |
| `79_audit_log_secret_redaction_and_events` | Enterprise Audit | PASS | 172939 | Audit trail recorded HIT/denied/auth_failed & redacted 100% of passwords/tokens |
| `80_prometheus_metrics_exposition_format` | Observability | PASS | 110 | Prometheus 0.0.4 exposition verified (counters, hit_ratio=0.9, active_sessions, latency buckets) |
| `81_having_and_conditional_agg_sandbox_defense` | Security / Sandbox | PASS | 92448 | Field-level sandbox blocked hidden 'cost' in HAVING, count-where, sum-where & share |
| `82_e2e_pass5_csv_to_pivot_xray_audit_metrics` | E2E Pass 5 | PASS | 92494 | E2E Pass 5 verified: CSV(5 rows) -> HAVING(2) -> Pivot(1900.0) -> X-Ray(6 cards) -> Audit/Prom |
| `83_embed_jwt_hs256_sign_and_verify` | Static Embedding | PASS | 209 | HS256 JWT sign+verify OK for dashboard:7 and card:19 |
| `84_embed_jwt_security_alg_none_expired_tamper` | Security / Embed | PASS | 198 | 7 adversarial JWT attacks (expired, wrong secret, alg=none, RS256, tamper, malformed) rejected with 401 |
| `85_embed_jwt_resource_mismatch_and_locked_param_isolation` | Security / Embed | PASS | 175 | Resource mismatch & locked param overrides rejected (403); unlocked params merged cleanly |
| `86_embed_live_sqlite_dashboard_locked_and_sandboxed` | Static Embedding | PASS | 188074 | Embedded dashboard enforced locked tenant_id (acme=650.0), blocked override & denied hidden secret_cost |
| `87_embed_live_sqlite_card_and_formula_safe_exports` | Static Embedding | PASS | 8614 | Embedded card locked to acme (2 rows), formula-safe CSV/XLSX OK, Prometheus route normalized to :jwt |
| `88_dashboard_filter_wiring_date_range_mbql_and_native` | Dashboard Filters | PASS | 119128 | Single date_range '2025-01-01~2025-02-15' filtered both MBQL between & Native Field Filter BETWEEN -> FR=500.0 |
| `89_dashboard_filter_wiring_region_tier_heterogeneous` | Dashboard Filters | PASS | 119486 | 3 heterogeneous cards (MBQL + Native {{tier}} + Native Field Filters) executed in 1 call |
| `90_dashboard_cross_filtering_click_propagation` | Cross-Filtering | PASS | 100730 | Cross-filter click 'US' filtered peer card to US=150.0 while keeping source card unfiltered (3 rows) |
| `91_dashboard_filter_defaults_and_open_ended_ranges` | Dashboard Filters | PASS | 94168 | Dashboard default '2025-02-01~' (1050.0) and override '~2025-02-10' (500.0) verified |
| `92_dashboard_execute_rbac_and_sandbox_isolation` | Security / Dashboard | PASS | 215385 | Dashboard execute enforced Acme sandbox (730.0) & denied private-collection card cleanly |
| `93_yaml_serializer_deterministic_roundtrip` | GitOps YAML | PASS | 236 | Deterministic YAML roundtrip lossless (513 bytes, sorted keys, comments) |
| `94_yaml_catalog_export_secret_redaction` | Security / GitOps | PASS | 4387 | Exported 6 YAML files with 100% DB password, JWT secret & webhook token redaction |
| `95_yaml_catalog_import_idempotent_id_remapping` | GitOps YAML | PASS | 15278 | Remapped model ref -> card__1, dashcards & alerts OK; 2nd import created 0 duplicates |
| `96_yaml_catalog_path_confinement_traversal_defense` | Security / GitOps | PASS | 3024 | Blocked ../ traversal, absolute paths, backslash escapes & malicious manifest.yaml escape |
| `97_scheduled_pulse_cron_parser_and_utc_matching` | Scheduled Pulses | PASS | 96 | UTC 5-field cron (*/15 9-17 * * 1-5, @hourly), anti-double-fire & next_fire_after verified |
| `98_scheduled_pulse_anomaly_zscore_detector` | Scheduled Pulses | PASS | 5 | Z-score anomaly detector: stable z=0.28 (quiet), spike z=197.99 (triggered), flat jump (triggered) |
| `99_scheduled_pulse_attachments_json_csv_xlsx` | Scheduled Pulses | PASS | 476 | Generated JSON (49 B), formula-safe CSV (43 B) & base64 XLSX (3648 B) |
| `100_webhook_ssrf_guard_and_secret_redaction` | Security / SSRF | PASS | 81 | SSRF guard blocked 14 attack vectors & redacted webhook URL secrets |
| `101_scheduled_pulse_live_http_webhook_delivery` | Scheduled Pulses | PASS | 4184 | Cron-due anomaly pulse delivered CSV attachment over HTTP with query token redacted |
| `102_e2e_pass6_embed_dashboard_yaml_pulse_pipeline` | E2E Pass 6 | PASS | 109095 | E2E Pass 6 verified: 3-card dash -> HS256 embed -> YAML (9 files) 2x idempotent import -> XLSX pulse |
| `103_explain_pg_json_plan_seq_scan_advisor` | EXPLAIN Advisor | PASS | 115 | PG JSON plan parsed: cost=512.75, time=6.12ms, rec=CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id"); |
| `104_explain_pg_indexed_plan_no_spurious_advice` | EXPLAIN Advisor | PASS | 11 | Index Scan plan verified: cost=8.31, time=0.14ms, 0 spurious recommendations |
| `105_explain_live_sqlite_query_plan_and_advice` | EXPLAIN Advisor | PASS | 5302 | SQLite EXPLAIN: SCAN -> applied `CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id");` -> Index Scan (0 recs) |
| `106_explain_rbac_sandbox_and_dml_readonly_guard` | Security / EXPLAIN | PASS | 87214 | EXPLAIN enforced table RBAC, field sandbox, and read-only DML rejection (4/4 rows intact) |
| `107_model_persist_ddl_literal_inlining_and_sqli_safety` | Model Persistence | PASS | 52 | persist schema guard, 63-char view naming (model_42_enterprise_revenue_by_region_and_customer_cohort_with), and SQLi-safe DDL literal inlining verified |
| `108_model_persist_sqlite_routing_and_refresh` | Model Persistence | PASS | 90254 | model persisted (__mb_cache_model_1_paid_orders_snapshot), routed card__1, snapshot 1500 -> refreshed 1700 -> unpersisted |
| `109_model_persist_row_and_field_sandbox_zero_bypass` | Security / Model Persistence | PASS | 301497 | persisted model '__mb_cache_model_1_paid_orders_multitenant' strictly enforced row sandbox (acme=650, globex=850) & blocked secret_cost |
| `110_model_persist_aggregated_fallback_sandbox_safety` | Security / Model Persistence | PASS | 178760 | aggregated persisted model '__mb_cache_model_1_status_rollup_agg' served admin (1500.0) & safely fell back to live sandbox CTE for tenant (650.0) |
| `111_lineage_full_dag_table_model_card_dashboard_alert` | Data Lineage | PASS | 109727 | 4-hop DAG built deterministically: 7 nodes, 5 edges, 0 cycles |
| `112_lineage_column_impact_orders_amount_analysis` | Data Lineage | PASS | 132622 | column-level impact isolated: orders.amount -> Finance KPIs (3 assets), orders.status -> Ops Status (2 assets) |
| `113_lineage_cycle_detection_models_and_snippets` | Data Lineage | PASS | 91510 | deterministic cycle detector caught 2 cycles: [["model:1", "model:2", "model:1"], ["snippet:1", "snippet:2", "snippet:1"]] |
| `114_lineage_snippet_dependencies_and_rbac_filtering` | Data Lineage | PASS | 184326 | lineage tracked snippet_to_card edge & hid Team B private card from Team A |
| `115_snippets_expansion_nested_and_live_sqlite` | SQL Snippets | PASS | 88797 | 2-level nested SQL snippets expanded and executed live on SQLite (2 high-value rows) |
| `116_snippets_cycle_guard_and_depth_limit` | Security / SQL Snippets | PASS | 100022 | direct/3-hop cycle guard, archived rejection, missing snippet error & balanced [[ check verified |
| `117_snippets_parameter_scoping_and_optional_clauses` | SQL Snippets | PASS | 109751 | dual-invocation snippet parameter scoping + optional clause drop verified ($1..$3 & live SQLite) |
| `118_snippets_rbac_sandbox_and_collection_isolation` | Security / SQL Snippets | PASS | 175222 | snippet-introduced tables enforced sandbox (acme=2 rows), blocked unauthorized tables & private snippet collections |
| `119_permission_graph_hierarchy_inheritance_and_override` | Permission Graph | PASS | 319879 | 3-level collection hierarchy (Corp->Finance->Board) inheritance, child override & additive group resolution verified |
| `120_permission_graph_revision_conflict_and_admin_guard` | Security / Permission Graph | PASS | 3362 | permission graph revision lock (409 Conflict), admin write lock & level validation verified |
| `121_permission_graph_enforcement_across_cards_dashboards_models` | Permission Graph | PASS | 187972 | collection permission graph enforced across model queries, read-only write denial & child override lockout |
| `122_e2e_pass7_snippet_model_persist_lineage_explain_graph` | E2E Pass 7 | PASS | 207121 | E2E Pass 7 verified: PermGraph -> Snippet -> PersistedModel(__mb_cache_model_1_paid_orders_snippet_model) -> Sandboxed(650.0) -> EXPLAIN(scan) -> Lineage(3 impacted) |
| `123_pii_masking_all_strategies_multidialect_sql` | PII Masking | PASS | 39 | Verified 12 parameterized masking expressions across Postgres/SQLite/MySQL |
| `124_pii_masking_live_sqlite_mbql_all_strategies` | PII Masking | PASS | 225361 | Live SQLite PII masking verified: email_mask=a***@acme.io, last4=****4242, salted sha256 exact, redact_null=NULL, NULL preserved, admin unmasked |
| `125_pii_masking_nested_cte_models_and_materialized_views` | Security / PII Masking | PASS | 176631 | PII masking verified across 2-hop nested card__<id> CTEs, persisted materialized model, and WHERE inference probe (0 rows) |
| `126_pii_masking_cache_key_isolation_group_a_vs_b` | Security / PII Masking | PASS | 261460 | Cache isolation verified (Group B cache miss against Group A) & multi-group strictest-mask precedence (RedactNull > EmailMask) |
| `127_pii_masking_exports_csv_xlsx_and_native_bypass_guard` | Security / PII Masking | PASS | 88005 | CSV & XLSX exports masked + formula-safe, native SQL masked, schema bypass `main.users` blocked (403) |
| `128_pii_masking_combined_with_row_and_field_sandboxing` | Security / PII Masking | PASS | 95650 | Combined row sandbox (tenant=acme -> 2 rows) + field sandbox (3 cols, ssn=403) + email_mask verified |
| `129_federation_multidb_sqlite_and_csv_lookup_join` | Cross-DB Federation | PASS | 8639 | Federated Fact+CSV LEFT JOIN rollup verified (EUR=1500.0, USD=300.0, left=5, right=3) |
| `130_federation_join_strategies_inner_left_right_full` | Cross-DB Federation | PASS | 9111 | Federated join strategies verified: inner=1, left=2, right=2, full=3 |
| `131_federation_rbac_sandbox_and_pii_masking_both_sides` | Security / Cross-DB Federation | PASS | 118454 | Federated RBAC denial (403) + dual-side tenant sandboxes + dual-side PII masking verified |
| `132_federation_row_cap_and_distinct_cache_keys` | Cross-DB Federation | PASS | 13443 | Federation row cap (413 PayloadTooLarge) & column collision disambiguation (`b.id`) verified |
| `133_nl_query_top_n_sum_grouped_live_sqlite` | NL BI Compiler | PASS | 7696 | Translated `top 5 regions by sum of amount in orders` -> MBQL + SQLite live (4 ranked regions, top=DACH 850.0) |
| `134_nl_query_count_where_grouped_by_live_sqlite` | NL BI Compiler | PASS | 7776 | Translated `count users where plan = enterprise grouped by country` -> MBQL + SQLite live (DE=1, FR=2) |
| `135_nl_query_average_last_30_days_temporal_filter` | NL BI Compiler | PASS | 9089 | Translated `average total in orders last 30 days` (avg=473.75) + `sum total in orders by month` (3 buckets) |
| `136_nl_query_complex_filters_in_contains_null_and_median` | NL BI Compiler | PASS | 12095 | Complex NL filters (!=, >=, IN, is not null), count distinct (4), and bottom 2 ranking verified |
| `137_nl_query_rbac_sandbox_pii_masking_and_sqli_defense` | Security / NL BI Compiler | PASS | 134606 | NL ask enforces tenant sandbox + PII masking + field-sandbox 403 + parameterized SQLi defense |
| `138_card_revisions_create_edit_diff_and_revert` | Revision History | PASS | 125012 | Card revision history verified: rev #1 (create) -> #2 -> #3 -> #4 (revert to #1), all 4 immutable |
| `139_dashboard_revisions_dashcards_edit_and_revert` | Revision History | PASS | 159013 | Dashboard revision rollback verified: restored name='Exec v1' and exact dashcards (2 -> 1) at rev #5 |
| `140_revisions_rbac_write_guard_and_audit_log` | Security / Revision History | PASS | 386916 | Revision RBAC enforced (outsider read=403, reader write/revert=403, editor ok) + 4 audit actions verified |
| `141_revisions_invalid_target_and_cross_entity_isolation` | Security / Revision History | PASS | 149967 | SQLite WAL revision durability across reopen & cross-entity revision isolation (404) verified |
| `142_e2e_pass8_pii_masking_federation_nl_ask_and_revisions` | E2E Pass 8 | PASS | 186565 | E2E Pass 8 verified: NL BI(EMEA=650) -> Card Save/Edit/Revert(#3) -> Sandboxed+Masked Federation(Alice a***@acme.io EUR 600) |
| `143_multidialect_quoting_placeholders_and_limit_offset` | Multi-Dialect Compiler | PASS | 822 | 3-dialect quoting/placeholders/bare-OFFSET verified (PG $1..$2 OFFSET 1, SQLite LIMIT -1 OFFSET 1 -> 3 live rows, MySQL backticks + LIMIT u64::MAX OFFSET 1) |
| `144_multidialect_temporal_buckets_all_units` | Multi-Dialect Compiler | PASS | 2012 | all 8 temporal units (second..year) compiled across PG/SQLite/MySQL & executed live on SQLite |
| `145_multidialect_regex_extract_and_regex_filter` | Multi-Dialect Compiler | PASS | 1181 | regex-match-first + regex (~* / REGEXP_LIKE / REGEXP_MATCH) + negated regex verified across 3 dialects & live SQLite (3 rows) |
| `146_multidialect_cumulative_windows_and_lag_lead` | Multi-Dialect Compiler | PASS | 902 | cum-sum (400->950->1900), cum-count (1->3->5) & LAG verified across 3 dialects & live SQLite |
| `147_multidialect_pii_masking_all_strategies_three_dialects` | Multi-Dialect Compiler | PASS | 840 | PII masking CTEs (email_mask + last4 + sha256_hash) verified across PG/SQLite/MySQL & live SQLite (a***@acme.io, ****4242) |
| `148_multidialect_bundle_and_sqli_quoting_defense` | Security / Multi-Dialect | PASS | 61 | deterministic 3-dialect bundle (mysql/postgres/sqlite), quote/backtick doubling & NUL-byte SQLi defense verified |
| `149_multidialect_datetime_math_and_time_interval_parity` | Multi-Dialect Compiler | PASS | 634 | datetime-diff, datetime-add & relative time-interval verified across 3 dialects & live SQLite (3 rows, lead_days=2,3,4) |
| `150_multidialect_conditional_having_and_percentile_parity` | Multi-Dialect Compiler | PASS | 620 | count-where, sum-where, share, median, percentile(0.75) & HAVING verified across 3 dialects & live SQLite |
| `151_query_control_registry_lifecycle_and_raii_drop` | Query Timeout & Cancel | PASS | 41 | ActiveQueryRegistry register, duplicate Conflict guard, cancel propagation & RAII Drop cleanup verified |
| `152_query_control_sqlite_live_cancellation_interrupt` | Query Timeout & Cancel | PASS | 10264 | live SQLite runaway recursive CTE observed in registry & aborted mid-flight via sqlite3_interrupt -> QueryError::Cancelled |
| `153_query_control_sqlite_statement_timeout_504` | Query Timeout & Cancel | PASS | 45346 | live SQLite statement_timeout=45ms aborted cleanly in 45ms -> QueryError::Timeout (HTTP 504) & connection healthy |
| `154_query_control_cancel_rbac_and_unknown_404` | Security / Query Control | PASS | 37 | unknown cancel -> 404 NotFound, adversarial query_id rejected & user ownership tracked cleanly |
| `155_query_control_timeout_validation_and_bounds` | Security / Query Control | PASS | 3 | statement_timeout_ms validation verified (1..=600000ms accepted, 0 & overflow rejected) |
| `156_query_control_concurrent_tracking_and_prom_norm` | Observability / Query Control | PASS | 42 | concurrent multi-query deterministic BTreeMap tracking + Prometheus route normalization verified |
| `157_svg_chart_bar_positive_negative_and_labels` | Native SVG Charts | PASS | 65 | Bar SVG rendered (2446 bytes, 3 bars including negative baseline) |
| `158_svg_chart_line_and_area_time_series` | Native SVG Charts | PASS | 152 | Line (2380 B, dark) & Area (2503 B, light) time-series SVGs verified |
| `159_svg_chart_pie_and_donut_arcs_single_and_rollup` | Native SVG Charts | PASS | 166 | Pie & Donut SVGs verified: 3-slice donut (total=1900), 100% single-slice circle & 12-slice top-9+Other rollup |
| `160_svg_chart_kpi_sparkline_trend_and_delta` | Native SVG Charts | PASS | 34 | KPI Sparkline SVG verified (headline=150, delta=+50.0%, inline sparkline & min/max footer) |
| `161_svg_chart_xss_injection_and_xml_escaping_defense` | Security / SVG Charts | PASS | 1345 | XSS & XML escaping defense verified across all 6 SVG chart types (0 raw <script>/onload/onerror tags) |
| `162_svg_chart_edge_cases_empty_clamp_and_auto_infer` | Native SVG Charts | PASS | 47 | SVG empty state, auto-inference (scalar->KPI, date->Line, cat->Bar) & dimension clamping [200..2400 x 120..1600] verified |
| `163_svg_chart_sandboxed_and_pii_masked_card` | Security / SVG Charts | PASS | 193388 | Sandboxed + PII-masked card SVG verified: rendered a***@acme.io & b***@acme.io with 0 raw PII / Globex leaks |
| `164_svg_chart_signed_jwt_static_embed_card` | Security / SVG Charts | PASS | 119 | Signed HS256 JWT static embedded SVG card claims verified & tampered token rejected |
| `165_regex_engine_capture_groups_and_redos_guard` | Multi-Dialect Compiler | PASS | 70452 | pure-Rust regex engine verified (capture='2025', case-insensitive anchor=true, ReDoS bounded in 70ms) |
| `166_e2e_pass9_multidialect_timeout_cancel_and_svg` | E2E Pass 9 | PASS | 1180 | E2E Pass 9 verified: 3-dialect regex+window compile -> guarded SQLite exec (3 months, cum=1750) -> Bar & KPI Sparkline SVGs |
| `167_semantic_segments_crud_and_mbql_expansion` | Semantic Metrics Layer | PASS | 7176 | Governed Segments CRUD, nested segment composition, ID/name resolution, table guard & archive guard verified |
| `168_semantic_metrics_net_arr_gross_margin_churn` | Semantic Metrics Layer | PASS | 5807 | Governed metrics composed in 1 query: Net ARR=1400, Gross Margin %=70, 30-Day Churn Rate=33.33 |
| `169_semantic_metrics_segments_multidialect_pg_sqlite_mysql` | Semantic Metrics Layer | PASS | 5494 | 3-dialect semantic compile verified (PG 4 params, SQLite 4 params, MySQL 4 params) |
| `170_semantic_metrics_and_segments_on_nested_cte_models` | Semantic Metrics Layer | PASS | 5841 | Nested CTE model internal segment + outer governed metric verified (acme=630, globex=560) |
| `171_semantic_metrics_cycle_detection_and_depth_guard` | Security / Semantic Layer | PASS | 5629 | Mutual cycle detection verified for both governed segments and governed metrics |
| `172_semantic_metrics_sandbox_and_pii_masking_zero_bypass` | Security / Semantic Layer | PASS | 89634 | Zero-bypass semantic security verified: sandboxed Net ARR=800, hidden-column Gross Margin % -> 403 Forbidden, masked Segment -> ***@acme.io |
| `173_semantic_nl_ask_metrics_and_segments_live` | Natural Language / Semantic Layer | PASS | 92621 | NL /api/dataset/ask matched Net ARR + Gross Margin % + Active Enterprise Orders (admin=DE/FR, sandboxed=FR only) |
| `174_policy_simulator_table_rbac_precedence_and_trace` | RBAC Policy Simulator | PASS | 180286 | Policy Simulator RBAC precedence verified: superuser_bypass -> Write, wildcard -> Read, exact_deny -> Deny |
| `175_policy_simulator_group_whatif_sandbox_and_missing_attr` | RBAC Policy Simulator | PASS | 5762 | Group what-if simulation verified: missing attribute -> fail-closed Deny; tenant_id=acme -> Allowed with PG $1 predicate & field projection |
| `176_policy_simulator_pii_masks_strictest_resolution` | RBAC Policy Simulator | PASS | 83509 | Policy Simulator resolved strictest PII mask (RedactNull -> CAST(NULL AS TEXT)) |
| `177_policy_simulator_card_transitive_models_and_field_violation` | RBAC Policy Simulator | PASS | 93054 | Card Policy Simulator verified transitive CTE model resolution & field-level sandbox violation detection |
| `178_policy_simulator_dashboard_multicard_breakdown` | RBAC Policy Simulator | PASS | 103323 | Dashboard Policy Simulator returned per-card breakdown (card1=allow+sandbox, card2=deny -> overall=deny) |
| `179_policy_simulator_collection_hierarchy_and_personal_owner` | RBAC Policy Simulator | PASS | 244201 | Collection Policy Simulator verified personal owner isolation & nested child override |
| `180_ndjson_export_streaming_deterministic_and_schema_header` | Streaming NDJSON Export | PASS | 5962 | Streaming NDJSON verified: 1 Parquet-style __schema__ header + 4 deterministic JSON lines (464 bytes) |
| `181_ndjson_export_formula_injection_neutralization` | Security / NDJSON Export | PASS | 5515 | NDJSON formula neutralization verified (=, +, -, @ prefixed with '; safe text untouched) |
| `182_ndjson_export_bounded_row_and_byte_caps_413` | Security / NDJSON Export | PASS | 5227 | NDJSON bounded row cap (2/6 truncated=true) and byte cap (32B -> 413 PayloadTooLarge) verified |
| `183_ndjson_export_sandboxed_and_pii_masked_parity` | Security / NDJSON Export | PASS | 131072 | 4-format export parity (NDJSON/CSV/JSON/XLSX) verified: 2 Acme rows, masked ***@acme.io, zero PII/Globex leak |
| `184_detailed_health_probe_db_latency_cache_active_counts` | Observability / Health | PASS | 6516 | DetailedHealthReport verified: status=ok, db_latency=0.008ms, cache_hit_ratio=0.50, active_queries=0 |
| `185_compound_agg_zero_division_and_null_safety_all_dialects` | Semantic Metrics Layer | PASS | 5734 | Zero-row / zero-denominator compound aggregation guarded with NULLIF across PG/SQLite/MySQL (returns NULL safely) |
| `186_e2e_pass10_semantic_simulator_ndjson_and_health` | E2E Pass 10 | PASS | 101555 | Pass 10 offline E2E verified: Governed Net ARR + Segment -> Sandboxed NL Ask (FR=600) -> Policy Simulator (1 sb, 1 mask) -> Schema-header NDJSON -> Health counts |
| `pg_01_live_introspection_types_pk_fk` | Live PG16 Oracle | PASS | 20 | 4 tables introspected (row_counts: customers=4, orders=6), UUID/Boolean/Decimal/DateTime/PK/FK verified |
| `pg_02_mbql_aggregation_rollup` | Live PG16 Oracle | PASS | 2245 | 2 tenant rollups exact (acme=950.0, globex=950.0), 2ms |
| `pg_03_mbql_joins_profit_expression` | Live PG16 Oracle | PASS | 1242 | 4 joined country profits exact (DE=560, FR=460, US=240, UK=100), 1ms |
| `pg_04_mbql_three_table_join` | Live PG16 Oracle | PASS | 1302 | 3-table join exact (Enterprise=1200, SaaS=400, Services=300) |
| `pg_05_mbql_date_trunc_and_window_cum_sum` | Live PG16 Oracle | PASS | 1884 | 3 monthly buckets with running totals (400 -> 950 -> 1900) & cum_count (1 -> 3 -> 5) |
| `pg_06_mbql_multistage_cte_pipeline` | Live PG16 Oracle | PASS | 848 | 2-stage CTE filtered high-value customers exact (id=3: 800, id=1: 650) |
| `pg_07_mbql_case_coalesce_ilike_strings` | Live PG16 Oracle | PASS | 1318 | ILIKE matched 2 Acme customers with exact CASE + CONCAT + SUBSTRING output |
| `pg_08_mbql_relative_interval_filter` | Live PG16 Oracle | PASS | 1038 | INTERVAL '30 day' returned exact 3 orders in [2025-02-13, 2025-03-15) |
| `pg_09_mbql_uuid_and_boolean_binding` | Live PG16 Oracle | PASS | 991 | UUID + Boolean binary binding and roundtrip exact |
| `pg_10_native_sql_optional_clauses_coercion` | Live PG16 Oracle | PASS | 1457 | Native SQL bound (2 rows) & dropped optional clause (1 row) verified on PG16 |
| `pg_11_sqli_defense_live_postgres` | Live PG16 Oracle | PASS | 939 | 0 rows leaked, orders table intact (6 rows) under SQLi payload |
| `pg_12_rbac_enforcement_live_postgres` | Live PG16 Oracle | PASS | 91803 | RBAC allowed orders (6 rows), blocked customers & DROP TABLE |
| `pg_13_row_and_field_sandboxing_live_postgres` | Live PG16 Oracle | PASS | 179179 | MBQL + wrapped Native SQL ($2) + field-level sandbox verified live on PG16 |
| `pg_14_streaming_csv_json_xlsx_exports` | Live PG16 Oracle | PASS | 1104 | CSV (38B), JSON, and XLSX (3699B PK zip) exact from live PG16 |
| `pg_15_saved_model_dashboard_alert_live_postgres` | Live PG16 Oracle | PASS | 2887 | Saved Model card__id -> dashboard filter (950.0) -> Goal Alert triggered & delivered |
| `pg_16_numeric_catalog_id_resolution` | Live PG16 Oracle | PASS | 1181 | Resolved table_id=3 & field_ids=(18,19) -> paid=1900.0, refunded=100.0 |
| `pg_17_mbql_regex_match_first_datetime_add_datediff` | Live PG16 Oracle | PASS | 1201 | regex-match-first='acme', datetime-add='2024-12-31T09:00:00Z', datediff=62 exact on PG16 |
| `pg_18_mbql_window_offset_lag_lead_and_cumulative` | Live PG16 Oracle | PASS | 1006 | LAG (NULL,400,550), LEAD (550,950,NULL) & cum-sum (400,950,1900) exact on PG16 |
| `pg_19_nested_cte_models_transitive_row_and_field_sandbox` | Live PG16 Oracle | PASS | 181454 | 2-level CTE models enforced transitive row (acme=700, globex=800, admin=1500) + blocked cost bypass on PG16 |
| `pg_20_native_sql_model_cte_transitive_sandbox` | Live PG16 Oracle | PASS | 108406 | Native SQL model CTE (WITH card__id) isolated Acme paid orders (3 rows, 950.0) on PG16 |
| `pg_21_cross_tenant_cache_isolation_and_invalidation` | Live PG16 Oracle | PASS | 212046 | Group A (4/1050) & Group B (2/950) strictly cache-isolated + DB invalidation verified on PG16 |
| `pg_22_csv_xlsx_formula_injection_defense_live_postgres` | Live PG16 Oracle | PASS | 1225 | CSV & XLSX neutralized =/+/-/@/\t payloads while preserving numeric -42.5 from PG16 |
| `pg_23_native_field_filters_and_optional_clauses_live_postgres` | Live PG16 Oracle | PASS | 1402 | Field Filters (unbound=6 rows, IN+BETWEEN+ILIKE=1 exact row #103) verified on PG16 |
| `pg_24_interactive_drill_through_live_postgres` | Live PG16 Oracle | PASS | 3085 | ZoomTimeBucket (2 Feb days), CellFilter (globex=950) & ViewUnderlying (order #103) verified on PG16 |
| `pg_25_sqli_torture_rejection_live_postgres` | Live PG16 Oracle | PASS | 94698 | Field Filter SQLi (0 rows), NUL-bytes, COPY/DO/SET blocked; orders intact (6 rows) on PG16 |
| `pg_26_horizontal_privilege_escalation_private_collections_live_postgres` | Live PG16 Oracle | PASS | 175865 | Group A blocked (403) from Group B private model; Group B executed cleanly (950.0) on PG16 |
| `pg_27_mbql_count_where_and_sum_where` | Live PG16 Oracle | PASS | 1191 | count-where & sum-where exact on PG16 (acme: 3/950 + 1/100, globex: 2/950 + 0/0) |
| `pg_28_mbql_share_and_distinct` | Live PG16 Oracle | PASS | 1216 | share (acme=0.75, globex=1.0) & distinct customer_id (2, 2) exact on PG16 |
| `pg_29_mbql_median_and_percentile_cont` | Live PG16 Oracle | PASS | 1460 | PERCENTILE_CONT exact on PG16 (acme: med=275, p75=325; globex: med=475, p75=637.5) |
| `pg_30_mbql_having_post_agg_filter` | Live PG16 Oracle | PASS | 1058 | HAVING filtered exact high-value customers (cust #3=800, cust #1=650) on PG16 |
| `pg_31_mbql_multi_join_left_right_full_chain` | Live PG16 Oracle | PASS | 2971 | 4-table chain (DE=800, FR=650, US=300, UK=150) + RIGHT JOIN (4) + FULL OUTER JOIN (4) exact on PG16 |
| `pg_32_mbql_three_stage_pipeline_conditional_having` | Live PG16 Oracle | PASS | 1190 | 3-stage CTE pipeline exact on PG16 (Feb: 550/prev 400/cum 950, Mar: 950/prev 550/cum 1900) |
| `pg_33_pivot_table_2d_grouping_sets` | Live PG16 Oracle | PASS | 2227 | PG16 GROUPING SETS pivot exact: 3 detail, 4 subtotals, grand total 2000.0 (6 orders) |
| `pg_34_pivot_table_non_additive_distinct_median` | Live PG16 Oracle | PASS | 1848 | PG16 non-additive pivot exact: grand total distinct=4 & median=275.0 |
| `pg_35_pivot_table_tenant_sandbox_isolation` | Live PG16 Oracle | PASS | 176417 | PG16 Pivot isolated Acme (1050/4) & Globex (950/2) and blocked hidden 'cost' (403) |
| `pg_36_csv_auto_ingestion_live_postgres` | Live PG16 Oracle | PASS | 54311 | CSV ingested atomically into PG16 (3 rows) with exact Integer/Float/Boolean/Date/DateTime/Text types |
| `pg_37_csv_ingested_mbql_native_and_sandbox` | Live PG16 Oracle | PASS | 101424 | PG16 CSV table queried via MBQL (2/450.5) & Native SQL (2 rows) with secret_margin blocked |
| `pg_38_csv_ingestion_sqli_identifiers_and_413_caps` | Live PG16 Oracle | PASS | 21176 | Adversarial CSV sanitized to t_2025_drop_table_orders, 413 enforced, orders intact (6 rows) |
| `pg_39_xray_auto_dashboard_live_postgres` | Live PG16 Oracle | PASS | 16302 | PG16 X-Ray generated 6 live cards (rows=6, sum=2000, med=275) + saved dashboard #2 |
| `pg_40_xray_auto_dashboard_sandboxed_live_postgres` | Live PG16 Oracle | PASS | 101714 | PG16 sandboxed X-Ray generated 6 Acme-only cards (rows=4, sum=1050.0, zero cost/globex leak) |
| `pg_41_audit_log_redaction_live_postgres` | Live PG16 Oracle | PASS | 116262 | 2 audit entries persisted with 100% password/token redaction |
| `pg_42_prometheus_metrics_live_postgres_pipeline` | Live PG16 Oracle | PASS | 867 | PG16 Prometheus exposition verified (active_sessions=1, miss=720us, hit_ratio=0.5) |
| `pg_43_embed_jwt_dashboard_locked_param_isolation` | Live PG16 Oracle | PASS | 5549 | PG16 HS256 embed dashboard enforced locked tenant_id=acme (950.0) & blocked ?tenant_id=globex (403) |
| `pg_44_embed_jwt_respects_underlying_pg16_sandboxing` | Live PG16 Oracle | PASS | 87199 | PG16 embedded dashboard & card enforced row sandbox (Acme=1050.0) & blocked restricted `cost` (403) |
| `pg_45_embed_jwt_adversarial_alg_none_expired_mismatch` | Live PG16 Oracle | PASS | 288 | All adversarial JWT attacks (alg=none, expired, wrong secret, card/dashboard mismatch) rejected 401/403 |
| `pg_46_multicard_dashboard_heterogeneous_date_region_tier` | Live PG16 Oracle | PASS | 9625 | PG16 single dashboard execute wired date_range+region+tier across MBQL (650), Native {{tier}} (2/650) & Field Filters (FR=650, US=300) |
| `pg_47_dashboard_cross_filtering_live_postgres` | Live PG16 Oracle | PASS | 5857 | PG16 cross-filter click 'DE' filtered peer Native Field Filter card to DE=800.0 while keeping source card unfiltered (4 countries) |
| `pg_48_gitops_yaml_export_import_pg16_reexecute` | Live PG16 Oracle | PASS | 14032 | YAML export redacted PG password, 2x import created 0 duplicates, remapped CTE model executed live on PG16 (1900.0) |
| `pg_49_yaml_catalog_path_confinement_live_suite` | Live PG16 Oracle | PASS | 4194 | YAML path confinement blocked ../, nested escapes, absolute paths & malicious manifest.yaml |
| `pg_50_scheduled_cron_pulse_live_pg16_csv_xlsx_webhook` | Live PG16 Oracle | PASS | 9250 | PG16 cron pulses delivered CSV + base64 XLSX over HTTP with token redaction & anti-double-fire |
| `pg_51_anomaly_alert_live_pg16_time_series` | Live PG16 Oracle | PASS | 90800 | PG16 anomaly alert triggered on 340.0 spike (anomaly detected: latest=340 vs baseline mean=100.25 stddev=1.48 (z=162.10 >= 2.00)) & suppressed stable series |
| `pg_52_webhook_ssrf_guard_and_e2e_pass6_live_postgres` | Live PG16 Oracle | PASS | 1542 | PG16 Pass 6 E2E verified: strict SSRF guard blocked IMDS/RFC1918/loopback/CRLF across live PG16 alert pipeline |
| `pg_53_explain_analyze_live_pg16_seq_scan_and_index_advisor` | Live PG16 Oracle | PASS | 111947 | PG16 EXPLAIN ANALYZE: Seq Scan (cost=95.00) -> applied `CREATE INDEX "idx_pg53_events_event_code_tenant_id" ON "pg53_events" ("event_code", "tenant_id");` -> ["Index Scan"] (cost=8.30, 0 recs) |
| `pg_54_explain_analyze_readonly_rollback_zero_mutation_live_pg16` | Live PG16 Oracle | PASS | 3750 | PG16 EXPLAIN ANALYZE read-only rollback verified: parameterized SELECT (actual_rows=4), DELETE & UPDATE blocked, orders=6 intact |
| `pg_55_model_materialization_pg16_create_route_and_refresh` | Live PG16 Oracle | PASS | 140057 | PG16 MATERIALIZED VIEW "metabase_cache"."model_22_pg55_paid_sales_model" routed card__22, snapshot 1450 -> REFRESH -> 1800 (4 rows) |
| `pg_56_model_materialization_pg16_sandbox_zero_bypass` | Live PG16 Oracle | PASS | 310009 | PG16 persisted view enforced row sandbox (acme=1000.0, globex=800.0) & blocked secret_margin (zero bypass) |
| `pg_57_model_materialization_pg16_aggregated_sandbox_fallback` | Live PG16 Oracle | PASS | 280885 | PG16 aggregated MV 'model_1_pg57_agg_rollup' served admin (1900.0) & auto-fell back to sandboxed CTE for Acme (950.0) |
| `pg_58_sql_snippets_live_pg16_nested_params_and_cycle_guard` | Live PG16 Oracle | PASS | 3852 | PG16 nested + dual-scoped SQL snippets bound $1..$3 (3 exact rows) & cyclic snippets blocked |
| `pg_59_sql_snippets_live_pg16_rbac_and_sandbox_enforcement` | Live PG16 Oracle | PASS | 288667 | PG16 snippet-introduced table enforced tenant sandbox (3 Acme rows) & blocked private collection snippet |
| `pg_60_lineage_graph_and_column_impact_live_pg16` | Live PG16 Oracle | PASS | 155594 | PG16 lineage graph (15 nodes, 6 edges): orders.revenue impacts 4 assets; products.sku impacts 1 isolated card |
| `pg_61_collection_permission_graph_hierarchy_live_pg16` | Live PG16 Oracle | PASS | 219159 | PG16 3-level Permission Graph enforced live: inherited Read (6 rows), M&A override blocked (403) & stale revision blocked (409) |
| `pg_62_e2e_pass7_live_pg16_full_pipeline` | Live PG16 Oracle | PASS | 285886 | PG16 Pass 7 E2E verified: PermGraph -> Snippet -> MV(model_1_pg62_snippet_mv) -> Sandboxed(950.0) -> EXPLAIN(cost=19.02, time=0.02ms) -> Lineage(3 impacted) |
| `PG-63` | Live PG16 PII Masking | PASS | 225865 | Live PG16 PII masking verified: email_mask=o***@acme.io, last4=****1111, sha256_hash exact, redact_null=NULL, admin unmasked |
| `PG-64` | Live PG16 PII Masking | PASS | 255994 | Live PG16 nested card__<id> CTE + MATERIALIZED VIEW (model_1_pg64_active_customers_model) masked & WHERE probe=0 rows |
| `PG-65` | Live PG16 PII Masking | PASS | 214997 | Live PG16 cache isolation (Group B miss vs Group A) + masked CSV & XLSX exports verified |
| `PG-66` | Live PG16 PII Masking | PASS | 138020 | Live PG16 native SQL masking + tenant sandbox (2 acme rows, o***@acme.io) & public.customers bypass blocked (403) |
| `PG-67` | Live PG16+CSV Federation | PASS | 40727 | Live PG16+CSV federation verified: EUR=1450.0, GBP=150.0, USD=300.0 (PG rows=5, CSV rows=4) |
| `PG-68` | Live PG16+CSV Federation | PASS | 133102 | Live PG16+CSV dual-side sandboxing (acme=2 rows) + dual-side PII masking (o***@acme.io + f***@corp.io) verified |
| `PG-69` | Live PG16 NL BI Compiler | PASS | 8071 | Live PG16 NL BI compiler verified: top-2 sum (2 rows), count-where-grouped (DE=1, FR=1), avg last 30 days (337.5) |
| `PG-70` | Live PG16 NL BI Compiler | PASS | 147383 | Live PG16 NL BI security verified: sandboxed+masked list (2 rows, o***@acme.io) & forbidden column `cost` blocked (403) |
| `PG-71` | Live PG16 Revision History | PASS | 256998 | Live PG16 card revision rollback verified (v2=100.0 -> revert #1 -> live PG16=1900.0) + RBAC 403 + dashboard revert |
| `PG-72` | E2E Pass 8 Live PG16 | PASS | 142506 | PG16 Pass 8 E2E verified: NL(950.0) -> Card Save/Edit/Revert(#3) -> PG16+CSV Fed(Acme Corp o***@acme.io EUR 50) |
| `PG-73` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 1560 | Live PG16 == Live SQLite exact 4-row parity (bare OFFSET 1 skipped #105 -> top #101 high ACME-pai 400.0) + MySQL backtick/OFFSET SQL verified |
| `PG-74` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 4717 | All 5 temporal buckets (day/week/month/quarter/year) + datetime-diff matched 100% between live PG16 & live SQLite + valid MySQL SQL |
| `PG-75` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 1220 | Live PG16 == Live SQLite exact 3-row regex capture & filter parity (acme, acme, globex) + MySQL REGEXP_SUBSTR/REGEXP_LIKE verified |
| `PG-76` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 1277 | Live PG16 == Live SQLite exact window parity (cum_sum=400->950->1900, cum_cnt=1->3->5, LAG/LEAD exact) + MySQL verified |
| `PG-77` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 1836 | Live PG16 == Live SQLite exact 4-row cell-for-cell PII masking parity (o***@acme.io, ****1111, SHA-256 hex exact, NULL) + MySQL verified |
| `PG-78` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 1523 | Live PG16 == Live SQLite exact parity for count-where, sum-where, share (0.75/1.0), median (275/475), p75 (325/637.5) & HAVING |
| `PG-79` | Live PG16 Timeout & Cancel | PASS | 402641 | Live PG16 SET LOCAL statement_timeout=150ms aborted pg_sleep(5) in 151ms (-> Timeout/504) & verified zero leak on 250ms follow-up |
| `PG-80` | Live PG16 Timeout & Cancel | PASS | 1603 | Live PG16 READ ONLY tx blocked DELETE with SQLSTATE 25006 (Forbidden/403); orders=6 intact |
| `PG-81` | Live PG16 Timeout & Cancel | PASS | 187432 | Live PG16 query (pid=63) observed in registry & cancelled via pg_cancel_token in 1ms -> QueryError::Cancelled (active=0) |
| `PG-82` | Live PG16 Timeout & Cancel | PASS | 249911 | Live PG16 pg_cancel_backend(pid=65) aborted pg_sleep(10) in 2ms & connection remained healthy |
| `PG-83` | Live PG16 Timeout & Cancel | PASS | 270041 | Concurrent PG16 isolation verified: runaway pg_sleep(5) -> Timeout (150ms) while sibling query returned 2000.0 |
| `PG-84` | Live PG16 Native SVG Charts | PASS | 1595 | Live PG16 rendered all 6 zero-CDN SVG charts: bar=2537B, line=2439B, area=2562B, pie=1592B, donut=1864B, kpi_sparkline=1242B |
| `PG-85` | Live PG16 Native SVG Charts | PASS | 136097 | Live PG16 sandboxed+masked SVG verified: o***@acme.io & b***@acme.io rendered, 0 raw PII / Globex leaks |
| `PG-86` | Live PG16 Native SVG Charts | PASS | 43507 | Live PG16 adversarial XSS rows 100% XML-escaped across Bar, Pie & KPI Sparkline SVGs |
| `PG-87` | Live PG16 Native SVG Charts | PASS | 41493 | Live PG16 HS256 JWT embedded Donut SVG rendered (Acme paid=950) & blocked ?tenant_id=globex override |
| `PG-88` | E2E Pass 9 Live PG16 | PASS | 123320 | PG16 Pass 9 E2E verified: 3-dialect regex+window compile -> PG16==SQLite parity (950/1900) -> 120ms timeout -> Bar & KPI SVGs (active=0) |
| `PG-89` | Live PG16 Semantic Layer | PASS | 46242 | Live PG16 nested governed segment 'Active Enterprise Customers' returned exact 2 rows (Acme Corp, Globex GmbH) |
| `PG-90` | Live PG16 Semantic Layer | PASS | 45158 | Live PG16 == SQLite parity across Net ARR (850/950), Gross Margin % (73.68%/69.47%), and 30-Day Churn Rate (25%/0%) |
| `PG-91` | Live PG16 Semantic Layer | PASS | 46100 | Live PG16 nested CTE model internal Segment + outer Metric 'Gross Profit' verified (acme=700, globex=660) |
| `PG-92` | Live PG16 Semantic Security | PASS | 133918 | Live PG16 semantic zero-bypass verified: sandboxed Net ARR=850, hidden 'cost' metric -> 403, masked segment -> ***@acme.io |
| `PG-93` | Live PG16 Semantic NL Ask | PASS | 137490 | Live PG16 NL /api/dataset/ask verified: sandboxed 'Net ARR and Gross Margin %' (globex=950/69.47%) + 'count Active Enterprise Customers' (2) |
| `PG-94` | Live PG16 Semantic Layer | PASS | 45216 | Live PG16 zero-denominator compound metric safely returned NULL via NULLIF(..., 0) |
| `PG-95` | Live PG16 Policy Simulator | PASS | 123494 | Live PG16 Policy Simulator SQL executed directly on PG16: 2 Acme rows, 4 allowed columns, masked ***@acme.io |
| `PG-96` | Live PG16 Policy Simulator | PASS | 236733 | Live PG16 Card Policy Simulator verified: model card SQL executed live (acme=1050), hidden 'cost' denied, missing attr denied |
| `PG-97` | Live PG16 Policy Simulator | PASS | 144600 | Live PG16 Dashboard Policy Simulator verified: 3 cards (2 allow w/ 1 sandbox + 1 SHA256 mask, 1 denied on products -> overall deny) |
| `PG-98` | Live PG16 Policy Simulator | PASS | 39669 | Live PG16 group what-if simulation (tenant_id=globex -> 2 PG rows) & Admin group bypass (Write, 0 sandboxes) verified |
| `PG-99` | Live PG16 Streaming NDJSON | PASS | 858 | Live PG16 streaming NDJSON verified: __schema__ header + 3/6 truncated rows + 413 byte-budget guard |
| `PG-100` | Live PG16 Streaming NDJSON | PASS | 158473 | Live PG16 4-format export parity (NDJSON/CSV/JSON/XLSX): formula-safe, PII-masked ***@acme.io, zero Globex leak |
| `PG-101` | Live PG16 Detailed Health | PASS | 480123 | Live PG16 DetailedHealthReport verified: ping=0.57ms, observed active=1->0, hit_ratio=0.50, zero password leak |
| `PG-102` | E2E Pass 10 Live PG16 | PASS | 161470 | PG16 Pass 10 E2E verified: Net ARR (850) + Gross Margin % (73.68%) via NL Ask -> Policy Simulator -> Schema NDJSON -> Live PG16 Health (102/102 live checks!) |
