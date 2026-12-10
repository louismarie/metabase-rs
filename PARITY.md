# Parity Scoreboard — metabase-rs

Upstream target: `metabase/metabase (Clojure/JVM)`

**Recorded Corpus Score:** `446/446` (100.0%)
**Total Corpus Runtime:** `82181.27 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_mbql_aggregation` | MBQL Compile | PASS | 590 | SELECT "country", COUNT(*) AS "count", SUM("total") AS "sum" FROM "orders" WHERE "status" = $... [params: 1] |
| `02_native_template_tags` | Native SQL | PASS | 114 | SELECT id, amount FROM invoices WHERE 1=1 AND status = $1 [params: 1] |
| `03_mbql_multi_dialect_sqlite_mysql` | Multi-Dialect | PASS | 124 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `04_mbql_joins_all_strategies` | MBQL Joins | PASS | 244 | SELECT "orders"."id", "u"."email", "sub"."plan", "cpn"."code", "reg"."region_name" FROM "orde... [params: 2] |
| `05_mbql_nested_source_query` | MBQL Subqueries | PASS | 256 | dialects OK: postgres(3 params), sqlite(3 params) |
| `06_mbql_filter_operators` | MBQL Filters | PASS | 197 | SELECT "id", "email" FROM "customers" WHERE ("tier" IN ($1, $2) AND "region" != $3 AND "churn... [params: 14] |
| `07_mbql_sqli_safety` | Security / SQLi | PASS | 102 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `08_mbql_temporal_breakouts` | Temporal Bucketing | PASS | 428 | 15 dialect compilations verified |
| `09_mbql_aggregations_cumulative_options` | Aggregations | PASS | 133 | SELECT "country", COUNT(*) AS "Orders", SUM("revenue") AS "Total Revenue", AVG("revenue") AS ... [params: 0] |
| `10_mbql_calculated_expressions` | Expressions | PASS | 456 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `11_native_multi_var_optional_clauses` | Native SQL | PASS | 3300 | 4 native template scenarios verified |
| `12_live_sqlite_sales_rollup` | Live Execution | PASS | 1586 | status=completed, rows=2, cols=4 |
| `13_live_sqlite_joins_expressions` | Live Execution | PASS | 776 | status=completed, rows=2, cols=3 |
| `14_live_sqlite_nested_temporal_cumulative` | Live Execution | PASS | 733 | status=completed, rows=3, cols=4 |
| `15_live_sqlite_native_optional_coercion` | Live Execution | PASS | 828 | 2 live SQLite checks verified (2 rows) |
| `16_live_sqlite_csv_json_export` | Export Parity | PASS | 3466 | status=completed, rows=2, cols=4 |
| `17_mbql_case_coalesce_expressions` | Expressions | PASS | 238 | dialects OK: mysql(6 params), postgres(6 params), sqlite(6 params) |
| `18_mbql_string_expressions_concat_substring` | Expressions | PASS | 166 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `19_mbql_datetime_diff_all_dialects` | Temporal Math | PASS | 166 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `20_mbql_time_interval_relative_dates` | Relative Dates | PASS | 176 | 6 dialect compilations verified |
| `21_mbql_multistage_cte_pipeline` | Multi-Stage CTE | PASS | 356 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `22_mbql_window_cum_sum_cum_count_dialects` | Window Functions | PASS | 181 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `23_mbql_drill_through_filters` | Drill-Through | PASS | 112 | SELECT "plan", COUNT(*) AS "count" FROM "customers" WHERE (("email" IS NOT NULL AND "email" !... [params: 2] |
| `24_live_sqlite_case_coalesce_concat_substring` | Live Execution | PASS | 740 | status=completed, rows=3, cols=5 |
| `25_live_sqlite_time_interval_relative_dates` | Live Execution | PASS | 624 | 2 live SQLite checks verified (4 rows) |
| `26_live_sqlite_multistage_cte_pipeline` | Live Execution | PASS | 4799 | status=completed, rows=2, cols=3 |
| `27_live_sqlite_xlsx_export_parity` | Export Parity | PASS | 1812 | status=completed, rows=2, cols=3 |
| `28_catalog_schema_introspection_semantics` | Catalog & Schema | PASS | 17415 | 2 tables introspected, 9 semantic types verified |
| `29_catalog_auth_sessions_pbkdf2` | Auth & Sessions | PASS | 1370968 | salted PBKDF2-HMAC-SHA256 + session lifecycle verified |
| `30_rbac_table_level_enforcement` | RBAC Security | PASS | 248426 | 7 RBAC policy checks verified |
| `31_catalog_cards_dashboards_param_mapping` | Cards & Dashboards | PASS | 225059 | collection+card+dashboard persisted, parameterized exec returned 2 rows |
| `32_cache_lru_ttl_and_numeric_mbql_ids` | Cache & ID Resolution | PASS | 6116 | numeric IDs resolved (3 rows), LRU cache hits=2 evictions=1 |
| `33_postgres_type_mapping_and_wire_codecs` | PostgreSQL Driver | PASS | 166 | 30 PostgreSQL type mappings & binary wire codecs verified |
| `34_postgres_config_uri_and_multidb_catalog` | Multi-DB Catalog | PASS | 7138 | PostgresConfig URI/details + SQLite/Postgres multi-DB catalog verified |
| `35_sandbox_row_level_mbql_multitenant` | Row-Level Sandbox | PASS | 782352 | MBQL row-level sandboxing isolated acme/globex/admin + fail-closed missing attribute |
| `36_sandbox_row_level_native_sql_wrap` | Row-Level Sandbox | PASS | 387409 | Wrapped Native SQL ($N & ?) blocked OR 1=1 bypass across tenants |
| `37_sandbox_field_level_column_visibility` | Field-Level Sandbox | PASS | 182074 | Field-level sandbox blocked salary/ssn and narrowed SELECT * to 3 allowed columns |
| `38_alerts_pulse_rows_threshold_webhook` | Alerts & Pulses | PASS | 248605 | rows > 0 alert triggered & delivered (1 notification), 0-row alert suppressed |
| `39_alerts_pulse_goal_value_comparisons` | Alerts & Pulses | PASS | 209542 | goal_value alert verified (observed=Some(11000.0), above=triggered, below=suppressed) |
| `40_saved_models_card_source_expansion` | Saved Models | PASS | 203119 | Saved Model card__1 expanded to nested source-query (3 rows exact) |
| `41_audit_log_lifecycle_and_rbac_denials` | Audit Log | PASS | 178747 | 3 persistent audit events recorded & retrieved in reverse-chronological order |
| `42_postgres_mbql_ilike_date_trunc_interval` | PostgreSQL Dialect | PASS | 174 | SELECT DATE_TRUNC('month', "created_at") AS "created_at", COUNT(*) AS "count", SUM("revenue")... [params: 3] |
| `43_postgres_mbql_cte_window_joins_complex` | PostgreSQL Dialect | PASS | 248 | WITH "stage_0" AS (SELECT DATE_TRUNC('month', "orders"."created_at") AS "created_at", CASE WH... [params: 5] |
| `44_postgres_native_optional_typed_params` | PostgreSQL Dialect | PASS | 236 | 3 native template scenarios verified |
| `45_live_sqlite_sandboxed_exports_parity` | Sandboxed Exports | PASS | 253894 | Sandboxed CSV, JSON, and XLSX exports strictly isolated to acme allowed fields |
| `46_live_sqlite_multidb_card_dashboard_alert_e2e` | End-to-End BI | PASS | 220026 | Model -> Card -> Dashboard param (US=2200.0) -> Goal Alert -> Audit Log verified |
| `47_mbql_regex_match_first_all_dialects` | Expressions | PASS | 149 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `48_mbql_datetime_add_datediff_all_dialects` | Temporal Math | PASS | 220 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `49_mbql_window_offset_lag_lead_dialects` | Window Functions | PASS | 312 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `50_live_sqlite_window_offset_and_datetime_add` | Live Execution | PASS | 1023 | 2 live SQLite checks verified (4 rows) |
| `51_native_field_filters_and_optional_clauses` | Native SQL | PASS | 274 | 3 native template scenarios verified |
| `52_live_sqlite_native_field_filters` | Live Execution | PASS | 659 | 2 live SQLite checks verified (3 rows) |
| `53_nested_cte_models_transitive_sandboxing` | Transitive Sandbox | PASS | 653412 | 2-level CTE models (WITH card__1, card__2) enforced transitive row+field sandboxes |
| `54_native_model_cte_transitive_sandboxing` | Transitive Sandbox | PASS | 611735 | Native SQL model CTE card__1 inherited transitive row+field sandbox |
| `55_interactive_drill_through_cell_zoom_underlying` | Drill-Through | PASS | 1030 | ZoomTimeBucket (2 days) + CellFilter (2 months) + ViewUnderlying (1 row) verified |
| `56_cross_tenant_cache_isolation_and_invalidation` | Cache Security | PASS | 368344 | SHA-256 tenant cache keys isolated Group A/B + explicit DB invalidation removed 2 entries |
| `57_csv_xlsx_formula_injection_defense` | Export Security | PASS | 3319 | CSV & XLSX neutralized =/+/-/@/\t formula payloads while preserving numeric -42.5 |
| `58_sqli_torture_mbql_identifiers_and_native_analyzer` | Security / SQLi | PASS | 162 | NUL-byte, ghost join-alias, SQLi as-of, quoted-alias comma-join & COPY/DO/SET blocked |
| `59_auth_session_hashing_expiry_and_revocation` | Auth Security | PASS | 748841 | SHA-256 constant-time session hash, exact TTL expiry, bulk revocation & disable verified |
| `60_private_collections_horizontal_privilege_escalation` | RBAC Security | PASS | 417865 | Group A blocked from Group B private/personal collections & card__<id> model; Group B OK |
| `61_json_nesting_depth_dos_defense` | DoS Hardening | PASS | 21 | JSON depth 32 accepted, depth 33 rejected pre-parse |
| `62_postgres_mbql_advanced_expressions_windows_cte` | PostgreSQL Dialect | PASS | 192 | SELECT DATE_TRUNC('month', "order_date") AS "order_date", CASE WHEN "revenue" >= $1 THEN $2 E... [params: 4] |
| `63_mbql_conditional_aggs_count_sum_where` | MBQL Conditional Aggs | PASS | 190 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `64_mbql_share_aggregation_and_zero_row_safety` | MBQL Conditional Aggs | PASS | 803 | 2 live SQLite checks verified (3 rows) |
| `65_mbql_median_percentile_distinct_multi_dialect` | MBQL Statistical Aggs | PASS | 162 | dialects OK: mysql(0 params), postgres(0 params), sqlite(0 params) |
| `66_live_sqlite_median_percentile_and_having` | MBQL HAVING & Stats | PASS | 566 | 1 live SQLite checks verified (2 rows) |
| `67_mbql_having_with_parameterized_conditional_aggs` | MBQL HAVING & Stats | PASS | 194 | dialects OK: postgres(7 params), sqlite(7 params) |
| `68_mbql_multi_join_chains_left_inner_right_full` | MBQL Multi-Joins | PASS | 216 | dialects OK: postgres(0 params), sqlite(0 params) |
| `69_mbql_multistage_pipeline_conditional_having_window` | MBQL Pipelines | PASS | 858 | 1 live SQLite checks verified (3 rows) |
| `70_pivot_table_2d_subtotals_and_grand_total` | Pivot Tables | PASS | 969 | PG GROUPING SETS + SQLite UNION pivot verified (4 detail, 4 subtotals, bitmasks=[0, 1, 2, 3]) |
| `71_pivot_table_non_additive_distinct_and_median` | Pivot Tables | PASS | 1512 | PG GROUPING SETS + SQLite UNION pivot verified (4 detail, 4 subtotals, bitmasks=[0, 1, 2, 3]) |
| `72_pivot_table_row_and_field_sandbox_enforcement` | Pivot Tables | PASS | 245868 | Pivot isolated Acme grand total (600.0) & blocked hidden 'cost' column (403) |
| `73_csv_upload_schema_inference_all_types` | CSV Auto-Ingestion | PASS | 157 | inferred 7 columns & 3 rows deterministically ([String("integer"), String("float"), String("boolean"), String("date"), String("timestamp"), String("text"), String("float")]) |
| `74_csv_upload_identifier_sanitization_and_rfc4180` | CSV Auto-Ingestion | PASS | 82 | sanitized table='t_2025_q1_drop_table_users', cols=[String("order_id"), String("note_special"), String("note_special_2"), String("c_123_metric")], BOM/escaped-quotes/newlines exact |
| `75_csv_upload_size_and_row_caps_413` | CSV Auto-Ingestion | PASS | 22 | byte, row, and column caps all returned PayloadTooLarge (HTTP 413) |
| `76_csv_upload_sqlite_queryable_and_sandboxed` | CSV Auto-Ingestion | PASS | 219254 | CSV ingested (3 rows) -> MBQL (2/650.0) + Native SQL (2 rows) + secret_cost blocked (403) |
| `77_xray_auto_dashboard_generation` | X-Ray Dashboards | PASS | 210171 | X-Ray generated 6 live cards (rows=4, sum=Some(1550.0)) + saved dashboard #1 |
| `78_xray_auto_dashboard_sandbox_enforcement` | X-Ray Dashboards | PASS | 226835 | X-Ray enforced Acme row sandbox (2 rows, sum=500.0) & excluded hidden 'cost' column |
| `79_audit_log_secret_redaction_and_events` | Enterprise Audit | PASS | 389470 | Audit trail recorded HIT/denied/auth_failed & redacted 100% of passwords/tokens |
| `80_prometheus_metrics_exposition_format` | Observability | PASS | 184 | Prometheus 0.0.4 exposition verified (counters, hit_ratio=0.9, active_sessions, latency buckets) |
| `81_having_and_conditional_agg_sandbox_defense` | Security / Sandbox | PASS | 208839 | Field-level sandbox blocked hidden 'cost' in HAVING, count-where, sum-where & share |
| `82_e2e_pass5_csv_to_pivot_xray_audit_metrics` | E2E Pass 5 | PASS | 228365 | E2E Pass 5 verified: CSV(5 rows) -> HAVING(2) -> Pivot(1900.0) -> X-Ray(6 cards) -> Audit/Prom |
| `83_embed_jwt_hs256_sign_and_verify` | Static Embedding | PASS | 407 | HS256 JWT sign+verify OK for dashboard:7 and card:19 |
| `84_embed_jwt_security_alg_none_expired_tamper` | Security / Embed | PASS | 321 | 7 adversarial JWT attacks (expired, wrong secret, alg=none, RS256, tamper, malformed) rejected with 401 |
| `85_embed_jwt_resource_mismatch_and_locked_param_isolation` | Security / Embed | PASS | 364 | Resource mismatch & locked param overrides rejected (403); unlocked params merged cleanly |
| `86_embed_live_sqlite_dashboard_locked_and_sandboxed` | Static Embedding | PASS | 381766 | Embedded dashboard enforced locked tenant_id (acme=650.0), blocked override & denied hidden secret_cost |
| `87_embed_live_sqlite_card_and_formula_safe_exports` | Static Embedding | PASS | 13832 | Embedded card locked to acme (2 rows), formula-safe CSV/XLSX OK, Prometheus route normalized to :jwt |
| `88_dashboard_filter_wiring_date_range_mbql_and_native` | Dashboard Filters | PASS | 230393 | Single date_range '2025-01-01~2025-02-15' filtered both MBQL between & Native Field Filter BETWEEN -> FR=500.0 |
| `89_dashboard_filter_wiring_region_tier_heterogeneous` | Dashboard Filters | PASS | 216255 | 3 heterogeneous cards (MBQL + Native {{tier}} + Native Field Filters) executed in 1 call |
| `90_dashboard_cross_filtering_click_propagation` | Cross-Filtering | PASS | 204420 | Cross-filter click 'US' filtered peer card to US=150.0 while keeping source card unfiltered (3 rows) |
| `91_dashboard_filter_defaults_and_open_ended_ranges` | Dashboard Filters | PASS | 197841 | Dashboard default '2025-02-01~' (1050.0) and override '~2025-02-10' (500.0) verified |
| `92_dashboard_execute_rbac_and_sandbox_isolation` | Security / Dashboard | PASS | 383195 | Dashboard execute enforced Acme sandbox (730.0) & denied private-collection card cleanly |
| `93_yaml_serializer_deterministic_roundtrip` | GitOps YAML | PASS | 551 | Deterministic YAML roundtrip lossless (513 bytes, sorted keys, comments) |
| `94_yaml_catalog_export_secret_redaction` | Security / GitOps | PASS | 299968 | Exported 6 YAML files with 100% DB password, JWT secret & webhook token redaction |
| `95_yaml_catalog_import_idempotent_id_remapping` | GitOps YAML | PASS | 54545 | Remapped model ref -> card__1, dashcards & alerts OK; 2nd import created 0 duplicates |
| `96_yaml_catalog_path_confinement_traversal_defense` | Security / GitOps | PASS | 7920 | Blocked ../ traversal, absolute paths, backslash escapes & malicious manifest.yaml escape |
| `97_scheduled_pulse_cron_parser_and_utc_matching` | Scheduled Pulses | PASS | 182 | UTC 5-field cron (*/15 9-17 * * 1-5, @hourly), anti-double-fire & next_fire_after verified |
| `98_scheduled_pulse_anomaly_zscore_detector` | Scheduled Pulses | PASS | 10 | Z-score anomaly detector: stable z=0.28 (quiet), spike z=197.99 (triggered), flat jump (triggered) |
| `99_scheduled_pulse_attachments_json_csv_xlsx` | Scheduled Pulses | PASS | 858 | Generated JSON (49 B), formula-safe CSV (43 B) & base64 XLSX (3648 B) |
| `100_webhook_ssrf_guard_and_secret_redaction` | Security / SSRF | PASS | 210 | SSRF guard blocked 14 attack vectors & redacted webhook URL secrets |
| `101_scheduled_pulse_live_http_webhook_delivery` | Scheduled Pulses | PASS | 12741 | Cron-due anomaly pulse delivered CSV attachment over HTTP with query token redacted |
| `102_e2e_pass6_embed_dashboard_yaml_pulse_pipeline` | E2E Pass 6 | PASS | 284824 | E2E Pass 6 verified: 3-card dash -> HS256 embed -> YAML (9 files) 2x idempotent import -> XLSX pulse |
| `103_explain_pg_json_plan_seq_scan_advisor` | EXPLAIN Advisor | PASS | 339 | PG JSON plan parsed: cost=512.75, time=6.12ms, rec=CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id"); |
| `104_explain_pg_indexed_plan_no_spurious_advice` | EXPLAIN Advisor | PASS | 55 | Index Scan plan verified: cost=8.31, time=0.14ms, 0 spurious recommendations |
| `105_explain_live_sqlite_query_plan_and_advice` | EXPLAIN Advisor | PASS | 11557 | SQLite EXPLAIN: SCAN -> applied `CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id");` -> Index Scan (0 recs) |
| `106_explain_rbac_sandbox_and_dml_readonly_guard` | Security / EXPLAIN | PASS | 203107 | EXPLAIN enforced table RBAC, field sandbox, and read-only DML rejection (4/4 rows intact) |
| `107_model_persist_ddl_literal_inlining_and_sqli_safety` | Model Persistence | PASS | 77 | persist schema guard, 63-char view naming (model_42_enterprise_revenue_by_region_and_customer_cohort_with), and SQLi-safe DDL literal inlining verified |
| `108_model_persist_sqlite_routing_and_refresh` | Model Persistence | PASS | 202017 | model persisted (__mb_cache_model_1_paid_orders_snapshot), routed card__1, snapshot 1500 -> refreshed 1700 -> unpersisted |
| `109_model_persist_row_and_field_sandbox_zero_bypass` | Security / Model Persistence | PASS | 660668 | persisted model '__mb_cache_model_1_paid_orders_multitenant' strictly enforced row sandbox (acme=650, globex=850) & blocked secret_cost |
| `110_model_persist_aggregated_fallback_sandbox_safety` | Security / Model Persistence | PASS | 417694 | aggregated persisted model '__mb_cache_model_1_status_rollup_agg' served admin (1500.0) & safely fell back to live sandbox CTE for tenant (650.0) |
| `111_lineage_full_dag_table_model_card_dashboard_alert` | Data Lineage | PASS | 168504 | 4-hop DAG built deterministically: 7 nodes, 5 edges, 0 cycles |
| `112_lineage_column_impact_orders_amount_analysis` | Data Lineage | PASS | 182553 | column-level impact isolated: orders.amount -> Finance KPIs (3 assets), orders.status -> Ops Status (2 assets) |
| `113_lineage_cycle_detection_models_and_snippets` | Data Lineage | PASS | 190727 | deterministic cycle detector caught 2 cycles: [["model:1", "model:2", "model:1"], ["snippet:1", "snippet:2", "snippet:1"]] |
| `114_lineage_snippet_dependencies_and_rbac_filtering` | Data Lineage | PASS | 396972 | lineage tracked snippet_to_card edge & hid Team B private card from Team A |
| `115_snippets_expansion_nested_and_live_sqlite` | SQL Snippets | PASS | 163426 | 2-level nested SQL snippets expanded and executed live on SQLite (2 high-value rows) |
| `116_snippets_cycle_guard_and_depth_limit` | Security / SQL Snippets | PASS | 170928 | direct/3-hop cycle guard, archived rejection, missing snippet error & balanced [[ check verified |
| `117_snippets_parameter_scoping_and_optional_clauses` | SQL Snippets | PASS | 197605 | dual-invocation snippet parameter scoping + optional clause drop verified ($1..$3 & live SQLite) |
| `118_snippets_rbac_sandbox_and_collection_isolation` | Security / SQL Snippets | PASS | 359778 | snippet-introduced tables enforced sandbox (acme=2 rows), blocked unauthorized tables & private snippet collections |
| `119_permission_graph_hierarchy_inheritance_and_override` | Permission Graph | PASS | 615507 | 3-level collection hierarchy (Corp->Finance->Board) inheritance, child override & additive group resolution verified |
| `120_permission_graph_revision_conflict_and_admin_guard` | Security / Permission Graph | PASS | 6237 | permission graph revision lock (409 Conflict), admin write lock & level validation verified |
| `121_permission_graph_enforcement_across_cards_dashboards_models` | Permission Graph | PASS | 355681 | collection permission graph enforced across model queries, read-only write denial & child override lockout |
| `122_e2e_pass7_snippet_model_persist_lineage_explain_graph` | E2E Pass 7 | PASS | 349360 | E2E Pass 7 verified: PermGraph -> Snippet -> PersistedModel(__mb_cache_model_1_paid_orders_snippet_model) -> Sandboxed(650.0) -> EXPLAIN(scan) -> Lineage(3 impacted) |
| `123_pii_masking_all_strategies_multidialect_sql` | PII Masking | PASS | 83 | Verified 12 parameterized masking expressions across Postgres/SQLite/MySQL |
| `124_pii_masking_live_sqlite_mbql_all_strategies` | PII Masking | PASS | 323549 | Live SQLite PII masking verified: email_mask=a***@acme.io, last4=****4242, salted sha256 exact, redact_null=NULL, NULL preserved, admin unmasked |
| `125_pii_masking_nested_cte_models_and_materialized_views` | Security / PII Masking | PASS | 425683 | PII masking verified across 2-hop nested card__<id> CTEs, persisted materialized model, and WHERE inference probe (0 rows) |
| `126_pii_masking_cache_key_isolation_group_a_vs_b` | Security / PII Masking | PASS | 700117 | Cache isolation verified (Group B cache miss against Group A) & multi-group strictest-mask precedence (RedactNull > EmailMask) |
| `127_pii_masking_exports_csv_xlsx_and_native_bypass_guard` | Security / PII Masking | PASS | 256314 | CSV & XLSX exports masked + formula-safe, native SQL masked, schema bypass `main.users` blocked (403) |
| `128_pii_masking_combined_with_row_and_field_sandboxing` | Security / PII Masking | PASS | 174229 | Combined row sandbox (tenant=acme -> 2 rows) + field sandbox (3 cols, ssn=403) + email_mask verified |
| `129_federation_multidb_sqlite_and_csv_lookup_join` | Cross-DB Federation | PASS | 15534 | Federated Fact+CSV LEFT JOIN rollup verified (EUR=1500.0, USD=300.0, left=5, right=3) |
| `130_federation_join_strategies_inner_left_right_full` | Cross-DB Federation | PASS | 15444 | Federated join strategies verified: inner=1, left=2, right=2, full=3 |
| `131_federation_rbac_sandbox_and_pii_masking_both_sides` | Security / Cross-DB Federation | PASS | 215532 | Federated RBAC denial (403) + dual-side tenant sandboxes + dual-side PII masking verified |
| `132_federation_row_cap_and_distinct_cache_keys` | Cross-DB Federation | PASS | 19436 | Federation row cap (413 PayloadTooLarge) & column collision disambiguation (`b.id`) verified |
| `133_nl_query_top_n_sum_grouped_live_sqlite` | NL BI Compiler | PASS | 11665 | Translated `top 5 regions by sum of amount in orders` -> MBQL + SQLite live (4 ranked regions, top=DACH 850.0) |
| `134_nl_query_count_where_grouped_by_live_sqlite` | NL BI Compiler | PASS | 16295 | Translated `count users where plan = enterprise grouped by country` -> MBQL + SQLite live (DE=1, FR=2) |
| `135_nl_query_average_last_30_days_temporal_filter` | NL BI Compiler | PASS | 19217 | Translated `average total in orders last 30 days` (avg=473.75) + `sum total in orders by month` (3 buckets) |
| `136_nl_query_complex_filters_in_contains_null_and_median` | NL BI Compiler | PASS | 28800 | Complex NL filters (!=, >=, IN, is not null), count distinct (4), and bottom 2 ranking verified |
| `137_nl_query_rbac_sandbox_pii_masking_and_sqli_defense` | Security / NL BI Compiler | PASS | 206422 | NL ask enforces tenant sandbox + PII masking + field-sandbox 403 + parameterized SQLi defense |
| `138_card_revisions_create_edit_diff_and_revert` | Revision History | PASS | 348353 | Card revision history verified: rev #1 (create) -> #2 -> #3 -> #4 (revert to #1), all 4 immutable |
| `139_dashboard_revisions_dashcards_edit_and_revert` | Revision History | PASS | 198575 | Dashboard revision rollback verified: restored name='Exec v1' and exact dashcards (2 -> 1) at rev #5 |
| `140_revisions_rbac_write_guard_and_audit_log` | Security / Revision History | PASS | 893613 | Revision RBAC enforced (outsider read=403, reader write/revert=403, editor ok) + 4 audit actions verified |
| `141_revisions_invalid_target_and_cross_entity_isolation` | Security / Revision History | PASS | 348245 | SQLite WAL revision durability across reopen & cross-entity revision isolation (404) verified |
| `142_e2e_pass8_pii_masking_federation_nl_ask_and_revisions` | E2E Pass 8 | PASS | 521246 | E2E Pass 8 verified: NL BI(EMEA=650) -> Card Save/Edit/Revert(#3) -> Sandboxed+Masked Federation(Alice a***@acme.io EUR 600) |
| `143_multidialect_quoting_placeholders_and_limit_offset` | Multi-Dialect Compiler | PASS | 1276 | 3-dialect quoting/placeholders/bare-OFFSET verified (PG $1..$2 OFFSET 1, SQLite LIMIT -1 OFFSET 1 -> 3 live rows, MySQL backticks + LIMIT u64::MAX OFFSET 1) |
| `144_multidialect_temporal_buckets_all_units` | Multi-Dialect Compiler | PASS | 6133 | all 8 temporal units (second..year) compiled across PG/SQLite/MySQL & executed live on SQLite |
| `145_multidialect_regex_extract_and_regex_filter` | Multi-Dialect Compiler | PASS | 4612 | regex-match-first + regex (~* / REGEXP_LIKE / REGEXP_MATCH) + negated regex verified across 3 dialects & live SQLite (3 rows) |
| `146_multidialect_cumulative_windows_and_lag_lead` | Multi-Dialect Compiler | PASS | 2320 | cum-sum (400->950->1900), cum-count (1->3->5) & LAG verified across 3 dialects & live SQLite |
| `147_multidialect_pii_masking_all_strategies_three_dialects` | Multi-Dialect Compiler | PASS | 1507 | PII masking CTEs (email_mask + last4 + sha256_hash) verified across PG/SQLite/MySQL & live SQLite (a***@acme.io, ****4242) |
| `148_multidialect_bundle_and_sqli_quoting_defense` | Security / Multi-Dialect | PASS | 183 | deterministic 3-dialect bundle (mysql/postgres/sqlite), quote/backtick doubling & NUL-byte SQLi defense verified |
| `149_multidialect_datetime_math_and_time_interval_parity` | Multi-Dialect Compiler | PASS | 1385 | datetime-diff, datetime-add & relative time-interval verified across 3 dialects & live SQLite (3 rows, lead_days=2,3,4) |
| `150_multidialect_conditional_having_and_percentile_parity` | Multi-Dialect Compiler | PASS | 1388 | count-where, sum-where, share, median, percentile(0.75) & HAVING verified across 3 dialects & live SQLite |
| `151_query_control_registry_lifecycle_and_raii_drop` | Query Timeout & Cancel | PASS | 76 | ActiveQueryRegistry register, duplicate Conflict guard, cancel propagation & RAII Drop cleanup verified |
| `152_query_control_sqlite_live_cancellation_interrupt` | Query Timeout & Cancel | PASS | 12336 | live SQLite runaway recursive CTE observed in registry & aborted mid-flight via sqlite3_interrupt -> QueryError::Cancelled |
| `153_query_control_sqlite_statement_timeout_504` | Query Timeout & Cancel | PASS | 56589 | live SQLite statement_timeout=45ms aborted cleanly in 56ms -> QueryError::Timeout (HTTP 504) & connection healthy |
| `154_query_control_cancel_rbac_and_unknown_404` | Security / Query Control | PASS | 59 | unknown cancel -> 404 NotFound, adversarial query_id rejected & user ownership tracked cleanly |
| `155_query_control_timeout_validation_and_bounds` | Security / Query Control | PASS | 17 | statement_timeout_ms validation verified (1..=600000ms accepted, 0 & overflow rejected) |
| `156_query_control_concurrent_tracking_and_prom_norm` | Observability / Query Control | PASS | 81 | concurrent multi-query deterministic BTreeMap tracking + Prometheus route normalization verified |
| `157_svg_chart_bar_positive_negative_and_labels` | Native SVG Charts | PASS | 137 | Bar SVG rendered (2446 bytes, 3 bars including negative baseline) |
| `158_svg_chart_line_and_area_time_series` | Native SVG Charts | PASS | 195 | Line (2380 B, dark) & Area (2503 B, light) time-series SVGs verified |
| `159_svg_chart_pie_and_donut_arcs_single_and_rollup` | Native SVG Charts | PASS | 278 | Pie & Donut SVGs verified: 3-slice donut (total=1900), 100% single-slice circle & 12-slice top-9+Other rollup |
| `160_svg_chart_kpi_sparkline_trend_and_delta` | Native SVG Charts | PASS | 76 | KPI Sparkline SVG verified (headline=150, delta=+50.0%, inline sparkline & min/max footer) |
| `161_svg_chart_xss_injection_and_xml_escaping_defense` | Security / SVG Charts | PASS | 12194 | XSS & XML escaping defense verified across all 6 SVG chart types (0 raw <script>/onload/onerror tags) |
| `162_svg_chart_edge_cases_empty_clamp_and_auto_infer` | Native SVG Charts | PASS | 116 | SVG empty state, auto-inference (scalar->KPI, date->Line, cat->Bar) & dimension clamping [200..2400 x 120..1600] verified |
| `163_svg_chart_sandboxed_and_pii_masked_card` | Security / SVG Charts | PASS | 264888 | Sandboxed + PII-masked card SVG verified: rendered a***@acme.io & b***@acme.io with 0 raw PII / Globex leaks |
| `164_svg_chart_signed_jwt_static_embed_card` | Security / SVG Charts | PASS | 218 | Signed HS256 JWT static embedded SVG card claims verified & tampered token rejected |
| `165_regex_engine_capture_groups_and_redos_guard` | Multi-Dialect Compiler | PASS | 141291 | pure-Rust regex engine verified (capture='2025', case-insensitive anchor=true, ReDoS bounded in 141ms) |
| `166_e2e_pass9_multidialect_timeout_cancel_and_svg` | E2E Pass 9 | PASS | 2034 | E2E Pass 9 verified: 3-dialect regex+window compile -> guarded SQLite exec (3 months, cum=1750) -> Bar & KPI Sparkline SVGs |
| `167_semantic_segments_crud_and_mbql_expansion` | Semantic Metrics Layer | PASS | 23582 | Governed Segments CRUD, nested segment composition, ID/name resolution, table guard & archive guard verified |
| `168_semantic_metrics_net_arr_gross_margin_churn` | Semantic Metrics Layer | PASS | 12102 | Governed metrics composed in 1 query: Net ARR=1400, Gross Margin %=70, 30-Day Churn Rate=33.33 |
| `169_semantic_metrics_segments_multidialect_pg_sqlite_mysql` | Semantic Metrics Layer | PASS | 10480 | 3-dialect semantic compile verified (PG 4 params, SQLite 4 params, MySQL 4 params) |
| `170_semantic_metrics_and_segments_on_nested_cte_models` | Semantic Metrics Layer | PASS | 11312 | Nested CTE model internal segment + outer governed metric verified (acme=630, globex=560) |
| `171_semantic_metrics_cycle_detection_and_depth_guard` | Security / Semantic Layer | PASS | 10743 | Mutual cycle detection verified for both governed segments and governed metrics |
| `172_semantic_metrics_sandbox_and_pii_masking_zero_bypass` | Security / Semantic Layer | PASS | 171564 | Zero-bypass semantic security verified: sandboxed Net ARR=800, hidden-column Gross Margin % -> 403 Forbidden, masked Segment -> ***@acme.io |
| `173_semantic_nl_ask_metrics_and_segments_live` | Natural Language / Semantic Layer | PASS | 212248 | NL /api/dataset/ask matched Net ARR + Gross Margin % + Active Enterprise Orders (admin=DE/FR, sandboxed=FR only) |
| `174_policy_simulator_table_rbac_precedence_and_trace` | RBAC Policy Simulator | PASS | 423130 | Policy Simulator RBAC precedence verified: superuser_bypass -> Write, wildcard -> Read, exact_deny -> Deny |
| `175_policy_simulator_group_whatif_sandbox_and_missing_attr` | RBAC Policy Simulator | PASS | 10426 | Group what-if simulation verified: missing attribute -> fail-closed Deny; tenant_id=acme -> Allowed with PG $1 predicate & field projection |
| `176_policy_simulator_pii_masks_strictest_resolution` | RBAC Policy Simulator | PASS | 204807 | Policy Simulator resolved strictest PII mask (RedactNull -> CAST(NULL AS TEXT)) |
| `177_policy_simulator_card_transitive_models_and_field_violation` | RBAC Policy Simulator | PASS | 243317 | Card Policy Simulator verified transitive CTE model resolution & field-level sandbox violation detection |
| `178_policy_simulator_dashboard_multicard_breakdown` | RBAC Policy Simulator | PASS | 221839 | Dashboard Policy Simulator returned per-card breakdown (card1=allow+sandbox, card2=deny -> overall=deny) |
| `179_policy_simulator_collection_hierarchy_and_personal_owner` | RBAC Policy Simulator | PASS | 369617 | Collection Policy Simulator verified personal owner isolation & nested child override |
| `180_ndjson_export_streaming_deterministic_and_schema_header` | Streaming NDJSON Export | PASS | 9472 | Streaming NDJSON verified: 1 Parquet-style __schema__ header + 4 deterministic JSON lines (464 bytes) |
| `181_ndjson_export_formula_injection_neutralization` | Security / NDJSON Export | PASS | 8381 | NDJSON formula neutralization verified (=, +, -, @ prefixed with '; safe text untouched) |
| `182_ndjson_export_bounded_row_and_byte_caps_413` | Security / NDJSON Export | PASS | 8888 | NDJSON bounded row cap (2/6 truncated=true) and byte cap (32B -> 413 PayloadTooLarge) verified |
| `183_ndjson_export_sandboxed_and_pii_masked_parity` | Security / NDJSON Export | PASS | 196652 | 4-format export parity (NDJSON/CSV/JSON/XLSX) verified: 2 Acme rows, masked ***@acme.io, zero PII/Globex leak |
| `184_detailed_health_probe_db_latency_cache_active_counts` | Observability / Health | PASS | 9284 | DetailedHealthReport verified: status=ok, db_latency=0.013ms, cache_hit_ratio=0.50, active_queries=0 |
| `185_compound_agg_zero_division_and_null_safety_all_dialects` | Semantic Metrics Layer | PASS | 9529 | Zero-row / zero-denominator compound aggregation guarded with NULLIF across PG/SQLite/MySQL (returns NULL safely) |
| `186_e2e_pass10_semantic_simulator_ndjson_and_health` | E2E Pass 10 | PASS | 197354 | Pass 10 offline E2E verified: Governed Net ARR + Segment -> Sandboxed NL Ask (FR=600) -> Policy Simulator (1 sb, 1 mask) -> Schema-header NDJSON -> Health counts |
| `187_alert_threshold_gt_lt_and_between_bounds` | Anomaly & Alert Rules Engine | PASS | 15813 | Threshold gt/lt/between alerts verified on live SQLite aggregate (500.7) with invalid-bounds guard & trace |
| `188_alert_goal_line_crossing_series_and_stateful` | Anomaly & Alert Rules Engine | PASS | 12430 | Goal-line crossing verified for both time-series (95->115) and stateful cross-eval transitions (85->110->120) |
| `189_alert_rolling_zscore_window_anomaly` | Anomaly & Alert Rules Engine | PASS | 29 | Rolling Z-score verified: full-history z=0.11 (masked) vs rolling-4 z=98.99 (detected), plus flat-baseline safety |
| `190_alert_tukey_iqr_and_auto_outlier_detection` | Anomaly & Alert Rules Engine | PASS | 7771 | Tukey IQR (high=45.0>upper 13.50, low=40.0<lower 96.00, normal=ok) + Auto Z/IQR verified |
| `191_alert_grouped_timeseries_per_group_traces` | Anomaly & Alert Rules Engine | PASS | 13488 | Grouped time-series evaluation verified in deterministic order (APAC=ok, EU=ok, US=spike triggered) |
| `192_alert_cooldown_suppression_and_expiry` | Anomaly & Alert Rules Engine | PASS | 16132 | Cooldown suppression verified: t0 fired -> t0+1200s suppressed (2400s left, 0 delivery) -> t0+3600s fired |
| `193_alert_pii_redacted_payloads_and_attachments` | Security / Alert Engine | PASS | 10632 | Alert PII redaction verified across sample_rows, CSV attachment & webhook URL (redacted=["email", "note", "phone"]) |
| `194_lineage_table_column_to_segment_metric_chain` | SQL & Semantic Lineage Graph | PASS | 11274 | Full directed lineage chain verified: table -> segment -> metric -> model -> card -> dashboard & alert |
| `195_lineage_column_breaking_change_blast_radius` | SQL & Semantic Lineage Graph | PASS | 11495 | Column blast-radius verified: orders.net_amount -> 1 metric, 1 card (excluding unrelated region-only card), 1 dashboard, 1 alert; orders.cost -> 0 |
| `196_lineage_card_bidirectional_upstream_downstream` | SQL & Semantic Lineage Graph | PASS | 11235 | Bidirectional inspect_card verified: upstream tables/columns/segments/metrics/snippets + downstream cards/dashboards |
| `197_lineage_table_inspection_and_cte_native_sql` | SQL & Semantic Lineage Graph | PASS | 12506 | inspect_table + native SQL CTE lineage verified: CTE alias excluded from physical tables, orders.net_amount attributed cleanly |
| `198_lineage_cycle_protection_segments_models_snippets` | SQL & Semantic Lineage Graph | PASS | 10118 | Cycle protection verified: 2 canonical cycles detected with guaranteed BFS termination |
| `199_lineage_rbac_collection_isolation_and_cli_json` | Security / Lineage Graph | PASS | 235617 | Lineage RBAC collection isolation (non-admin sees 1/2 cards, inspect_card=None on private) + byte-identical JSON determinism verified |
| `200_clickhouse_temporal_buckets_all_units` | ClickHouse SQL Dialect | PASS | 416 | ClickHouse all 8 temporal buckets (toStartOfSecond..toStartOfYear) + dateAdd/dateSub/dateDiff verified |
| `201_clickhouse_quantiles_uniqexact_and_compound_aggs` | ClickHouse SQL Dialect | PASS | 298 | ClickHouse uniqExact, quantileExact(0.5/0.99), toFloat64/NULLIF zero-div & GROUPING SETS pivot verified |
| `202_clickhouse_typed_param_bindings_all_types` | ClickHouse SQL Dialect | PASS | 169 | ClickHouse typed params ({p1:String}, {p2:Int64}, {p3:Float64}, {p4:Bool}), native templates & DDL inlining verified |
| `203_clickhouse_backtick_escaping_and_sqli_defense` | Security / ClickHouse Dialect | PASS | 68 | ClickHouse backtick-doubling identifier escaping, parameter-only value binding & NUL-byte rejection verified |
| `204_clickhouse_cte_models_sandboxes_and_pii_masking` | Security / ClickHouse Dialect | PASS | 203 | ClickHouse CTE model + row-level sandbox + all 4 PII masking strategies (EmailMask/Last4/Sha256/RedactNull) verified |
| `205_four_dialect_bundle_parity_and_semantic_expansion` | ClickHouse SQL Dialect | PASS | 18152 | 4-dialect bundle parity verified (clickhouse, mysql, postgres, sqlite) over governed semantic Metric+Segment + regex |
| `206_e2e_pass11_alerts_lineage_clickhouse_pipeline` | E2E Pass 11 | PASS | 22764 | E2E Pass 11 offline pipeline verified: Grouped Auto Z/IQR Alert (cooldown+PII) -> Full Lineage (metric/model/card/dashboard/alert) -> 4-Dialect ClickHouse SQL |
| `207_snowflake_temporal_buckets_dateadd_datediff` | Snowflake SQL Dialect | PASS | 299 | Snowflake all 8 DATE_TRUNC units + DATEADD + DATEDIFF + :pN time-interval binds verified |
| `208_snowflake_percentile_iff_qualify_and_pivot` | Snowflake SQL Dialect | PASS | 271 | Snowflake PERCENTILE_CONT + IFF + ROW_NUMBER/QUALIFY + GROUPING SETS pivot verified |
| `209_snowflake_double_quote_escaping_and_sqli_defense` | Security / Snowflake Dialect | PASS | 157 | Snowflake double-quote doubling, :pN SQLi defense, NUL rejection & ::cast-safe DDL inlining verified |
| `210_bigquery_temporal_buckets_and_safe_divide` | BigQuery SQL Dialect | PASS | 300 | BigQuery DATE_TRUNC/TIMESTAMP_TRUNC (all 8 units), SAFE_DIVIDE, DATE_ADD/DATE_DIFF & MAX_INT64 OFFSET verified |
| `211_bigquery_approx_quantiles_qualify_and_regex` | BigQuery SQL Dialect | PASS | 222 | BigQuery APPROX_QUANTILES(100/1000), QUALIFY, REGEXP_CONTAINS/EXTRACT, @pN binds & GROUPING SETS verified |
| `212_bigquery_backtick_backslash_escaping_and_sqli_defense` | Security / BigQuery Dialect | PASS | 57 | BigQuery backtick+backslash escaping, @pN SQLi defense, NUL rejection & DDL literal inlining verified |
| `213_snowflake_bigquery_cte_models_sandboxes_and_pii_masking` | Security / 6-Warehouse Dialects | PASS | 175 | Snowflake & BigQuery CTE models + row sandboxes + all 4 SQL PII masking strategies verified |
| `214_six_dialect_bundle_parity_with_semantic_metrics_and_segments` | 6-Warehouse Dialects | PASS | 17586 | 6-dialect bundle parity (bigquery/clickhouse/mysql/postgres/snowflake/sqlite) + semantic expansion + portable/native QUALIFY verified |
| `215_drill_filter_equals_and_exclude_scalar_array_null` | Dashboard Drill-Through | PASS | 17366 | filter-equals (EU=1350), filter-exclude array (US=200) & IS NULL (150) verified live |
| `216_drill_zoom_time_granularity_year_quarter_month_day` | Dashboard Drill-Through | PASS | 9983 | Chained zoom-time-granularity Year(2025) -> Quarter(Q1/Q2/Q3) -> Month(Jan/Feb) -> Day(Feb 10/20) + backward-zoom rejection verified |
| `217_drill_view_underlying_records_with_dimensions_and_time_bucket` | Dashboard Drill-Through | PASS | 14813 | view-underlying-records stripped aggregation/breakout/having and returned 2 Feb-2025 EU paid rows |
| `218_drill_cross_filter_dashboard_mapped_unmapped_and_exclude_source` | Dashboard Cross-Filter | PASS | 18990 | cross-filter-dashboard propagated to mapped Native SQL (4) + compatible MBQL (1350) while preserving source (3) & unmapped products (2) |
| `219_drill_preserves_rbac_row_sandbox_field_whitelist_and_pii_masking` | Security / Drill-Through | PASS | 223616 | Drill-through & cross-filter strictly preserved collection RBAC, row sandbox (EU=450), field whitelist (no cost) & PII masking (a***@acme.io, ****1001) |
| `220_drill_cross_dashboard_idor_and_sqli_defense` | Security / Drill-Through | PASS | 15767 | Cross-dashboard IDOR blocked (NotFound), native AST drill rejected, and SQLi drill payload bound safely (0 rows) |
| `221_drill_multi_dialect_snowflake_bigquery_compile_preview` | Dashboard Drill-Through | PASS | 224613 | Snowflake & BigQuery drill compile-preview preserved sandboxes, PII CTEs & dialect temporal/quantile SQL |
| `222_serialize_export_canonical_slugs_zero_numeric_ids_and_secret_redaction` | GitOps Serialization | PASS | 23035 | Exported 18 canonical YAML entities across all 13 kinds with stable slugs & ZERO secret/ID leaks |
| `223_serialize_cross_environment_staging_to_prod_semantic_diff` | GitOps Serialization | PASS | 76093 | Staging->Prod semantic diff verified: 0 diff across divergent DB IDs, then exact +1 Added Card / ~1 Modified Alert(goal_value) / -1 Removed MaskingPolicy |
| `224_serialize_dry_run_savepoint_zero_mutations` | GitOps Serialization | PASS | 36953 | Dry-run simulated 16 creates inside SQLite SAVEPOINT and rolled back with ZERO persisted mutations |
| `225_serialize_validation_error_atomic_rollback` | GitOps Serialization | PASS | 28834 | Validation caught 3 errors (broken dashcard slug, cyclic models, invalid alert bounds) and rolled back atomically |
| `226_serialize_idempotent_apply_and_prune_lifecycle` | GitOps Serialization | PASS | 82574 | Idempotent apply verified (run1 created=16, run2 0 changes) + --prune deleted 1 removed alert cleanly |
| `227_serialize_path_confinement_traversal_and_symlink_defense` | Security / GitOps Serialization | PASS | 909 | GitOps serialization path confinement blocked `../` traversal & absolute paths with Forbidden |
| `228_e2e_pass12_six_dialects_drill_gitops_pipeline` | E2E Pass 12 | PASS | 480131 | E2E Pass 12 verified: GitOps export->dry-run->idempotent apply -> live sandboxed/masked cross-filter & Year->Quarter zoom -> 6-warehouse compilation (Snowflake/BigQuery/ClickHouse/PG/SQLite/MySQL) |
| `229_windows_ranking_row_number_rank_dense_rank_all_6_dialects` | Window Functions (6 Dialects) | PASS | 600 | row_number/rank/dense_rank with PARTITION BY, ORDER BY & NULLS FIRST/LAST verified across all 6 warehouses (incl. MySQL IS NULL fallback) |
| `230_windows_lag_lead_offset_default_all_6_dialects` | Window Functions (6 Dialects) | PASS | 510 | lag(col, offset, default) & lead(col, offset, default) verified across all 6 warehouses ($N/?/{pN:Float64}/:pN/@pN + ClickHouse lagInFrame/leadInFrame) |
| `231_windows_cum_sum_and_frame_bounds_all_6_dialects` | Window Functions (6 Dialects) | PASS | 1596 | cum_sum + custom ROWS/RANGE BETWEEN frame bounds verified across all 6 warehouses + invalid frame rejection |
| `232_windows_moving_avg_7d_and_custom_window_all_6_dialects` | Window Functions (6 Dialects) | PASS | 19148 | 7-day moving_avg compiled across all 6 warehouses + live SQLite verified (day7=200.0, day8=300.0) |
| `233_windows_pct_change_mom_yoy_zero_division_safety_all_6_dialects` | Window Functions (6 Dialects) | PASS | 17015 | MoM (+100%/-50%) & YoY (offset=12) pct_change verified across all 6 warehouses + zero-baseline returned NULL safely |
| `234_windows_mbql_integration_with_qualify_and_sandbox_pii` | Window Functions / Security | PASS | 219450 | Row-level window + QUALIFY (native SF/BQ + derived SQLite) enforced tenant sandbox, email_mask & blocked hidden column |
| `235_windows_live_sqlite_full_analytics_suite` | Window Functions (Live) | PASS | 10995 | Live SQLite full 8-function window suite verified (rn=8, rk=1, drk=1, cum=2200, ma3=433.33, dod=+700%) |
| `236_windows_validation_and_sqli_defense` | Security / Window Functions | PASS | 144 | Rejected 0/oversized offsets, inverted frames, ranking frames & NUL-byte SQLi; parameterized lag string defaults |
| `237_cohort_retention_matrix_all_6_dialects_compile` | Cohort Retention (6 Dialects) | PASS | 2767 | Cohort Retention Matrix compiled across all 6 warehouses x 5 granularities (day/week/month/quarter/year = 30 SQL plans) |
| `238_cohort_retention_live_sqlite_monthly_and_sparse_gaps` | Cohort Retention (Live) | PASS | 10498 | Live SQLite monthly cohort matrix verified (3 cohorts, 6 users, Jan=[100%,33.33%,66.67%,33.33%], overall=[100.0, 33.33, 33.33, 16.67]) |
| `239_cohort_retention_rbac_row_field_sandbox_and_pii_masking` | Security / Cohort Retention | PASS | 480909 | Cohort RBAC (Deny->403), row sandbox (acme=6, 0 globex), field whitelist & sha256_hash PII pseudonymization verified |
| `240_cohort_retention_weekly_and_filtered_acquisition` | Cohort Retention (Live) | PASS | 16338 | Weekly cohort retention verified (6 weekly cohorts, 6 users) + bounds/same-col/NUL-byte validation rejected |
| `241_advisor_pg_seq_scan_buffers_and_concurrent_index` | EXPLAIN Performance Advisor | PASS | 247 | Advisor parsed buffers (hit=90%), detected Critical SeqScan (cost_score=56.46, grade=C) & emitted CREATE INDEX CONCURRENTLY |
| `242_advisor_pg_sort_external_disk_merge_spill` | EXPLAIN Performance Advisor | PASS | 183 | Detected external merge Disk Sort spill (4120 kB, 515 temp blocks, score=97) -> composite filter+sort CONCURRENTLY index |
| `243_advisor_pg_nested_loop_row_estimate_mismatch` | EXPLAIN Performance Advisor | PASS | 191 | Detected Critical Nested Loop 900x row-estimate mismatch (loops=4500) + ANALYZE & join index guidance (score=100) |
| `244_advisor_pg_missing_join_and_composite_indexes` | EXPLAIN Performance Advisor | PASS | 165 | Hash Join advisor emitted composite (region, customer_id) on orders & (id) on customers via CREATE INDEX CONCURRENTLY |
| `245_advisor_pg_hash_spill_and_indexed_grade_a_plan` | EXPLAIN Performance Advisor | PASS | 113 | HashSpill (8 batches, score=60.38) vs Index Only Scan (Grade A, hit=100%, score=8.69, 0 recs) verified |
| `246_advisor_live_sqlite_before_after_cost_and_dml_guard` | EXPLAIN Performance Advisor | PASS | 10141 | Live SQLite advisor: before(score=15, grade=B) -> `CREATE INDEX IF NOT EXISTS "idx_daily_metrics_region_tenant_id" ON "daily_metrics" ("region", "tenant_id");` -> after(score=0, grade=A) + DML blocked |
| `247_advisor_malformed_deep_plan_dos_and_determinism` | Security / Performance Advisor | PASS | 15336 | Depth-90 plan safely bounded (score=24.05, deterministic=true) + empty/malformed plan returned typed error |
| `248_e2e_pass13_windows_cohort_advisor_pipeline` | E2E Pass 13 | PASS | 208178 | E2E Pass 13 verified: 6-dialect windows (cum=2200, ma7=300) + sandboxed cohort (6 users, 3 cohorts) + EXPLAIN advisor (score 95.09 -> 13.53, Grade A) |
| `249_cache_scoped_key_sql_normalization_and_determinism` | Scoped Query Cache | PASS | 423 | SHA-256 scoped cache key normalized whitespace (preserving literals), separated params & dialects across 64-hex digests |
| `250_cache_zero_cross_tenant_and_admin_poisoning` | Cache Security | PASS | 773027 | Zero cross-tenant/admin cache poisoning verified (Admin != Acme != Globex; same-group/same-tenant Acme2 shared masked HIT) |
| `251_cache_lru_eviction_ttl_expiry_and_detailed_stats` | Scoped Query Cache | PASS | 25421 | Bounded LRU eviction (evictions=1), TTL expiration (expirations=1), hit_ratio=0.33, tracked_tables verified |
| `252_cache_per_table_invalidation_preserves_other_tables` | Scoped Query Cache | PASS | 580 | Per-table invalidation removed 2 DB1 `orders` entries (direct+join) while preserving DB1 `products` and DB2 `orders` warm |
| `253_model_materialize_summary_table_atomic_swap_sqlite` | Materialized Models | PASS | 28082 | Materialized summary table 'regional_paid_summary' (atomic_swap=true, rows 3->4, refresh_count=2, refreshed_at=2026-12-10T11:21:57Z) |
| `254_model_materialize_lineage_downstream_and_sandbox_safety` | Materialized Models | PASS | 241822 | Materialized model lineage tracked (card+dashboard) + sandbox-safe routing (direct with tenant_id, automatic CTE fallback without) |
| `255_model_materialize_validation_and_sqli_defense` | Security / Materialized Models | PASS | 9119 | Blocked non-model card, reserved pg_*/sqlite_*/information_schema targets, NUL bytes & SQLi table names |
| `256_drift_clean_schema_zero_false_positives` | Schema-Drift Detector | PASS | 13503 | Synced catalog matched live DB with zero false positives (fingerprint=342ecacb117d..., checked_tables=2) |
| `257_drift_dropped_column_and_dropped_table_lineage_blast_radius` | Schema-Drift Detector | PASS | 16208 | Detected dropped column `orders.revenue` + dropped table `products` -> 5 broken lineage assets (metric/model/card/dashboard/alert) |
| `258_drift_renamed_column_high_and_medium_confidence` | Schema-Drift Detector | PASS | 11016 | Detected high-confidence (`status`->`order_status`) & medium-confidence (`unit_price`->`list_price`) renames with broken card blast radius |
| `259_drift_type_change_breaking_vs_warning_and_added_entities` | Schema-Drift Detector | PASS | 10294 | Classified incompatible type change (`revenue`: Float->Text) as Breaking, widening (`id`: int4->int8) as Warning, and added col/table as Info |
| `260_drift_live_sqlite_alter_table_drop_and_rename_e2e` | Schema-Drift Detector (Live) | PASS | 20723 | Live SQLite ALTER TABLE (RENAME region->geo_region, DROP revenue, ADD promo_code) detected with 2 breaking changes & broken card #1 |
| `261_quality_profile_column_stats_nulls_minmax_cardinality` | Data-Quality Profiler (Live) | PASS | 12912 | Live SQLite profiler verified 8 columns: revenue(null=1/16.67%, min=50, max=900, mean=320), email(blank=1), status top=('paid', 4), grade=A |
| `262_quality_profile_freshness_lag_and_duplicate_composite_keys` | Data-Quality Profiler (Live) | PASS | 16820 | Freshness lag exact (1800s) + composite key `(tenant_id, status)` duplicate detector found 2 duplicate groups (2 excess rows) |
| `263_quality_assertions_not_null_unique_accepted_values_row_count` | Data-Quality Profiler (Live) | PASS | 12843 | All 5 assertion rule families evaluated live (5 PASS, 4 FAIL, score=79.48, grade=B) |
| `264_quality_profile_rbac_row_sandbox_field_whitelist_and_pii_mask` | Security / Data-Quality Profiler | PASS | 346066 | Data-quality profiler enforced RBAC Deny->403, field whitelist->403, tenant row sandbox (4 acme rows), and email_mask PII redaction |
| `265_quality_profile_empty_table_and_validation_edge_cases` | Security / Data-Quality Profiler | PASS | 9004 | Empty 0-row table profiled cleanly (zero NaN) + rejected all 5 malformed assertion/column edge cases |
| `266_e2e_pass14_cache_materialize_drift_and_quality_pipeline` | E2E Pass 14 | PASS | 343968 | Pass 14 E2E verified: isolated cache (inv=2, products warm) -> atomic materialize (refresh_count=2) -> quality profile (2/3 assertions, lag=1800s) -> live drift (1 broken assets) |
| `pg_01_live_introspection_types_pk_fk` | Live PG16 Oracle | PASS | 29 | 4 tables introspected (row_counts: customers=4, orders=6), UUID/Boolean/Decimal/DateTime/PK/FK verified |
| `pg_02_mbql_aggregation_rollup` | Live PG16 Oracle | PASS | 7234 | 2 tenant rollups exact (acme=950.0, globex=950.0), 7ms |
| `pg_03_mbql_joins_profit_expression` | Live PG16 Oracle | PASS | 4501 | 4 joined country profits exact (DE=560, FR=460, US=240, UK=100), 4ms |
| `pg_04_mbql_three_table_join` | Live PG16 Oracle | PASS | 2282 | 3-table join exact (Enterprise=1200, SaaS=400, Services=300) |
| `pg_05_mbql_date_trunc_and_window_cum_sum` | Live PG16 Oracle | PASS | 5056 | 3 monthly buckets with running totals (400 -> 950 -> 1900) & cum_count (1 -> 3 -> 5) |
| `pg_06_mbql_multistage_cte_pipeline` | Live PG16 Oracle | PASS | 4977 | 2-stage CTE filtered high-value customers exact (id=3: 800, id=1: 650) |
| `pg_07_mbql_case_coalesce_ilike_strings` | Live PG16 Oracle | PASS | 3392 | ILIKE matched 2 Acme customers with exact CASE + CONCAT + SUBSTRING output |
| `pg_08_mbql_relative_interval_filter` | Live PG16 Oracle | PASS | 2177 | INTERVAL '30 day' returned exact 3 orders in [2025-02-13, 2025-03-15) |
| `pg_09_mbql_uuid_and_boolean_binding` | Live PG16 Oracle | PASS | 2944 | UUID + Boolean binary binding and roundtrip exact |
| `pg_10_native_sql_optional_clauses_coercion` | Live PG16 Oracle | PASS | 2527 | Native SQL bound (2 rows) & dropped optional clause (1 row) verified on PG16 |
| `pg_11_sqli_defense_live_postgres` | Live PG16 Oracle | PASS | 3856 | 0 rows leaked, orders table intact (6 rows) under SQLi payload |
| `pg_12_rbac_enforcement_live_postgres` | Live PG16 Oracle | PASS | 171305 | RBAC allowed orders (6 rows), blocked customers & DROP TABLE |
| `pg_13_row_and_field_sandboxing_live_postgres` | Live PG16 Oracle | PASS | 351751 | MBQL + wrapped Native SQL ($2) + field-level sandbox verified live on PG16 |
| `pg_14_streaming_csv_json_xlsx_exports` | Live PG16 Oracle | PASS | 1772 | CSV (38B), JSON, and XLSX (3699B PK zip) exact from live PG16 |
| `pg_15_saved_model_dashboard_alert_live_postgres` | Live PG16 Oracle | PASS | 10594 | Saved Model card__id -> dashboard filter (950.0) -> Goal Alert triggered & delivered |
| `pg_16_numeric_catalog_id_resolution` | Live PG16 Oracle | PASS | 2635 | Resolved table_id=3 & field_ids=(18,19) -> paid=1900.0, refunded=100.0 |
| `pg_17_mbql_regex_match_first_datetime_add_datediff` | Live PG16 Oracle | PASS | 4941 | regex-match-first='acme', datetime-add='2024-12-31T09:00:00Z', datediff=62 exact on PG16 |
| `pg_18_mbql_window_offset_lag_lead_and_cumulative` | Live PG16 Oracle | PASS | 2377 | LAG (NULL,400,550), LEAD (550,950,NULL) & cum-sum (400,950,1900) exact on PG16 |
| `pg_19_nested_cte_models_transitive_row_and_field_sandbox` | Live PG16 Oracle | PASS | 447621 | 2-level CTE models enforced transitive row (acme=700, globex=800, admin=1500) + blocked cost bypass on PG16 |
| `pg_20_native_sql_model_cte_transitive_sandbox` | Live PG16 Oracle | PASS | 202329 | Native SQL model CTE (WITH card__id) isolated Acme paid orders (3 rows, 950.0) on PG16 |
| `pg_21_cross_tenant_cache_isolation_and_invalidation` | Live PG16 Oracle | PASS | 441977 | Group A (4/1050) & Group B (2/950) strictly cache-isolated + DB invalidation verified on PG16 |
| `pg_22_csv_xlsx_formula_injection_defense_live_postgres` | Live PG16 Oracle | PASS | 2464 | CSV & XLSX neutralized =/+/-/@/\t payloads while preserving numeric -42.5 from PG16 |
| `pg_23_native_field_filters_and_optional_clauses_live_postgres` | Live PG16 Oracle | PASS | 3327 | Field Filters (unbound=6 rows, IN+BETWEEN+ILIKE=1 exact row #103) verified on PG16 |
| `pg_24_interactive_drill_through_live_postgres` | Live PG16 Oracle | PASS | 6743 | ZoomTimeBucket (2 Feb days), CellFilter (globex=950) & ViewUnderlying (order #103) verified on PG16 |
| `pg_25_sqli_torture_rejection_live_postgres` | Live PG16 Oracle | PASS | 189666 | Field Filter SQLi (0 rows), NUL-bytes, COPY/DO/SET blocked; orders intact (6 rows) on PG16 |
| `pg_26_horizontal_privilege_escalation_private_collections_live_postgres` | Live PG16 Oracle | PASS | 460274 | Group A blocked (403) from Group B private model; Group B executed cleanly (950.0) on PG16 |
| `pg_27_mbql_count_where_and_sum_where` | Live PG16 Oracle | PASS | 2167 | count-where & sum-where exact on PG16 (acme: 3/950 + 1/100, globex: 2/950 + 0/0) |
| `pg_28_mbql_share_and_distinct` | Live PG16 Oracle | PASS | 2720 | share (acme=0.75, globex=1.0) & distinct customer_id (2, 2) exact on PG16 |
| `pg_29_mbql_median_and_percentile_cont` | Live PG16 Oracle | PASS | 2950 | PERCENTILE_CONT exact on PG16 (acme: med=275, p75=325; globex: med=475, p75=637.5) |
| `pg_30_mbql_having_post_agg_filter` | Live PG16 Oracle | PASS | 2215 | HAVING filtered exact high-value customers (cust #3=800, cust #1=650) on PG16 |
| `pg_31_mbql_multi_join_left_right_full_chain` | Live PG16 Oracle | PASS | 5818 | 4-table chain (DE=800, FR=650, US=300, UK=150) + RIGHT JOIN (4) + FULL OUTER JOIN (4) exact on PG16 |
| `pg_32_mbql_three_stage_pipeline_conditional_having` | Live PG16 Oracle | PASS | 2456 | 3-stage CTE pipeline exact on PG16 (Feb: 550/prev 400/cum 950, Mar: 950/prev 550/cum 1900) |
| `pg_33_pivot_table_2d_grouping_sets` | Live PG16 Oracle | PASS | 4796 | PG16 GROUPING SETS pivot exact: 3 detail, 4 subtotals, grand total 2000.0 (6 orders) |
| `pg_34_pivot_table_non_additive_distinct_median` | Live PG16 Oracle | PASS | 4172 | PG16 non-additive pivot exact: grand total distinct=4 & median=275.0 |
| `pg_35_pivot_table_tenant_sandbox_isolation` | Live PG16 Oracle | PASS | 402749 | PG16 Pivot isolated Acme (1050/4) & Globex (950/2) and blocked hidden 'cost' (403) |
| `pg_36_csv_auto_ingestion_live_postgres` | Live PG16 Oracle | PASS | 85554 | CSV ingested atomically into PG16 (3 rows) with exact Integer/Float/Boolean/Date/DateTime/Text types |
| `pg_37_csv_ingested_mbql_native_and_sandbox` | Live PG16 Oracle | PASS | 216642 | PG16 CSV table queried via MBQL (2/450.5) & Native SQL (2 rows) with secret_margin blocked |
| `pg_38_csv_ingestion_sqli_identifiers_and_413_caps` | Live PG16 Oracle | PASS | 19961 | Adversarial CSV sanitized to t_2025_drop_table_orders, 413 enforced, orders intact (6 rows) |
| `pg_39_xray_auto_dashboard_live_postgres` | Live PG16 Oracle | PASS | 45587 | PG16 X-Ray generated 6 live cards (rows=6, sum=2000, med=275) + saved dashboard #2 |
| `pg_40_xray_auto_dashboard_sandboxed_live_postgres` | Live PG16 Oracle | PASS | 226386 | PG16 sandboxed X-Ray generated 6 Acme-only cards (rows=4, sum=1050.0, zero cost/globex leak) |
| `pg_41_audit_log_redaction_live_postgres` | Live PG16 Oracle | PASS | 197322 | 2 audit entries persisted with 100% password/token redaction |
| `pg_42_prometheus_metrics_live_postgres_pipeline` | Live PG16 Oracle | PASS | 2507 | PG16 Prometheus exposition verified (active_sessions=1, miss=2233us, hit_ratio=0.5) |
| `pg_43_embed_jwt_dashboard_locked_param_isolation` | Live PG16 Oracle | PASS | 10307 | PG16 HS256 embed dashboard enforced locked tenant_id=acme (950.0) & blocked ?tenant_id=globex (403) |
| `pg_44_embed_jwt_respects_underlying_pg16_sandboxing` | Live PG16 Oracle | PASS | 191663 | PG16 embedded dashboard & card enforced row sandbox (Acme=1050.0) & blocked restricted `cost` (403) |
| `pg_45_embed_jwt_adversarial_alg_none_expired_mismatch` | Live PG16 Oracle | PASS | 409 | All adversarial JWT attacks (alg=none, expired, wrong secret, card/dashboard mismatch) rejected 401/403 |
| `pg_46_multicard_dashboard_heterogeneous_date_region_tier` | Live PG16 Oracle | PASS | 24808 | PG16 single dashboard execute wired date_range+region+tier across MBQL (650), Native {{tier}} (2/650) & Field Filters (FR=650, US=300) |
| `pg_47_dashboard_cross_filtering_live_postgres` | Live PG16 Oracle | PASS | 16888 | PG16 cross-filter click 'DE' filtered peer Native Field Filter card to DE=800.0 while keeping source card unfiltered (4 countries) |
| `pg_48_gitops_yaml_export_import_pg16_reexecute` | Live PG16 Oracle | PASS | 39568 | YAML export redacted PG password, 2x import created 0 duplicates, remapped CTE model executed live on PG16 (1900.0) |
| `pg_49_yaml_catalog_path_confinement_live_suite` | Live PG16 Oracle | PASS | 8179 | YAML path confinement blocked ../, nested escapes, absolute paths & malicious manifest.yaml |
| `pg_50_scheduled_cron_pulse_live_pg16_csv_xlsx_webhook` | Live PG16 Oracle | PASS | 21960 | PG16 cron pulses delivered CSV + base64 XLSX over HTTP with token redaction & anti-double-fire |
| `pg_51_anomaly_alert_live_pg16_time_series` | Live PG16 Oracle | PASS | 31984 | PG16 anomaly alert triggered on 340.0 spike (anomaly detected: latest=340 vs baseline mean=100.25 stddev=1.48 (z=162.10 >= 2.00)) & suppressed stable series |
| `pg_52_webhook_ssrf_guard_and_e2e_pass6_live_postgres` | Live PG16 Oracle | PASS | 3737 | PG16 Pass 6 E2E verified: strict SSRF guard blocked IMDS/RFC1918/loopback/CRLF across live PG16 alert pipeline |
| `pg_53_explain_analyze_live_pg16_seq_scan_and_index_advisor` | Live PG16 Oracle | PASS | 163890 | PG16 EXPLAIN ANALYZE: Seq Scan (cost=95.00) -> applied `CREATE INDEX "idx_pg53_events_event_code_tenant_id" ON "pg53_events" ("event_code", "tenant_id");` -> ["Index Scan"] (cost=8.30, 0 recs) |
| `pg_54_explain_analyze_readonly_rollback_zero_mutation_live_pg16` | Live PG16 Oracle | PASS | 9958 | PG16 EXPLAIN ANALYZE read-only rollback verified: parameterized SELECT (actual_rows=4), DELETE & UPDATE blocked, orders=6 intact |
| `pg_55_model_materialization_pg16_create_route_and_refresh` | Live PG16 Oracle | PASS | 306358 | PG16 MATERIALIZED VIEW "metabase_cache"."model_22_pg55_paid_sales_model" routed card__22, snapshot 1450 -> REFRESH -> 1800 (4 rows) |
| `pg_56_model_materialization_pg16_sandbox_zero_bypass` | Live PG16 Oracle | PASS | 724542 | PG16 persisted view enforced row sandbox (acme=1000.0, globex=800.0) & blocked secret_margin (zero bypass) |
| `pg_57_model_materialization_pg16_aggregated_sandbox_fallback` | Live PG16 Oracle | PASS | 514304 | PG16 aggregated MV 'model_1_pg57_agg_rollup' served admin (1900.0) & auto-fell back to sandboxed CTE for Acme (950.0) |
| `pg_58_sql_snippets_live_pg16_nested_params_and_cycle_guard` | Live PG16 Oracle | PASS | 6632 | PG16 nested + dual-scoped SQL snippets bound $1..$3 (3 exact rows) & cyclic snippets blocked |
| `pg_59_sql_snippets_live_pg16_rbac_and_sandbox_enforcement` | Live PG16 Oracle | PASS | 492253 | PG16 snippet-introduced table enforced tenant sandbox (3 Acme rows) & blocked private collection snippet |
| `pg_60_lineage_graph_and_column_impact_live_pg16` | Live PG16 Oracle | PASS | 319336 | PG16 lineage graph (15 nodes, 6 edges): orders.revenue impacts 4 assets; products.sku impacts 1 isolated card |
| `pg_61_collection_permission_graph_hierarchy_live_pg16` | Live PG16 Oracle | PASS | 510290 | PG16 3-level Permission Graph enforced live: inherited Read (6 rows), M&A override blocked (403) & stale revision blocked (409) |
| `pg_62_e2e_pass7_live_pg16_full_pipeline` | Live PG16 Oracle | PASS | 559731 | PG16 Pass 7 E2E verified: PermGraph -> Snippet -> MV(model_1_pg62_snippet_mv) -> Sandboxed(950.0) -> EXPLAIN(cost=19.02, time=0.05ms) -> Lineage(3 impacted) |
| `PG-63` | Live PG16 PII Masking | PASS | 501035 | Live PG16 PII masking verified: email_mask=o***@acme.io, last4=****1111, sha256_hash exact, redact_null=NULL, admin unmasked |
| `PG-64` | Live PG16 PII Masking | PASS | 612095 | Live PG16 nested card__<id> CTE + MATERIALIZED VIEW (model_1_pg64_active_customers_model) masked & WHERE probe=0 rows |
| `PG-65` | Live PG16 PII Masking | PASS | 522887 | Live PG16 cache isolation (Group B miss vs Group A) + masked CSV & XLSX exports verified |
| `PG-66` | Live PG16 PII Masking | PASS | 285722 | Live PG16 native SQL masking + tenant sandbox (2 acme rows, o***@acme.io) & public.customers bypass blocked (403) |
| `PG-67` | Live PG16+CSV Federation | PASS | 84404 | Live PG16+CSV federation verified: EUR=1450.0, GBP=150.0, USD=300.0 (PG rows=5, CSV rows=4) |
| `PG-68` | Live PG16+CSV Federation | PASS | 306322 | Live PG16+CSV dual-side sandboxing (acme=2 rows) + dual-side PII masking (o***@acme.io + f***@corp.io) verified |
| `PG-69` | Live PG16 NL BI Compiler | PASS | 20356 | Live PG16 NL BI compiler verified: top-2 sum (2 rows), count-where-grouped (DE=1, FR=1), avg last 30 days (337.5) |
| `PG-70` | Live PG16 NL BI Compiler | PASS | 281712 | Live PG16 NL BI security verified: sandboxed+masked list (2 rows, o***@acme.io) & forbidden column `cost` blocked (403) |
| `PG-71` | Live PG16 Revision History | PASS | 679887 | Live PG16 card revision rollback verified (v2=100.0 -> revert #1 -> live PG16=1900.0) + RBAC 403 + dashboard revert |
| `PG-72` | E2E Pass 8 Live PG16 | PASS | 327211 | PG16 Pass 8 E2E verified: NL(950.0) -> Card Save/Edit/Revert(#3) -> PG16+CSV Fed(Acme Corp o***@acme.io EUR 50) |
| `PG-73` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 8924 | Live PG16 == Live SQLite exact 4-row parity (bare OFFSET 1 skipped #105 -> top #101 high ACME-pai 400.0) + MySQL backtick/OFFSET SQL verified |
| `PG-74` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 23434 | All 5 temporal buckets (day/week/month/quarter/year) + datetime-diff matched 100% between live PG16 & live SQLite + valid MySQL SQL |
| `PG-75` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 2822 | Live PG16 == Live SQLite exact 3-row regex capture & filter parity (acme, acme, globex) + MySQL REGEXP_SUBSTR/REGEXP_LIKE verified |
| `PG-76` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 4593 | Live PG16 == Live SQLite exact window parity (cum_sum=400->950->1900, cum_cnt=1->3->5, LAG/LEAD exact) + MySQL verified |
| `PG-77` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 2823 | Live PG16 == Live SQLite exact 4-row cell-for-cell PII masking parity (o***@acme.io, ****1111, SHA-256 hex exact, NULL) + MySQL verified |
| `PG-78` | Cross-Dialect Parity (PG16+SQLite+MySQL) | PASS | 2829 | Live PG16 == Live SQLite exact parity for count-where, sum-where, share (0.75/1.0), median (275/475), p75 (325/637.5) & HAVING |
| `PG-79` | Live PG16 Timeout & Cancel | PASS | 408038 | Live PG16 SET LOCAL statement_timeout=150ms aborted pg_sleep(5) in 153ms (-> Timeout/504) & verified zero leak on 250ms follow-up |
| `PG-80` | Live PG16 Timeout & Cancel | PASS | 2575 | Live PG16 READ ONLY tx blocked DELETE with SQLSTATE 25006 (Forbidden/403); orders=6 intact |
| `PG-81` | Live PG16 Timeout & Cancel | PASS | 420629 | Live PG16 query (pid=63) observed in registry & cancelled via pg_cancel_token in 11ms -> QueryError::Cancelled (active=0) |
| `PG-82` | Live PG16 Timeout & Cancel | PASS | 450445 | Live PG16 pg_cancel_backend(pid=65) aborted pg_sleep(10) in 21ms & connection remained healthy |
| `PG-83` | Live PG16 Timeout & Cancel | PASS | 519341 | Concurrent PG16 isolation verified: runaway pg_sleep(5) -> Timeout (150ms) while sibling query returned 2000.0 |
| `PG-84` | Live PG16 Native SVG Charts | PASS | 2502 | Live PG16 rendered all 6 zero-CDN SVG charts: bar=2537B, line=2439B, area=2562B, pie=1592B, donut=1864B, kpi_sparkline=1242B |
| `PG-85` | Live PG16 Native SVG Charts | PASS | 575019 | Live PG16 sandboxed+masked SVG verified: o***@acme.io & b***@acme.io rendered, 0 raw PII / Globex leaks |
| `PG-86` | Live PG16 Native SVG Charts | PASS | 72319 | Live PG16 adversarial XSS rows 100% XML-escaped across Bar, Pie & KPI Sparkline SVGs |
| `PG-87` | Live PG16 Native SVG Charts | PASS | 84491 | Live PG16 HS256 JWT embedded Donut SVG rendered (Acme paid=950) & blocked ?tenant_id=globex override |
| `PG-88` | E2E Pass 9 Live PG16 | PASS | 133158 | PG16 Pass 9 E2E verified: 3-dialect regex+window compile -> PG16==SQLite parity (950/1900) -> 120ms timeout -> Bar & KPI SVGs (active=0) |
| `PG-89` | Live PG16 Semantic Layer | PASS | 156759 | Live PG16 nested governed segment 'Active Enterprise Customers' returned exact 2 rows (Acme Corp, Globex GmbH) |
| `PG-90` | Live PG16 Semantic Layer | PASS | 209688 | Live PG16 == SQLite parity across Net ARR (850/950), Gross Margin % (73.68%/69.47%), and 30-Day Churn Rate (25%/0%) |
| `PG-91` | Live PG16 Semantic Layer | PASS | 130460 | Live PG16 nested CTE model internal Segment + outer Metric 'Gross Profit' verified (acme=700, globex=660) |
| `PG-92` | Live PG16 Semantic Security | PASS | 266371 | Live PG16 semantic zero-bypass verified: sandboxed Net ARR=850, hidden 'cost' metric -> 403, masked segment -> ***@acme.io |
| `PG-93` | Live PG16 Semantic NL Ask | PASS | 466840 | Live PG16 NL /api/dataset/ask verified: sandboxed 'Net ARR and Gross Margin %' (globex=950/69.47%) + 'count Active Enterprise Customers' (2) |
| `PG-94` | Live PG16 Semantic Layer | PASS | 159895 | Live PG16 zero-denominator compound metric safely returned NULL via NULLIF(..., 0) |
| `PG-95` | Live PG16 Policy Simulator | PASS | 367802 | Live PG16 Policy Simulator SQL executed directly on PG16: 2 Acme rows, 4 allowed columns, masked ***@acme.io |
| `PG-96` | Live PG16 Policy Simulator | PASS | 514433 | Live PG16 Card Policy Simulator verified: model card SQL executed live (acme=1050), hidden 'cost' denied, missing attr denied |
| `PG-97` | Live PG16 Policy Simulator | PASS | 347389 | Live PG16 Dashboard Policy Simulator verified: 3 cards (2 allow w/ 1 sandbox + 1 SHA256 mask, 1 denied on products -> overall deny) |
| `PG-98` | Live PG16 Policy Simulator | PASS | 104640 | Live PG16 group what-if simulation (tenant_id=globex -> 2 PG rows) & Admin group bypass (Write, 0 sandboxes) verified |
| `PG-99` | Live PG16 Streaming NDJSON | PASS | 1822 | Live PG16 streaming NDJSON verified: __schema__ header + 3/6 truncated rows + 413 byte-budget guard |
| `PG-100` | Live PG16 Streaming NDJSON | PASS | 352163 | Live PG16 4-format export parity (NDJSON/CSV/JSON/XLSX): formula-safe, PII-masked ***@acme.io, zero Globex leak |
| `PG-101` | Live PG16 Detailed Health | PASS | 602590 | Live PG16 DetailedHealthReport verified: ping=2.98ms, observed active=1->0, hit_ratio=0.50, zero password leak |
| `PG-102` | E2E Pass 10 Live PG16 | PASS | 366433 | PG16 Pass 10 E2E verified: Net ARR (850) + Gross Margin % (73.68%) via NL Ask -> Policy Simulator -> Schema NDJSON -> Live PG16 Health (102/102 live checks!) |
| `PG-103` | Live PG16 Alert Rules | PASS | 141320 | Live PG16 threshold gt/lt/between verified on EU sum=Some(500.7) |
| `PG-104` | Live PG16 Alert Rules | PASS | 137493 | Live PG16 goal-line crossing verified: US 51->420 crossed 100 (triggered), EU 100.5->100.2 remained >90 (suppressed) |
| `PG-105` | Live PG16 Alert Rules | PASS | 174745 | Live PG16 stateful goal crossing verified: baseline 85 (no) -> 110 (crossed!) -> 125 (no re-trigger) |
| `PG-106` | Live PG16 Anomaly Detection | PASS | 114907 | Live PG16 rolling-4 Z-score triggered on 240 while full-history Z was masked by old 1000 spike (anomaly detected: latest=240 vs baseline mean=100.00 stddev=1.41 (z=98.99 >= 4.00)) |
| `PG-107` | Live PG16 Anomaly Detection | PASS | 149826 | Live PG16 Tukey IQR verified: IQR anomaly detected (high): latest=420 outside [47.50, 53.50] (Q1=49.75, Q3=51.25, IQR=1.50, k=1.50) |
| `PG-108` | Live PG16 Anomaly Detection | PASS | 164777 | Live PG16 grouped Auto Z/IQR anomaly verified: APAC=normal, EU=normal, US=spike triggered |
| `PG-109` | Live PG16 Alert Rules | PASS | 192446 | Live PG16 cooldown suppression verified: 2 deliveries across 3 runs, 2400s cooldown remaining tracked in trace |
| `PG-110` | Live PG16 Security / Alerts | PASS | 149996 | Live PG16 PII-redacted HTTP webhook + CSV attachment verified (a***@acme.io masked, zero raw email/phone/token) |
| `PG-111` | Live PG16 Lineage Graph | PASS | 177139 | Live PG16 full lineage graph verified: 14 tables, 1 seg, 1 metric, 1 model, 1 card, 1 dash, 1 alert, 8 edges |
| `PG-112` | Live PG16 Lineage Graph | PASS | 108026 | Live PG16 blast radius for pg11_metrics.net_amount: 1 metric, 1 card (unrelated excluded), 1 dashboard, 1 alert |
| `PG-113` | Live PG16 Lineage Graph | PASS | 133504 | Live PG16 inspect_card verified: upstream_columns=["cost", "net_amount", "region", "status"], 1 seg, 1 metric -> 1 dashboard |
| `PG-114` | Live PG16 Lineage Graph | PASS | 118861 | Live PG16 native CTE executed (3 regions) + lineage excluded CTE alias while attributing pg11_metrics.net_amount |
| `PG-115` | Live PG16 Lineage Graph | PASS | 107347 | Live PG16 lineage cycle protection verified: 1 canonical cycle(s) detected without hang |
| `PG-116` | Live PG16 Security / Lineage | PASS | 261749 | Live PG16 lineage RBAC isolation verified: non-admin sees 1/2 cards, private card inspect_card=None |
| `PG-117` | Live PG16 + ClickHouse Dialect | PASS | 2460 | Live PG16 executed 5 daily buckets + 4-dialect bundle emitted idiomatic ClickHouse SQL (1 params) |
| `PG-118` | Live PG16 + ClickHouse Dialect | PASS | 1419 | Live PG16 returned 6 rows + ClickHouse typed bindings ({p1:String},{p2:String},{p3:Float64}) & DDL inlining verified |
| `PG-119` | Live PG16 + ClickHouse Dialect | PASS | 1211 | Live PG16 returned 0 rows (table intact) + ClickHouse backtick doubling & parameter-only SQLi defense verified |
| `PG-120` | Live PG16 + ClickHouse Dialect | PASS | 1771 | Live PG16 returned 5 sandboxed EU masked rows (a***@acme.io, ****2222) + ClickHouse CTE/sandbox/mask SQL verified |
| `PG-121` | Live PG16 + ClickHouse Dialect | PASS | 99453 | Live PG16 semantic Metric+Segment (APAC=5 unique buyers) + 4-dialect ClickHouse uniqExact & GROUPING SETS pivot verified |
| `PG-122` | E2E Pass 11 Live PG16 | PASS | 119673 | PG16 Pass 11 E2E verified: Grouped Auto Z/IQR Alert (cooldown+PII) -> Full Lineage (metric/model/card/dashboard/alert) -> 4-Dialect ClickHouse (122/122 live checks!) |
| `PG-123` | Live PG16 + Snowflake Dialect | PASS | 2313 | Live PG16 returned Jan=1000 / Feb=350 + Snowflake DATE_TRUNC/DATEADD/:pN & DDL literal inlining verified |
| `PG-124` | Live PG16 + Snowflake Dialect | PASS | 3621 | Live PG16 executed wrapped QUALIFY (EU & US >= 1000) + Snowflake PERCENTILE_CONT/IFF/QUALIFY/GROUPING SETS verified |
| `PG-125` | Live PG16 + BigQuery Dialect | PASS | 2035 | Live PG16 returned 5 monthly cohorts + BigQuery DATE_TRUNC/SAFE_DIVIDE/APPROX_QUANTILES/@pN verified |
| `PG-126` | Live PG16 + 6-Warehouse Security | PASS | 1219 | Live PG16 returned 0 rows (table intact) + Snowflake/BigQuery identifier escaping & parameter-only SQLi defense verified |
| `PG-127` | Live PG16 + 6-Warehouse Security | PASS | 2993 | Live PG16 returned 5 Acme sandboxed+masked rows (a***@acme.io, ****1001, NULL) + Snowflake & BigQuery CTE/sandbox/mask SQL verified |
| `PG-128` | Live PG16 + 6-Warehouse Dialects | PASS | 142188 | Live PG16 executed governed semantic Metric+Segment (EU=1350) + all 6 warehouse dialects verified in deterministic sorted order |
| `PG-129` | Live PG16 Dashboard Drill-Through | PASS | 363806 | Live PG16 dashboard filter-equals (EU=1350), filter-exclude NOT IN (US=200) & IS NULL (150) verified |
| `PG-130` | Live PG16 Dashboard Drill-Through | PASS | 5218 | Live PG16 chained zoom-time-granularity Year -> Quarter (3) -> Month (2) -> Day (Feb 10/20) verified |
| `PG-131` | Live PG16 Dashboard Drill-Through | PASS | 428048 | Live PG16 view-underlying-records returned 2 raw Feb-2025 EU paid rows with aggregation stripped |
| `PG-132` | Live PG16 Dashboard Cross-Filter | PASS | 382006 | Live PG16 cross-filter wired MBQL Trend (1350) + Native SQL Count (4) while preserving source (3 regions) & products (2) |
| `PG-133` | Live PG16 Security / Drill-Through | PASS | 407341 | Live PG16 drill security verified: 3 Acme EU masked rows (a***@acme.io, ****1001, no cost), hidden field denied & private card denied |
| `PG-134` | Live PG16 Security / Drill-Through | PASS | 339055 | Cross-dashboard IDOR blocked, SQLi drill returned 0 rows on live PG16 & Snowflake/BigQuery sandboxed zoom previews verified |
| `PG-135` | Live PG16 + GitOps Serialization | PASS | 61109 | GitOps PG16 export scrubbed passwords/tokens, yielded 0 diff across divergent IDs, then +1/-1/~1 semantic diff verified |
| `PG-136` | Live PG16 + GitOps Serialization | PASS | 32230 | GitOps --dry-run (SAVEPOINT rollback) & validation error atomic rollback verified with zero catalog mutations |
| `PG-137` | Live PG16 + GitOps Serialization | PASS | 897300 | GitOps idempotent apply (run2=0 changes) + live PG16 execution of imported Metric/Sandbox/EmailMask (a***@acme.io=300) + --prune verified |
| `PG-138` | E2E Pass 12 Live PG16 | PASS | 931879 | PG16 Pass 12 E2E verified: GitOps dry-run+apply -> live PG16 sandboxed/masked cross-filter, Year->Quarter zoom & underlying drill -> 6-Warehouse SQL (138/138 live checks!) |
| `PG-139` | Live PG16 Window Functions | PASS | 5844 | Live PG16 ROW_NUMBER/RANK/DENSE_RANK ties verified (200->rk=4,drk=4; 100->rk=6,drk=5) + 6-warehouse compile |
| `PG-140` | Live PG16 Window Functions | PASS | 4068 | Live PG16 LAG/LEAD with parameterized defaults (-1/-2) & EU->US partition boundary reset + ClickHouse lagInFrame/leadInFrame verified |
| `PG-141` | Live PG16 Window Functions | PASS | 4109 | Live PG16 partitioned cum_sum verified (EU running total=2200.0, US partition reset=0.0->150.0) |
| `PG-142` | Live PG16 Window Functions | PASS | 4078 | Live PG16 moving_avg(7) verified: day7=200.0, day8=300.0, day8_ma3=433.33 |
| `PG-143` | Live PG16 Window Functions | PASS | 9733 | Live PG16 MoM (+100%, 0-baseline=NULL) & YoY (Jan=+50%, Feb=-20%) pct_change + BigQuery SAFE_DIVIDE verified |
| `PG-144` | Live PG16 Window Functions | PASS | 4430 | Live PG16 centered ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING (900/800) + QUALIFY top-2 per region verified |
| `PG-145` | Live PG16 Security / Windows | PASS | 823476 | Live PG16 sandboxed/PII-masked windows verified (0 globex, c***@acme.io masked, secret_margin->403) |
| `PG-146` | Live PG16 Cohort Retention | PASS | 768422 | Live PG16 monthly cohort matrix verified: 3 cohorts, 6 users, Jan=[100%,33.33%,66.67%,33.33%], overall=[100.0, 33.33, 33.33, 16.67] |
| `PG-147` | Live PG16 Cohort Retention | PASS | 654084 | Live PG16 weekly (6 cohorts) & quarterly (Q1=6 users, Q2 retention=16.67%) cohort matrices verified |
| `PG-148` | Live PG16 Security / Cohort | PASS | 693737 | Live PG16 cohort RBAC (Deny->403), Acme sandbox (6 users, 0 globex), hidden col->403 & sha256_hash email CTE verified |
| `PG-149` | Live PG16 Cohort Retention | PASS | 791704 | Live PG16 Saved Model CTE (card__<id>) cohort executed with transitive sandbox (6 users) + 6-warehouse compile preview verified |
| `PG-150` | Live PG16 Performance Advisor | PASS | 347755 | Live PG16 EXPLAIN (ANALYZE, BUFFERS): Seq Scan (cost=349.0, score=52.53, grade=C) -> `CREATE INDEX CONCURRENTLY IF NOT EXISTS "idx_pg13_adv_orders_status_tenant_id" ON "pg13_adv_orders" ("status", "tenant_id");` -> ["Bitmap Heap Scan", "Bitmap Index Scan"] (cost=32.0, score=18.22, grade=B) |
| `PG-151` | Live PG16 Performance Advisor | PASS | 13314 | Live PG16 EXPLAIN BUFFERS verified (shared_blocks=229, hit_ratio=100.0%, INSERT/UPDATE/DELETE->Forbidden, 8000 rows intact) |
| `PG-152` | Live PG16 Performance Advisor | PASS | 28027 | Live PG16 external merge Disk Sort spill detected: temp_written_blocks=288, score=95.63, grade=F, rec=CREATE INDEX CONCURRENTLY IF NOT EXISTS "idx_pg13_adv_orders_category_created_at_amount" ON "pg13_adv_orders" ("category", "created_at", "amount"); |
| `PG-153` | Live PG16 Performance Advisor | PASS | 9815 | Live PG16 Nested Loop cardinality mismatch detected (max_drift=25.0x, score=100, ANALYZE advised) |
| `PG-154` | Live PG16 Performance Advisor | PASS | 327003 | Live PG16 join index advisor: applied 2 CONCURRENTLY index(es), cost 377.2 -> 79.6, score 82.93 -> 22.88 (Grade B) |
| `PG-155` | Live PG16 Security / Advisor | PASS | 1115207 | Live PG16 EXPLAIN advisor enforced RBAC (Deny->403), hidden payload->403 & injected tenant_id sandbox into live EXPLAIN |
| `PG-156` | Live PG16 + 6-Warehouse Parity | PASS | 10496 | Live PG16 == Live SQLite 100% numeric parity across 8x3 window cells + 6-warehouse Window & Cohort SQL bundles verified |
| `PG-157` | Live PG16 BI Analytics | PASS | 966938 | Live PG16 Saved Window Dashboard Card (8 days, day8_ma7=300.0) + live EXPLAIN (ANALYZE, BUFFERS) (actual_rows=8, grade=B) verified |
| `PG-158` | E2E Pass 13 Live PG16 | PASS | 1118197 | PG16 Pass 13 E2E verified: 6-warehouse windows (cum=2200, ma7=300) + sandboxed/pseudonymized Cohort Matrix (6 users) + EXPLAIN BUFFERS Seq Scan (47.6) -> CONCURRENTLY -> Index Scan (15.7, Grade B) (158/158 live checks!) |
| `PG-159` | Live PG16 Scoped Cache | PASS | 1519720 | Live PG16 zero cross-tenant/admin cache poisoning verified (Admin=6 raw, Acme=4 masked HIT shared w/ Acme2, Globex=2 masked) |
| `PG-160` | Live PG16 Scoped Cache | PASS | 1078825 | Live PG16 4 distinct PII masking strategies/salts produced 4 isolated cache keys & live masked outputs |
| `PG-161` | Live PG16 Scoped Cache | PASS | 40683 | Live PG16 LRU eviction=1, TTL expiry=1, cache hit latency=15us, tracked_tables verified |
| `PG-162` | Live PG16 Scoped Cache | PASS | 1932143 | Live PG16 per-table invalidation evicted 2 `pg14_orders` entries (direct+join), kept `pg14_products` warm, and re-fetched fresh count=7 |
| `PG-163` | Live PG16 Materialized Models | PASS | 1763926 | Live PG16 summary BASE TABLE "metabase_cache"."pg14_regional_summary" created atomically (3 rows, cols=["region", "total_revenue"], refreshed_at=2026-12-10T11:22:46Z) |
| `PG-164` | Live PG16 Materialized Models | PASS | 1845400 | Live PG16 atomic swap refresh verified (3->4 rows, refresh_count=2, APAC=1250.0, 0 leftover staging tables) |
| `PG-165` | Live PG16 Materialized Models | PASS | 1364991 | Live PG16 materialized lineage (card+dashboard+alert) + sandbox routing (1 Acme row direct, 1 Acme row CTE fallback) verified |
| `PG-166` | Live PG16 Materialized Models | PASS | 1556035 | Live PG16 materialized_view -> atomic BASE TABLE upgrade & clean DROP verified |
| `PG-167` | Live PG16 Schema-Drift | PASS | 1447631 | Live PG16 clean schema drift verified (0 changes across 26 tables/136 cols, fingerprint=e9acc3b7a70e...) |
| `PG-168` | Live PG16 Schema-Drift | PASS | 727072 | Live PG16 ALTER TABLE DROP COLUMN `revenue` detected -> 5 broken assets (1 metric, 1 model, 1 card, 1 dashboard, 1 alert) |
| `PG-169` | Live PG16 Schema-Drift | PASS | 523690 | Live PG16 ALTER TABLE RENAME COLUMN `status`->`order_status` detected (confidence=high, Breaking) with broken segment & card |
| `PG-170` | Live PG16 Schema-Drift | PASS | 435734 | Live PG16 ALTER COLUMN TYPE detected: amount(numeric->text)=Breaking (1 broken card), seq_num(int4->int8)=Warning, notes=Info |
| `PG-171` | Live PG16 Schema-Drift | PASS | 362419 | Live PG16 DROP TABLE (`pg14_drift_legacy`, Breaking -> 1 broken card) + CREATE TABLE (`pg14_drift_new_stream`, Info) verified |
| `PG-172` | Live PG16 Data-Quality | PASS | 368710 | Live PG16 7-type profiler verified (amount null=25% min=200 max=400 mean=300, tier blank=1, uuid unique=true, bool distinct=2, score=98.21) |
| `PG-173` | Live PG16 Data-Quality | PASS | 338733 | Live PG16 TIMESTAMP freshness lag exact (1800s): 1h SLA PASS, 10m SLA FAIL |
| `PG-174` | Live PG16 Data-Quality | PASS | 386423 | Live PG16 composite `(tenant_id, order_ref)` duplicate detector found 2 dup groups (3 excess rows, top=('acme','ORD-1')) |
| `PG-175` | Live PG16 Data-Quality | PASS | 601104 | Live PG16 assertions verified: Clean 4/4 PASS (score=100.0, Grade A) vs Dirty 0/4 PASS (score=54.48, Grade D) |
| `PG-176` | Live PG16 Security / Quality | PASS | 1706921 | Live PG16 profiler RBAC Deny->403, field whitelist->403, Acme row sandbox (4 rows) & email_mask PII redaction verified |
| `PG-177` | Live PG16 Parity | PASS | 497664 | Live PG16 == Live SQLite 100% quality parity verified (rows=6, lag=1800s, dup_groups=2, score=60.81, grade=C) |
| `PG-178` | Live PG16 Cache & Models | PASS | 1583245 | Live PG16 materialized model + per-table cache invalidation verified (paid sum 1400.0 -> atomic refresh -> 2000.0) |
| `PG-179` | Live PG16 Governance | PASS | 945466 | Live PG16 empty 0-row profile (0 NaN), `metabase_cache` drift isolation & re-sync clearance verified |
| `PG-180` | E2E Pass 14 Live PG16 | PASS | 939140 | PG16 Pass 14 E2E verified: isolated cache (inv=2) -> atomic summary table (3->4 rows, refresh=2) -> quality profile (3/4 pass, lag=900s) -> live ALTER TABLE DROP drift (5 broken assets: metric/model/card/dashboard/alert) (180/180 live checks!) |
