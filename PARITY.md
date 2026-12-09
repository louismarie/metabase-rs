# Parity Scoreboard — metabase-rs

Upstream target: `metabase/metabase (Clojure/JVM)`

**Recorded Corpus Score:** `16/16` (100.0%)
**Total Corpus Runtime:** `106.19 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_mbql_aggregation` | MBQL Compile | PASS | 125 | SELECT "country", COUNT(*) AS "count", SUM("total") AS "sum" FROM "orders" WHERE "status" = $... [params: 1] |
| `02_native_template_tags` | Native SQL | PASS | 42 | SELECT id, amount FROM invoices WHERE 1=1 AND status = $1 [params: 1] |
| `03_mbql_multi_dialect_sqlite_mysql` | Multi-Dialect | PASS | 119 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `04_mbql_joins_all_strategies` | MBQL Joins | PASS | 26178 | SELECT "orders"."id", "u"."email", "sub"."plan", "cpn"."code", "reg"."region_name" FROM "orde... [params: 2] |
| `05_mbql_nested_source_query` | MBQL Subqueries | PASS | 299 | dialects OK: postgres(3 params), sqlite(3 params) |
| `06_mbql_filter_operators` | MBQL Filters | PASS | 170 | SELECT "id", "email" FROM "customers" WHERE ("tier" IN ($1, $2) AND "region" != $3 AND "churn... [params: 14] |
| `07_mbql_sqli_safety` | Security / SQLi | PASS | 103 | dialects OK: mysql(2 params), postgres(2 params), sqlite(2 params) |
| `08_mbql_temporal_breakouts` | Temporal Bucketing | PASS | 3821 | 15 dialect compilations verified |
| `09_mbql_aggregations_cumulative_options` | Aggregations | PASS | 99 | SELECT "country", COUNT(*) AS "Orders", SUM("revenue") AS "Total Revenue", AVG("revenue") AS ... [params: 0] |
| `10_mbql_calculated_expressions` | Expressions | PASS | 310 | dialects OK: mysql(1 params), postgres(1 params), sqlite(1 params) |
| `11_native_multi_var_optional_clauses` | Native SQL | PASS | 222 | 4 native template scenarios verified |
| `12_live_sqlite_sales_rollup` | Live Execution | PASS | 29931 | status=completed, rows=2, cols=4 |
| `13_live_sqlite_joins_expressions` | Live Execution | PASS | 9387 | status=completed, rows=2, cols=3 |
| `14_live_sqlite_nested_temporal_cumulative` | Live Execution | PASS | 4966 | status=completed, rows=3, cols=4 |
| `15_live_sqlite_native_optional_coercion` | Live Execution | PASS | 808 | 2 live SQLite checks verified (2 rows) |
| `16_live_sqlite_csv_json_export` | Export Parity | PASS | 29609 | status=completed, rows=2, cols=4 |
