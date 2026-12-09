# Parity Scoreboard — metabase-rs

Upstream target: `metabase/metabase (Clojure/JVM)`

**Recorded Corpus Score:** `2/2` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_mbql_aggregation` | PASS | 30 | SELECT "country", COUNT(*), SUM("total") FROM "orders" WHERE "status" = 'paid' GROUP BY "country" LIMIT 50 |
| `02_native_template_tags` | PASS | 32 | SELECT id, amount FROM invoices WHERE 1=1 AND status = $1 |
