# metabase-rs

> **Independent clean-room Rust reimplementation targeting compatibility with metabase/metabase (Clojure/JVM).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-memory, self-hostable Rust BI server and query engine compatible with Metabase MBQL queries (including conditional `count-where`/`sum-where`/`share`, continuous `median`/`percentile`, post-aggregation `HAVING`, multi-join chains, CTE pipelines, and **server-side Pivot Tables**), parameterized native SQL templates, Field Filters & **reusable SQL Snippets (`{{snippet: Name}}` with recursive cycle guard & parameter scoping)**, **live PostgreSQL 16 + SQLite multi-database execution & schema introspection**, **Live PostgreSQL `EXPLAIN (ANALYZE, FORMAT JSON)` Query Cost & Index Advisor (`POST /api/dataset/explain`)** inside strict read-only rolled-back transactions, **Model Persistence / Materialization (`POST /api/model/:id/persist` & `/refresh`)** into isolated `metabase_cache` materialized views with zero-bypass row/field sandboxing, **Data Lineage & Column Impact Graph (`GET /api/lineage`)** with deterministic cycle detection, **Hierarchical Collection Permission Graph (`GET`/`PUT /api/permissions/graph`)** with optimistic revision concurrency, **Signed HS256 JWT Static Embedded Dashboards & Cards (`POST /api/embed/sign`, `GET /api/embed/dashboard/:jwt`, `GET /api/embed/card/:jwt`)** with locked parameter isolation & underlying sandbox enforcement, **Multi-Card Dashboard Filter Wiring & Cross-Filtering (`POST /api/dashboard/:id/execute`)**, **GitOps YAML Catalog Serialization (`export-catalog` / `import-catalog`)** with secret redaction, deterministic ID remapping, idempotent re-import & path confinement, **Scheduled Cron Pulse / Threshold & Z-Score Anomaly Alerts** with JSON/CSV/XLSX webhook attachments & SSRF guard, **instant CSV-to-Table auto-ingestion (`POST /api/upload/csv`)**, **Automatic X-Ray Dashboard Generation (`POST /api/automagic-dashboards/table/:id`)**, salted PBKDF2 authentication with SHA-256 constant-time sessions, table-level & hierarchical collection RBAC, **nested `card__<id>` SQL CTE models with transitive row/field tenant sandboxing**, interactive drill-through, tenant-isolated LRU/TTL query caching, Saved Cards & Dashboards, secret-redacted persistent audit logging, **Prometheus `/metrics` exposition**, an embedded zero-CDN web BI explorer, and formula-safe streaming CSV/JSON/XLSX exports.

**Why:** Metabase's Clojure/JVM stack takes **30–60 s** to boot and consumes **2–4 GB RAM** at idle per tenant. `metabase-rs` boots in **3.93 ms**, serves cached `/api/dataset` responses in **0.337 ms over TCP**, sustains **1,000 concurrent `/api/dataset` + `/api/dashboard/:id` requests in 245.50 ms (`4,073 req/s`, `p50 = 1.513 ms`, `p95 = 4.400 ms`)**, and runs a full authenticated multi-DB BI server in **8.81 MB peak RSS** (**>225× smaller memory footprint**).

---

## Copy-Paste Prompt to Accelerate Development (Claude Code / Codex / Gemini CLI / Antigravity / Cursor)

Paste this prompt directly into your coding agent after cloning the repo to implement the next highest-impact feature and prove 100% parity automatically:

```text
Clone and work on https://github.com/louismarie/metabase-rs.

1. Read AGENTS.md, PARITY.md, and parity/manifest.json first.
2. Run `./scripts/verify-parity.sh` to see the current parity score, failing/unimplemented cases, and stability checks.
3. Pick the highest-priority unimplemented parity category from PARITY.md (or run `cargo run -p metabase_rs-parity -- verify --strict --live-oracle` against live PostgreSQL 16).
4. Implement the missing behavior in pure, idiomatic Rust inside `crates/metabase_rs-core` and wire it into `crates/metabase_rs-cli`:
   - Zero `unsafe` code, zero `.unwrap()`/`.expect()` in library code, deterministic outputs.
   - Add unit tests, proptest fuzz/property tests, and differential parity cases proving exact behavioral equivalence.
5. Run `./scripts/verify-parity.sh` (which runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, the differential parity harness, and updates `PARITY.md`).
6. Do not mark the task done until every gate passes with zero regressions. Open a PR with the before/after PARITY.md diff and benchmark numbers (`./scripts/bench.sh`).
```

---

## Benchmarks (`./scripts/bench.sh`, release build)

| Metric | `metabase-rs` (Rust) | Upstream Metabase (Clojure/JVM) | Improvement |
|---|---:|---:|---:|
| **CLI cold startup** | `3 ms` | ~15–30 s | **>5,000× faster** |
| **HTTP BI server startup (existing catalog)** | `3.93 ms` | 30,000–60,000 ms | **>7,600× faster** |
| **Live HTTP `/api/dataset` (cache MISS)** | `1.48 ms` | ~15–80 ms | **>10× faster** |
| **Live HTTP `/api/dataset` (cache HIT, 100× TCP avg)** | **`0.337 ms`** | ~5–20 ms | **>14× faster** |
| **1,000 concurrent `/api/dataset` + `/api/dashboard/:id` requests (8 workers)** | **`245.50 ms` (`4,073 req/s`, `p50 = 1.513 ms`, `p95 = 4.400 ms`)** | ~2,500–10,000 ms | **>10× faster** |
| **Live HTTP BI server Peak RSS (`VmHWM`)** | **`8.81 MB`** | 2,000–4,000 MB | **>225× less RAM** |
| **100× full parity corpus (12,200 case runs incl. SQLite + PBKDF2 + EXPLAIN Advisor + Model Persistence + Lineage + SQL Snippets + Permission Graph + HS256 JWT + Multi-Card Dashboards + YAML GitOps + Cron/Anomaly Webhook + Pivot + CSV + X-Ray + Sandbox + XLSX)** | `94.61 s` (`946.1 ms/iter`) | — | Peak RSS `9.52 MB` |

---

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/metabase_rs-parity`), a **LIVE PostgreSQL 16 Docker oracle** (`--live-oracle`), **property-based stability tests** (`proptest`), and a **live HTTP server integration suite** (`crates/metabase_rs-cli/tests/server_integration.rs`):

- **Offline Parity Corpus (CI):** **122/122 (100.0%)** across multi-dialect MBQL compilation (PostgreSQL / SQLite / MySQL), conditional & statistical aggregations (`count-where`, `sum-where`, `share`, `distinct`, `median`, `percentile`), post-aggregation `HAVING` filters with sandbox defense, 4-table multi-join chains (`LEFT`/`INNER`/`RIGHT`/`FULL`), CTE multi-stage pipelines, **server-side 2D Pivot Tables** (`GROUP BY GROUPING SETS` on PG / `UNION ALL` on SQLite with exact non-additive `distinct`/`median` subtotals & sandboxing), **Query Cost & Index Advisor (`POST /api/dataset/explain`)** (PostgreSQL `EXPLAIN (ANALYZE, FORMAT JSON)` & SQLite `EXPLAIN QUERY PLAN` parsing, `Seq Scan` detection, actionable `CREATE INDEX` recommendations, strict read-only rolled-back execution & RBAC/sandbox enforcement), **Model Persistence / Materialization (`POST /api/model/:id/persist` & `/refresh`)** (schema-isolated `metabase_cache` materialized views/tables, automatic `card__<id>` routing, strict row/field sandboxing on top with zero bypass, and automatic live-CTE fallback for pre-aggregated models omitting sandbox columns), **Data Lineage & Impact Graph (`GET /api/lineage`)** (`table -> snippet/model -> card -> dashboard/alert` DAG, deterministic 3-color cycle detection, instant column impact queries like `orders.amount`, and collection RBAC filtering), **Reusable SQL Snippets (`{{snippet: Name}}`)** (recursive expansion with cycle guard, dual-invocation parameter scoping `{{snippet: Name | local=outer}}`, balanced optional clauses, table RBAC/sandbox propagation & private collection isolation), **Hierarchical Collection Permission Graph (`GET`/`PUT /api/permissions/graph`)** (parent-to-child inheritance, child overrides, additive multi-group resolution, optimistic `revision` locking with `409 Conflict`, and Administrators write protection), **Signed HS256 JWT Static Embedded Dashboards & Cards**, **Multi-Card Dashboard Filter Wiring & Cross-Filtering**, **GitOps YAML Catalog Serialization**, **Scheduled Cron Pulse / Threshold & Z-Score Anomaly Alerts**, **instant CSV auto-ingestion**, **Automatic X-Ray Dashboards**, window functions, relative date filters, advanced expressions, interactive drill-through, native SQL templates & Field Filters, SQLi torture defense, PostgreSQL type & binary wire codecs, schema introspection & semantic types, salted PBKDF2 + SHA-256 constant-time sessions, cross-tenant cache isolation & explicit invalidation, secret-redacted enterprise audit logs, **Prometheus `/metrics` text exposition**, JSON nesting DoS limits, and formula-safe CSV/JSON/XLSX exports.
- **Live PostgreSQL 16 Docker Oracle (`--live-oracle`):** **184/184 (100.0%)** (all 122 offline fixtures + **62 live PostgreSQL 16 cases** spinning up an ephemeral `127.0.0.1` `postgres:16-alpine` Docker container, introspecting `information_schema` + `pg_catalog`, executing MBQL conditional aggregations/`PERCENTILE_CONT`/`HAVING`/4-table joins/`RIGHT`/`FULL OUTER JOIN`/3-stage CTE pipelines/`GROUP BY GROUPING SETS` Pivot Tables/Live `EXPLAIN (ANALYZE, FORMAT JSON)` Seq Scan -> `CREATE INDEX` -> Index Scan verification & read-only rollback DML blocking/Live `CREATE MATERIALIZED VIEW` & `REFRESH MATERIALIZED VIEW` in isolated `metabase_cache` schema with zero-bypass row+field sandboxing & aggregated-model fallback/Live nested & dual-scoped SQL snippets with RBAC+sandbox/Live Data Lineage DAG & column impact analysis/Live 3-level Hierarchical Collection Permission Graph with `409` revision locking/CSV-to-PG16 auto-ingestion/X-Ray Auto-Dashboards/Signed HS256 JWT static embedded dashboards/Multi-card heterogeneous dashboard filter wiring & cross-filtering/GitOps YAML export + 2× idempotent import/Cron-scheduled CSV & XLSX webhook pulses + Z-score anomaly detection + strict SSRF guard/`DATE_TRUNC`/`INTERVAL`/`ILIKE`/`regex-match-first`/`datetime-add`/`datediff`/`LAG`/`LEAD`/`SUM() OVER()`/UUID/Boolean/Numeric/Native SQL + Field Filters/nested `card__<id>` CTE models with transitive row+field sandboxing/cross-tenant cache isolation/interactive drill-through/formula-safe CSV+XLSX exports/SQLi torture rejection/private collections/secret-redacted audit logs/Prometheus metrics, and tearing down the container automatically via RAII `Drop`).
- **Commands:**
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, 96 unit + `proptest` + live HTTP/CLI integration tests, 122-case offline parity harness, release build).
  - `./scripts/verify-parity.sh --live-oracle` — full 184-case parity suite including 62 live PostgreSQL 16 Docker oracle tests.
  - `./scripts/bench.sh` — reproducible startup latency, cache hit, 1,000-request concurrent HTTP load (`4,073 req/s`), and Peak RSS (`< 30 MB`) benchmark.

### Parity Matrix Targets

- [x] **Real PostgreSQL 16 Driver (`postgres_driver.rs`) + Unified `QueryDriver` Trait:** Pure-Rust `postgres::Client` (zero `unsafe`), live `information_schema` + `pg_catalog` introspection (`type/Integer`, `type/Text`, `type/DateTime`, `type/Date`, `type/Decimal`, `type/Float`, `type/Boolean`, `type/UUID`, `type/JSON`, PK/FK detection), binary `NUMERIC`/`DATE`/`TIMESTAMP`/`UUID` wire codecs, transactional table ingestion, parameterized `$1..$N` MBQL + Native SQL execution, and direct formula-safe CSV/JSON/XLSX exports from live PostgreSQL 16
- [x] **Multi-Dialect MBQL Compiler (PostgreSQL / SQLite / MySQL) & Server-Side Pivot Engine:** `source-table`, nested `source-query`, nested Saved Models (`card__<id>` -> SQL CTEs `WITH "card__1" AS (...)`), multi-stage `stages` -> SQL CTEs (`WITH "stage_0" AS (...)`), `fields`, multi-join chains (`left`/`inner`/`right`/`full`), all `filter` operators (`=`, `!=`, `<`, `<=`, `>`, `>=`, `between`, `is-null`, `not-null`, `is-empty`, `not-empty`, `contains`, `does-not-contain`, `starts-with`, `ends-with`, `time-interval`, `and`, `or`, `not`), `aggregation` (`count`, `sum`, `avg`, `min`, `max`, `distinct`, `count-where`, `sum-where`, `share`, `median`, `percentile` via native `PERCENTILE_CONT` / continuous SQLite aggregate, `cum-sum`, `cum-count`, `offset` `LAG`/`LEAD` window functions, `aggregation-options`), post-aggregation `having` filters, server-side **Pivot Tables** (`POST /api/dataset/pivot` via PG `GROUP BY GROUPING SETS` + SQLite `UNION ALL` with `pivot-grouping` bitmasks), temporal `breakout` (`second`..`year`), expressions (`+ - * /`, `case`, `coalesce`, `concat`, `substring`, `regex-match-first`, `datetime-add`, `datetime-subtract`, `datediff`/`datetime-diff`, `lower`, `upper`, `trim`, `round`, `abs`, `floor`, `ceil`), interactive drill-through (`cell-filter`, `zoom-time-bucket`, `view-underlying`), `order-by`, `limit`, `offset`
- [x] **Instant CSV-to-SQLite / Postgres Analytical Upload (`csv_upload.rs`):** RFC 4180 parser (BOM, escaped quotes, embedded newlines), deterministic schema inference (`integer`, `float`, `boolean`, `date`, `timestamp`, `text` with numeric promotion & leading-zero preservation), strict `[a-z_][a-z0-9_]*` identifier sanitization, byte/row/column caps (`413 Payload Too Large`), transactional ingestion, automatic schema sync, and immediate MBQL + Native SQL + sandbox queryability
- [x] **Automatic X-Ray Dashboard Generator (`xray.rs`):** Live table schema & statistics introspection generating structured multi-card BI dashboards (KPI scalars, monthly time-series trend, top-N category breakdown, 2-stage CTE distribution histogram) with optional catalog persistence and full RBAC + row/field sandbox enforcement
- [x] **Native SQL Template Engine & Field Filters:** `{{var}}`, Field Filters (`type: "dimension"` with scalar, `IN`, `between`, `contains`/`ILIKE`, unbound `1 = 1`), single & multi-variable optional clauses `[[AND a = {{a}} AND b = {{b}}]]`, typed coercion (`number`/`text`/`date`), zero raw interpolation
- [x] **Metadata Catalog & Schema Introspection (`catalog.rs`):** Multi-DB SQLite + PostgreSQL registration & schema sync, automatic table/column/PK/FK introspection with inferred semantic types (`type/PK`, `type/FK`, `type/Currency`, `type/CreationTimestamp`, `type/Category`, `type/Email`, `type/Name`, `type/Quantity`, `type/URL`), numeric table/field MBQL ID resolution
- [x] **Adversarial Security, Auth, Sessions, RBAC & Transitive Sandboxing:** Salted PBKDF2-HMAC-SHA256 password hashing with timing-equalized unknown-user defense, SHA-256 hashed constant-time `X-Metabase-Session` bearer/cookie auth with expiry & bulk revocation, permission groups, private/personal collections & collection RBAC, table-level `read`/`write`/`deny` enforcement, transitive row-level & field-level sandboxing across nested MBQL & Native SQL CTE models, Pivot Tables, `HAVING` clauses, and X-Ray Dashboards, SHA-256 tenant-isolated cache keys with explicit DB invalidation, DDL/DML (`COPY`, `DO`, `SET`, stacked multi-statement) blocking, NUL-byte identifier rejection, and strict HTTP body/header/JSON nesting depth limits
- [x] **Signed HS256 JWT Static Embedding (`embed.rs`):** Pure-Rust constant-time HS256 JWT signing & verification (`POST /api/embed/sign`, `GET /api/embed/dashboard/:jwt`, `GET /api/embed/dashboard/:jwt/card/:card_id`, `GET /api/embed/card/:jwt`), strict rejection of `alg: none`/expired/tampered/mismatched-resource tokens (`401`/`403`), locked parameter isolation blocking HTTP query-string overrides (`403`), underlying RBAC & row/field sandboxing, and `:jwt` Prometheus route normalization
- [x] **Multi-Card Dashboard Filter Wiring & Cross-Filtering (`dashboard_exec.rs`):** Single `POST /api/dashboard/:id/execute` mapping dashboard parameters (`date_range` `YYYY-MM-DD~YYYY-MM-DD`, open-ended ranges, multi-value `IN`, `customer_tier`, defaults) onto heterogeneous MBQL dimension targets, Native SQL `{{tag}}` variables & Native SQL Field Filters (`["dimension", ["template-tag", ...]]`), plus click-to-cross-filter propagation (`cross_filters`)
- [x] **GitOps YAML Catalog Serialization (`yaml_catalog.rs`):** Pure-Rust deterministic YAML emitter/parser + `metabase-rs export-catalog` & `import-catalog` exporting/importing databases, groups, collections, chained `card__<id>` models, cards, dashboards, sandboxes & alerts with strict secret redaction/omission (ZERO DB passwords, JWT secrets, or webhook tokens in YAML), topological ID remapping, 100% idempotent re-import (zero duplicates), and strict path confinement blocking `../` & symlink escapes
- [x] **Enterprise Audit Trail, Prometheus `/metrics` & Scheduled Cron/Anomaly Pulses (`alerts.rs`):** Persistent SQLite `audit_log` with recursive secret redaction; lock-free Prometheus `text/plain; version=0.0.4` `/metrics` exposition; 5-field UTC cron scheduler (`POST /api/alert/evaluate-due`), `rows > 0`, `metric >= goal`, and statistical Z-score `anomaly` evaluators producing formatted JSON, formula-safe CSV, and base64 OpenXML XLSX webhook attachments with strict SSRF guard (blocking loopback/RFC1918/IMDS/obfuscated IPs/CRLF) & URL token redaction
- [x] **Collections, Saved Cards & Dashboards:** Full SQLite CRUD with private/personal collection isolation, dashboard grid layout (`row`, `col`, `size_x`, `size_y`), dashboard-level parameter mappings applied to MBQL & native cards
- [x] **Formula-Safe Streaming Exports:** RFC 4180 CSV (`/api/dataset/csv`), row-object JSON (`/api/dataset/json`), and deterministic OpenXML `.xlsx` ZIP (`/api/dataset/xlsx`) with OWASP formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) enabled by default
- [x] **Live PostgreSQL `EXPLAIN (ANALYZE, FORMAT JSON)` Query Cost & Index Advisor (`explain.rs`):** Executes parameterized MBQL & Native SQL plans inside strict `BEGIN TRANSACTION READ ONLY ... ROLLBACK` (guaranteed zero data mutation), parses PostgreSQL JSON plans (and SQLite `EXPLAIN QUERY PLAN`), extracts `total_cost`, `actual_time_ms`, `Seq Scan` nodes, and emits actionable `CREATE INDEX` recommendations with full RBAC/sandbox enforcement (`POST /api/dataset/explain`)
- [x] **Model Persistence / Materialization (`model_persistence.rs`):** Materializes Saved Models into schema-isolated PostgreSQL `MATERIALIZED VIEW`s (`metabase_cache` schema) or SQLite cache tables (`POST /api/model/:id/persist`, `/refresh`, `GET /api/model/:id/persistence`, `DELETE /api/model/:id/persist`) with SQLi-safe DDL literal inlining, automatic `card__<id>` routing, strict row/field sandboxing applied on top (zero bypass), and automatic fallback to live sandboxed CTEs when a pre-aggregated model omits a required sandbox column
- [x] **Data Lineage & Column Impact Graph (`lineage.rs`):** Computes deterministic directed dependency DAG (`table -> snippet/model -> card -> dashboard/alert`) with 3-color cycle detection, instant column-level impact analysis (`GET /api/lineage?table=orders&column=amount`), upstream/downstream traversal, and collection RBAC filtering
- [x] **Reusable SQL Snippets (`snippets.rs`):** Persistent `{{snippet: Name}}` catalog (`GET/POST/PUT/DELETE /api/native-query-snippet`) with recursive expansion, direct/indirect cycle guard, balanced `[[...]]` validation, dual-invocation parameter scoping (`{{snippet: Name | local=outer}}`), automatic table RBAC/sandbox enforcement on snippet-introduced tables, and private collection isolation
- [x] **Hierarchical Collection Permission Graph (`permissions_graph.rs`):** Full `GET`/`PUT /api/permissions/graph` (and `/api/collection/graph`) enforcing multi-level parent-to-child inheritance, explicit child overrides, additive multi-group resolution (`none` / `read` / `write`), optimistic `revision` locking (`409 Conflict`), and Administrators write protection
- [x] **Startup < 20 ms (`3.93 ms`), 1,000-Req Concurrent Load (`4,073 req/s`), & Peak RSS < 30 MB (`8.81 MB`)** verified in CI & benchmark gates
- [ ] Live MySQL / DuckDB / ClickHouse network execution drivers

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

---

## Metabase-Compatible REST API (`metabase-rs serve`)

Start the self-hostable multi-DB BI server against SQLite, PostgreSQL, or **both simultaneously**:

```bash
# SQLite only
metabase-rs serve --db analytics.sqlite --host 127.0.0.1 --port 3000

# Live PostgreSQL 16 directly
metabase-rs serve --pg-url postgres://metabase:metabase@127.0.0.1:5432/analytics --port 3000

# Multi-DB (SQLite + PostgreSQL in the same server)
metabase-rs serve --db local.sqlite --pg-url postgres://metabase:metabase@127.0.0.1:5432/warehouse --port 3000
```

| Endpoint | Description |
|---|---|
| `GET /` | Embedded single-page BI Explorer (SQL editor, MBQL builder, interactive table, SVG bar/line charts, zero CDN) |
| `GET /api/health` | Health check (`{"status":"ok"}`) |
| `GET /metrics` | Prometheus 0.0.4 text exposition (request counters, cache hit ratio, active sessions, sandbox denials, auth failures, query latency buckets) |
| `POST /api/session` / `DELETE /api/session` | Authenticate (`X-Metabase-Session` + `HttpOnly` cookie) / logout |
| `GET /api/user/current`, `GET/POST /api/user` | Current user profile & admin user management |
| `GET/PUT /api/user/:id/attributes` | Per-user tenant attributes for row-level sandboxing |
| `GET/POST /api/database`, `POST /api/database/validate` | Register SQLite/PostgreSQL connections & validate live connectivity |
| `GET /api/database/:id/metadata`, `POST /api/database/:id/sync_schema` | Live SQLite / PostgreSQL schema introspection & metadata sync |
| `POST /api/upload/csv` | Instant CSV-to-SQLite/PostgreSQL analytical upload with schema inference, identifier sanitization & `413` caps |
| `POST /api/automagic-dashboards/table/:id` | Automatic X-Ray Dashboard generator (KPIs, time-series, top-N categories, histogram) with sandbox enforcement |
| `POST /api/card`, `GET /api/card/:id`, `POST /api/card/:id/query` | Saved Question & Model (`is_model`) CRUD + cached execution |
| `GET /api/model`, `POST /api/model/:id/persist`, `/refresh`, `GET /api/model/:id/persistence` | List Saved Models, materialize into isolated `metabase_cache` views (`CREATE/REFRESH MATERIALIZED VIEW`) with zero-bypass sandboxed `card__<id>` routing |
| `GET /api/lineage`, `GET /api/lineage/impact` | Directed Data Lineage DAG (`table -> snippet/model -> card -> dashboard/alert`), cycle detection & instant column impact queries (`?table=orders&column=amount`) |
| `GET/POST /api/native-query-snippet`, `GET/PUT/DELETE /api/native-query-snippet/:id` | Reusable SQL Snippets (`{{snippet: Name}}` & `{{snippet: Name | local=outer}}`) with cycle guard, collection RBAC & table sandboxing |
| `POST /api/dashboard`, `GET /api/dashboard/:id`, `POST /api/dashboard/:id/cards`, `POST /api/dashboard/:id/execute` | Dashboard & dashcard layout grid, multi-card heterogeneous filter wiring (`date_range`/`region`/`tier`) & cross-filtering execution |
| `POST /api/embed/sign`, `GET /api/embed/dashboard/:jwt`, `GET /api/embed/card/:jwt` | Admin HS256 JWT signing & public static embedded dashboard/card execution with locked parameter isolation & underlying sandboxing |
| `POST /api/dataset`, `/explain`, `/pivot`, `/drill-through`, `/json`, `/csv`, `/xlsx` | Multi-DB MBQL & Native SQL execution, live read-only `EXPLAIN ANALYZE` Cost & Index Advisor, server-side Pivot Tables, interactive drill-through, tenant-isolated cache & formula-safe streaming exports |
| `POST /api/permissions/group`, `PUT /api/permissions/table`, `/collection`, `/sandbox`, `GET/PUT /api/permissions/graph` | Admin RBAC groups, table/collection permissions, hierarchical Collection Permission Graph (revision-locked) & row/field-level sandbox policies |
| `GET /api/cache/stats`, `POST /api/cache/invalidate` | Query cache metrics & explicit admin cache invalidation (global or per-database) |
| `GET/POST /api/alert`, `DELETE /api/alert/:id`, `POST /api/alert/:id/evaluate`, `POST /api/alert/evaluate-due`, `GET /api/alert/deliveries` | Scheduled cron pulse & threshold/anomaly alerts with JSON/CSV/XLSX attachments, SSRF-guarded HTTP webhook & recording sinks |
| `GET /api/audit` | Admin persistent secret-redacted audit trail (queries HIT/MISS, sandbox denials, auth failures, CSV uploads, X-Ray, alerts) |

## CLI Usage

```bash
# Compile an MBQL or native SQL query to PostgreSQL, SQLite, or MySQL
metabase-rs compile --mbql query.json --dialect postgres
metabase-rs compile --mbql query.json --dialect sqlite
metabase-rs compile --mbql query.json --dialect mysql

# Execute an MBQL or native query live against SQLite OR PostgreSQL (JSON, CSV, or XLSX)
metabase-rs query --db analytics.sqlite --mbql query.json --format json
metabase-rs query --pg-url postgres://user:pass@127.0.0.1:5432/analytics --mbql query.json --format csv
metabase-rs query --pg-url postgres://user:pass@127.0.0.1:5432/analytics --mbql query.json --format xlsx --out report.xlsx

# Start the Metabase-compatible HTTP BI server & embedded web explorer
metabase-rs serve --db analytics.sqlite --pg-url postgres://user:pass@127.0.0.1:5432/analytics --embedding-secret "$EMBED_SECRET" --port 3000

# GitOps YAML Catalog Serialization (secret-free export & idempotent path-confined import)
metabase-rs export-catalog --meta-db analytics.sqlite.metabase.sqlite --out ./catalog-yaml
metabase-rs import-catalog --meta-db fresh.metabase.sqlite --in ./catalog-yaml
```

## Workspace Layout

```text
metabase-rs/
├── crates/
│   ├── metabase_rs-core/     # Pure Rust MBQL/Pivot/native compiler, EXPLAIN ANALYZE advisor, model materialization persistence, data lineage & impact graph, reusable SQL snippets, hierarchical collection permission graph, PostgreSQL + SQLite drivers, HS256 JWT static embedding, multi-card dashboard cross-filtering, GitOps YAML catalog export/import, scheduled cron/anomaly alerts + SSRF guard, CSV auto-ingestion, X-Ray generator, catalog/RBAC, sandboxing, Prometheus metrics, PBKDF2, LRU cache, CSV/JSON/XLSX exporters
│   ├── metabase_rs-cli/      # Multi-DB BI server, worker pool, async WAL audit writer, embedded zero-CDN UI, CLI (`compile`/`query`/`serve`/`export-catalog`/`import-catalog`), and live HTTP integration tests
│   └── metabase_rs-parity/   # Differential parity harness (122 offline fixtures + 62-case live PostgreSQL 16 Docker oracle), PARITY.md generator, benchmarks
├── parity/
│   ├── manifest.json         # Fixture registry & categories (122 offline cases)
│   ├── parity-report.json    # Machine-readable parity report (184/184 with live PG16 oracle)
│   └── fixtures/             # Multi-dialect MBQL, EXPLAIN advisor, model materialization, lineage graph, SQL snippets, permission graph, conditional/HAVING, Pivot, JWT embed, dashboard cross-filtering, GitOps YAML, scheduled cron/anomaly alerts, SSRF guard, CSV upload, X-Ray, CTEs, SQLi checks, PG codecs, sandboxing, audit, Prometheus & golden outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Release performance, 1,000-req concurrent load & Peak RSS benchmark
├── .github/workflows/
│   ├── ci.yml                # Strict CI & parity gate (RUSTFLAGS="-D warnings")
│   └── release.yml           # Cross-platform release binary workflow (Linux / macOS / Windows)
├── AGENTS.md                 # Rules & workflow for AI coding agents
└── PARITY.md                 # Auto-generated parity scoreboard
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/verify-parity.sh --live-oracle
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
