# metabase-rs

> **Independent clean-room Rust reimplementation targeting compatibility with metabase/metabase (Clojure/JVM).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-memory, self-hostable Rust BI server and query engine compatible with Metabase MBQL queries, parameterized native SQL templates & Field Filters, **live PostgreSQL 16 + SQLite multi-database execution & schema introspection**, salted PBKDF2 authentication with SHA-256 constant-time sessions, table-level & private-collection RBAC, **nested `card__<id>` SQL CTE models with transitive row/field tenant sandboxing**, interactive drill-through, tenant-isolated LRU/TTL query caching, Saved Cards & Dashboards, **Alerts/Pulses with webhook/email delivery**, persistent audit logging, an embedded zero-CDN web BI explorer, and formula-safe streaming CSV/JSON/XLSX exports.

**Why:** Metabase's Clojure/JVM stack takes **30–60 s** to boot and consumes **2–4 GB RAM** at idle per tenant. `metabase-rs` boots in **3.44 ms**, serves cached `/api/dataset` responses in **0.179 ms over TCP**, handles **200 concurrent `/api/dataset` + `/api/dashboard/:id` requests in 30.68 ms (`p50 = 0.498 ms`, `p95 = 0.989 ms`)**, and runs a full authenticated multi-DB BI server in **7.34 MB peak RSS** (**>270× smaller memory footprint**).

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
| **CLI cold startup** | `2 ms` | ~15–30 s | **>7,500× faster** |
| **HTTP BI server startup (existing catalog)** | `3.44 ms` | 30,000–60,000 ms | **>8,700× faster** |
| **Live HTTP `/api/dataset` (cache MISS)** | `1.11 ms` | ~15–80 ms | **>13× faster** |
| **Live HTTP `/api/dataset` (cache HIT, 100× TCP avg)** | **`0.179 ms`** | ~5–20 ms | **>27× faster** |
| **200 concurrent `/api/dataset` + `/api/dashboard/:id` requests** | **`30.68 ms` (`p50 = 0.498 ms`, `p95 = 0.989 ms`)** | ~500–2,000 ms | **>16× faster** |
| **Live HTTP BI server Peak RSS (`VmHWM`)** | **`7.34 MB`** | 2,000–4,000 MB | **>270× less RAM** |
| **100× full parity corpus (6,200 case runs incl. SQLite + PBKDF2 + RBAC + Transitive Sandboxing + Alerts + XLSX)** | `32.37 s` (`323.7 ms/iter`) | — | Peak RSS `7.32 MB` |

---

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/metabase_rs-parity`), a **LIVE PostgreSQL 16 Docker oracle** (`--live-oracle`), **property-based stability tests** (`proptest`), and a **live HTTP server integration suite** (`crates/metabase_rs-cli/tests/server_integration.rs`):

- **Offline Parity Corpus (CI):** **62/62 (100.0%)** across multi-dialect MBQL compilation (PostgreSQL / SQLite / MySQL), CTE multi-stage pipelines, window functions (`cum-sum`, `cum-count`, `offset` `LAG`/`LEAD`), relative date filters, advanced expressions (`case`, `coalesce`, `concat`, `substring`, `regex-match-first`, `datetime-add`, `datediff`/`datetime-diff`, `lower`, `upper`), interactive drill-through (`zoom-time-bucket`, `cell-filter`, `view-underlying`), native SQL templates & Field Filters (`type: "dimension"`), SQLi torture defense, PostgreSQL type & binary wire codecs, schema introspection & semantic types, salted PBKDF2 + SHA-256 constant-time sessions, table-level & private-collection RBAC, multi-level nested `card__<id>` SQL CTE models with transitive row/field sandboxing, cross-tenant cache isolation & explicit invalidation, Alerts/Pulses, audit logs, Cards & Dashboards with parameter mappings, JSON nesting DoS limits, and formula-safe CSV/JSON/XLSX exports.
- **Live PostgreSQL 16 Docker Oracle (`--live-oracle`):** **88/88 (100.0%)** (all 62 offline fixtures + **26 live PostgreSQL 16 cases** spinning up an ephemeral `127.0.0.1` `postgres:16-alpine` Docker container, introspecting `information_schema` + `pg_catalog`, executing MBQL joins/CTEs/`DATE_TRUNC`/`INTERVAL`/`ILIKE`/`regex-match-first`/`datetime-add`/`datediff`/`LAG`/`LEAD`/`SUM() OVER()`/UUID/Boolean/Numeric/Native SQL + Field Filters/nested `card__<id>` CTE models with transitive row+field sandboxing/cross-tenant cache isolation/interactive drill-through/formula-safe CSV+XLSX exports/SQLi torture rejection/private collections/Alerts, and tearing down the container automatically via RAII `Drop`).
- **Commands:**
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, 72 unit + `proptest` + live HTTP integration tests, 62-case offline parity harness, release build).
  - `cargo run -p metabase_rs-parity -- verify --strict --live-oracle` — full 88-case parity suite including 26 live PostgreSQL 16 Docker oracle tests.
  - `./scripts/bench.sh` — reproducible startup latency, cache hit, 200-request concurrent load (`p50 < 1 ms`), and Peak RSS (`< 30 MB`) benchmark.

### Parity Matrix Targets

- [x] **Real PostgreSQL 16 Driver (`postgres_driver.rs`) + Unified `QueryDriver` Trait:** Pure-Rust `postgres::Client` (zero `unsafe`), live `information_schema` + `pg_catalog` introspection (`type/Integer`, `type/Text`, `type/DateTime`, `type/Date`, `type/Decimal`, `type/Float`, `type/Boolean`, `type/UUID`, `type/JSON`, PK/FK detection), binary `NUMERIC`/`DATE`/`TIMESTAMP`/`UUID` wire codecs, parameterized `$1..$N` MBQL + Native SQL execution, and direct formula-safe CSV/JSON/XLSX exports from live PostgreSQL 16
- [x] **Multi-Dialect MBQL Compiler (PostgreSQL / SQLite / MySQL):** `source-table`, nested `source-query`, nested Saved Models (`card__<id>` -> SQL CTEs `WITH "card__1" AS (...)`), multi-stage `stages` -> SQL CTEs (`WITH "stage_0" AS (...)`), `fields`, `joins` (`left`/`inner`/`right`/`full`), all `filter` operators (`=`, `!=`, `<`, `<=`, `>`, `>=`, `between`, `is-null`, `not-null`, `is-empty`, `not-empty`, `contains`, `does-not-contain`, `starts-with`, `ends-with`, `time-interval`, `and`, `or`, `not`), `aggregation` (`count`, `sum`, `avg`, `min`, `max`, `distinct`, `cum-sum`, `cum-count`, `offset` `LAG`/`LEAD` window functions, `aggregation-options`), temporal `breakout` (`second`..`year`), expressions (`+ - * /`, `case`, `coalesce`, `concat`, `substring`, `regex-match-first`, `datetime-add`, `datetime-subtract`, `datediff`/`datetime-diff`, `lower`, `upper`, `trim`, `round`, `abs`, `floor`, `ceil`), interactive drill-through (`cell-filter`, `zoom-time-bucket`, `view-underlying`), `order-by`, `limit`, `offset`
- [x] **Native SQL Template Engine & Field Filters:** `{{var}}`, Field Filters (`type: "dimension"` with scalar, `IN`, `between`, `contains`/`ILIKE`, unbound `1 = 1`), single & multi-variable optional clauses `[[AND a = {{a}} AND b = {{b}}]]`, typed coercion (`number`/`text`/`date`), zero raw interpolation
- [x] **Metadata Catalog & Schema Introspection (`catalog.rs`):** Multi-DB SQLite + PostgreSQL registration & schema sync, automatic table/column/PK/FK introspection with inferred semantic types (`type/PK`, `type/FK`, `type/Currency`, `type/CreationTimestamp`, `type/Category`, `type/Email`, `type/Name`, `type/Quantity`, `type/URL`), numeric table/field MBQL ID resolution
- [x] **Adversarial Security, Auth, Sessions, RBAC & Transitive Sandboxing:** Salted PBKDF2-HMAC-SHA256 password hashing with timing-equalized unknown-user defense, SHA-256 hashed constant-time `X-Metabase-Session` bearer/cookie auth with expiry & bulk revocation, permission groups, private/personal collections & collection RBAC, table-level `read`/`write`/`deny` enforcement, transitive row-level & field-level sandboxing across nested MBQL & Native SQL CTE models, SHA-256 tenant-isolated cache keys with explicit DB invalidation, DDL/DML (`COPY`, `DO`, `SET`, stacked multi-statement) blocking, NUL-byte identifier rejection, and strict HTTP body/header/JSON nesting depth limits
- [x] **Alerts / Pulses, Saved Models & Audit Log:** Saved Card threshold evaluator (`rows > 0` and `goal_value` comparisons) with recording & live HTTP webhook notification sinks, Saved Models (`is_model: true`) compiled via SQL CTEs (`source-table: "card__<id>"`) with cycle detection & transitive sandboxing, and persistent `audit_log` tracking logins, queries, RBAC denials, DB registrations, and alert triggers
- [x] **Collections, Saved Cards & Dashboards:** Full SQLite CRUD with private/personal collection isolation, dashboard grid layout (`row`, `col`, `size_x`, `size_y`), dashboard-level parameter mappings applied to MBQL & native cards
- [x] **Metabase-Compatible Multi-DB REST API + Embedded Zero-CDN BI UI + Pooled Concurrency + Tenant-Isolated LRU TTL Cache**
- [x] **Formula-Safe Streaming Exports:** RFC 4180 CSV (`/api/dataset/csv`), row-object JSON (`/api/dataset/json`), and deterministic OpenXML `.xlsx` ZIP (`/api/dataset/xlsx`) with OWASP formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) enabled by default
- [x] **Startup < 20 ms (`3.44 ms`), Cached Concurrent `p50 < 1 ms` (`0.498 ms`), & Peak RSS < 30 MB (`7.34 MB`)** verified in CI & benchmark gates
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
| `POST /api/session` / `DELETE /api/session` | Authenticate (`X-Metabase-Session` + `HttpOnly` cookie) / logout |
| `GET /api/user/current`, `GET/POST /api/user` | Current user profile & admin user management |
| `GET/PUT /api/user/:id/attributes` | Per-user tenant attributes for row-level sandboxing |
| `GET/POST /api/database`, `POST /api/database/validate` | Register SQLite/PostgreSQL connections & validate live connectivity |
| `GET /api/database/:id/metadata`, `POST /api/database/:id/sync_schema` | Live SQLite / PostgreSQL schema introspection & metadata sync |
| `POST /api/card`, `GET /api/card/:id`, `POST /api/card/:id/query` | Saved Question & Model (`is_model`) CRUD + cached execution |
| `GET /api/model` | List Saved Models reusable via `source-table: "card__<id>"` |
| `POST /api/dashboard`, `GET /api/dashboard/:id`, `POST /api/dashboard/:id/cards` | Dashboard & dashcard layout grid + parameter mapping CRUD |
| `POST /api/dataset`, `/drill-through`, `/json`, `/csv`, `/xlsx` | Multi-DB MBQL & Native SQL execution, interactive drill-through, tenant-isolated cache & formula-safe streaming exports |
| `POST /api/permissions/group`, `PUT /api/permissions/table`, `/collection`, `/sandbox` | Admin RBAC groups, table/collection permissions, and row/field-level sandbox policies |
| `GET /api/cache/stats`, `POST /api/cache/invalidate` | Query cache metrics & explicit admin cache invalidation (global or per-database) |
| `GET/POST /api/alert`, `DELETE /api/alert/:id`, `POST /api/alert/:id/evaluate`, `GET /api/alert/deliveries` | Alert/Pulse threshold rules, evaluation & HTTP webhook / recording delivery |
| `GET /api/audit` | Admin persistent audit trail (logins, queries, RBAC denials, DB changes, alerts) |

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
metabase-rs serve --db analytics.sqlite --pg-url postgres://user:pass@127.0.0.1:5432/analytics --port 3000
```

## Workspace Layout

```text
metabase-rs/
├── crates/
│   ├── metabase_rs-core/     # Pure Rust MBQL/native compiler, PostgreSQL + SQLite drivers, catalog/RBAC, sandboxing, alerts/pulses, PBKDF2, LRU cache, CSV/JSON/XLSX exporters
│   ├── metabase_rs-cli/      # Multi-DB BI server, worker pool, embedded zero-CDN UI, CLI, and live HTTP integration tests
│   └── metabase_rs-parity/   # Differential parity harness (62 offline fixtures + 26-case live PostgreSQL 16 Docker oracle), PARITY.md generator, benchmarks
├── parity/
│   ├── manifest.json         # Fixture registry & categories (62 offline cases)
│   ├── parity-report.json    # Machine-readable parity report
│   └── fixtures/             # Multi-dialect MBQL, CTEs, SQLi checks, PG codecs, sandboxing, alerts, models & golden outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Release performance, 200-req concurrent load & Peak RSS benchmark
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
cargo run -p metabase_rs-parity -- verify --strict --live-oracle
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
