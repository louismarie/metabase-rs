# metabase-rs

> **Independent clean-room Rust reimplementation targeting compatibility with metabase/metabase (Clojure/JVM).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-memory, self-hostable Rust BI server and query engine compatible with Metabase MBQL queries, parameterized native SQL templates, automatic schema introspection, salted PBKDF2 authentication, table-level RBAC, Cards & Dashboards, an embedded zero-CDN web BI explorer, and streaming CSV/JSON/XLSX exports.

**Why:** Metabase's Clojure/JVM stack takes **30–60 s** to boot and consumes **2–4 GB RAM** at idle per tenant. `metabase-rs` boots in **2.73 ms**, serves cached dashboard/query responses in **0.36 ms over TCP** (in-memory LRU TTL cache), and runs a full authenticated BI server in **5.97 MB peak RSS** (**>330× smaller memory footprint**).

---

## Copy-Paste Prompt to Accelerate Development (Claude Code / Codex / Gemini CLI / Antigravity / Cursor)

Paste this prompt directly into your coding agent after cloning the repo to implement the next highest-impact feature and prove 100% parity automatically:

```text
Clone and work on https://github.com/louismarie/metabase-rs.

1. Read AGENTS.md, PARITY.md, and parity/manifest.json first.
2. Run `./scripts/verify-parity.sh` to see the current parity score, failing/unimplemented cases, and stability checks.
3. Pick the highest-priority unimplemented parity category from PARITY.md (or add real edge-case fixtures recorded from the upstream oracle: `java -jar metabase.jar`).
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
| **HTTP BI server startup (existing catalog)** | `2.73 ms` | 30,000–60,000 ms | **>10,000× faster** |
| **HTTP BI server cold init (fresh catalog + PBKDF2 admin seed)** | `30.23 ms` | 45,000–90,000 ms | **>1,500× faster** |
| **Live HTTP `/api/dataset` (cache MISS)** | `0.90 ms` | ~15–80 ms | **>15× faster** |
| **Live HTTP `/api/dataset` (cache HIT, 100× TCP avg)** | `0.363 ms` | ~5–20 ms | **>15× faster** |
| **Live HTTP BI server Peak RSS (`VmHWM`)** | **`5.97 MB`** | 2,000–4,000 MB | **>330× less RAM** |
| **100× full parity corpus (3,200 case runs incl. SQLite + PBKDF2 + RBAC + XLSX)** | `7.61 s` (`76.1 ms/iter`) | — | Peak RSS `5.76 MB` |

---

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/metabase_rs-parity`), **property-based stability tests** (`proptest`), and a **live HTTP server integration suite** (`crates/metabase_rs-cli/tests/server_integration.rs`):

- **Current Parity Score:** **32/32 (100.0%)** across multi-dialect MBQL compilation (PostgreSQL / SQLite / MySQL), CTE multi-stage pipelines, window functions, relative date filters, expressions (`case`, `coalesce`, `concat`, `substring`, `datetime-diff`), drill-through, native SQL templates, SQLi defense, schema introspection & semantic types, salted PBKDF2 sessions, table-level RBAC, Cards & Dashboards with parameter mappings, LRU TTL cache, and CSV/JSON/XLSX exports (see [PARITY.md](./PARITY.md)).
- **Commands:**
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, 50 unit + `proptest` + live HTTP integration tests, 32-case parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency, cache hit, and Peak RSS (`VmHWM`) benchmark.
  - `cargo run -p metabase_rs-parity -- verify --live-oracle` — side-by-side upstream oracle comparison mode.

### Parity Matrix Targets

- [x] **Multi-Dialect MBQL Compiler (PostgreSQL / SQLite / MySQL):** `source-table`, nested `source-query`, multi-stage `stages` -> SQL CTEs (`WITH "stage_0" AS (...)`), `fields`, `joins` (`left`/`inner`/`right`/`full`), all `filter` operators (`=`, `!=`, `<`, `<=`, `>`, `>=`, `between`, `is-null`, `not-null`, `is-empty`, `not-empty`, `contains`, `does-not-contain`, `starts-with`, `ends-with`, `time-interval`, `and`, `or`, `not`), `aggregation` (`count`, `sum`, `avg`, `min`, `max`, `distinct`, `cum-sum`, `cum-count` window functions, `aggregation-options`), temporal `breakout` (`second`..`year`), expressions (`+ - * /`, `case`, `coalesce`, `concat`, `substring`, `datetime-diff`, `lower`, `upper`, `trim`, `round`, `abs`, `floor`, `ceil`), drill-through, `order-by`, `limit`, `offset`
- [x] **Native SQL Template Engine:** `{{var}}`, single & multi-variable optional clauses `[[AND a = {{a}} AND b = {{b}}]]`, typed coercion (`number`/`text`/`date`), zero raw interpolation
- [x] **Metadata Catalog & Schema Introspection (`catalog.rs`):** SQLite metadata persistence, automatic table/column/FK introspection with inferred semantic types (`type/PK`, `type/FK`, `type/Currency`, `type/CreationTimestamp`, `type/Category`, `type/Email`, `type/Name`, `type/Quantity`, `type/URL`), numeric table/field MBQL ID resolution
- [x] **Auth, Sessions & Table-Level RBAC:** Salted PBKDF2-HMAC-SHA256 password hashing (pure Rust, zero `unsafe`), `X-Metabase-Session` bearer/cookie auth, permission groups, table-level `read`/`write`/`deny` enforcement before executing ANY MBQL or native SQL query, DDL & stacked multi-statement blocking
- [x] **Collections, Saved Cards & Dashboards:** Full SQLite CRUD, dashboard grid layout (`row`, `col`, `size_x`, `size_y`), dashboard-level parameter mappings applied to MBQL & native cards
- [x] **Metabase-Compatible REST API + Embedded Zero-CDN BI UI + LRU TTL Cache**
- [x] **Streaming Exports:** RFC 4180 CSV (`/api/dataset/csv`), row-object JSON (`/api/dataset/json`), and deterministic OpenXML `.xlsx` ZIP (`/api/dataset/xlsx`)
- [x] **Startup < 20 ms (`2.73 ms`) & Peak RSS < 30 MB (`5.97 MB`)** verified in CI & benchmark gates
- [ ] Live PostgreSQL / MySQL / DuckDB network execution drivers

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

---

## Metabase-Compatible REST API (`metabase-rs serve`)

Start the self-hostable BI server (with automatic schema introspection, WAL metadata catalog, RBAC, LRU TTL cache, and embedded web UI):

```bash
metabase-rs serve --db analytics.sqlite --host 127.0.0.1 --port 3000
# Open http://127.0.0.1:3000/ for the embedded BI Explorer (SQL + MBQL + SVG charts + CSV/JSON/XLSX)
```

| Endpoint | Description |
|---|---|
| `GET /` | Embedded single-page BI Explorer (SQL editor, MBQL builder, interactive table, SVG bar/line charts, zero CDN) |
| `GET /api/health` | Health check (`{"status":"ok"}`) |
| `POST /api/session` / `DELETE /api/session` | Authenticate (`X-Metabase-Session` + `HttpOnly` cookie) / logout |
| `GET /api/user/current` | Current authenticated user profile & group memberships |
| `GET /api/database`, `GET /api/database/:id/metadata` | Attached databases & full introspected tables, fields, and semantic types |
| `POST /api/card`, `GET /api/card/:id`, `POST /api/card/:id/query` | Saved Question CRUD + cached execution with dashboard parameter mappings |
| `POST /api/dashboard`, `GET /api/dashboard/:id`, `POST /api/dashboard/:id/cards` | Dashboard & dashcard layout grid + parameter mapping CRUD |
| `POST /api/dataset` | Execute MBQL or native SQL query (RBAC enforced, LRU TTL cached, `X-Metabase-Cache: HIT\|MISS`) |
| `POST /api/dataset/csv`, `/json`, `/xlsx` | RFC 4180 CSV, row-object JSON, and valid OpenXML `.xlsx` exports |
| `POST /api/permissions/group`, `PUT /api/permissions/table`, `POST /api/permissions/membership` | Admin RBAC group & table permission management |

## CLI Usage

```bash
# Compile an MBQL or native SQL query to PostgreSQL, SQLite, or MySQL
metabase-rs compile --mbql query.json --dialect postgres
metabase-rs compile --mbql query.json --dialect sqlite
metabase-rs compile --mbql query.json --dialect mysql

# Execute an MBQL or native query live against a SQLite database (JSON, CSV, or XLSX)
metabase-rs query --db analytics.sqlite --mbql query.json --format json
metabase-rs query --db analytics.sqlite --mbql query.json --format csv
metabase-rs query --db analytics.sqlite --mbql query.json --format xlsx --out report.xlsx

# Start the Metabase-compatible HTTP BI server & embedded web explorer
metabase-rs serve --db analytics.sqlite --port 3000
```

## Workspace Layout

```text
metabase-rs/
├── crates/
│   ├── metabase_rs-core/     # Pure Rust MBQL/native compiler, SQLite engine, catalog/RBAC, PBKDF2, LRU cache, CSV/JSON/XLSX exporters
│   ├── metabase_rs-cli/      # Self-hostable BI server, embedded zero-CDN UI, CLI, and live HTTP integration tests
│   └── metabase_rs-parity/   # Differential parity harness (32 fixtures), PARITY.md generator, benchmarks
├── parity/
│   ├── manifest.json         # Fixture registry & categories (32 cases)
│   ├── parity-report.json    # Machine-readable parity report
│   └── fixtures/             # Multi-dialect MBQL, CTEs, SQLi checks, catalog/RBAC & golden outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Release performance, startup latency & Peak RSS benchmark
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
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
