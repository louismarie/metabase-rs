# metabase-rs

> **Independent clean-room Rust reimplementation targeting compatibility with metabase/metabase (Clojure/JVM).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-memory Rust BI query engine and REST API server compatible with Metabase MBQL queries, parameterized native SQL templates, live SQLite execution, and `/api/dataset` JSON/CSV contracts.
**Why:** Metabase's Clojure/JVM stack takes 30-60s to boot and consumes 2-4 GB RAM at idle per tenant. `metabase-rs` boots in **~3 ms**, compiles & executes BI queries in **~114 µs/case avg**, and runs in **~5 MB peak RSS**.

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

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/metabase_rs-parity`) and **property-based stability tests** (`proptest`):

- **Current Parity Score:** **16/16 (100.0%)** across multi-dialect MBQL compilation, parameterized native SQL, SQL-injection safety, live SQLite `/api/dataset` execution, and CSV/JSON exports (see [PARITY.md](./PARITY.md)).
- **Benchmarks (`./scripts/bench.sh`, release build):**
  - **CLI cold startup:** `~3 ms`
  - **100 full parity iterations (1,600 case runs including live SQLite seeding & execution):** `182.7 ms` (`1.83 ms/iter`, `114.2 µs/case avg`)
  - **Peak RSS (`VmHWM`):** `5.04 MB`
- **Oracle:** SQL compilation & query-result oracle (PostgreSQL / SQLite / MySQL) + Metabase REST API JSON schema/response parity (`/api/health`, `/api/dataset`, `/api/dataset/csv`, `/api/dataset/json`)
- **Modes:**
  - `cargo run -p metabase_rs-parity -- verify` — runs the Rust engine against all recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p metabase_rs-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, 38 unit + `proptest` tests, 16-case parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and peak-RSS benchmark.

### Parity Matrix Targets

- [x] MBQL (Metabase Query Language) JSON -> dialect-accurate parameterized SQL compilation (PostgreSQL `$1`, SQLite `?`, MySQL backticks + `?`): `source-table`, nested `source-query`, `fields`, `joins` (`left`/`inner`/`right`/`full`), all `filter` operators (`=`, `!=`, `<`, `<=`, `>`, `>=`, `between`, `is-null`, `not-null`, `contains`, `starts-with`, `ends-with`, `and`, `or`, `not`), `aggregation` (`count`, `sum`, `avg`, `min`, `max`, `distinct`, `cum-sum`, `cum-count`, `aggregation-options`), temporal `breakout` (`day`, `week`, `month`, `quarter`, `year`), `expressions` (`+ - * /`), `order-by`, `limit`
- [x] Native SQL template tags (`{{var}}`, single & multi-variable optional clauses `[[AND a = {{a}} AND b = {{b}}]]`, `type: number|text|date` coercion, zero raw string interpolation)
- [x] Live SQLite query execution & Metabase `/api/dataset` JSON response contract (`data.rows`, `data.cols`, `row_count`, `status: "completed"`, `running_time`) + lightweight HTTP server (`/api/health`, `/api/dataset`, `/api/dataset/csv`, `/api/dataset/json`)
- [x] Streaming export parity: RFC 4180 CSV (`/api/dataset/csv`) and row-object JSON (`/api/dataset/json`)
- [x] Startup < 100 ms (`~3 ms`) and idle/peak RSS < 50 MB (`~5.04 MB`) verified in benchmark gate
- [ ] Dashboard cards, parameters, collections, and RBAC permission filtering
- [ ] DuckDB dialect & streaming XLSX exporter

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Compile an MBQL or native SQL query to PostgreSQL, SQLite, or MySQL
metabase-rs compile --mbql query.json --dialect postgres
metabase-rs compile --mbql query.json --dialect sqlite
metabase-rs compile --mbql query.json --dialect mysql

# Execute an MBQL or native query live against a SQLite database
metabase-rs query --db analytics.sqlite --mbql query.json --format json
metabase-rs query --db analytics.sqlite --mbql query.json --format csv

# Start the lightweight Metabase-compatible HTTP API server
metabase-rs serve --db analytics.sqlite --port 3000
# GET  http://127.0.0.1:3000/api/health
# POST http://127.0.0.1:3000/api/dataset
# POST http://127.0.0.1:3000/api/dataset/csv
# POST http://127.0.0.1:3000/api/dataset/json
```

## Workspace Layout

```text
metabase-rs/
├── crates/
│   ├── metabase_rs-core/     # Pure Rust MBQL/native compiler, SQLite engine, exporters + unit/proptest suite
│   ├── metabase_rs-cli/      # Drop-in CLI & HTTP server binary (`metabase-rs`)
│   └── metabase_rs-parity/   # Differential oracle runner, normalizers, PARITY.md generator, benchmarks
├── parity/
│   ├── manifest.json         # Fixture registry & categories (16 cases)
│   ├── parity-report.json    # Machine-readable parity report
│   └── fixtures/             # Realistic BI inputs, SQLi checks & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Release performance & peak RSS benchmark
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
