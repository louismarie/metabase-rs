    # metabase-rs

    > **Independent clean-room Rust reimplementation targeting compatibility with metabase/metabase (Clojure/JVM).**
    > Not affiliated with or endorsed by the upstream project or trademark holders.

    Low-memory Rust BI server compatible with Metabase MBQL queries, dashboards, and REST API contracts.
    **Why:** Metabase's Clojure/JVM stack takes 30-60s to boot and consumes 2-4 GB RAM at idle per tenant.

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

    - **Oracle:** SQL compilation & query-result oracle (Postgres/SQLite) + Metabase REST API JSON schema/response parity (`/api/card`, `/api/dataset`, `/api/dashboard`, `/api/database`)
    - **Modes:**
      - `cargo run -p metabase_rs-parity -- verify` — runs the Rust engine against all recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
      - `cargo run -p metabase_rs-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
      - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness).
      - `./scripts/bench.sh` — reproducible latency and peak-RSS comparison against upstream.

    ### Parity Matrix Targets

    - [ ] MBQL (Metabase Query Language) JSON -> dialect-accurate SQL compilation (PostgreSQL, MySQL, SQLite, DuckDB)
- [ ] Native SQL template tags (`{{var}}`, optional clauses `[[AND col = {{var}}]]`, field filters)
- [ ] Query execution result shape (`data.rows`, `data.cols`, `row_count`, `status`) matching `/api/dataset`
- [ ] Dashboard cards, parameters, collections, and RBAC permission filtering
- [ ] Export parity: CSV, JSON, XLSX streaming without OOM
- [ ] Startup < 100 ms and idle RSS < 50 MB verified in benchmark gate

    See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

    ## Workspace Layout

    ```text
    metabase-rs/
    ├── crates/
    │   ├── metabase_rs-core/     # Pure Rust engine + unit tests + proptest fuzzing
    │   ├── metabase_rs-cli/      # Drop-in CLI binary (`metabase-rs`)
    │   └── metabase_rs-parity/   # Differential oracle runner, normalizers, PARITY.md generator
    ├── parity/
    │   ├── manifest.json          # Fixture registry, categories, tolerances
    │   └── fixtures/              # Real inputs & golden oracle outputs
    ├── scripts/
    │   ├── verify-parity.sh       # Complete verification gate (used by CI & agents)
    │   └── bench.sh               # Upstream vs Rust performance & RSS benchmark
    ├── AGENTS.md                  # Rules & workflow for AI coding agents
    ├── PARITY.md                  # Auto-generated parity scoreboard
    └── .github/workflows/ci.yml   # Automated CI gate
    ```

    ## Quickstart

    ```bash
    cargo test --workspace
    ./scripts/verify-parity.sh
    ```

    ## License

    [MIT](./LICENSE)
