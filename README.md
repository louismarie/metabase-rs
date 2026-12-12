# metabase-rs — Metabase MBQL to SQL compiler and BI server in Rust

[![CI and parity checks](https://github.com/louismarie/metabase-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/louismarie/metabase-rs/actions/workflows/ci.yml) · [CLI reference](REFERENCE.md) · [Compatibility report](PARITY.md) · [MIT license](LICENSE)

Inspect the SQL behind a Metabase query before it reaches your database. Compile MBQL for PostgreSQL, SQLite, MySQL, ClickHouse, BigQuery or Snowflake, and serve dashboards through a REST API.

**Compile 1,000 filters to PostgreSQL in 1.38 ms** on a GitHub Actions runner. Median of nine runs with the release binary.

[![MBQL to PostgreSQL benchmark. 10 filters in 0.80 ms, 100 filters in 0.82 ms, 1,000 filters in 1.38 ms.](benchmarks/latency.svg)](benchmarks/samples.json)

## Inspect a grouped query

With stable Rust and Cargo installed, run these commands in a POSIX shell.

```sh
git clone https://github.com/louismarie/metabase-rs.git
cd metabase-rs
cargo build --locked --release --bin metabase-rs
./target/release/metabase-rs compile --mbql parity/fixtures/01_mbql_aggregation.json --dialect postgres
```

Expect a grouped count and sum by country. The generated SQL uses `$1` for the status and the parameters contain `paid`.

[Test inputs](parity/fixtures/) · [More commands and examples](REFERENCE.md)

## Performance benchmark

The query counts orders matching a list of IDs joined by `OR`. The test verifies every bound parameter in order. It times SQL generation only, with no database connection.

| Input | Median | Min–max |
|:---|---:|---:|
| 10 filters | 0.80 ms | 0.76–0.85 ms |
| 100 filters | 0.82 ms | 0.81–0.86 ms |
| 1,000 filters | 1.38 ms | 1.34–1.68 ms |

[GitHub Actions run](https://github.com/louismarie/metabase-rs/actions/runs/49000226685) · [Raw timings](benchmarks/samples.json) · [Benchmark script](scripts/benchmark.py) · [Source at measurement](https://github.com/louismarie/metabase-rs/tree/93318dc34001d17c3cce94a112117e50ed9f3f15)

Measured on 2026-12-12 with Intel(R) Xeon(R) 6975P-C, Linux x86_64 and Rust 1.100.1. Each size gets one warm-up and nine timed processes. Elapsed time includes CLI startup, file I/O and output. Compilation, input generation and result checks happen outside the timer. Runner load and filesystem caching can affect results.

To repeat after building, use Python 3.9+ or [run the workflow](https://github.com/louismarie/metabase-rs/actions/workflows/benchmark.yml).

```sh
python3 scripts/benchmark.py
```

The script saves `samples.json` and `latency.svg` under `target/benchmark/`.

## Compatibility and limits

266 offline cases cover compilation, queries, serialization and dashboards. The recorded report adds 180 live PostgreSQL checks. Those database checks do not establish full Metabase REST API or UI compatibility.

[Browse test cases](parity/manifest.json) · [Read the results](PARITY.md) · [Verification script](scripts/verify-parity.sh)

This independent project has no affiliation with the upstream developers or trademark owners.
