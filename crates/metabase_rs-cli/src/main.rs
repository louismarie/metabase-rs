#![forbid(unsafe_code)]

mod server;
mod ui;

use clap::{Parser, Subcommand, ValueEnum};
use metabase_rs_core::{
    build_cohort_matrix_from_dataset, build_lineage_graph, compile_cohort_retention_all_dialects,
    compile_cohort_retention_standalone, compile_dataset_request, compile_mbql_all_dialects,
    dataset_to_csv, dataset_to_json, dataset_to_xlsx, export_catalog_to_yaml_dir,
    format_diff_summary, import_catalog_from_yaml_dir, serialize_apply_from_dir,
    serialize_diff_catalog_vs_dir, serialize_diff_dirs, serialize_export_to_dir,
    validate_cohort_request, Catalog, CohortRetentionRequest, Dialect, PostgresDriver, QueryDriver,
    SerializeApplyOptions, SqliteEngine,
};
use serde_json::Value;
use server::ServerConfig;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "metabase-rs",
    version,
    about = "Low-memory Rust BI server & query engine compatible with Metabase MBQL, native SQL, RBAC, Cards/Dashboards, and REST APIs."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DialectArg {
    Postgres,
    Sqlite,
    Mysql,
    Clickhouse,
    Snowflake,
    Bigquery,
    All,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    /// Metabase /api/dataset JSON response contract
    Json,
    /// RFC 4180 CSV export matching /api/dataset/csv
    Csv,
    /// Row-object JSON array matching /api/dataset/json
    RowsJson,
    /// OpenXML .xlsx spreadsheet export matching /api/dataset/xlsx
    Xlsx,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compile an MBQL or native SQL query JSON file to dialect-specific parameterized SQL
    Compile {
        /// Path to an MBQL or native query JSON file
        #[arg(long)]
        mbql: PathBuf,
        /// Target SQL dialect
        #[arg(long, value_enum, default_value_t = DialectArg::Postgres)]
        dialect: DialectArg,
    },
    /// Execute an MBQL or native query against a SQLite or PostgreSQL database
    Query {
        /// Path to SQLite database file
        #[arg(long)]
        db: Option<PathBuf>,
        /// PostgreSQL connection URI (e.g. postgres://user:pass@127.0.0.1:5432/analytics)
        #[arg(long)]
        pg_url: Option<String>,
        /// Path to an MBQL or native query JSON file
        #[arg(long)]
        mbql: PathBuf,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
        /// Optional output file path (useful for binary formats like xlsx)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run the Metabase-compatible HTTP BI server with embedded UI, RBAC, catalog & caching
    Serve {
        /// Path to SQLite analytics database file
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional PostgreSQL connection URI to attach at startup (can be combined with --db)
        #[arg(long)]
        pg_url: Option<String>,
        /// Optional path to internal metadata catalog SQLite DB (use ':memory:' for ephemeral)
        #[arg(long)]
        meta_db: Option<PathBuf>,
        /// Bind host address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Bind TCP port (pass 0 for ephemeral OS-assigned port)
        #[arg(long, default_value_t = 3000)]
        port: u16,
        /// Initial admin user email
        #[arg(long, default_value = "admin@metabase.local")]
        admin_email: String,
        /// Initial admin user password
        #[arg(long, default_value = "metabase")]
        admin_password: String,
        /// In-memory query result cache TTL in seconds
        #[arg(long, default_value_t = 60)]
        cache_ttl: u64,
        /// Disable authentication requirement on /api/* endpoints (for local open sandboxes)
        #[arg(long)]
        no_auth: bool,
        /// HS256 signing secret for static JWT embedding (or METABASE_RS_EMBEDDING_SECRET env var)
        #[arg(long)]
        embedding_secret: Option<String>,
        /// Optional default per-query statement timeout in milliseconds (PostgreSQL SET LOCAL statement_timeout / SQLite interrupt)
        #[arg(long)]
        statement_timeout_ms: Option<u64>,
    },
    /// Export collections, models, cards, dashboards, sandboxes & alerts to a secret-free GitOps YAML tree
    ExportCatalog {
        /// Path to internal metadata catalog SQLite DB
        #[arg(long)]
        meta_db: PathBuf,
        /// Destination directory for deterministic YAML export
        #[arg(long)]
        out: PathBuf,
    },
    /// Import a GitOps YAML catalog directory tree into a metadata SQLite DB (idempotent & path-confined)
    ImportCatalog {
        /// Path to target metadata catalog SQLite DB (created if missing)
        #[arg(long)]
        meta_db: PathBuf,
        /// Source YAML catalog directory
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// GitOps canonical YAML serialization: export, semantic diff, and idempotent import/apply with dry-run & rollback
    Serialize {
        #[command(subcommand)]
        action: SerializeCommand,
    },
    /// Inspect SQL, semantic metric/segment, model, dashboard, and alert lineage & breaking-change impact graph
    Lineage {
        /// Optional path to metadata catalog SQLite DB (defaults to empty in-memory catalog)
        #[arg(long)]
        meta_db: Option<PathBuf>,
        /// Optional physical table name for downstream blast-radius inspection
        #[arg(long)]
        table: Option<String>,
        /// Optional column name on --table for column-level blast-radius inspection
        #[arg(long)]
        column: Option<String>,
        /// Optional saved card or model ID for bidirectional upstream/downstream inspection
        #[arg(long)]
        card: Option<i64>,
        /// Optional database ID filter for --table
        #[arg(long)]
        database_id: Option<i64>,
        /// Emit deterministic JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run read-only EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) performance advisor & index recommender
    Explain {
        /// Path to SQLite database file
        #[arg(long)]
        db: Option<PathBuf>,
        /// PostgreSQL connection URI
        #[arg(long)]
        pg_url: Option<String>,
        /// Path to an MBQL or native query JSON file
        #[arg(long)]
        mbql: PathBuf,
        /// Run EXPLAIN without ANALYZE (planner estimate only)
        #[arg(long)]
        no_analyze: bool,
    },
    /// Compile or execute a declarative Cohort Retention Matrix (Period 0..N retention %)
    Cohort {
        /// Path to SQLite database file
        #[arg(long)]
        db: Option<PathBuf>,
        /// PostgreSQL connection URI
        #[arg(long)]
        pg_url: Option<String>,
        /// Source activity/orders table
        #[arg(long)]
        table: String,
        /// Retained entity column (e.g. user_id, customer_id)
        #[arg(long)]
        entity: String,
        /// Event timestamp/date column (e.g. created_at, order_date)
        #[arg(long)]
        timestamp: String,
        /// Cohort time bucket granularity (day, week, month, quarter, year)
        #[arg(long, default_value = "month")]
        unit: String,
        /// Maximum retention period index N (Period 0..=N)
        #[arg(long, default_value_t = 12)]
        max_periods: usize,
        /// Target SQL dialect when using --compile-only
        #[arg(long, value_enum, default_value_t = DialectArg::Postgres)]
        dialect: DialectArg,
        /// Compile SQL without executing against a database
        #[arg(long)]
        compile_only: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SerializeCommand {
    /// Export collections, models, metrics, segments, cards, dashboards, alerts & permissions to canonical YAML
    Export {
        /// Path to internal metadata catalog SQLite DB
        #[arg(long)]
        meta_db: PathBuf,
        /// Destination directory for canonical slug-addressed YAML tree
        #[arg(long)]
        out: PathBuf,
    },
    /// Compute semantic Added/Modified/Removed diff between two YAML trees or between a catalog and a YAML tree
    Diff {
        /// Source YAML directory (e.g. prod export); omit when diffing directly against --meta-db
        #[arg(long)]
        from: Option<PathBuf>,
        /// Optional metadata catalog SQLite DB to diff against --to
        #[arg(long)]
        meta_db: Option<PathBuf>,
        /// Target/desired YAML directory (e.g. staging export)
        #[arg(long)]
        to: PathBuf,
        /// Emit deterministic JSON diff report
        #[arg(long)]
        json: bool,
    },
    /// Validate and idempotently import/apply a GitOps YAML tree into a metadata catalog (with atomic rollback)
    #[command(visible_alias = "apply")]
    Import {
        /// Path to target metadata catalog SQLite DB (created if missing)
        #[arg(long)]
        meta_db: PathBuf,
        /// Source canonical YAML directory
        #[arg(long = "in", alias = "dir")]
        input: PathBuf,
        /// Run full validation and SQLite SAVEPOINT apply, then roll back with zero persisted mutations
        #[arg(long)]
        dry_run: bool,
        /// Prune entities present in catalog that were Removed in the desired YAML tree
        #[arg(long)]
        prune: bool,
    },
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    if cli.info {
        println!("metabase-rs targeting compatibility with metabase/metabase (Clojure/JVM)");
        return Ok(());
    }

    match cli.command {
        Some(Command::Compile { mbql, dialect }) => {
            let raw = fs::read_to_string(&mbql)?;
            let query_json: Value = serde_json::from_str(&raw)?;
            let target = query_json.get("mbql").unwrap_or(&query_json);
            match dialect {
                DialectArg::All => {
                    let compiled = compile_mbql_all_dialects(target)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
                DialectArg::Postgres => {
                    let compiled = compile_dataset_request(target, Dialect::Postgres)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
                DialectArg::Sqlite => {
                    let compiled = compile_dataset_request(target, Dialect::Sqlite)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
                DialectArg::Mysql => {
                    let compiled = compile_dataset_request(target, Dialect::Mysql)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
                DialectArg::Clickhouse => {
                    let compiled = compile_dataset_request(target, Dialect::ClickHouse)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
                DialectArg::Snowflake => {
                    let compiled = compile_dataset_request(target, Dialect::Snowflake)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
                DialectArg::Bigquery => {
                    let compiled = compile_dataset_request(target, Dialect::BigQuery)?;
                    println!("{}", serde_json::to_string_pretty(&compiled)?);
                }
            }
        }
        Some(Command::Query {
            db,
            pg_url,
            mbql,
            format,
            out,
        }) => {
            let raw = fs::read_to_string(&mbql)?;
            let query_json: Value = serde_json::from_str(&raw)?;
            let dataset = if let Some(url) = pg_url {
                let driver = PostgresDriver::connect(&url)?;
                QueryDriver::execute_dataset_request(&driver, &query_json)?
            } else if let Some(db_path) = db {
                let engine = SqliteEngine::open(&db_path)?;
                QueryDriver::execute_dataset_request(&engine, &query_json)?
            } else {
                return Err("specify either --db <sqlite_path> or --pg-url <postgres_uri>".into());
            };
            let bytes = match format {
                OutputFormat::Json => {
                    let mut s = serde_json::to_string_pretty(&dataset)?;
                    s.push('\n');
                    s.into_bytes()
                }
                OutputFormat::Csv => dataset_to_csv(&dataset)?.into_bytes(),
                OutputFormat::RowsJson => {
                    let mut s = dataset_to_json(&dataset)?;
                    s.push('\n');
                    s.into_bytes()
                }
                OutputFormat::Xlsx => dataset_to_xlsx(&dataset)?,
            };
            if let Some(out_path) = out {
                fs::write(out_path, bytes)?;
            } else {
                let mut stdout = std::io::stdout();
                stdout.write_all(&bytes)?;
                stdout.flush()?;
            }
        }
        Some(Command::Serve {
            db,
            pg_url,
            meta_db,
            host,
            port,
            admin_email,
            admin_password,
            cache_ttl,
            no_auth,
            embedding_secret,
            statement_timeout_ms,
        }) => {
            if db.is_none() && pg_url.is_none() {
                return Err(
                    "specify at least one analytics database via --db <sqlite> or --pg-url <postgres_uri>"
                        .into(),
                );
            }
            let resolved_embed_secret = embedding_secret
                .or_else(|| std::env::var("METABASE_RS_EMBEDDING_SECRET").ok())
                .filter(|s| !s.trim().is_empty());
            let resolved_timeout = statement_timeout_ms.or_else(|| {
                std::env::var("METABASE_RS_STATEMENT_TIMEOUT_MS")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            });
            let config = ServerConfig {
                db_path: db,
                pg_url,
                meta_db_path: meta_db,
                host,
                port,
                admin_email,
                admin_password,
                cache_ttl_secs: cache_ttl,
                cache_max_entries: 512,
                require_auth: !no_auth,
                embedding_secret_key: resolved_embed_secret,
                statement_timeout_ms: resolved_timeout,
            };
            server::serve(&config)?;
        }
        Some(Command::ExportCatalog { meta_db, out }) => {
            let catalog = Catalog::open(&meta_db)?;
            let report = export_catalog_to_yaml_dir(&catalog, &out)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Some(Command::ImportCatalog { meta_db, input }) => {
            let catalog = Catalog::open(&meta_db)?;
            let report = import_catalog_from_yaml_dir(&catalog, &input)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Some(Command::Serialize { action }) => match action {
            SerializeCommand::Export { meta_db, out } => {
                let catalog = Catalog::open(&meta_db)?;
                let report = serialize_export_to_dir(&catalog, &out)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            SerializeCommand::Diff {
                from,
                meta_db,
                to,
                json: as_json,
            } => {
                let report = if let Some(from_dir) = from {
                    serialize_diff_dirs(&from_dir, &to)?
                } else if let Some(db_path) = meta_db {
                    let catalog = Catalog::open(&db_path)?;
                    serialize_diff_catalog_vs_dir(&catalog, &to)?
                } else {
                    return Err("specify either --from <dir> or --meta-db <sqlite_path>".into());
                };
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", format_diff_summary(&report));
                }
            }
            SerializeCommand::Import {
                meta_db,
                input,
                dry_run,
                prune,
            } => {
                let catalog = Catalog::open(&meta_db)?;
                let report = serialize_apply_from_dir(
                    &catalog,
                    &input,
                    SerializeApplyOptions { dry_run, prune },
                )?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
        Some(Command::Lineage {
            meta_db,
            table,
            column,
            card,
            database_id,
            json: as_json,
        }) => {
            let catalog = match meta_db {
                Some(path) => Catalog::open(&path)?,
                None => Catalog::in_memory()?,
            };
            let graph = build_lineage_graph(&catalog, None)?;
            if let Some(card_id) = card {
                let Some(report) = graph.inspect_card(card_id) else {
                    return Err(format!("card {card_id} not found in catalog lineage").into());
                };
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Card {} ({}) — {} upstream, {} downstream (cycles: {})",
                        report.card_id,
                        report.name,
                        report.total_upstream,
                        report.total_downstream,
                        report.has_cycles
                    );
                }
            } else if let Some(tbl) = table {
                let report = graph.inspect_table(&tbl, column.as_deref(), database_id);
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Table {}{} — {} impacted assets (segments={}, metrics={}, models={}, cards={}, dashboards={}, alerts={})",
                        report.table,
                        report
                            .column
                            .as_deref()
                            .map(|c| format!(".{c}"))
                            .unwrap_or_default(),
                        report.impact.total_impacted,
                        report.impact.impacted_segments.len(),
                        report.impact.impacted_metrics.len(),
                        report.impact.impacted_models.len(),
                        report.impact.impacted_cards.len(),
                        report.impact.impacted_dashboards.len(),
                        report.impact.impacted_alerts.len(),
                    );
                }
            } else if as_json {
                println!("{}", serde_json::to_string_pretty(&graph)?);
            } else {
                println!(
                    "Lineage Graph — {} tables, {} segments, {} metrics, {} snippets, {} models, {} cards, {} dashboards, {} alerts, {} edges (cycles={})",
                    graph.summary.tables,
                    graph.summary.segments,
                    graph.summary.metrics,
                    graph.summary.snippets,
                    graph.summary.models,
                    graph.summary.cards,
                    graph.summary.dashboards,
                    graph.summary.alerts,
                    graph.summary.edges,
                    graph.summary.cycle_count
                );
            }
        }
        Some(Command::Explain {
            db,
            pg_url,
            mbql,
            no_analyze,
        }) => {
            let raw = fs::read_to_string(&mbql)?;
            let query_json: Value = serde_json::from_str(&raw)?;
            let target = query_json.get("mbql").unwrap_or(&query_json);
            let analyze = !no_analyze;
            let summary = if let Some(uri) = pg_url {
                let driver = PostgresDriver::connect(&uri)?;
                let compiled = compile_dataset_request(target, Dialect::Postgres)?;
                driver.explain_compiled(&compiled, analyze)?
            } else if let Some(db_path) = db {
                let engine = SqliteEngine::open(&db_path)?;
                let compiled = compile_dataset_request(target, Dialect::Sqlite)?;
                engine.explain_compiled(&compiled, analyze)?
            } else {
                return Err(
                    "`explain` requires either --db <sqlite-path> or --pg-url <uri>".into(),
                );
            };
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Some(Command::Cohort {
            db,
            pg_url,
            table,
            entity,
            timestamp,
            unit,
            max_periods,
            dialect,
            compile_only,
        }) => {
            let req = CohortRetentionRequest {
                database: None,
                source_table: table,
                entity_column: entity,
                timestamp_column: timestamp,
                cohort_unit: unit,
                max_periods,
                filter: None,
                dialect: None,
                compile_only,
            };
            let parsed_unit = validate_cohort_request(&req)?;
            if compile_only {
                match dialect {
                    DialectArg::All => {
                        let all = compile_cohort_retention_all_dialects(&req)?;
                        println!("{}", serde_json::to_string_pretty(&all)?);
                    }
                    other => {
                        let d = match other {
                            DialectArg::Postgres => Dialect::Postgres,
                            DialectArg::Sqlite => Dialect::Sqlite,
                            DialectArg::Mysql => Dialect::Mysql,
                            DialectArg::Clickhouse => Dialect::ClickHouse,
                            DialectArg::Snowflake => Dialect::Snowflake,
                            DialectArg::Bigquery => Dialect::BigQuery,
                            DialectArg::All => Dialect::Postgres,
                        };
                        let compiled = compile_cohort_retention_standalone(&req, d)?;
                        println!("{}", serde_json::to_string_pretty(&compiled)?);
                    }
                }
            } else if let Some(uri) = pg_url {
                let driver = PostgresDriver::connect(&uri)?;
                let compiled = compile_cohort_retention_standalone(&req, Dialect::Postgres)?;
                let ds = driver.execute_compiled(&compiled)?;
                let matrix = build_cohort_matrix_from_dataset(
                    &req,
                    parsed_unit,
                    Dialect::Postgres,
                    compiled.sql,
                    None,
                    &ds,
                )?;
                println!("{}", serde_json::to_string_pretty(&matrix)?);
            } else if let Some(db_path) = db {
                let engine = SqliteEngine::open(&db_path)?;
                let compiled = compile_cohort_retention_standalone(&req, Dialect::Sqlite)?;
                let ds = engine.execute_compiled(&compiled)?;
                let matrix = build_cohort_matrix_from_dataset(
                    &req,
                    parsed_unit,
                    Dialect::Sqlite,
                    compiled.sql,
                    None,
                    &ds,
                )?;
                println!("{}", serde_json::to_string_pretty(&matrix)?);
            } else {
                return Err(
                    "`cohort` requires --compile-only, --db <sqlite-path>, or --pg-url <uri>"
                        .into(),
                );
            }
        }
        None => {
            println!(
                "metabase-rs v{} — use `compile`, `query`, `explain`, `cohort`, `serve`, `serialize`, `lineage`, `export-catalog`, or `import-catalog` (run `--help` for usage).",
                env!("CARGO_PKG_VERSION")
            );
        }
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::server::{handle_connection, route_request, HttpRequest, ServerState};
    use metabase_rs_core::SqliteEngine;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sqlite_db(suffix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("metabase_rs_cli_{suffix}_{nanos}.sqlite"));
        let engine = SqliteEngine::open(&path).expect("create db");
        engine
            .execute_batch(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL);
                 INSERT INTO items VALUES (1, 'Widget', 25.5), (2, 'Gadget', 40.0);",
            )
            .expect("seed");
        path
    }

    fn make_req(method: &str, path: &str, body: &[u8], token: Option<&str>) -> HttpRequest {
        let mut headers = BTreeMap::new();
        if let Some(t) = token {
            headers.insert("x-metabase-session".to_string(), t.to_string());
        }
        HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query_params: BTreeMap::new(),
            headers,
            body: body.to_vec(),
        }
    }

    #[test]
    fn http_server_routes_health_ui_and_dataset_contract() {
        let db_path = temp_sqlite_db("routes");
        let state = ServerState::in_memory_for_db(&db_path, false).expect("state");

        let ui_resp = route_request(&make_req("GET", "/", b"", None), &state);
        assert_eq!(ui_resp.status_code, 200);
        let ui_html = String::from_utf8(ui_resp.body).expect("utf8");
        assert!(ui_html.contains("metabase-rs"));
        assert!(ui_html.contains("<svg") || ui_html.contains("renderSvgChart"));

        let health = route_request(&make_req("GET", "/api/health", b"", None), &state);
        assert_eq!(health.status_code, 200);
        let health_json: Value = serde_json::from_slice(&health.body).expect("health json");
        assert_eq!(health_json, json!({"status": "ok"}));

        let payload = serde_json::to_vec(&json!({
            "type": "query",
            "query": {
                "source-table": "items",
                "aggregation": [["count"], ["sum", ["field", "price"]]]
            }
        }))
        .expect("payload");

        let resp = route_request(&make_req("POST", "/api/dataset", &payload, None), &state);
        assert_eq!(resp.status_code, 200);
        let body: Value = serde_json::from_slice(&resp.body).expect("dataset json");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["row_count"], 1);
        assert_eq!(body["data"]["rows"], json!([[2, 65.5]]));

        let csv_resp = route_request(
            &make_req("POST", "/api/dataset/csv", &payload, None),
            &state,
        );
        assert_eq!(csv_resp.status_code, 200);
        assert_eq!(
            String::from_utf8(csv_resp.body).expect("utf8"),
            "count,sum\n2,65.5\n"
        );

        let xlsx_resp = route_request(
            &make_req("POST", "/api/dataset/xlsx", &payload, None),
            &state,
        );
        assert_eq!(xlsx_resp.status_code, 200);
        assert!(xlsx_resp.body.starts_with(b"PK\x03\x04"));

        let not_found = route_request(&make_req("GET", "/api/missing", b"", None), &state);
        assert_eq!(not_found.status_code, 404);

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn http_server_tcp_roundtrip() {
        let db_path = temp_sqlite_db("tcp");
        let state = Arc::new(ServerState::in_memory_for_db(&db_path, false).expect("state"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().expect("addr");
        let state_clone = Arc::clone(&state);

        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            handle_connection(stream, &state_clone).expect("handle");
        });

        let body = r#"{"type":"query","query":{"source-table":"items","fields":[["field","name"]],"order-by":[["asc",["field","id"]]]}}"#;
        let req = format!(
            "POST /api/dataset HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut client = TcpStream::connect(addr).expect("connect");
        client.write_all(req.as_bytes()).expect("write");
        let mut raw_resp = String::new();
        client.read_to_string(&mut raw_resp).expect("read");
        handle.join().expect("join");

        assert!(raw_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let json_body = raw_resp.split("\r\n\r\n").nth(1).expect("body");
        let parsed: Value = serde_json::from_str(json_body).expect("json");
        assert_eq!(parsed["status"], "completed");
        assert_eq!(parsed["data"]["rows"], json!([["Widget"], ["Gadget"]]));

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn http_pass9_compile_cancel_timeout_and_svg_charts() {
        let db_path = temp_sqlite_db("pass9");
        let state = ServerState::in_memory_for_db(&db_path, false).expect("state");

        // 1. Upgraded zero-CDN UI
        let ui_resp = route_request(&make_req("GET", "/", b"", None), &state);
        assert_eq!(ui_resp.status_code, 200);
        let ui_html = String::from_utf8(ui_resp.body).expect("utf8");
        assert!(ui_html.contains("/api/dataset/compile"));
        assert!(ui_html.contains("/api/dataset/active"));
        assert!(ui_html.contains("/api/dataset/cancel/"));
        assert!(ui_html.contains("/api/dataset/chart.svg"));
        assert!(!ui_html.contains("cdn.jsdelivr.net"));
        assert!(!ui_html.contains("unpkg.com"));

        // 2. Multi-dialect compiler endpoint (PG + SQLite + MySQL)
        let compile_payload = serde_json::to_vec(&json!({
            "dialect": "all",
            "mbql": {
                "type": "query",
                "query": {
                    "source-table": "items",
                    "filter": ["=", ["field", "name"], "Widget"],
                    "offset": 1
                }
            }
        }))
        .expect("payload");
        let comp_resp = route_request(
            &make_req("POST", "/api/dataset/compile", &compile_payload, None),
            &state,
        );
        assert_eq!(comp_resp.status_code, 200);
        let comp_json: Value = serde_json::from_slice(&comp_resp.body).expect("compile json");
        assert!(comp_json["dialects"]["postgres"]["sql"]
            .as_str()
            .unwrap()
            .contains("\"items\" WHERE \"name\" = $1 OFFSET 1"));
        assert!(comp_json["dialects"]["sqlite"]["sql"]
            .as_str()
            .unwrap()
            .contains("LIMIT -1 OFFSET 1"));
        assert!(comp_json["dialects"]["mysql"]["sql"]
            .as_str()
            .unwrap()
            .contains("`items` WHERE `name` = ? LIMIT 18446744073709551615 OFFSET 1"));

        // 3. Create card & render native SVG chart (`GET /api/card/:id/chart.svg`)
        let card_body = serde_json::to_vec(&json!({
            "name": "Items <script>alert(1)</script> Pricing",
            "database_id": 1,
            "display": "bar",
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": "items",
                    "fields": [["field", "name"], ["field", "price"]],
                    "order-by": [["asc", ["field", "id"]]]
                }
            }
        }))
        .expect("card body");
        let card_resp = route_request(&make_req("POST", "/api/card", &card_body, None), &state);
        assert_eq!(card_resp.status_code, 200);
        let card_id = serde_json::from_slice::<Value>(&card_resp.body).expect("card")["id"]
            .as_i64()
            .expect("card id");

        for chart_type in ["bar", "line", "area", "pie", "donut", "kpi_sparkline"] {
            let mut svg_req = make_req("GET", &format!("/api/card/{card_id}/chart.svg"), b"", None);
            svg_req
                .query_params
                .insert("type".to_string(), chart_type.to_string());
            let svg_resp = route_request(&svg_req, &state);
            assert_eq!(svg_resp.status_code, 200);
            assert_eq!(svg_resp.content_type, "image/svg+xml; charset=utf-8");
            assert!(svg_resp
                .extra_headers
                .iter()
                .any(|(k, v)| k == "Content-Security-Policy" && v.contains("default-src 'none'")));
            let svg = String::from_utf8(svg_resp.body).expect("svg utf8");
            assert!(svg.starts_with("<svg "));
            assert!(svg.ends_with("</svg>"));
            assert!(!svg.contains("<script>"));
            assert!(svg.contains("&lt;script&gt;"));
        }

        // 4. Signed JWT embedded card SVG (`GET /api/embed/card/:jwt/chart.svg`)
        let sign_body = serde_json::to_vec(&json!({
            "resource": {"card": card_id},
            "params": {},
            "exp_secs": 300
        }))
        .expect("sign");
        let sign_resp = route_request(
            &make_req("POST", "/api/embed/sign", &sign_body, None),
            &state,
        );
        assert_eq!(sign_resp.status_code, 200);
        let token = serde_json::from_slice::<Value>(&sign_resp.body).expect("tok")["token"]
            .as_str()
            .expect("token str")
            .to_string();
        let mut embed_svg_req = make_req(
            "GET",
            &format!("/api/embed/card/{token}/chart.svg"),
            b"",
            None,
        );
        embed_svg_req
            .query_params
            .insert("type".to_string(), "donut".to_string());
        let embed_svg_resp = route_request(&embed_svg_req, &state);
        assert_eq!(embed_svg_resp.status_code, 200);
        let embed_svg = String::from_utf8(embed_svg_resp.body).expect("embed svg");
        assert!(embed_svg.contains("data-chart-type=\"donut\""));

        // 5. Active queries listing & unknown cancel -> 404
        let active_resp = route_request(&make_req("GET", "/api/dataset/active", b"", None), &state);
        assert_eq!(active_resp.status_code, 200);
        let active_json: Value = serde_json::from_slice(&active_resp.body).expect("active json");
        assert_eq!(active_json["count"], 0);

        let cancel_404 = route_request(
            &make_req("DELETE", "/api/dataset/cancel/q_nonexistent", b"", None),
            &state,
        );
        assert_eq!(cancel_404.status_code, 404);

        // 6. SQLite statement_timeout -> HTTP 504 Gateway Timeout on runaway recursive CTE
        let heavy_payload = serde_json::to_vec(&json!({
            "database": 1,
            "type": "native",
            "statement_timeout_ms": 40,
            "native": {
                "query": "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 20000000) SELECT SUM(x) FROM cnt"
            }
        }))
        .expect("heavy");
        let timeout_resp = route_request(
            &make_req("POST", "/api/dataset", &heavy_payload, None),
            &state,
        );
        assert_eq!(timeout_resp.status_code, 504);
        let timeout_json: Value = serde_json::from_slice(&timeout_resp.body).expect("timeout json");
        assert_eq!(timeout_json["status"], "timeout");

        let _ = std::fs::remove_file(&db_path);
    }
}
