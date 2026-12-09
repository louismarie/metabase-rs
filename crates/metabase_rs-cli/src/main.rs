#![forbid(unsafe_code)]

mod server;
mod ui;

use clap::{Parser, Subcommand, ValueEnum};
use metabase_rs_core::{
    compile_dataset_request, dataset_to_csv, dataset_to_json, dataset_to_xlsx,
    export_catalog_to_yaml_dir, import_catalog_from_yaml_dir, Catalog, Dialect, PostgresDriver,
    QueryDriver, SqliteEngine,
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
}

impl From<DialectArg> for Dialect {
    fn from(value: DialectArg) -> Self {
        match value {
            DialectArg::Postgres => Self::Postgres,
            DialectArg::Sqlite => Self::Sqlite,
            DialectArg::Mysql => Self::Mysql,
        }
    }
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
            let compiled = compile_dataset_request(target, dialect.into())?;
            println!("{}", serde_json::to_string_pretty(&compiled)?);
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
        None => {
            println!(
                "metabase-rs v{} — use `compile`, `query`, `serve`, `export-catalog`, or `import-catalog` (run `--help` for usage).",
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
}
