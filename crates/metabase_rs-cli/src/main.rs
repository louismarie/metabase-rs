#![forbid(unsafe_code)]

mod server;

use clap::{Parser, Subcommand, ValueEnum};
use metabase_rs_core::{
    compile_dataset_request, dataset_to_csv, dataset_to_json, Dialect, SqliteEngine,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "metabase-rs",
    version,
    about = "Low-memory Rust BI engine compatible with Metabase MBQL queries, native SQL templates, and REST API contracts."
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
    /// Execute an MBQL or native query against a SQLite database
    Query {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,
        /// Path to an MBQL or native query JSON file
        #[arg(long)]
        mbql: PathBuf,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Run a lightweight HTTP server exposing /api/health and /api/dataset
    Serve {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,
        /// Bind host address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Bind TCP port
        #[arg(long, default_value_t = 3000)]
        port: u16,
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
        Some(Command::Query { db, mbql, format }) => {
            let raw = fs::read_to_string(&mbql)?;
            let query_json: Value = serde_json::from_str(&raw)?;
            let engine = SqliteEngine::open(&db)?;
            let dataset = engine.execute_dataset_request(&query_json)?;
            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&dataset)?);
                }
                OutputFormat::Csv => {
                    print!("{}", dataset_to_csv(&dataset)?);
                }
                OutputFormat::RowsJson => {
                    println!("{}", dataset_to_json(&dataset)?);
                }
            }
        }
        Some(Command::Serve { db, host, port }) => {
            server::serve(&db, &host, port)?;
        }
        None => {
            println!(
                "metabase-rs v{} — use `compile`, `query`, or `serve` (run `--help` for usage).",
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
    use super::server::{handle_connection, route_request};
    use metabase_rs_core::SqliteEngine;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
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

    #[test]
    fn http_server_routes_health_and_dataset_contract() {
        let db_path = temp_sqlite_db("routes");

        let health = route_request("GET", "/api/health", b"", &db_path);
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

        let resp = route_request("POST", "/api/dataset", &payload, &db_path);
        assert_eq!(resp.status_code, 200);
        let body: Value = serde_json::from_slice(&resp.body).expect("dataset json");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["row_count"], 1);
        assert_eq!(body["data"]["rows"], json!([[2, 65.5]]));

        let csv_resp = route_request("POST", "/api/dataset/csv", &payload, &db_path);
        assert_eq!(csv_resp.status_code, 200);
        assert_eq!(
            String::from_utf8(csv_resp.body).expect("utf8"),
            "count,sum\n2,65.5\n"
        );

        let not_found = route_request("GET", "/api/missing", b"", &db_path);
        assert_eq!(not_found.status_code, 404);

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn http_server_tcp_roundtrip() {
        let db_path = temp_sqlite_db("tcp");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().expect("addr");
        let db_clone = db_path.clone();

        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            handle_connection(stream, &db_clone).expect("handle");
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
