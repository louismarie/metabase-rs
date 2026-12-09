#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "metabase-rs",
    version,
    about = "Low-memory Rust BI server compatible with Metabase MBQL queries, dashboards, and REST API contracts."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!("metabase-rs targeting compatibility with metabase/metabase (Clojure/JVM)");
    } else {
        println!("metabase-rs v0.1.0 — run `cargo run -p metabase_rs-parity -- verify` for the differential parity harness.");
    }
}
