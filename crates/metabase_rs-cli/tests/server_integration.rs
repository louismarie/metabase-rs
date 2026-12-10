use metabase_rs_core::SqliteEngine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct ServerGuard {
    child: Child,
    temp_files: Vec<PathBuf>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for f in &self.temp_files {
            let _ = std::fs::remove_file(f);
        }
    }
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn http_call(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> HttpResp {
    let body_bytes = body
        .map(|v| serde_json::to_vec(v).expect("serialize body"))
        .unwrap_or_default();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if let Some(tok) = token {
        req.push_str(&format!("X-Metabase-Session: {tok}\r\n"));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to server");
    stream.write_all(req.as_bytes()).expect("write headers");
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).expect("write body");
    }
    stream.flush().expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_str = String::from_utf8_lossy(&raw[..split_pos]).into_owned();
    let body = raw[split_pos + 4..].to_vec();

    let mut lines = header_str.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status");

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    HttpResp {
        status,
        headers,
        body,
    }
}

fn seed_analytics_db(path: &PathBuf) {
    let engine = SqliteEngine::open(path).expect("create analytics db");
    engine
        .execute_batch(
            r#"
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                country TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                status TEXT NOT NULL,
                revenue REAL NOT NULL,
                cost REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE payroll (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                salary REAL NOT NULL,
                department TEXT NOT NULL
            );
            INSERT INTO users VALUES
                (1, 'Alice Martin', 'alice@example.com', 'FR', '2025-01-01'),
                (2, 'Bob Chen', 'bob@example.com', 'US', '2025-01-10'),
                (3, 'Clara Diaz', 'clara@example.com', 'DE', '2025-02-01');
            INSERT INTO orders VALUES
                (101, 1, 'paid', 200.0, 50.0, '2025-01-15'),
                (102, 1, 'paid', 300.0, 100.0, '2025-02-10'),
                (103, 2, 'paid', 150.0, 60.0, '2025-02-20'),
                (104, 2, 'refunded', 80.0, 20.0, '2025-03-05'),
                (105, 3, 'paid', 50.0, 10.0, '2025-03-18');
            INSERT INTO payroll VALUES
                (1, 1, 145000.0, 'Engineering'),
                (2, 2, 130000.0, 'Sales');
            "#,
        )
        .expect("seed analytics db");
}

fn read_process_peak_rss_mb(pid: u32) -> Option<f64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

#[test]
fn live_server_full_bi_lifecycle_rbac_exports_and_sqli_defense() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("metabase_rs_integ_db_{nanos}.sqlite"));
    let meta_path = std::env::temp_dir().join(format!("metabase_rs_integ_meta_{nanos}.sqlite"));
    seed_analytics_db(&db_path);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let boot_start = Instant::now();
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db path"),
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@metabase.local",
            "--admin-password",
            "secret-pass",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn metabase-rs serve");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read server ready line");
    let boot_elapsed_ms = boot_start.elapsed().as_secs_f64() * 1000.0;

    assert!(
        ready_line.contains("metabase-rs listening on http://127.0.0.1:"),
        "unexpected server banner: {ready_line}"
    );
    let port: u16 = ready_line
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("extract port")
        .parse()
        .expect("parse port");

    let pid = child.id();
    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    // 1. Health & Embedded BI Web UI
    let health = http_call(port, "GET", "/api/health", None, None);
    assert_eq!(health.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&health.body).expect("json"),
        json!({"status": "ok"})
    );

    let ui = http_call(port, "GET", "/", None, None);
    assert_eq!(ui.status, 200);
    let ui_html = String::from_utf8(ui.body).expect("html");
    assert!(ui_html.contains("SQL Editor"));
    assert!(ui_html.contains("MBQL Builder"));
    assert!(ui_html.contains("renderSvgChart"));

    // 2. Unauthenticated access rejected with 401
    let unauth_me = http_call(port, "GET", "/api/user/current", None, None);
    assert_eq!(unauth_me.status, 401);
    let unauth_ds = http_call(
        port,
        "POST",
        "/api/dataset",
        None,
        Some(&json!({"type": "query", "query": {"source-table": "orders"}})),
    );
    assert_eq!(unauth_ds.status, 401);

    // 3. Login (bad password -> 401, good password -> 200 + session token)
    let bad_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "wrong"})),
    );
    assert_eq!(bad_login.status, 401);

    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "secret-pass"})),
    );
    assert_eq!(login.status, 200);
    let login_json: Value = serde_json::from_slice(&login.body).expect("login json");
    let admin_token = login_json["id"]
        .as_str()
        .expect("session token")
        .to_string();
    assert!(login.headers.contains_key("set-cookie"));

    let me = http_call(port, "GET", "/api/user/current", Some(&admin_token), None);
    assert_eq!(me.status, 200);
    let me_json: Value = serde_json::from_slice(&me.body).expect("me json");
    assert_eq!(me_json["email"], "admin@metabase.local");
    assert_eq!(me_json["is_superuser"], true);

    // 4. Database list & introspected metadata with semantic types
    let dbs = http_call(port, "GET", "/api/database", Some(&admin_token), None);
    assert_eq!(dbs.status, 200);
    let dbs_json: Value = serde_json::from_slice(&dbs.body).expect("dbs");
    assert_eq!(dbs_json["total"], 1);
    let db_id = dbs_json["data"][0]["id"].as_i64().expect("db id");

    let meta = http_call(
        port,
        "GET",
        &format!("/api/database/{db_id}/metadata"),
        Some(&admin_token),
        None,
    );
    assert_eq!(meta.status, 200);
    let meta_json: Value = serde_json::from_slice(&meta.body).expect("meta");
    let tables = meta_json["tables"].as_array().expect("tables");
    assert_eq!(tables.len(), 3);

    let users_tbl = tables.iter().find(|t| t["name"] == "users").expect("users");
    let orders_tbl = tables
        .iter()
        .find(|t| t["name"] == "orders")
        .expect("orders");
    let find_sem = |tbl: &Value, col: &str| -> Option<String> {
        tbl["fields"]
            .as_array()?
            .iter()
            .find(|f| f["name"] == col)?
            .get("semantic_type")?
            .as_str()
            .map(ToString::to_string)
    };
    assert_eq!(find_sem(users_tbl, "id").as_deref(), Some("type/PK"));
    assert_eq!(find_sem(users_tbl, "email").as_deref(), Some("type/Email"));
    assert_eq!(
        find_sem(users_tbl, "country").as_deref(),
        Some("type/Category")
    );
    assert_eq!(
        find_sem(users_tbl, "created_at").as_deref(),
        Some("type/CreationTimestamp")
    );
    assert_eq!(find_sem(orders_tbl, "user_id").as_deref(), Some("type/FK"));
    assert_eq!(
        find_sem(orders_tbl, "revenue").as_deref(),
        Some("type/Currency")
    );
    assert_eq!(
        find_sem(orders_tbl, "status").as_deref(),
        Some("type/Category")
    );

    // 5. Create Saved Card -> Fetch Card -> Execute Card (verify LRU cache HIT)
    let card_req = json!({
        "name": "Paid Revenue by Status",
        "database_id": db_id,
        "display": "bar",
        "dataset_query": {
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "status"]],
                "aggregation": [["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "Total Revenue"}]],
                "order-by": [["desc", ["aggregation", 0]]]
            }
        }
    });
    let created_card = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_token),
        Some(&card_req),
    );
    assert_eq!(created_card.status, 200);
    let card_json: Value = serde_json::from_slice(&created_card.body).expect("card");
    let card_id = card_json["id"].as_i64().expect("card id");

    let fetched_card = http_call(
        port,
        "GET",
        &format!("/api/card/{card_id}"),
        Some(&admin_token),
        None,
    );
    assert_eq!(fetched_card.status, 200);

    let card_run_1 = http_call(
        port,
        "POST",
        &format!("/api/card/{card_id}/query"),
        Some(&admin_token),
        Some(&json!({})),
    );
    assert_eq!(card_run_1.status, 200);
    assert_eq!(
        card_run_1
            .headers
            .get("x-metabase-cache")
            .map(String::as_str),
        Some("MISS")
    );
    let run1_json: Value = serde_json::from_slice(&card_run_1.body).expect("run1");
    assert_eq!(
        run1_json["data"]["rows"],
        json!([["paid", 700.0], ["refunded", 80.0]])
    );

    let cache_t0 = Instant::now();
    let card_run_2 = http_call(
        port,
        "POST",
        &format!("/api/card/{card_id}/query"),
        Some(&admin_token),
        Some(&json!({})),
    );
    let _cache_rt_ms = cache_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(card_run_2.status, 200);
    assert_eq!(
        card_run_2
            .headers
            .get("x-metabase-cache")
            .map(String::as_str),
        Some("HIT")
    );

    // 6. Create Dashboard + Attach Card with Layout & Dashboard Parameter Mapping
    let dash_create = http_call(
        port,
        "POST",
        "/api/dashboard",
        Some(&admin_token),
        Some(&json!({
            "name": "Executive Overview",
            "parameters": [{"id": "p_status", "name": "Order Status", "type": "category"}]
        })),
    );
    assert_eq!(dash_create.status, 200);
    let dash_id = serde_json::from_slice::<Value>(&dash_create.body).expect("dash")["id"]
        .as_i64()
        .expect("dash id");

    let add_dc = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/cards"),
        Some(&admin_token),
        Some(&json!({
            "cardId": card_id,
            "row": 0,
            "col": 0,
            "sizeX": 8,
            "sizeY": 5,
            "parameter_mappings": [{
                "parameter_id": "p_status",
                "card_id": card_id,
                "target": ["dimension", ["field", "status"]]
            }]
        })),
    );
    assert_eq!(add_dc.status, 200);

    let dash_get = http_call(
        port,
        "GET",
        &format!("/api/dashboard/{dash_id}"),
        Some(&admin_token),
        None,
    );
    assert_eq!(dash_get.status, 200);
    let dash_json: Value = serde_json::from_slice(&dash_get.body).expect("dash get");
    assert_eq!(dash_json["dashcards"].as_array().expect("dcs").len(), 1);

    // Execute card using the dashboard parameter mapping!
    let filtered_card = http_call(
        port,
        "POST",
        &format!("/api/card/{card_id}/query"),
        Some(&admin_token),
        Some(&json!({
            "dashboard_id": dash_id,
            "parameters": [{"id": "p_status", "value": "paid"}]
        })),
    );
    assert_eq!(filtered_card.status, 200);
    let filtered_json: Value = serde_json::from_slice(&filtered_card.body).expect("filtered");
    assert_eq!(filtered_json["data"]["rows"], json!([["paid", 700.0]]));

    // 7. Dataset execution & Exports: /api/dataset, /api/dataset/csv, /api/dataset/json, /api/dataset/xlsx
    let export_q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "fields": [["field", "id"], ["field", "revenue"]],
            "order-by": [["asc", ["field", "id"]]],
            "limit": 2
        }
    });
    let ds = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_token),
        Some(&export_q),
    );
    assert_eq!(ds.status, 200);

    let csv = http_call(
        port,
        "POST",
        "/api/dataset/csv",
        Some(&admin_token),
        Some(&export_q),
    );
    assert_eq!(csv.status, 200);
    assert_eq!(
        String::from_utf8(csv.body).expect("csv"),
        "id,revenue\n101,200.0\n102,300.0\n"
    );

    let rows_json = http_call(
        port,
        "POST",
        "/api/dataset/json",
        Some(&admin_token),
        Some(&export_q),
    );
    assert_eq!(rows_json.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&rows_json.body).expect("rows json"),
        json!([{"id": 101, "revenue": 200.0}, {"id": 102, "revenue": 300.0}])
    );

    let xlsx = http_call(
        port,
        "POST",
        "/api/dataset/xlsx",
        Some(&admin_token),
        Some(&export_q),
    );
    assert_eq!(xlsx.status, 200);
    assert_eq!(
        xlsx.headers.get("content-type").map(String::as_str),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    );
    assert!(xlsx.body.starts_with(b"PK\x03\x04"));
    let xlsx_str = String::from_utf8_lossy(&xlsx.body);
    assert!(xlsx_str.contains("xl/worksheets/sheet1.xml"));
    assert!(xlsx_str.contains("<v>101</v>"));
    assert!(xlsx_str.contains("<v>200.0</v>"));

    // 8. RBAC Enforcement: Unauthorized group blocked with HTTP 403
    let grp_resp = http_call(
        port,
        "POST",
        "/api/permissions/group",
        Some(&admin_token),
        Some(&json!({"name": "Sales Analysts"})),
    );
    assert_eq!(grp_resp.status, 200);
    let grp_id = serde_json::from_slice::<Value>(&grp_resp.body).expect("grp")["id"]
        .as_i64()
        .expect("grp id");

    let analyst_resp = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_token),
        Some(&json!({
            "email": "analyst@example.com",
            "first_name": "Ana",
            "last_name": "Lyst",
            "password": "analyst-pass",
            "group_ids": [grp_id]
        })),
    );
    assert_eq!(analyst_resp.status, 200);

    // Grant Sales Analysts READ only on `orders` (and native read), NOT `payroll`
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_token),
            Some(&json!({"group_id": grp_id, "database_id": db_id, "table_name": "orders", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_token),
            Some(&json!({"group_id": grp_id, "database_id": db_id, "table_name": "__native__", "access": "read"})),
        )
        .status,
        200
    );

    let analyst_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "analyst@example.com", "password": "analyst-pass"})),
    );
    assert_eq!(analyst_login.status, 200);
    let analyst_token = serde_json::from_slice::<Value>(&analyst_login.body).expect("tok")["id"]
        .as_str()
        .expect("tok str")
        .to_string();

    // Allowed: querying `orders`
    let ok_orders = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&analyst_token),
        Some(&json!({
            "database": db_id,
            "type": "query",
            "query": {"source-table": "orders", "aggregation": [["count"]]}
        })),
    );
    assert_eq!(ok_orders.status, 200);

    // Blocked (403): MBQL directly on `payroll`
    let denied_payroll = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&analyst_token),
        Some(&json!({
            "database": db_id,
            "type": "query",
            "query": {"source-table": "payroll", "fields": [["field", "salary"]]}
        })),
    );
    assert_eq!(denied_payroll.status, 403);

    // Blocked (403): MBQL joining `orders` -> `payroll`
    let denied_join = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&analyst_token),
        Some(&json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "joins": [{
                    "strategy": "inner-join",
                    "source-table": "payroll",
                    "alias": "p",
                    "condition": ["=", ["field", "user_id"], ["field", "user_id", {"join-alias": "p"}]]
                }],
                "fields": [["field", "id"], ["field", "salary", {"join-alias": "p"}]]
            }
        })),
    );
    assert_eq!(denied_join.status, 403);

    // Blocked (403): Native SQL on `payroll`
    let denied_native = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&analyst_token),
        Some(&json!({
            "database": db_id,
            "type": "native",
            "native": {"query": "SELECT salary FROM payroll"}
        })),
    );
    assert_eq!(denied_native.status, 403);

    // Blocked (403): Write/DDL statement on `orders`
    let denied_ddl = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&analyst_token),
        Some(&json!({
            "database": db_id,
            "type": "native",
            "native": {"query": "DELETE FROM orders"}
        })),
    );
    assert_eq!(denied_ddl.status, 403);

    // 9. SQL Injection Defense over live HTTP
    let sqli_mbql = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_token),
        Some(&json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid' OR '1'='1; DROP TABLE orders; --"]
            }
        })),
    );
    assert_eq!(sqli_mbql.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&sqli_mbql.body).expect("sqli")["row_count"],
        0
    );

    let sqli_stacked = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_token),
        Some(&json!({
            "database": db_id,
            "type": "native",
            "native": {"query": "SELECT * FROM orders; DROP TABLE orders"}
        })),
    );
    assert_eq!(sqli_stacked.status, 403);

    let sqli_coercion = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_token),
        Some(&json!({
            "database": db_id,
            "type": "native",
            "native": {
                "query": "SELECT * FROM orders WHERE revenue >= {{min_rev}}",
                "template-tags": {"min_rev": {"name": "min_rev", "type": "number"}}
            },
            "params": {"min_rev": "100 OR 1=1"}
        })),
    );
    assert_eq!(sqli_coercion.status, 400);

    // Verify `orders` table is completely intact after SQLi attempts
    let verify_intact = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_token),
        Some(&json!({
            "database": db_id,
            "type": "query",
            "query": {"source-table": "orders", "aggregation": [["count"]]}
        })),
    );
    assert_eq!(verify_intact.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&verify_intact.body).expect("intact")["data"]["rows"],
        json!([[5]])
    );

    // 10. Verify Peak RSS (< 30 MB vs Metabase JVM 2-4 GB)
    if let Some(rss_mb) = read_process_peak_rss_mb(pid) {
        assert!(
            rss_mb < 30.0,
            "server peak RSS {rss_mb:.2} MB exceeded 30 MB budget"
        );
        eprintln!(
            "Live server integration metrics: boot={boot_elapsed_ms:.2} ms, peak_rss={rss_mb:.2} MB"
        );
    }
}

#[test]
fn live_server_pass3_sandboxing_alerts_models_validate_and_audit() {
    use std::net::TcpListener;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("metabase_rs_p3_db_{nanos}.sqlite"));
    let meta_path = std::env::temp_dir().join(format!("metabase_rs_p3_meta_{nanos}.sqlite"));

    let engine = SqliteEngine::open(&db_path).expect("create db");
    engine
        .execute_batch(
            r#"
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                mrr REAL NOT NULL,
                secret_margin REAL NOT NULL
            );
            INSERT INTO accounts VALUES
                (1, 'acme', 'Acme Core', 1500.0, 0.72),
                (2, 'acme', 'Acme EU',   1000.0, 0.68),
                (3, 'globex', 'Globex Prime', 4000.0, 0.81);
            "#,
        )
        .expect("seed");
    drop(engine);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db str"),
            "--meta-db",
            meta_path.to_str().expect("meta str"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@pass3.local",
            "--admin-password",
            "pass3-secret",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    reader.read_line(&mut banner).expect("banner");
    let port: u16 = banner
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|p| p.parse().ok())
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path],
    };

    // 1. Login as admin
    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@pass3.local", "password": "pass3-secret"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // 2. Validate SQLite & invalid Postgres connections via POST /api/database/validate
    let val_ok = http_call(
        port,
        "POST",
        "/api/database/validate",
        Some(&admin_tok),
        Some(&json!({"engine": "sqlite", "details": {"db": db_path.to_string_lossy()}})),
    );
    assert_eq!(val_ok.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&val_ok.body).expect("json")["valid"],
        json!(true)
    );

    let val_bad_pg = http_call(
        port,
        "POST",
        "/api/database/validate",
        Some(&admin_tok),
        Some(&json!({
            "engine": "postgres",
            "details": {"host": "127.0.0.1", "port": 1, "dbname": "x", "user": "x", "password": "x"}
        })),
    );
    assert_eq!(val_bad_pg.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&val_bad_pg.body).expect("json")["valid"],
        json!(false)
    );

    // 3. Configure multi-tenant group, 2 users with tenant_id attributes, and row+field sandbox
    let grp = http_call(
        port,
        "POST",
        "/api/permissions/group",
        Some(&admin_tok),
        Some(&json!({"name": "SaaS Tenants"})),
    );
    assert_eq!(grp.status, 200);
    let grp_id = serde_json::from_slice::<Value>(&grp.body).expect("grp")["id"]
        .as_i64()
        .expect("id");

    let u_acme = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_tok),
        Some(
            &json!({"email": "acme@pass3.local", "first_name": "Acme", "password": "pw1", "group_ids": [grp_id]}),
        ),
    );
    assert_eq!(u_acme.status, 200);
    let acme_id = serde_json::from_slice::<Value>(&u_acme.body).expect("u")["id"]
        .as_i64()
        .expect("id");

    let u_globex = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_tok),
        Some(
            &json!({"email": "globex@pass3.local", "first_name": "Globex", "password": "pw2", "group_ids": [grp_id]}),
        ),
    );
    assert_eq!(u_globex.status, 200);
    let globex_id = serde_json::from_slice::<Value>(&u_globex.body).expect("u")["id"]
        .as_i64()
        .expect("id");

    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{acme_id}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "acme"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{globex_id}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "globex"})),
        )
        .status,
        200
    );

    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": "accounts", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": "__native__", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "accounts",
                "column_name": "tenant_id",
                "attribute_key": "tenant_id",
                "allowed_fields": ["id", "name", "mrr", "tenant_id"]
            })),
        )
        .status,
        200
    );

    let acme_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "acme@pass3.local", "password": "pw1"})),
        )
        .body,
    )
    .expect("acme login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    let globex_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "globex@pass3.local", "password": "pw2"})),
        )
        .body,
    )
    .expect("globex login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Same query returns distinct tenant results (cache-key isolated!)
    let sum_q = json!({
        "database": 1,
        "type": "query",
        "query": {"source-table": "accounts", "aggregation": [["sum", ["field", "mrr"]]]}
    });
    let r_acme = http_call(port, "POST", "/api/dataset", Some(&acme_tok), Some(&sum_q));
    assert_eq!(r_acme.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_acme.body).expect("json")["data"]["rows"],
        json!([[2500.0]])
    );
    let r_globex = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&globex_tok),
        Some(&sum_q),
    );
    assert_eq!(r_globex.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_globex.body).expect("json")["data"]["rows"],
        json!([[4000.0]])
    );

    // Restricted column blocked by field-level sandbox
    let forbidden = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&acme_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {"source-table": "accounts", "fields": [["field", "secret_margin"]]}
        })),
    );
    assert_eq!(forbidden.status, 403);

    // Wrapped Native SQL sandbox resists OR 1=1
    let nat_globex = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&globex_tok),
        Some(&json!({
            "database": 1,
            "type": "native",
            "native": {"query": "SELECT id, tenant_id, mrr FROM accounts WHERE 1=1"}
        })),
    );
    assert_eq!(nat_globex.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&nat_globex.body).expect("json")["data"]["rows"],
        json!([[3, "globex", 4000.0]])
    );

    // 4. Saved Model (`is_model: true`) + derived card + Alert webhook delivery to live TCP sink
    let model_resp = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_tok),
        Some(&json!({
            "name": "High MRR Model",
            "database_id": 1,
            "is_model": true,
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": "accounts",
                    "fields": [["field", "name"], ["field", "mrr"]],
                    "filter": [">=", ["field", "mrr"], 1500.0]
                }
            }
        })),
    );
    assert_eq!(model_resp.status, 200);
    let model_id = serde_json::from_slice::<Value>(&model_resp.body).expect("model")["id"]
        .as_i64()
        .expect("id");

    let models_list = http_call(port, "GET", "/api/model", Some(&admin_tok), None);
    assert_eq!(models_list.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&models_list.body)
            .expect("models")
            .as_array()
            .expect("arr")
            .len(),
        1
    );

    let kpi_card = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_tok),
        Some(&json!({
            "name": "High MRR Sum",
            "database_id": 1,
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": format!("card__{model_id}"),
                    "aggregation": [["sum", ["field", "mrr"]]]
                }
            }
        })),
    );
    assert_eq!(kpi_card.status, 200);
    let kpi_id = serde_json::from_slice::<Value>(&kpi_card.body).expect("card")["id"]
        .as_i64()
        .expect("id");

    // Start local recording webhook server
    let hook_listener = TcpListener::bind("127.0.0.1:0").expect("bind webhook");
    let hook_port = hook_listener.local_addr().expect("addr").port();
    let hook_thread = std::thread::spawn(move || {
        let (mut stream, _) = hook_listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut raw = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read line");
            if n == 0 || line == "\r\n" || line == "\n" {
                raw.push_str(&line);
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            raw.push_str(&line);
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).expect("read body");
            raw.push_str(&String::from_utf8_lossy(&body));
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .expect("write");
        raw
    });

    let alert_resp = http_call(
        port,
        "POST",
        "/api/alert",
        Some(&admin_tok),
        Some(&json!({
            "name": "High MRR Goal",
            "card_id": kpi_id,
            "condition": "goal",
            "goal_value": 5000.0,
            "goal_comparison": "above_or_equal",
            "channel_type": "webhook",
            "channel_target": format!("http://127.0.0.1:{hook_port}/notify")
        })),
    );
    assert_eq!(alert_resp.status, 200);
    let alert_id = serde_json::from_slice::<Value>(&alert_resp.body).expect("alert")["id"]
        .as_i64()
        .expect("id");

    let eval_resp = http_call(
        port,
        "POST",
        &format!("/api/alert/{alert_id}/evaluate"),
        Some(&admin_tok),
        None,
    );
    assert_eq!(eval_resp.status, 200);
    let eval_json: Value = serde_json::from_slice(&eval_resp.body).expect("eval");
    assert_eq!(eval_json["triggered"], json!(true));
    assert_eq!(eval_json["delivered"], json!(true));
    assert_eq!(eval_json["observed_value"], json!(5500.0));

    let webhook_req = hook_thread.join().expect("hook");
    assert!(webhook_req.contains("\"alert_name\":\"High MRR Goal\""));
    assert!(webhook_req.contains("5500"));

    // 5. Audit log contains logins, queries, RBAC denial, and alert trigger
    let audit_resp = http_call(port, "GET", "/api/audit", Some(&admin_tok), None);
    assert_eq!(audit_resp.status, 200);
    let audit_json: Value = serde_json::from_slice(&audit_resp.body).expect("audit");
    let total_audit = audit_json["total"].as_u64().unwrap_or(0);
    assert!(
        total_audit >= 5,
        "expected >= 5 audit events, got {total_audit}"
    );
}

#[test]
fn live_server_pass4_adversarial_security_drill_through_private_collections_and_limits() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("metabase_rs_p4_db_{nanos}.sqlite"));
    let meta_path = std::env::temp_dir().join(format!("metabase_rs_p4_meta_{nanos}.sqlite"));

    let engine = SqliteEngine::open(&db_path).expect("create db");
    engine
        .execute_batch(
            r#"
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL,
                note TEXT,
                revenue REAL NOT NULL,
                cost REAL NOT NULL,
                order_date TEXT NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'acme',   'paid',     '=CMD|calc',   400.0, 120.0, '2025-01-15'),
                (2, 'acme',   'paid',     '+1+1',        250.0,  70.0, '2025-02-10'),
                (3, 'acme',   'refunded', 'safe note',    50.0,  10.0, '2025-02-20'),
                (4, 'globex', 'paid',     '@SUM(A1:A9)', 900.0, 300.0, '2025-02-15');
            "#,
        )
        .expect("seed");
    drop(engine);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db path"),
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@p4.local",
            "--admin-password",
            "p4-secret",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).expect("ready");
    let port: u16 = ready_line
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("port")
        .parse()
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path, meta_path],
    };

    // Admin login + verify defensive response headers
    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@p4.local", "password": "p4-secret"})),
    );
    assert_eq!(login.status, 200);
    assert_eq!(
        login
            .headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Create Group A (acme) and Group B (globex) + users
    let ga = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Group A"})),
        )
        .body,
    )
    .expect("ga")["id"]
        .as_i64()
        .expect("ga id");
    let gb = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Group B"})),
        )
        .body,
    )
    .expect("gb")["id"]
        .as_i64()
        .expect("gb id");

    let u_a = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({
                "email": "a@p4.local", "first_name": "Alice", "last_name": "A",
                "password": "pw-a", "group_ids": [ga]
            })),
        )
        .body,
    )
    .expect("ua")["id"]
        .as_i64()
        .expect("ua id");
    let u_b = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({
                "email": "b@p4.local", "first_name": "Bob", "last_name": "B",
                "password": "pw-b", "group_ids": [gb]
            })),
        )
        .body,
    )
    .expect("ub")["id"]
        .as_i64()
        .expect("ub id");

    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{u_a}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "acme"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{u_b}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "globex"})),
        )
        .status,
        200
    );

    for gid in [ga, gb] {
        assert_eq!(
            http_call(
                port,
                "PUT",
                "/api/permissions/table",
                Some(&admin_tok),
                Some(&json!({"group_id": gid, "database_id": 1, "table_name": "orders", "access": "read"})),
            )
            .status,
            200
        );
        assert_eq!(
            http_call(
                port,
                "PUT",
                "/api/permissions/sandbox",
                Some(&admin_tok),
                Some(&json!({
                    "group_id": gid, "database_id": 1, "table_name": "orders",
                    "column_name": "tenant_id", "attribute_key": "tenant_id",
                    "allowed_fields": ["id", "tenant_id", "status", "note", "revenue", "order_date"]
                })),
            )
            .status,
            200
        );
    }

    let tok_a = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "a@p4.local", "password": "pw-a"})),
        )
        .body,
    )
    .expect("la")["id"]
        .as_str()
        .expect("ta")
        .to_string();
    let tok_b = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "b@p4.local", "password": "pw-b"})),
        )
        .body,
    )
    .expect("lb")["id"]
        .as_str()
        .expect("tb")
        .to_string();

    // 1. Private Collection & Horizontal Privilege Escalation tests
    let col_b = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/collection",
            Some(&admin_tok),
            Some(&json!({"name": "Group B Secret Collection"})),
        )
        .body,
    )
    .expect("col_b")["id"]
        .as_i64()
        .expect("col_b id");
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/collection",
            Some(&admin_tok),
            Some(&json!({"group_id": gb, "collection_id": col_b, "access": "write"})),
        )
        .status,
        200
    );

    let card_b = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&tok_b),
            Some(&json!({
                "name": "Group B Private Model",
                "collection_id": col_b,
                "database_id": 1,
                "is_model": true,
                "dataset_query": {"database": 1, "type": "query", "query": {"source-table": "orders"}}
            })),
        )
        .body,
    )
    .expect("card_b")["id"]
        .as_i64()
        .expect("card_b id");
    let dash_b = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/dashboard",
            Some(&tok_b),
            Some(&json!({"name": "Group B Exec", "collection_id": col_b})),
        )
        .body,
    )
    .expect("dash_b")["id"]
        .as_i64()
        .expect("dash_b id");

    // Group A CANNOT read Group B's collection, card, model, dashboard, or delete Group B's card
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/collection/{col_b}"),
            Some(&tok_a),
            None
        )
        .status,
        403
    );
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/card/{card_b}"),
            Some(&tok_a),
            None
        )
        .status,
        403
    );
    assert_eq!(
        http_call(
            port,
            "POST",
            &format!("/api/card/{card_b}/query"),
            Some(&tok_a),
            None
        )
        .status,
        403
    );
    assert_eq!(
        http_call(
            port,
            "DELETE",
            &format!("/api/card/{card_b}"),
            Some(&tok_a),
            None
        )
        .status,
        403
    );
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/dashboard/{dash_b}"),
            Some(&tok_a),
            None
        )
        .status,
        403
    );
    // Group A CANNOT reference Group B's private model via source-table: "card__<id>"
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/dataset",
            Some(&tok_a),
            Some(&json!({"database": 1, "type": "query", "query": {"source-table": format!("card__{card_b}")}})),
        )
        .status,
        403
    );
    // Group A CANNOT call admin endpoints
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/database/1/sync_schema",
            Some(&tok_a),
            None
        )
        .status,
        403
    );
    assert_eq!(
        http_call(port, "POST", "/api/cache/invalidate", Some(&tok_a), None).status,
        403
    );

    // 2. Cross-tenant cache isolation + explicit admin cache invalidation
    let shared_q = json!({
        "database": 1,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "aggregation": [["sum", ["field", "revenue"]]]
        }
    });
    let r_a1 = http_call(port, "POST", "/api/dataset", Some(&tok_a), Some(&shared_q));
    assert_eq!(r_a1.status, 200);
    assert_eq!(
        r_a1.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&r_a1.body).expect("a1")["data"]["rows"],
        json!([[650.0]])
    );

    let r_a2 = http_call(port, "POST", "/api/dataset", Some(&tok_a), Some(&shared_q));
    assert_eq!(
        r_a2.headers.get("x-metabase-cache").map(String::as_str),
        Some("HIT")
    );

    // Tenant B executes identical query -> MUST be MISS and return 900.0 (NOT Acme's 650.0!)
    let r_b1 = http_call(port, "POST", "/api/dataset", Some(&tok_b), Some(&shared_q));
    assert_eq!(r_b1.status, 200);
    assert_eq!(
        r_b1.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&r_b1.body).expect("b1")["data"]["rows"],
        json!([[900.0]])
    );

    // Explicit cache invalidation clears entries -> next query is MISS
    let inv = http_call(
        port,
        "POST",
        "/api/cache/invalidate",
        Some(&admin_tok),
        Some(&json!({"database_id": 1})),
    );
    assert_eq!(inv.status, 200);
    let r_a3 = http_call(port, "POST", "/api/dataset", Some(&tok_a), Some(&shared_q));
    assert_eq!(
        r_a3.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );

    // 3. Interactive Drill-Through endpoint (zoom time bucket + view underlying) with sandbox enforced!
    let drill_resp = http_call(
        port,
        "POST",
        "/api/dataset/drill-through",
        Some(&tok_a),
        Some(&json!({
            "query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "order_date", {"temporal-unit": "month"}]],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            },
            "drill": {
                "action": "zoom-time-bucket",
                "field": "order_date",
                "bucket_start": "2025-02-01",
                "from_unit": "month"
            }
        })),
    );
    assert_eq!(drill_resp.status, 200);
    let drill_json: Value = serde_json::from_slice(&drill_resp.body).expect("drill json");
    // Only Acme's February rows (250 + 50), NOT Globex's 900!
    assert_eq!(
        drill_json["data"]["rows"],
        json!([["2025-02-10", 250.0], ["2025-02-20", 50.0]])
    );

    // 4. CSV & XLSX formula injection neutralization over HTTP
    let export_q = json!({
        "database": 1,
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"], ["field", "note"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let csv_resp = http_call(
        port,
        "POST",
        "/api/dataset/csv",
        Some(&tok_a),
        Some(&export_q),
    );
    assert_eq!(csv_resp.status, 200);
    let csv_text = String::from_utf8(csv_resp.body).expect("csv");
    assert!(csv_text.contains("1,'=CMD|calc\n"));
    assert!(csv_text.contains("2,'+1+1\n"));
    assert!(!csv_text.contains("@SUM")); // Globex row never leaked!

    let xlsx_resp = http_call(
        port,
        "POST",
        "/api/dataset/xlsx",
        Some(&tok_a),
        Some(&export_q),
    );
    assert_eq!(xlsx_resp.status, 200);
    assert!(xlsx_resp.body.starts_with(b"PK\x03\x04"));
    let xlsx_txt = String::from_utf8_lossy(&xlsx_resp.body);
    assert!(xlsx_txt.contains("&apos;=CMD|calc"));
    assert!(xlsx_txt.contains("&apos;+1+1"));

    // 5. Strict HTTP request size, invalid Content-Length, header limit & JSON nesting limit tests!
    let send_raw = |raw: &str| -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.write_all(raw.as_bytes()).expect("write");
        let _ = s.flush();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };

    // 413 Payload Too Large (> 2 MiB)
    let r_413 = send_raw(&format!(
        "POST /api/dataset HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Metabase-Session: {admin_tok}\r\nContent-Length: 5000000\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        r_413.starts_with("HTTP/1.1 413 "),
        "expected 413, got: {r_413}"
    );

    // 400 Bad Request on invalid Content-Length
    let r_bad_cl = send_raw(
        "POST /api/dataset HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: notanumber\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_bad_cl.starts_with("HTTP/1.1 400 "),
        "expected 400, got: {r_bad_cl}"
    );

    // 431 Too Many Headers (> 64)
    let mut too_many_hdrs = String::from("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for i in 0..70 {
        too_many_hdrs.push_str(&format!("X-Flood-{i}: val\r\n"));
    }
    too_many_hdrs.push_str("Connection: close\r\n\r\n");
    let r_431 = send_raw(&too_many_hdrs);
    assert!(
        r_431.starts_with("HTTP/1.1 431 "),
        "expected 431, got: {r_431}"
    );

    // 400 Bad Request on deeply nested JSON (> 32 nesting levels)
    let mut deep_json = String::new();
    for _ in 0..40 {
        deep_json.push_str("{\"a\":");
    }
    deep_json.push('1');
    for _ in 0..40 {
        deep_json.push('}');
    }
    let r_deep = send_raw(&format!(
        "POST /api/dataset HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Metabase-Session: {admin_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        deep_json.len(),
        deep_json
    ));
    assert!(
        r_deep.starts_with("HTTP/1.1 400 "),
        "expected 400 for deep JSON, got: {r_deep}"
    );
    assert!(r_deep.contains("nesting depth"));
}

#[test]
fn live_server_pass5_pivot_csv_upload_xray_audit_and_prometheus_metrics() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("metabase_rs_p5_db_{nanos}.sqlite"));
    let meta_path = std::env::temp_dir().join(format!("metabase_rs_p5_meta_{nanos}.sqlite"));
    seed_analytics_db(&db_path);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db path"),
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@metabase.local",
            "--admin-password",
            "Pass5-SuperSecret!",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn metabase-rs serve");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read server ready line");
    let port: u16 = ready_line
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("extract port")
        .parse()
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    // 1. Trigger an intentional failed login & unauthorized request (verify audit logs NEVER leak secrets)
    let bad_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "WrongSecretPassword999!"})),
    );
    assert_eq!(bad_login.status, 401);

    let bad_tok = http_call(
        port,
        "GET",
        "/api/database",
        Some("tok_invalid_secret_xyz"),
        None,
    );
    assert_eq!(bad_tok.status, 401);

    // Login cleanly as admin
    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "Pass5-SuperSecret!"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("json")["id"]
        .as_str()
        .expect("token")
        .to_string();

    // 2. Upload CSV via POST /api/upload/csv (JSON payload) + verify 413 on oversized row cap
    let csv_payload = "order_id,tenant_id,region,channel,status,revenue,secret_margin,order_date\n\
                       1,acme,EU,web,paid,400.0,120.0,2025-01-15\n\
                       2,acme,EU,direct,paid,200.0,60.0,2025-02-10\n\
                       3,acme,US,web,refunded,100.0,30.0,2025-02-20\n\
                       4,globex,EU,web,paid,800.0,250.0,2025-03-05\n\
                       5,globex,US,direct,paid,500.0,150.0,2025-03-12\n";

    let too_many_rows = http_call(
        port,
        "POST",
        "/api/upload/csv",
        Some(&admin_tok),
        Some(&json!({
            "table_name": "too_big_csv",
            "csv": csv_payload,
            "max_rows": 3
        })),
    );
    assert_eq!(too_many_rows.status, 413);

    let upload_resp = http_call(
        port,
        "POST",
        "/api/upload/csv",
        Some(&admin_tok),
        Some(&json!({
            "table_name": "Q1 Sales Upload!",
            "csv": csv_payload,
            "replace": true
        })),
    );
    assert_eq!(upload_resp.status, 200);
    let upload_json: Value = serde_json::from_slice(&upload_resp.body).expect("upload json");
    assert_eq!(upload_json["table_name"], "q1_sales_upload");
    assert_eq!(upload_json["row_count"], 5);
    let uploaded_table_id = upload_json["table_id"].as_i64().expect("table_id");

    // 3. Query uploaded CSV table with conditional aggregations (count-where, sum-where, share, median) + HAVING
    let cond_q = json!({
        "database": 1,
        "type": "query",
        "query": {
            "source-table": "q1_sales_upload",
            "breakout": [["field", "tenant_id"]],
            "aggregation": [
                ["count-where", ["=", ["field", "status"], "paid"]],
                ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                ["share", ["=", ["field", "status"], "paid"]],
                ["median", ["field", "revenue"]]
            ],
            "having": [">=", ["aggregation", 1], 600.0],
            "order-by": [["asc", ["field", "tenant_id"]]]
        }
    });
    let r_miss = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&cond_q),
    );
    assert_eq!(r_miss.status, 200);
    assert_eq!(
        r_miss.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );
    let r_miss_json: Value = serde_json::from_slice(&r_miss.body).expect("ds json");
    assert_eq!(r_miss_json["row_count"], 2);
    assert_eq!(r_miss_json["data"]["rows"][0][0], "acme");
    assert_eq!(r_miss_json["data"]["rows"][0][1], 2);
    assert_eq!(r_miss_json["data"]["rows"][0][2], 600.0);

    // Second identical call hits cache
    let r_hit = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&cond_q),
    );
    assert_eq!(r_hit.status, 200);
    assert_eq!(
        r_hit.headers.get("x-metabase-cache").map(String::as_str),
        Some("HIT")
    );

    // 4. Server-side Pivot Table API (`POST /api/dataset/pivot`) on uploaded CSV table
    let pivot_req = json!({
        "database": 1,
        "type": "query",
        "pivot_rows": [0],
        "pivot_cols": [1],
        "query": {
            "source-table": "q1_sales_upload",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "region"], ["field", "channel"]],
            "aggregation": [["sum", ["field", "revenue"]], ["count"]]
        }
    });
    let p_resp = http_call(
        port,
        "POST",
        "/api/dataset/pivot",
        Some(&admin_tok),
        Some(&pivot_req),
    );
    assert_eq!(p_resp.status, 200);
    let p_json: Value = serde_json::from_slice(&p_resp.body).expect("pivot json");
    assert_eq!(p_json["pivot"]["grouping_bitmasks"], json!([0, 1, 2, 3]));
    assert_eq!(
        p_json["pivot"]["grand_total"],
        json!([null, null, 1900.0, 4, 3])
    );

    // 5. Configure sandboxed Acme user on uploaded CSV table & verify Pivot + X-Ray + Sandbox Denial
    let grp_resp = http_call(
        port,
        "POST",
        "/api/permissions/group",
        Some(&admin_tok),
        Some(&json!({"name": "Pass5 Acme Tenants"})),
    );
    let grp_id = serde_json::from_slice::<Value>(&grp_resp.body).expect("grp")["id"]
        .as_i64()
        .expect("gid");
    let u_resp = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_tok),
        Some(&json!({
            "email": "acme@pass5.local",
            "first_name": "Acme",
            "last_name": "Analyst",
            "password": "AcmePass5Secret!",
            "group_ids": [grp_id]
        })),
    );
    let u_id = serde_json::from_slice::<Value>(&u_resp.body).expect("u")["id"]
        .as_i64()
        .expect("uid");
    let _ = http_call(
        port,
        "PUT",
        &format!("/api/user/{u_id}/attributes"),
        Some(&admin_tok),
        Some(&json!({"tenant_id": "acme"})),
    );
    let _ = http_call(
        port,
        "PUT",
        "/api/permissions/table",
        Some(&admin_tok),
        Some(
            &json!({"group_id": grp_id, "database_id": 1, "table_name": "q1_sales_upload", "access": "read"}),
        ),
    );
    let _ = http_call(
        port,
        "PUT",
        "/api/permissions/sandbox",
        Some(&admin_tok),
        Some(&json!({
            "group_id": grp_id,
            "database_id": 1,
            "table_name": "q1_sales_upload",
            "column_name": "tenant_id",
            "attribute_key": "tenant_id",
            "allowed_fields": ["order_id", "tenant_id", "region", "channel", "status", "revenue", "order_date"]
        })),
    );

    let acme_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "acme@pass5.local", "password": "AcmePass5Secret!"})),
    );
    let acme_tok = serde_json::from_slice::<Value>(&acme_login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Sandboxed pivot only sees Acme's paid rows (600.0, 2 rows)
    let p_acme = http_call(
        port,
        "POST",
        "/api/dataset/pivot",
        Some(&acme_tok),
        Some(&pivot_req),
    );
    assert_eq!(p_acme.status, 200);
    let p_acme_json: Value = serde_json::from_slice(&p_acme.body).expect("pivot acme");
    assert_eq!(
        p_acme_json["pivot"]["grand_total"],
        json!([null, null, 600.0, 2, 3])
    );

    // Sandboxed denial on hidden `secret_margin` column (403)
    let denied = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&acme_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {"source-table": "q1_sales_upload", "fields": [["field", "secret_margin"]]}
        })),
    );
    assert_eq!(denied.status, 403);

    // 6. Automatic X-Ray Dashboard Generator (`POST /api/automagic-dashboards/table/:id`)
    let xray_admin = http_call(
        port,
        "POST",
        &format!("/api/automagic-dashboards/table/{uploaded_table_id}"),
        Some(&admin_tok),
        Some(&json!({"save": true})),
    );
    assert_eq!(xray_admin.status, 200);
    let xray_admin_json: Value = serde_json::from_slice(&xray_admin.body).expect("xray admin");
    assert_eq!(xray_admin_json["stats"]["row_count"], 5);
    assert_eq!(xray_admin_json["stats"]["measure_sum"], 2000.0);
    assert!(xray_admin_json["dashboard_id"].as_i64().is_some());
    assert!(xray_admin_json["cards"].as_array().expect("cards").len() >= 5);

    // Sandboxed Acme X-Ray sees ONLY Acme's 3 rows (sum=700.0) and NEVER leaks `secret_margin` or `globex`
    let xray_acme = http_call(
        port,
        "POST",
        &format!("/api/automagic-dashboards/table/{uploaded_table_id}"),
        Some(&acme_tok),
        Some(&json!({"save": false})),
    );
    assert_eq!(xray_acme.status, 200);
    let xray_acme_str = String::from_utf8(xray_acme.body).expect("utf8");
    let xray_acme_json: Value = serde_json::from_str(&xray_acme_str).expect("json");
    assert_eq!(xray_acme_json["sandboxed"], true);
    assert_eq!(xray_acme_json["stats"]["row_count"], 3);
    assert_eq!(xray_acme_json["stats"]["measure_sum"], 700.0);
    assert!(!xray_acme_str.contains("globex"));
    assert!(!xray_acme_str.contains("secret_margin"));

    // 7. Audit Log verification: HIT, MISS, sandbox denial, auth failure, and ZERO plaintext secrets
    let audit_resp = http_call(port, "GET", "/api/audit?limit=100", Some(&admin_tok), None);
    assert_eq!(audit_resp.status, 200);
    let audit_str = String::from_utf8(audit_resp.body).expect("audit utf8");
    assert!(!audit_str.contains("Pass5-SuperSecret!"));
    assert!(!audit_str.contains("WrongSecretPassword999!"));
    assert!(!audit_str.contains("AcmePass5Secret!"));
    assert!(!audit_str.contains(&admin_tok));
    assert!(!audit_str.contains(&acme_tok));
    assert!(!audit_str.contains("tok_invalid_secret_xyz"));
    assert!(audit_str.contains("\"cache\":\"HIT\""));
    assert!(audit_str.contains("\"cache\":\"MISS\""));
    assert!(audit_str.contains("\"status\":\"denied\""));
    assert!(audit_str.contains("\"status\":\"auth_failed\""));
    assert!(audit_str.contains("\"action\":\"csv_upload\""));
    assert!(audit_str.contains("\"action\":\"xray_dashboard\""));
    assert!(audit_str.contains("\"action\":\"pivot_query\""));

    // 8. Prometheus `/metrics` exposition verification
    let metrics_resp = http_call(port, "GET", "/metrics", None, None);
    assert_eq!(metrics_resp.status, 200);
    assert!(metrics_resp
        .headers
        .get("content-type")
        .is_some_and(|ct| ct.contains("text/plain; version=0.0.4")));
    let prom = String::from_utf8(metrics_resp.body).expect("prom utf8");
    assert!(prom.contains("# TYPE metabase_rs_http_requests_total counter"));
    assert!(prom.contains("metabase_rs_cache_hit_ratio "));
    assert!(prom.contains("metabase_rs_active_sessions 2"));
    assert!(prom.contains("metabase_rs_sandbox_denials_total 1"));
    assert!(prom.contains("metabase_rs_auth_failures_total 2"));
    assert!(prom.contains("metabase_rs_csv_uploads_total{status=\"ok\"} 1"));
    assert!(prom.contains("metabase_rs_csv_uploads_total{status=\"rejected\"} 1"));
    assert!(prom.contains("metabase_rs_xray_dashboards_total 2"));
    assert!(prom.contains("metabase_rs_pivot_queries_total 2"));
    assert!(prom.contains("metabase_rs_query_duration_seconds_bucket{le=\"+Inf\"}"));
    // Ensure Prometheus never exposes passwords or tokens either
    assert!(!prom.contains("Pass5-SuperSecret!"));
    assert!(!prom.contains(&admin_tok));
}

#[test]
fn live_server_pass6_embed_jwt_dashboard_execute_yaml_cli_and_scheduled_alerts() {
    use metabase_rs_core::base64url_encode;
    use std::net::TcpListener;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("metabase_rs_p6_db_{nanos}.sqlite"));
    let meta_path = std::env::temp_dir().join(format!("metabase_rs_p6_meta_{nanos}.sqlite"));
    let fresh_meta_path =
        std::env::temp_dir().join(format!("metabase_rs_p6_fresh_meta_{nanos}.sqlite"));
    let export_dir = std::env::temp_dir().join(format!("metabase_rs_p6_yaml_{nanos}"));

    // Seed multi-tenant analytics SQLite DB
    let engine = SqliteEngine::open(&db_path).expect("open db");
    engine
        .execute_batch(
            r#"
            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                country TEXT NOT NULL,
                tier TEXT NOT NULL
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                customer_id INTEGER NOT NULL REFERENCES customers(id),
                status TEXT NOT NULL,
                revenue REAL NOT NULL,
                secret_margin REAL NOT NULL,
                order_date TEXT NOT NULL
            );
            INSERT INTO customers VALUES
                (1, 'acme', 'FR', 'enterprise'),
                (2, 'acme', 'US', 'pro'),
                (3, 'globex', 'DE', 'enterprise');
            INSERT INTO orders VALUES
                (101, 'acme', 1, 'paid', 400.0, 99.0, '2025-01-15'),
                (102, 'acme', 1, 'paid', 250.0, 50.0, '2025-02-10'),
                (103, 'acme', 2, 'paid', 300.0, 75.0, '2025-02-20'),
                (104, 'acme', 2, 'refunded', 100.0, 20.0, '2025-02-25'),
                (105, 'globex', 3, 'paid', 900.0, 300.0, '2025-03-05');
            "#,
        )
        .expect("seed");
    drop(engine);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let embed_secret = "pass6-hs256-embedding-secret-key-98765";
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db"),
            "--meta-db",
            meta_path.to_str().expect("meta"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@pass6.local",
            "--admin-password",
            "Pass6AdminSecret!",
            "--embedding-secret",
            embed_secret,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).expect("banner");
    let port: u16 = ready_line
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("port")
        .parse()
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone(), fresh_meta_path.clone()],
    };

    // Login as admin
    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@pass6.local", "password": "Pass6AdminSecret!"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Create sandboxed Acme user + group (row + field sandbox hiding secret_margin)
    let grp_resp = http_call(
        port,
        "POST",
        "/api/permissions/group",
        Some(&admin_tok),
        Some(&json!({"name": "Embed Acme Tenants"})),
    );
    assert_eq!(grp_resp.status, 200);
    let grp_id = serde_json::from_slice::<Value>(&grp_resp.body).expect("g")["id"]
        .as_i64()
        .expect("gid");

    let user_resp = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_tok),
        Some(&json!({
            "email": "acme@pass6.local",
            "first_name": "Acme",
            "last_name": "Embed",
            "password": "AcmeUserPass!",
            "is_superuser": false,
            "group_ids": [grp_id]
        })),
    );
    assert_eq!(user_resp.status, 200);
    let acme_uid = serde_json::from_slice::<Value>(&user_resp.body).expect("u")["id"]
        .as_i64()
        .expect("uid");
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{acme_uid}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "acme"})),
        )
        .status,
        200
    );
    for tbl in ["orders", "customers", "__native__"] {
        assert_eq!(
            http_call(
                port,
                "PUT",
                "/api/permissions/table",
                Some(&admin_tok),
                Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": tbl, "access": "read"})),
            )
            .status,
            200
        );
    }
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "tenant_id",
                "attribute_key": "tenant_id",
                "allowed_fields": ["id", "tenant_id", "customer_id", "status", "revenue", "order_date"]
            })),
        )
        .status,
        200
    );

    // Create heterogeneous cards: MBQL + Native SQL Field Filter + Standalone Secret Card
    let mbql_card = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "Revenue by Tenant MBQL",
                "database_id": 1,
                "display": "bar",
                "dataset_query": {
                    "database": 1,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "breakout": [["field", "tenant_id"]],
                        "aggregation": [["sum", ["field", "revenue"]]],
                        "order-by": [["asc", ["field", "tenant_id"]]]
                    }
                }
            })),
        )
        .body,
    )
    .expect("c1");
    let c1_id = mbql_card["id"].as_i64().expect("c1 id");

    let native_ff_card = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "Native Field Filter Orders",
                "database_id": 1,
                "display": "table",
                "dataset_query": {
                    "database": 1,
                    "type": "native",
                    "native": {
                        "query": "SELECT tenant_id, status, SUM(revenue) AS rev FROM orders WHERE {{tenant_ff}} AND {{date_ff}} [[AND status = {{status}}]] GROUP BY tenant_id, status ORDER BY status",
                        "template-tags": {
                            "tenant_ff": {"name": "tenant_ff", "type": "dimension", "dimension": ["field", "tenant_id"]},
                            "date_ff": {"name": "date_ff", "type": "dimension", "dimension": ["field", "order_date"]},
                            "status": {"name": "status", "type": "text"}
                        }
                    }
                }
            })),
        )
        .body,
    )
    .expect("c2");
    let c2_id = native_ff_card["id"].as_i64().expect("c2 id");

    let other_card = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "Unattached Secret Margin Card",
                "database_id": 1,
                "display": "table",
                "dataset_query": {
                    "database": 1,
                    "type": "query",
                    "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "secret_margin"]]}
                }
            })),
        )
        .body,
    )
    .expect("c3");
    let c3_id = other_card["id"].as_i64().expect("c3 id");

    // Create Dashboard with multi-card filter wiring
    let dash = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/dashboard",
            Some(&admin_tok),
            Some(&json!({
                "name": "Pass 6 Multi-Tenant Exec Board",
                "parameters": [
                    {"id": "p_tenant", "slug": "tenant_id", "type": "category"},
                    {"id": "p_date", "slug": "date_range", "type": "date/range"},
                    {"id": "p_status", "slug": "status", "type": "category"}
                ]
            })),
        )
        .body,
    )
    .expect("dash");
    let dash_id = dash["id"].as_i64().expect("dash id");

    assert_eq!(
        http_call(
            port,
            "POST",
            &format!("/api/dashboard/{dash_id}/cards"),
            Some(&admin_tok),
            Some(&json!({
                "card_id": c1_id,
                "row": 0, "col": 0, "size_x": 6, "size_y": 4,
                "parameter_mappings": [
                    {"parameter_id": "p_tenant", "target": ["dimension", ["field", "tenant_id"]]},
                    {"parameter_id": "p_date", "target": ["dimension", ["field", "order_date"]]},
                    {"parameter_id": "p_status", "target": ["dimension", ["field", "status"]]}
                ]
            })),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "POST",
            &format!("/api/dashboard/{dash_id}/cards"),
            Some(&admin_tok),
            Some(&json!({
                "card_id": c2_id,
                "row": 0, "col": 6, "size_x": 6, "size_y": 4,
                "parameter_mappings": [
                    {"parameter_id": "p_tenant", "target": ["dimension", ["template-tag", "tenant_ff"]]},
                    {"parameter_id": "p_date", "target": ["dimension", ["template-tag", "date_ff"]]},
                    {"parameter_id": "p_status", "target": ["variable", ["template-tag", "status"]]}
                ]
            })),
        )
        .status,
        200
    );

    // 1. POST /api/dashboard/:id/execute — single call filtering BOTH MBQL + Native Field Filter cards!
    let exec_resp = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/execute"),
        Some(&admin_tok),
        Some(&json!({
            "params": {
                "tenant_id": "acme",
                "date_range": "2025-01-01~2025-02-15",
                "status": "paid"
            }
        })),
    );
    assert_eq!(exec_resp.status, 200);
    let exec_json: Value = serde_json::from_slice(&exec_resp.body).expect("exec json");
    assert_eq!(exec_json["card_count"], 2);
    assert_eq!(exec_json["failed_count"], 0);
    assert_eq!(
        exec_json["cards"][0]["dataset"]["data"]["rows"],
        json!([["acme", 650.0]])
    );
    assert_eq!(
        exec_json["cards"][1]["dataset"]["data"]["rows"],
        json!([["acme", "paid", 650.0]])
    );

    // 2. Signed HS256 JWT Static Embedding (`POST /api/embed/sign` + `GET /api/embed/dashboard/:jwt` + `/card/:jwt`)
    let sign_dash = http_call(
        port,
        "POST",
        "/api/embed/sign",
        Some(&admin_tok),
        Some(&json!({
            "resource": {"dashboard": dash_id},
            "params": {"tenant_id": "acme"},
            "exp_secs": 600,
            "user_id": acme_uid
        })),
    );
    assert_eq!(sign_dash.status, 200);
    let dash_jwt = serde_json::from_slice::<Value>(&sign_dash.body).expect("sign")["token"]
        .as_str()
        .expect("jwt")
        .to_string();

    // Public embed dashboard execution (NO session cookie!) with unlocked `?status=paid`
    let emb_ok = http_call(
        port,
        "GET",
        &format!("/api/embed/dashboard/{dash_jwt}?status=paid"),
        None,
        None,
    );
    assert_eq!(emb_ok.status, 200);
    let emb_json: Value = serde_json::from_slice(&emb_ok.body).expect("emb json");
    assert_eq!(emb_json["sandboxed"], true);
    assert_eq!(
        emb_json["cards"][0]["dataset"]["data"]["rows"],
        json!([["acme", 950.0]])
    );
    assert_eq!(
        emb_json["cards"][1]["dataset"]["data"]["rows"],
        json!([["acme", "paid", 950.0]])
    );

    // CRITICAL SECURITY INVARIANT: attempting to override locked `tenant_id` via query string -> 403!
    let emb_override = http_call(
        port,
        "GET",
        &format!("/api/embed/dashboard/{dash_jwt}?tenant_id=globex"),
        None,
        None,
    );
    assert_eq!(emb_override.status, 403);

    // Mismatched resource: dashboard JWT sent to `/api/embed/card/:jwt` -> 403!
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/embed/card/{dash_jwt}"),
            None,
            None
        )
        .status,
        403
    );
    // Unattached card ID requested under embedded dashboard -> 403!
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/embed/dashboard/{dash_jwt}/card/{c3_id}"),
            None,
            None,
        )
        .status,
        403
    );

    // `alg: none` JWT attack -> 401!
    let jwt_parts: Vec<&str> = dash_jwt.split('.').collect();
    let alg_none = format!(
        "{}.{}.{}",
        base64url_encode(br#"{"alg":"none","typ":"JWT"}"#),
        jwt_parts[1],
        jwt_parts[2]
    );
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/embed/dashboard/{alg_none}"),
            None,
            None,
        )
        .status,
        401
    );

    // Expired JWT -> 401!
    let sign_expired = http_call(
        port,
        "POST",
        "/api/embed/sign",
        Some(&admin_tok),
        Some(&json!({
            "resource": {"dashboard": dash_id},
            "params": {"tenant_id": "acme"},
            "exp": 1_000_000_000
        })),
    );
    let exp_jwt = serde_json::from_slice::<Value>(&sign_expired.body).expect("exp")["token"]
        .as_str()
        .expect("jwt")
        .to_string();
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/embed/dashboard/{exp_jwt}"),
            None,
            None,
        )
        .status,
        401
    );

    // Embedded card with sandboxed `user_id` trying to read restricted `secret_margin` -> 403!
    let sign_secret_card = http_call(
        port,
        "POST",
        "/api/embed/sign",
        Some(&admin_tok),
        Some(&json!({
            "resource": {"card": c3_id},
            "params": {"tenant_id": "acme"},
            "exp_secs": 600,
            "user_id": acme_uid
        })),
    );
    let secret_card_jwt = serde_json::from_slice::<Value>(&sign_secret_card.body).expect("sc")
        ["token"]
        .as_str()
        .expect("jwt")
        .to_string();
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/embed/card/{secret_card_jwt}"),
            None,
            None,
        )
        .status,
        403
    );

    // Verify Prometheus `/metrics` normalized `/api/embed/dashboard/:jwt` and NEVER leaked raw JWT!
    let prom_body =
        String::from_utf8(http_call(port, "GET", "/metrics", None, None).body).expect("prom");
    assert!(prom_body.contains("route=\"/api/embed/dashboard/:jwt\""));
    assert!(!prom_body.contains(&dash_jwt));
    assert!(!prom_body.contains(embed_secret));

    // 3. Scheduled Cron Pulse/Alert with CSV Attachment delivered to live HTTP webhook mock sink
    let webhook_listener = TcpListener::bind("127.0.0.1:0").expect("bind webhook");
    let webhook_port = webhook_listener.local_addr().expect("addr").port();
    let webhook_thread = std::thread::spawn(move || {
        let (mut s, _) = webhook_listener.accept().expect("accept");
        let mut buf = [0u8; 8192];
        let n = s.read(&mut buf).unwrap_or(0);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });

    let alert_resp = http_call(
        port,
        "POST",
        "/api/alert",
        Some(&admin_tok),
        Some(&json!({
            "name": "Scheduled Revenue CSV Pulse",
            "card_id": c1_id,
            "condition": "rows",
            "channel_type": "webhook",
            "channel_target": format!("http://127.0.0.1:{webhook_port}/pulse?token=LIVE_HOOK_SECRET_777"),
            "cron_schedule": "0 9 * * 1-5",
            "attachment_format": "csv",
            "enabled": true
        })),
    );
    assert_eq!(alert_resp.status, 200);

    // Trigger at Monday 2025-01-06 09:00:00 UTC (unix 1736154000)
    let due_resp = http_call(
        port,
        "POST",
        "/api/alert/evaluate-due",
        Some(&admin_tok),
        Some(&json!({"now_unix": 1_736_154_000})),
    );
    assert_eq!(due_resp.status, 200);
    let due_json: Value = serde_json::from_slice(&due_resp.body).expect("due");
    assert_eq!(due_json["runs"][0]["due"], true);
    assert_eq!(due_json["runs"][0]["result"]["triggered"], true);
    let webhook_received = webhook_thread.join().expect("webhook join");
    let webhook_body = webhook_received.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(!webhook_body.contains("LIVE_HOOK_SECRET_777"));
    assert!(webhook_body.contains("token=[REDACTED]"));
    assert!(webhook_body.contains("scheduled_revenue_csv_pulse.csv"));

    // 4. Real CLI `export-catalog` & `import-catalog` (idempotent 2x import + zero secret leaks!)
    let exp_out = Command::new(bin)
        .args([
            "export-catalog",
            "--meta-db",
            meta_path.to_str().expect("meta"),
            "--out",
            export_dir.to_str().expect("out"),
        ])
        .output()
        .expect("run export-catalog");
    assert!(
        exp_out.status.success(),
        "export-catalog failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_report: Value = serde_json::from_slice(&exp_out.stdout).expect("exp report");
    assert_eq!(exp_report["cards"], 3);
    assert_eq!(exp_report["dashboards"], 1);
    assert_eq!(exp_report["sandboxes"], 1);
    assert_eq!(exp_report["alerts"], 1);

    // Ensure no secret leaked into exported YAML files
    for rel in exp_report["files_written"].as_array().expect("files") {
        let content =
            std::fs::read_to_string(export_dir.join(rel.as_str().expect("s"))).expect("read");
        assert!(!content.contains("Pass6AdminSecret!"));
        assert!(!content.contains(embed_secret));
        assert!(!content.contains("LIVE_HOOK_SECRET_777"));
    }

    // Import into a brand-new SQLite catalog twice -> 2nd import must create ZERO duplicates!
    let imp1 = Command::new(bin)
        .args([
            "import-catalog",
            "--meta-db",
            fresh_meta_path.to_str().expect("fresh"),
            "--in",
            export_dir.to_str().expect("in"),
        ])
        .output()
        .expect("import 1");
    assert!(imp1.status.success());
    let imp1_json: Value = serde_json::from_slice(&imp1.stdout).expect("imp1");
    assert_eq!(imp1_json["cards_created"], 3);
    assert_eq!(imp1_json["dashboards_created"], 1);
    assert_eq!(imp1_json["alerts_created"], 1);

    let imp2 = Command::new(bin)
        .args([
            "import-catalog",
            "--meta-db",
            fresh_meta_path.to_str().expect("fresh"),
            "--in",
            export_dir.to_str().expect("in"),
        ])
        .output()
        .expect("import 2");
    assert!(imp2.status.success());
    let imp2_json: Value = serde_json::from_slice(&imp2.stdout).expect("imp2");
    assert_eq!(imp2_json["cards_created"], 0);
    assert_eq!(imp2_json["dashboards_created"], 0);
    assert_eq!(imp2_json["alerts_created"], 0);

    let _ = std::fs::remove_dir_all(&export_dir);
}

#[test]
fn test_pass7_http_explain_model_persist_lineage_snippets_and_permission_graph() {
    let dir = std::env::temp_dir().join(format!(
        "metabase_rs_pass7_http_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("analytics.sqlite");
    let meta_path = dir.join("meta.sqlite");

    let seed_engine = SqliteEngine::open(&db_path).expect("seed db");
    seed_engine
        .execute_batch(
            "CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL,
                amount REAL NOT NULL,
                secret_margin REAL NOT NULL
             );
             INSERT INTO orders VALUES
                (1, 'acme', 'paid', 200.0, 60.0),
                (2, 'acme', 'paid', 300.0, 90.0),
                (3, 'globex', 'paid', 750.0, 225.0),
                (4, 'acme', 'refunded', 80.0, 20.0);",
        )
        .expect("seed");
    drop(seed_engine);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db"),
            "--meta-db",
            meta_path.to_str().expect("meta"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@p7.local",
            "--admin-password",
            "Pass7Secret!",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    reader.read_line(&mut banner).expect("banner");
    let port: u16 = banner
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    // Login as admin
    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@p7.local", "password": "Pass7Secret!"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // 1. POST /api/dataset/explain -> detects Seq Scan + index recommendation
    let explain_resp = http_call(
        port,
        "POST",
        "/api/dataset/explain",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"],
                "aggregation": [["sum", ["field", "amount"]]]
            }
        })),
    );
    assert_eq!(explain_resp.status, 200);
    let explain_json: Value = serde_json::from_slice(&explain_resp.body).expect("explain");
    assert_eq!(explain_json["read_only_rolled_back"], true);
    assert_eq!(
        explain_json["seq_scans"].as_array().expect("scans").len(),
        1
    );
    assert!(explain_json["index_recommendations"][0]["create_index_sql"]
        .as_str()
        .expect("sql")
        .contains("CREATE INDEX"));

    // 2. Reusable SQL Snippets CRUD + Execution via `/api/dataset`
    let snip_resp = http_call(
        port,
        "POST",
        "/api/native-query-snippet",
        Some(&admin_tok),
        Some(&json!({
            "name": "Paid Filter",
            "description": "Only paid orders",
            "content": "status = 'paid' AND amount >= {{min_amt}}"
        })),
    );
    assert_eq!(snip_resp.status, 200);
    let snip_id = serde_json::from_slice::<Value>(&snip_resp.body).expect("snip")["id"]
        .as_i64()
        .expect("sid");

    let snip_q = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "type": "native",
            "native": {
                "query": "SELECT SUM(amount) AS total FROM orders WHERE {{snippet: Paid Filter | min_amt=floor_val}}",
                "template-tags": {"floor_val": {"name": "floor_val", "type": "number"}},
                "params": {"floor_val": 250}
            }
        })),
    );
    assert_eq!(snip_q.status, 200);
    let snip_ds: Value = serde_json::from_slice(&snip_q.body).expect("snip ds");
    assert_eq!(snip_ds["data"]["rows"], json!([[1050.0]]));

    // 3. Collection Permission Graph (`GET`/`PUT /api/permissions/graph`) with hierarchy & 409 conflict
    let col_parent = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/collection",
            Some(&admin_tok),
            Some(&json!({"name": "Finance Root"})),
        )
        .body,
    )
    .expect("c1")["id"]
        .as_i64()
        .expect("c1 id");
    let col_child = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/collection",
            Some(&admin_tok),
            Some(&json!({"name": "Finance Board", "parent_id": col_parent})),
        )
        .body,
    )
    .expect("c2")["id"]
        .as_i64()
        .expect("c2 id");
    let grp_acme = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Acme"})),
        )
        .body,
    )
    .expect("grp")["id"]
        .as_i64()
        .expect("gid");
    let u_acme = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({
                "email": "acme@p7.local",
                "first_name": "Acme",
                "last_name": "User",
                "password": "UserPass7!",
                "group_ids": [grp_acme]
            })),
        )
        .body,
    )
    .expect("u")["id"]
        .as_i64()
        .expect("uid");
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{u_acme}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "acme"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_acme, "database_id": 1, "table_name": "orders", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_acme,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "tenant_id",
                "attribute_key": "tenant_id",
                "allowed_fields": ["id", "tenant_id", "status", "amount"]
            })),
        )
        .status,
        200
    );

    let graph0 = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "GET",
            "/api/permissions/graph",
            Some(&admin_tok),
            None,
        )
        .body,
    )
    .expect("g0");
    let rev0 = graph0["revision"].as_i64().expect("rev0");
    let upd_payload = json!({
        "revision": rev0,
        "groups": {
            "1": { col_parent.to_string(): "none" },
            grp_acme.to_string(): { col_parent.to_string(): "read" }
        }
    });
    let put_ok = http_call(
        port,
        "PUT",
        "/api/permissions/graph",
        Some(&admin_tok),
        Some(&upd_payload),
    );
    assert_eq!(put_ok.status, 200);
    let graph1: Value = serde_json::from_slice(&put_ok.body).expect("g1");
    assert_eq!(graph1["revision"], rev0 + 1);
    assert_eq!(
        graph1["groups"][grp_acme.to_string()][col_child.to_string()],
        "read"
    );
    // Stale revision -> 409 Conflict
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/graph",
            Some(&admin_tok),
            Some(&upd_payload),
        )
        .status,
        409
    );

    // 4. Model Persistence (`POST /api/model/:id/persist` + `/refresh`) & Sandboxed Query
    let model_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "Paid Orders Persisted",
                "collection_id": col_child,
                "database_id": 1,
                "is_model": true,
                "dataset_query": {
                    "database": 1,
                    "type": "query",
                    "query": {"source-table": "orders", "filter": ["=", ["field", "status"], "paid"]}
                }
            })),
        )
        .body,
    )
    .expect("model")["id"]
        .as_i64()
        .expect("mid");
    let persist_resp = http_call(
        port,
        "POST",
        &format!("/api/model/{model_id}/persist"),
        Some(&admin_tok),
        None,
    );
    assert_eq!(persist_resp.status, 200);
    let p_json: Value = serde_json::from_slice(&persist_resp.body).expect("p");
    assert_eq!(p_json["row_count"], 3);

    // Login as Acme user (inherited read on Finance Board + sandboxed to tenant_id='acme')
    let acme_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "acme@p7.local", "password": "UserPass7!"})),
        )
        .body,
    )
    .expect("acme login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Acme querying persisted model sees ONLY Acme's 500.0 (zero sandbox bypass!)
    let acme_ds = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&acme_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {
                "source-table": format!("card__{model_id}"),
                "aggregation": [["sum", ["field", "amount"]]]
            }
        })),
    );
    assert_eq!(acme_ds.status, 200);
    let acme_val: Value = serde_json::from_slice(&acme_ds.body).expect("acme val");
    assert_eq!(acme_val["data"]["rows"], json!([[500.0]]));
    assert!(acme_val["data"]["native_form"]["query"]
        .as_str()
        .expect("sql")
        .contains(p_json["view_name"].as_str().expect("vn")));

    // Acme attempting to access restricted column `secret_margin` -> 403 Forbidden!
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/dataset",
            Some(&acme_tok),
            Some(&json!({
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": format!("card__{model_id}"),
                    "fields": [["field", "secret_margin"]]
                }
            })),
        )
        .status,
        403
    );

    // Refresh model endpoint works cleanly
    let refresh_resp = http_call(
        port,
        "POST",
        &format!("/api/model/{model_id}/refresh"),
        Some(&admin_tok),
        None,
    );
    assert_eq!(refresh_resp.status, 200);

    // 5. Data Lineage & Impact Graph (`GET /api/lineage` & `GET /api/lineage?table=orders&column=amount`)
    let card_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "Amount Total KPI",
                "collection_id": col_child,
                "database_id": 1,
                "dataset_query": {
                    "database": 1,
                    "type": "query",
                    "query": {
                        "source-table": format!("card__{model_id}"),
                        "aggregation": [["sum", ["field", "amount"]]]
                    }
                }
            })),
        )
        .body,
    )
    .expect("card")["id"]
        .as_i64()
        .expect("cid");
    let dash_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/dashboard",
            Some(&admin_tok),
            Some(&json!({"name": "CFO Overview", "collection_id": col_child})),
        )
        .body,
    )
    .expect("dash")["id"]
        .as_i64()
        .expect("did");
    assert_eq!(
        http_call(
            port,
            "POST",
            &format!("/api/dashboard/{dash_id}/cards"),
            Some(&admin_tok),
            Some(&json!({"card_id": card_id, "row": 0, "col": 0})),
        )
        .status,
        200
    );

    let lineage_resp = http_call(port, "GET", "/api/lineage", Some(&admin_tok), None);
    assert_eq!(lineage_resp.status, 200);
    let lineage_json: Value = serde_json::from_slice(&lineage_resp.body).expect("lin");
    assert_eq!(lineage_json["has_cycles"], false);
    assert!(lineage_json["summary"]["models"].as_u64().expect("m") >= 1);
    assert!(lineage_json["summary"]["snippets"].as_u64().expect("s") >= 1);

    let impact_resp = http_call(
        port,
        "GET",
        "/api/lineage?table=orders&column=amount",
        Some(&admin_tok),
        None,
    );
    assert_eq!(impact_resp.status, 200);
    let impact_json: Value = serde_json::from_slice(&impact_resp.body).expect("impact");
    assert_eq!(
        impact_json["impacted_models"].as_array().expect("im").len(),
        1
    );
    assert_eq!(
        impact_json["impacted_cards"].as_array().expect("ic").len(),
        1
    );
    assert_eq!(
        impact_json["impacted_dashboards"]
            .as_array()
            .expect("id")
            .len(),
        1
    );

    // Cleanup snippet delete
    assert_eq!(
        http_call(
            port,
            "DELETE",
            &format!("/api/native-query-snippet/{snip_id}"),
            Some(&admin_tok),
            None,
        )
        .status,
        204
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pass8_http_pii_masking_federation_nl_ask_and_revisions() {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("metabase_rs_pass8_http_{ts}"));
    let _ = std::fs::create_dir_all(&dir);
    let db_path = dir.join("fact.sqlite");
    let ref_db_path = dir.join("ref_csv.sqlite");
    let meta_path = dir.join("meta.sqlite");

    let fact_eng = SqliteEngine::open(&db_path).expect("fact sqlite");
    fact_eng
        .execute_batch(
            r#"
            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                card_number TEXT NOT NULL,
                country TEXT NOT NULL
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                region TEXT NOT NULL,
                country TEXT NOT NULL,
                status TEXT NOT NULL,
                amount REAL NOT NULL,
                total REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            INSERT INTO customers VALUES
                (1, 'acme', 'Acme FR', 'ops@acme.io', '4111-1111-1111-4242', 'FR'),
                (2, 'globex', 'Globex DE', 'ceo@globex.de', '5500-0000-0000-9999', 'DE');
            INSERT INTO orders VALUES
                (101, 'acme', 'EMEA', 'FR', 'paid', 400.0, 420.0, '2025-03-05'),
                (102, 'acme', 'EMEA', 'FR', 'paid', 250.0, 260.0, '2025-03-10'),
                (103, 'globex', 'DACH', 'DE', 'paid', 850.0, 900.0, '2025-03-15');
            "#,
        )
        .expect("seed fact");
    drop(fact_eng);

    // Seed second SQLite DB with reference lookup table
    let ref_eng = SqliteEngine::open(&ref_db_path).expect("ref sqlite");
    ref_eng
        .execute_batch(
            r#"
            CREATE TABLE country_quotas (
                country_code TEXT NOT NULL,
                currency TEXT NOT NULL,
                quota INTEGER NOT NULL
            );
            INSERT INTO country_quotas VALUES ('FR', 'EUR', 600), ('DE', 'EUR', 1000);
            "#,
        )
        .expect("seed ref");
    drop(ref_eng);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db path"),
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@pass8.local",
            "--admin-password",
            "pass8secret",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    reader.read_line(&mut banner).expect("banner");
    let port: u16 = banner
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), ref_db_path.clone(), meta_path.clone()],
    };

    // Login admin
    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@pass8.local", "password": "pass8secret"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Register second SQLite DB for cross-DB federation
    let reg_db2 = http_call(
        port,
        "POST",
        "/api/database",
        Some(&admin_tok),
        Some(&json!({
            "name": "Reference CSV DB",
            "engine": "sqlite",
            "details": {"db": ref_db_path.to_str().expect("ref")}
        })),
    );
    assert_eq!(reg_db2.status, 200);
    let db2_id = serde_json::from_slice::<Value>(&reg_db2.body).expect("db2")["id"]
        .as_i64()
        .expect("db2_id");
    assert_eq!(
        http_call(
            port,
            "POST",
            &format!("/api/database/{db2_id}/sync_schema"),
            Some(&admin_tok),
            Some(&json!({})),
        )
        .status,
        200
    );

    // Create Group A (unmasked) and Group B (masked + sandboxed) + Read-Only viewer
    let grp_a_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Group A Raw"})),
        )
        .body,
    )
    .expect("ga")["id"]
        .as_i64()
        .expect("gaid");
    let grp_b_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Group B Masked"})),
        )
        .body,
    )
    .expect("gb")["id"]
        .as_i64()
        .expect("gbid");

    let ua_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({"email": "ua@pass8.local", "first_name": "U", "last_name": "A", "password": "pw"})),
        )
        .body,
    )
    .expect("ua")["id"]
        .as_i64()
        .expect("uaid");
    let ub_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({"email": "ub@pass8.local", "first_name": "U", "last_name": "B", "password": "pw"})),
        )
        .body,
    )
    .expect("ub")["id"]
        .as_i64()
        .expect("ubid");

    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/permissions/membership",
            Some(&admin_tok),
            Some(&json!({"user_id": ua_id, "group_id": grp_a_id}))
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/permissions/membership",
            Some(&admin_tok),
            Some(&json!({"user_id": ub_id, "group_id": grp_b_id}))
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{ub_id}/attributes"),
            Some(&admin_tok),
            Some(&json!({"tenant_id": "acme"}))
        )
        .status,
        200
    );

    for (gid, db_id, tbl) in [
        (grp_a_id, 1, "customers"),
        (grp_b_id, 1, "customers"),
        (grp_b_id, 1, "orders"),
        (grp_b_id, db2_id, "country_quotas"),
    ] {
        assert_eq!(
            http_call(
                port,
                "PUT",
                "/api/permissions/table",
                Some(&admin_tok),
                Some(&json!({"group_id": gid, "database_id": db_id, "table_name": tbl, "access": "read"})),
            )
            .status,
            200
        );
    }

    // Set row sandbox & PII masking policy for Group B via HTTP
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_b_id, "database_id": 1, "table_name": "customers", "column_name": "tenant_id", "attribute_key": "tenant_id"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/masking",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_b_id, "database_id": 1, "table_name": "customers", "column_name": "email", "strategy": "email_mask"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/masking",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_b_id, "database_id": 1, "table_name": "customers", "column_name": "card_number", "strategy": "last4"})),
        )
        .status,
        200
    );
    let mask_list = http_call(
        port,
        "GET",
        "/api/permissions/masking?database_id=1",
        Some(&admin_tok),
        None,
    );
    assert_eq!(mask_list.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&mask_list.body)
            .expect("ml")
            .as_array()
            .expect("arr")
            .len(),
        2
    );

    let tok_a = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "ua@pass8.local", "password": "pw"})),
        )
        .body,
    )
    .expect("ta")["id"]
        .as_str()
        .expect("ta")
        .to_string();
    let tok_b = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "ub@pass8.local", "password": "pw"})),
        )
        .body,
    )
    .expect("tb")["id"]
        .as_str()
        .expect("tb")
        .to_string();

    // 1. Group A warms cache (unmasked) -> Group B NEVER gets Group A's cached rows!
    let cust_q = json!({
        "database": 1,
        "type": "query",
        "query": {
            "source-table": "customers",
            "fields": [["field", "id"], ["field", "email"], ["field", "card_number"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let res_a = http_call(port, "POST", "/api/dataset", Some(&tok_a), Some(&cust_q));
    assert_eq!(res_a.status, 200);
    let json_a: Value = serde_json::from_slice(&res_a.body).expect("ja");
    assert_eq!(json_a["data"]["rows"][0][1], json!("ops@acme.io"));

    let res_b = http_call(port, "POST", "/api/dataset", Some(&tok_b), Some(&cust_q));
    assert_eq!(res_b.status, 200);
    let json_b: Value = serde_json::from_slice(&res_b.body).expect("jb");
    assert_eq!(
        json_b["data"]["rows"],
        json!([[1, "o***@acme.io", "****4242"]])
    );

    // 2. POST /api/dataset/federated (Sandboxed + PII-Masked Fact DB + Reference CSV DB)
    let fed_resp = http_call(
        port,
        "POST",
        "/api/dataset/federated",
        Some(&tok_b),
        Some(&json!({
            "left": {
                "database": 1,
                "alias": "c",
                "query": {"database": 1, "type": "query", "query": {"source-table": "customers", "fields": [["field", "name"], ["field", "email"], ["field", "country"]]}}
            },
            "right": {
                "database": db2_id,
                "alias": "q",
                "query": {"database": db2_id, "type": "query", "query": {"source-table": "country_quotas"}}
            },
            "join": {"strategy": "inner-join", "left_column": "country", "right_column": "country_code"},
            "select": ["c.name", "c.email", "q.currency", "q.quota"]
        })),
    );
    assert_eq!(fed_resp.status, 200);
    let fed_json: Value = serde_json::from_slice(&fed_resp.body).expect("fedj");
    assert_eq!(
        fed_json["data"]["rows"],
        json!([["Acme FR", "o***@acme.io", "EUR", 600]])
    );
    assert_eq!(fed_json["left_masks_applied"], json!(2));

    // 3. POST /api/dataset/ask (Deterministic NL BI Question Compiler)
    let ask_resp = http_call(
        port,
        "POST",
        "/api/dataset/ask",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "question": "top 5 regions by sum of amount in orders"
        })),
    );
    assert_eq!(ask_resp.status, 200);
    let ask_json: Value = serde_json::from_slice(&ask_resp.body).expect("askj");
    assert_eq!(
        ask_json["dataset"]["data"]["rows"],
        json!([["DACH", 850.0], ["EMEA", 650.0]])
    );

    // 4. Card Revision History (`PUT /api/card/:id`, `GET /api/card/:id/revisions`, `POST /api/card/:id/revert`)
    let col_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/collection",
            Some(&admin_tok),
            Some(&json!({"name": "Board Revs"})),
        )
        .body,
    )
    .expect("col")["id"]
        .as_i64()
        .expect("cid");
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/collection",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_b_id, "collection_id": col_id, "access": "read"}))
        )
        .status,
        200
    );

    let card_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "HTTP Card v1",
                "collection_id": col_id,
                "database_id": 1,
                "dataset_query": ask_json["plan"]["mbql"],
                "display": "bar"
            })),
        )
        .body,
    )
    .expect("card")["id"]
        .as_i64()
        .expect("cardid");

    // Read-only Group B user CANNOT update or revert -> 403!
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/card/{card_id}"),
            Some(&tok_b),
            Some(&json!({"name": "Illegal Edit"})),
        )
        .status,
        403
    );
    assert_eq!(
        http_call(
            port,
            "POST",
            &format!("/api/card/{card_id}/revert"),
            Some(&tok_b),
            Some(&json!({"revision_number": 1})),
        )
        .status,
        403
    );

    // Admin updates -> rev #2, then reverts -> rev #3!
    let upd = http_call(
        port,
        "PUT",
        &format!("/api/card/{card_id}"),
        Some(&admin_tok),
        Some(&json!({"name": "HTTP Card v2", "display": "line"})),
    );
    assert_eq!(upd.status, 200);
    let rev_list = http_call(
        port,
        "GET",
        &format!("/api/card/{card_id}/revisions"),
        Some(&tok_b),
        None,
    );
    assert_eq!(rev_list.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&rev_list.body)
            .expect("rl")
            .as_array()
            .expect("arr")
            .len(),
        2
    );

    let rev_resp = http_call(
        port,
        "POST",
        &format!("/api/card/{card_id}/revert"),
        Some(&admin_tok),
        Some(&json!({"revision_number": 1, "message": "Revert via HTTP"})),
    );
    assert_eq!(rev_resp.status, 200);
    let rev_json: Value = serde_json::from_slice(&rev_resp.body).expect("rvj");
    assert_eq!(rev_json["card"]["name"], json!("HTTP Card v1"));
    assert_eq!(rev_json["card"]["display"], json!("bar"));
    assert_eq!(rev_json["revision"]["revision_number"], json!(3));
    assert_eq!(rev_json["revision"]["is_reversion"], json!(true));

    // 5. Dashboard revisions + revert over HTTP
    let dash_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/dashboard",
            Some(&admin_tok),
            Some(&json!({"name": "Dash v1", "collection_id": col_id})),
        )
        .body,
    )
    .expect("dash")["id"]
        .as_i64()
        .expect("did");
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/dashboard/{dash_id}"),
            Some(&admin_tok),
            Some(&json!({"name": "Dash v2"}))
        )
        .status,
        200
    );
    let d_rev = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/revert"),
        Some(&admin_tok),
        Some(&json!({"revision_number": 1})),
    );
    assert_eq!(d_rev.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&d_rev.body).expect("dr")["dashboard"]["name"],
        json!("Dash v1")
    );

    // Delete masking policy via HTTP
    let del_mask = http_call(
        port,
        "DELETE",
        "/api/permissions/masking",
        Some(&admin_tok),
        Some(
            &json!({"group_id": grp_b_id, "database_id": 1, "table_name": "customers", "column_name": "card_number"}),
        ),
    );
    assert_eq!(del_mask.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&del_mask.body).expect("dm")["deleted"],
        json!(true)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pass10_http_semantic_metrics_policy_simulator_ndjson_and_detailed_health() {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("metabase_rs_pass10_http_{ts}"));
    let _ = std::fs::create_dir_all(&dir);
    let db_path = dir.join("analytics.sqlite");
    let meta_path = dir.join("meta.sqlite");

    {
        let eng = SqliteEngine::open(&db_path).expect("open sqlite");
        eng.execute_batch(
            "CREATE TABLE customers (id INTEGER PRIMARY KEY, tenant_id TEXT, name TEXT, email TEXT, tier TEXT, is_active INTEGER);
             CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, status TEXT, revenue REAL, cost REAL, note TEXT);
             INSERT INTO customers VALUES
                (1, 'acme',   'Acme Corp',   'ops@acme.io',       'enterprise', 1),
                (2, 'acme',   'Acme Labs',   'billing@acme.io',   'pro',        1),
                (3, 'globex', 'Globex GmbH', 'finance@globex.de', 'enterprise', 1);
             INSERT INTO orders VALUES
                (101, 'acme',   'paid',     400.0, 120.0, '=CMD|calc!A0'),
                (102, 'acme',   'refunded', 100.0,  30.0, 'refund'),
                (103, 'globex', 'paid',     800.0, 240.0, '+SUM(A1:A2)');",
        )
        .expect("seed");
    }

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db path"),
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@metabase.local",
            "--admin-password",
            "metabase",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    reader.read_line(&mut banner).expect("banner");
    let port: u16 = banner
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    let admin_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "metabase"})),
    );
    assert_eq!(admin_login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&admin_login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Create sandboxed Acme analyst user
    let grp_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Acme Analysts P10"})),
        )
        .body,
    )
    .expect("grp")["id"]
        .as_i64()
        .expect("gid");
    let user_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({
                "email": "alice@acme.io",
                "first_name": "Alice",
                "last_name": "P10",
                "password": "alice-password-123",
                "is_superuser": false,
                "group_ids": [grp_id]
            })),
        )
        .body,
    )
    .expect("user")["id"]
        .as_i64()
        .expect("uid");
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{user_id}/attributes"),
            Some(&admin_tok),
            Some(&json!({"attributes": {"tenant_id": "acme"}})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": "orders", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": "customers", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "tenant_id",
                "attribute_key": "tenant_id"
            })),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/masking",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "customers",
                "column_name": "email",
                "strategy": "email_mask"
            })),
        )
        .status,
        200
    );
    let alice_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "alice@acme.io", "password": "alice-password-123"})),
    );
    assert_eq!(alice_login.status, 200);
    let alice_tok = serde_json::from_slice::<Value>(&alice_login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // 1. Governed Segment & Metric CRUD (`POST`/`GET /api/segment`, `/api/metric`) + Admin RBAC (non-admin -> 403)
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/metric",
            Some(&alice_tok),
            Some(&json!({"name": "Illegal", "table_name": "orders", "definition": {"aggregation": ["count"]}})),
        )
        .status,
        403
    );

    let seg_resp = http_call(
        port,
        "POST",
        "/api/segment",
        Some(&admin_tok),
        Some(&json!({
            "name": "Active Enterprise Customers",
            "table_name": "customers",
            "definition": {"filter": ["and", ["=", ["field", "is_active"], 1], ["=", ["field", "tier"], "enterprise"]]}
        })),
    );
    assert_eq!(seg_resp.status, 200);
    let seg_id = serde_json::from_slice::<Value>(&seg_resp.body).expect("seg")["id"]
        .as_i64()
        .expect("sid");

    let met_resp = http_call(
        port,
        "POST",
        "/api/metric",
        Some(&admin_tok),
        Some(&json!({
            "name": "Net ARR",
            "table_name": "orders",
            "definition": {
                "aggregation": [
                    "-",
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "refunded"]]
                ]
            }
        })),
    );
    assert_eq!(met_resp.status, 200);
    let met_id = serde_json::from_slice::<Value>(&met_resp.body).expect("met")["id"]
        .as_i64()
        .expect("mid");

    assert_eq!(
        http_call(port, "GET", "/api/metric", Some(&alice_tok), None).status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "GET",
            &format!("/api/segment/{seg_id}"),
            Some(&alice_tok),
            None
        )
        .status,
        200
    );

    // 2. Query governed Metric via `/api/dataset` (admin sees 1100, sandboxed Alice sees 300)
    let met_q = json!({
        "database": 1,
        "type": "query",
        "query": {"source-table": "orders", "aggregation": [["metric", met_id]]}
    });
    let r_admin = http_call(port, "POST", "/api/dataset", Some(&admin_tok), Some(&met_q));
    assert_eq!(r_admin.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_admin.body).expect("ra")["data"]["rows"][0][0],
        json!(1100.0)
    );
    let r_alice = http_call(port, "POST", "/api/dataset", Some(&alice_tok), Some(&met_q));
    assert_eq!(r_alice.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_alice.body).expect("ral")["data"]["rows"][0][0],
        json!(300.0)
    );

    // 3. Natural-language `/api/dataset/ask` with governed Metric under Alice's sandbox
    let ask_resp = http_call(
        port,
        "POST",
        "/api/dataset/ask",
        Some(&alice_tok),
        Some(&json!({"database": 1, "question": "Net ARR by tenant_id"})),
    );
    assert_eq!(ask_resp.status, 200);
    let ask_json: Value = serde_json::from_slice(&ask_resp.body).expect("ask");
    assert_eq!(
        ask_json["dataset"]["data"]["rows"],
        json!([["acme", 300.0]])
    );

    // 4. `POST /api/permissions/simulate` (non-admin -> 403; admin -> full trace + sandbox + mask!)
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/permissions/simulate",
            Some(&alice_tok),
            Some(&json!({"user_id": user_id, "database_id": 1, "table_name": "orders"})),
        )
        .status,
        403
    );
    let sim_resp = http_call(
        port,
        "POST",
        "/api/permissions/simulate",
        Some(&admin_tok),
        Some(&json!({"user_id": user_id, "database_id": 1, "table_name": "orders"})),
    );
    assert_eq!(sim_resp.status, 200);
    let sim_json: Value = serde_json::from_slice(&sim_resp.body).expect("sim");
    assert_eq!(sim_json["allowed"], json!(true));
    assert_eq!(
        sim_json["injected_sandboxes"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(!sim_json["reason_chain"]
        .as_array()
        .unwrap_or(&vec![])
        .is_empty());

    // 5. Streaming NDJSON export (`POST /api/dataset/export/ndjson`) with formula defense, schema header & 413 cap
    let nd_resp = http_call(
        port,
        "POST",
        "/api/dataset/export/ndjson?schema=true&max_rows=1",
        Some(&alice_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "note"]], "order-by": [["asc", ["field", "id"]]]}
        })),
    );
    assert_eq!(nd_resp.status, 200);
    let nd_text = String::from_utf8(nd_resp.body).expect("utf8");
    let nd_lines: Vec<&str> = nd_text.lines().collect();
    assert_eq!(nd_lines.len(), 2);
    assert!(nd_lines[0].contains("__schema__"));
    assert!(nd_lines[1].contains("'=CMD|calc!A0"));
    assert_eq!(
        nd_resp
            .headers
            .get("x-metabase-truncated")
            .map(String::as_str),
        Some("true")
    );

    // Byte cap exceeded -> 413 Payload Too Large
    let nd_413 = http_call(
        port,
        "POST",
        "/api/dataset/export/ndjson?max_bytes=12",
        Some(&alice_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "note"]]}
        })),
    );
    assert_eq!(nd_413.status, 413);

    // 6. `GET /api/health/detailed` reports DB latency, cache stats, active queries & entity counts
    let health = http_call(port, "GET", "/api/health/detailed", None, None);
    assert_eq!(health.status, 200);
    let h_json: Value = serde_json::from_slice(&health.body).expect("health");
    assert_eq!(h_json["status"], json!("ok"));
    assert_eq!(h_json["databases"][0]["status"], json!("ok"));
    assert!(h_json["databases"][0]["latency_ms"].as_f64().is_some());
    assert_eq!(h_json["active_queries"]["count"], json!(0));
    assert_eq!(h_json["catalog_counts"]["metrics"], json!(1));
    assert_eq!(h_json["catalog_counts"]["segments"], json!(1));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pass11_http_alerts_lineage_clickhouse_and_cli_integration() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("metabase_rs_pass11_http_{nanos}"));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("p11.sqlite");
    let meta_path = dir.join("p11_meta.sqlite");

    let engine = SqliteEngine::open(&db_path).expect("open sqlite");
    engine
        .execute_batch(
            "CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                region TEXT NOT NULL,
                day TEXT NOT NULL,
                status TEXT NOT NULL,
                email TEXT NOT NULL,
                net_amount REAL NOT NULL
            );
            INSERT INTO orders VALUES
                (1, 'EU', '2025-01-01', 'paid', 'ops@acme.io', 100.0),
                (2, 'EU', '2025-01-02', 'paid', 'ops@acme.io', 102.0),
                (3, 'EU', '2025-01-03', 'paid', 'ops@acme.io', 99.0),
                (4, 'EU', '2025-01-04', 'paid', 'ops@acme.io', 101.0),
                (5, 'EU', '2025-01-05', 'paid', 'ops@acme.io', 450.0);",
        )
        .expect("seed");
    drop(engine);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db path"),
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@metabase.local",
            "--admin-password",
            "metabase",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    reader.read_line(&mut banner).expect("banner");
    let port: u16 = banner
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    let admin_login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "metabase"})),
    );
    assert_eq!(admin_login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&admin_login.body).expect("json")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // 1. Semantic segment + metric -> model -> card -> dashboard -> anomaly alert
    let seg_r = http_call(
        port,
        "POST",
        "/api/segment",
        Some(&admin_tok),
        Some(&json!({
            "name": "Paid Only",
            "database_id": 1,
            "table_name": "orders",
            "definition": {"filter": ["=", ["field", "status"], "paid"]}
        })),
    );
    assert_eq!(seg_r.status, 200);
    let seg_id = serde_json::from_slice::<Value>(&seg_r.body).expect("seg")["id"]
        .as_i64()
        .expect("seg id");

    let met_r = http_call(
        port,
        "POST",
        "/api/metric",
        Some(&admin_tok),
        Some(&json!({
            "name": "Total Net Amount",
            "database_id": 1,
            "table_name": "orders",
            "definition": {
                "aggregation": ["sum", ["field", "net_amount"]],
                "filter": ["segment", seg_id]
            }
        })),
    );
    assert_eq!(met_r.status, 200);
    let met_id = serde_json::from_slice::<Value>(&met_r.body).expect("met")["id"]
        .as_i64()
        .expect("met id");

    let ts_card_r = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_tok),
        Some(&json!({
            "name": "Daily Net Spike Series",
            "database_id": 1,
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "fields": [["field", "day"], ["field", "email"], ["field", "net_amount"]],
                    "filter": ["segment", seg_id],
                    "order-by": [["asc", ["field", "day"]]]
                }
            }
        })),
    );
    assert_eq!(ts_card_r.status, 200);
    let ts_card_id = serde_json::from_slice::<Value>(&ts_card_r.body).expect("card")["id"]
        .as_i64()
        .expect("cid");

    let metric_card_r = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_tok),
        Some(&json!({
            "name": "Regional Net KPI",
            "database_id": 1,
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "aggregation": [["metric", met_id]],
                    "breakout": [["field", "region"]]
                }
            }
        })),
    );
    assert_eq!(metric_card_r.status, 200);
    let metric_card_id = serde_json::from_slice::<Value>(&metric_card_r.body).expect("mc")["id"]
        .as_i64()
        .expect("mcid");

    let dash_r = http_call(
        port,
        "POST",
        "/api/dashboard",
        Some(&admin_tok),
        Some(&json!({"name": "P11 Executive Board"})),
    );
    assert_eq!(dash_r.status, 200);
    let dash_id = serde_json::from_slice::<Value>(&dash_r.body).expect("dash")["id"]
        .as_i64()
        .expect("did");
    let dc_r = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/cards"),
        Some(&admin_tok),
        Some(&json!({"card_id": metric_card_id, "row": 0, "col": 0, "size_x": 6, "size_y": 4})),
    );
    assert_eq!(dc_r.status, 200);

    // 2. Create Alert with IQR anomaly, cooldown & PII redaction via POST /api/alert
    let alert_r = http_call(
        port,
        "POST",
        "/api/alert",
        Some(&admin_tok),
        Some(&json!({
            "name": "Daily Net IQR Alert",
            "card_id": ts_card_id,
            "condition": "anomaly",
            "anomaly_method": "iqr",
            "goal_value": 1.5,
            "rolling_window": 4,
            "cooldown_secs": 1800,
            "metric_column": "net_amount",
            "channel_type": "webhook",
            "channel_target": "mock://alerts?token=HTTP_SECRET_42"
        })),
    );
    assert_eq!(alert_r.status, 200);
    let alert_id = serde_json::from_slice::<Value>(&alert_r.body).expect("al")["id"]
        .as_i64()
        .expect("aid");

    let get_al = http_call(
        port,
        "GET",
        &format!("/api/alert/{alert_id}"),
        Some(&admin_tok),
        None,
    );
    assert_eq!(get_al.status, 200);

    // First evaluation triggers with PII redaction & full trace
    let ev1_r = http_call(
        port,
        "POST",
        &format!("/api/alert/{alert_id}/evaluate"),
        Some(&admin_tok),
        Some(&json!({"evaluated_at": 1_700_000_000})),
    );
    assert_eq!(ev1_r.status, 200);
    let ev1_txt = String::from_utf8(ev1_r.body.clone()).expect("utf8");
    assert!(!ev1_txt.contains("ops@acme.io"), "email leaked: {ev1_txt}");
    assert!(
        !ev1_txt.contains("HTTP_SECRET_42"),
        "token leaked: {ev1_txt}"
    );
    let ev1: Value = serde_json::from_slice(&ev1_r.body).expect("ev1");
    assert_eq!(ev1["triggered"], json!(true));
    assert_eq!(ev1["suppressed_by_cooldown"], json!(false));

    // Second evaluation within cooldown window is suppressed
    let ev2_r = http_call(
        port,
        "POST",
        &format!("/api/alert/{alert_id}/evaluate"),
        Some(&admin_tok),
        Some(&json!({"evaluated_at": 1_700_000_600})),
    );
    assert_eq!(ev2_r.status, 200);
    let ev2: Value = serde_json::from_slice(&ev2_r.body).expect("ev2");
    assert_eq!(ev2["triggered"], json!(false));
    assert_eq!(ev2["suppressed_by_cooldown"], json!(true));

    // 3. Lineage HTTP endpoints: GET /api/lineage/table/{table} & GET /api/lineage/card/{id}
    let tbl_lin = http_call(
        port,
        "GET",
        "/api/lineage/table/orders?column=net_amount",
        Some(&admin_tok),
        None,
    );
    assert_eq!(tbl_lin.status, 200);
    let tbl_j: Value = serde_json::from_slice(&tbl_lin.body).expect("tbl_j");
    assert_eq!(
        tbl_j["impact"]["impacted_metrics"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        tbl_j["impact"]["impacted_cards"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        tbl_j["impact"]["impacted_dashboards"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        tbl_j["impact"]["impacted_alerts"].as_array().map(Vec::len),
        Some(1)
    );

    let card_lin = http_call(
        port,
        "GET",
        &format!("/api/lineage/card/{metric_card_id}"),
        Some(&admin_tok),
        None,
    );
    assert_eq!(card_lin.status, 200);
    let card_j: Value = serde_json::from_slice(&card_lin.body).expect("card_j");
    assert_eq!(card_j["upstream_metrics"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        card_j["upstream_segments"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        card_j["downstream_dashboards"].as_array().map(Vec::len),
        Some(1)
    );

    // 4. Multi-dialect compile with ClickHouse (4th dialect)
    let comp_ch = http_call(
        port,
        "POST",
        "/api/dataset/compile",
        Some(&admin_tok),
        Some(&json!({
            "dialect": "all",
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "day", {"temporal-unit": "month"}]],
                "aggregation": [["distinct", ["field", "email"]], ["median", ["field", "net_amount"]]]
            }
        })),
    );
    assert_eq!(comp_ch.status, 200);
    let comp_j: Value = serde_json::from_slice(&comp_ch.body).expect("comp_j");
    let ch_sql = comp_j["dialects"]["clickhouse"]["sql"]
        .as_str()
        .expect("ch sql");
    assert!(ch_sql.contains("toStartOfMonth(`day`)"));
    assert!(ch_sql.contains("uniqExact(`email`)"));
    assert!(ch_sql.contains("quantileExact(0.5)(`net_amount`)"));

    // 5. CLI `metabase-rs lineage --meta-db ... --json` & `--table orders --column net_amount --json`
    let cli_graph = Command::new(bin)
        .args([
            "lineage",
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--json",
        ])
        .output()
        .expect("run lineage cli");
    assert!(cli_graph.status.success());
    let cli_g_json: Value = serde_json::from_slice(&cli_graph.stdout).expect("cli graph json");
    assert_eq!(cli_g_json["summary"]["metrics"], json!(1));
    assert_eq!(cli_g_json["summary"]["segments"], json!(1));
    assert_eq!(cli_g_json["summary"]["alerts"], json!(1));

    let cli_tbl = Command::new(bin)
        .args([
            "lineage",
            "--meta-db",
            meta_path.to_str().expect("meta path"),
            "--table",
            "orders",
            "--column",
            "net_amount",
            "--json",
        ])
        .output()
        .expect("run lineage table cli");
    assert!(cli_tbl.status.success());
    let cli_t_json: Value = serde_json::from_slice(&cli_tbl.stdout).expect("cli tbl json");
    assert_eq!(
        cli_t_json["impact"]["impacted_dashboards"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    // Delete alert cleanly
    let del_r = http_call(
        port,
        "DELETE",
        &format!("/api/alert/{alert_id}"),
        Some(&admin_tok),
        None,
    );
    assert_eq!(del_r.status, 204);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pass12_http_dashboard_drill_and_cli_serialize_and_six_dialects() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mb_p12_http_{nanos}"));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("analytics.sqlite");
    let meta_path = dir.join("meta.sqlite");
    let prod_meta_path = dir.join("prod_meta.sqlite");
    let export_dir = dir.join("gitops_export");

    {
        let engine = SqliteEngine::open(&db_path).expect("open db");
        engine
            .execute_batch(
                "CREATE TABLE orders (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    region TEXT NOT NULL,
                    status TEXT NOT NULL,
                    email TEXT NOT NULL,
                    revenue REAL NOT NULL,
                    cost REAL NOT NULL,
                    order_date TEXT NOT NULL
                );
                INSERT INTO orders VALUES
                    (1, 'acme',   'EU', 'paid',     'alice@acme.io', 120.0, 40.0, '2025-01-15'),
                    (2, 'acme',   'EU', 'paid',     'bob@acme.io',   180.0, 50.0, '2025-02-12'),
                    (3, 'acme',   'US', 'refunded', 'carol@acme.io',  90.0, 20.0, '2025-04-05'),
                    (4, 'globex', 'EU', 'paid',     'ceo@globex.de', 700.0, 200.0,'2025-01-22');",
            )
            .expect("seed");
    }

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db"),
            "--meta-db",
            meta_path.to_str().expect("meta"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--admin-email",
            "admin@metabase.local",
            "--admin-password",
            "metabase",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    reader.read_line(&mut banner).expect("banner");
    let port: u16 = banner
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("parse port");

    let _guard = ServerGuard {
        child,
        temp_files: vec![],
    };

    let admin_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "admin@metabase.local", "password": "metabase"})),
        )
        .body,
    )
    .expect("admin login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Create sandboxed + PII-masked Acme analyst
    let grp_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/permissions/group",
            Some(&admin_tok),
            Some(&json!({"name": "Acme P12"})),
        )
        .body,
    )
    .expect("grp")["id"]
        .as_i64()
        .expect("gid");
    let uid = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/user",
            Some(&admin_tok),
            Some(&json!({
                "email": "analyst@acme.io",
                "first_name": "Ana",
                "last_name": "P12",
                "password": "secret-pass-123",
                "is_superuser": false,
                "group_ids": [grp_id]
            })),
        )
        .body,
    )
    .expect("u")["id"]
        .as_i64()
        .expect("uid");
    assert_eq!(
        http_call(
            port,
            "PUT",
            &format!("/api/user/{uid}/attributes"),
            Some(&admin_tok),
            Some(&json!({"attributes": {"tenant_id": "acme"}})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": "orders", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "tenant_id",
                "attribute_key": "tenant_id",
                "allowed_fields": ["id", "tenant_id", "region", "status", "email", "revenue", "order_date"]
            })),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/masking",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "email",
                "strategy": "email_mask"
            })),
        )
        .status,
        200
    );
    let analyst_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "analyst@acme.io", "password": "secret-pass-123"})),
        )
        .body,
    )
    .expect("analyst login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Create 2 cards + dashboard
    let card1_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "P12 Revenue Over Time",
                "database_id": 1,
                "display": "line",
                "dataset_query": {
                    "database": 1,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "breakout": [["field", "order_date", {"temporal-unit": "year"}]],
                        "aggregation": [["sum", ["field", "revenue"]]],
                        "order-by": [["asc", ["field", "order_date", {"temporal-unit": "year"}]]]
                    }
                }
            })),
        )
        .body,
    )
    .expect("c1")["id"]
        .as_i64()
        .expect("c1 id");
    let card2_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/card",
            Some(&admin_tok),
            Some(&json!({
                "name": "P12 Revenue by Region",
                "database_id": 1,
                "display": "bar",
                "dataset_query": {
                    "database": 1,
                    "type": "query",
                    "query": {
                        "source-table": "orders",
                        "breakout": [["field", "region"]],
                        "aggregation": [["sum", ["field", "revenue"]]],
                        "order-by": [["asc", ["field", "region"]]]
                    }
                }
            })),
        )
        .body,
    )
    .expect("c2")["id"]
        .as_i64()
        .expect("c2 id");
    let dash_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/dashboard",
            Some(&admin_tok),
            Some(&json!({
                "name": "P12 Exec Drill Board",
                "parameters": [{"id": "p_region", "slug": "region", "type": "category"}]
            })),
        )
        .body,
    )
    .expect("d")["id"]
        .as_i64()
        .expect("d id");
    let dc1_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            &format!("/api/dashboard/{dash_id}/cards"),
            Some(&admin_tok),
            Some(&json!({
                "card_id": card1_id,
                "row": 0,
                "col": 0,
                "parameter_mappings": [{"parameter_id": "p_region", "card_id": card1_id, "target": ["dimension", ["field", "region"]]}]
            })),
        )
        .body,
    )
    .expect("dc1")["id"]
        .as_i64()
        .expect("dc1 id");
    let dc2_id = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            &format!("/api/dashboard/{dash_id}/cards"),
            Some(&admin_tok),
            Some(&json!({"card_id": card2_id, "row": 0, "col": 6})),
        )
        .body,
    )
    .expect("dc2")["id"]
        .as_i64()
        .expect("dc2 id");

    // 1. POST /api/dashboard/:id/drill — zoom-time-granularity (Year -> Quarter) under Acme sandbox
    let r_zoom = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/drill"),
        Some(&analyst_tok),
        Some(&json!({
            "dashcard_id": dc1_id,
            "drill": {
                "action": "zoom-time-granularity",
                "field": "order_date",
                "bucket_start": "2025",
                "from_unit": "year"
            }
        })),
    );
    assert_eq!(r_zoom.status, 200);
    let zj: Value = serde_json::from_slice(&r_zoom.body).expect("zj");
    assert_eq!(zj["sandboxed"], json!(true));
    assert_eq!(zj["masked"], json!(true));
    assert_eq!(
        zj["results"][0]["dataset"]["data"]["rows"],
        json!([["2025-Q1", 300.0], ["2025-Q2", 90.0]])
    );

    // 2. POST /api/dashboard/:id/drill — view-underlying-records (PII masked + hidden 'cost' excluded)
    let r_und = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/drill"),
        Some(&analyst_tok),
        Some(&json!({
            "dashcard_id": dc2_id,
            "drill": {
                "action": "view-underlying-records",
                "dimensions": {"region": "EU"},
                "limit": 20
            }
        })),
    );
    assert_eq!(r_und.status, 200);
    let uj_text = String::from_utf8_lossy(&r_und.body);
    assert!(uj_text.contains("a***@acme.io"));
    assert!(!uj_text.contains("alice@acme.io"));
    assert!(!uj_text.contains("globex"));

    // 3. POST /api/dashboard/:id/drill — cross-filter-dashboard
    let r_cf = http_call(
        port,
        "POST",
        &format!("/api/dashboard/{dash_id}/drill"),
        Some(&analyst_tok),
        Some(&json!({
            "dashcard_id": dc2_id,
            "drill": {
                "action": "cross-filter-dashboard",
                "field": "region",
                "value": "EU",
                "parameter_id": "p_region",
                "exclude_source": true
            }
        })),
    );
    assert_eq!(r_cf.status, 200);
    let cfj: Value = serde_json::from_slice(&r_cf.body).expect("cfj");
    assert_eq!(cfj["card_count"], json!(2));
    assert_eq!(cfj["failed_count"], json!(0));
    assert_eq!(
        cfj["results"][0]["dataset"]["data"]["rows"],
        json!([["2025-01-01", 300.0]])
    );

    // 4. POST /api/dataset/compile — 6-warehouse dialect compilation (incl. Snowflake & BigQuery)
    let r_comp = http_call(
        port,
        "POST",
        "/api/dataset/compile",
        Some(&admin_tok),
        Some(&json!({
            "dialect": "all",
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "order_date", {"temporal-unit": "month"}]],
                "aggregation": [
                    ["percentile", ["field", "revenue"], 0.9],
                    ["share", ["=", ["field", "status"], "paid"]]
                ]
            }
        })),
    );
    assert_eq!(r_comp.status, 200);
    let cj: Value = serde_json::from_slice(&r_comp.body).expect("cj");
    assert_eq!(
        cj["dialects"].as_object().map(serde_json::Map::len),
        Some(6)
    );
    let sf_sql = cj["dialects"]["snowflake"]["sql"].as_str().expect("sf");
    let bq_sql = cj["dialects"]["bigquery"]["sql"].as_str().expect("bq");
    assert!(sf_sql.contains("DATE_TRUNC('month', \"order_date\")"));
    assert!(sf_sql.contains("PERCENTILE_CONT(0.9)"));
    assert!(sf_sql.contains("IFF(\"status\" = :p1"));
    assert!(bq_sql.contains("DATE_TRUNC(`order_date`, MONTH)"));
    assert!(bq_sql.contains("APPROX_QUANTILES(`revenue`, 100)[OFFSET(90)]"));
    assert!(bq_sql.contains("SAFE_DIVIDE("));

    // 5. CLI `metabase-rs serialize export | diff | import --dry-run | apply`
    let exp_out = Command::new(bin)
        .args([
            "serialize",
            "export",
            "--meta-db",
            meta_path.to_str().expect("m"),
            "--out",
            export_dir.to_str().expect("e"),
        ])
        .output()
        .expect("serialize export");
    assert!(exp_out.status.success());

    let diff_out = Command::new(bin)
        .args([
            "serialize",
            "diff",
            "--meta-db",
            prod_meta_path.to_str().expect("pm"),
            "--to",
            export_dir.to_str().expect("e"),
            "--json",
        ])
        .output()
        .expect("serialize diff");
    assert!(diff_out.status.success());
    let diff_j: Value = serde_json::from_slice(&diff_out.stdout).expect("diff json");
    assert_eq!(diff_j["is_clean"], json!(false));
    assert!(diff_j["added"].as_u64().unwrap_or(0) >= 5);

    let dry_out = Command::new(bin)
        .args([
            "serialize",
            "import",
            "--meta-db",
            prod_meta_path.to_str().expect("pm"),
            "--in",
            export_dir.to_str().expect("e"),
            "--dry-run",
        ])
        .output()
        .expect("serialize dry-run");
    assert!(dry_out.status.success());
    let dry_j: Value = serde_json::from_slice(&dry_out.stdout).expect("dry json");
    assert_eq!(dry_j["dry_run"], json!(true));
    assert_eq!(dry_j["rolled_back"], json!(true));

    // Apply via `serialize apply` alias, then verify clean diff
    let apply_out = Command::new(bin)
        .args([
            "serialize",
            "apply",
            "--meta-db",
            prod_meta_path.to_str().expect("pm"),
            "--in",
            export_dir.to_str().expect("e"),
        ])
        .output()
        .expect("serialize apply");
    assert!(apply_out.status.success());
    let apply_j: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(apply_j["applied"], json!(true));

    let clean_diff = Command::new(bin)
        .args([
            "serialize",
            "diff",
            "--meta-db",
            prod_meta_path.to_str().expect("pm"),
            "--to",
            export_dir.to_str().expect("e"),
            "--json",
        ])
        .output()
        .expect("clean diff");
    assert!(clean_diff.status.success());
    let clean_j: Value = serde_json::from_slice(&clean_diff.stdout).expect("clean json");
    assert_eq!(clean_j["is_clean"], json!(true));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pass13_http_windows_cohort_and_explain_advisor_with_rbac_and_cli() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("metabase_rs_p13_http_{nanos}"));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("analytics.sqlite");
    let meta_path = dir.join("meta.sqlite");

    let eng = SqliteEngine::open(&db_path).expect("open");
    eng.execute_batch(
        r#"
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            region TEXT NOT NULL,
            status TEXT NOT NULL,
            revenue REAL NOT NULL,
            order_date TEXT NOT NULL
        );
        INSERT INTO orders VALUES
            (1, 'acme',   'EU', 'paid', 100.0, '2025-01-10'),
            (2, 'acme',   'EU', 'paid', 150.0, '2025-02-12'),
            (3, 'acme',   'EU', 'paid', 300.0, '2025-03-14'),
            (4, 'globex', 'US', 'paid', 900.0, '2025-01-15');
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            event_date TEXT NOT NULL
        );
        INSERT INTO events VALUES
            (1, 'acme',   'u1', 'purchase', '2025-01-05'),
            (2, 'acme',   'u1', 'purchase', '2025-02-07'),
            (3, 'acme',   'u2', 'purchase', '2025-01-12'),
            (4, 'globex', 'g1', 'purchase', '2025-01-15');
        "#,
    )
    .expect("seed");
    drop(eng);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db"),
            "--meta-db",
            meta_path.to_str().expect("meta"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn metabase-rs serve");
    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).expect("ready line");
    let port: u16 = ready_line
        .split("http://127.0.0.1:")
        .nth(1)
        .expect("port prefix")
        .split_whitespace()
        .next()
        .expect("port tok")
        .parse()
        .expect("port u16");
    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "metabase"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // 1. POST /api/dataset with window functions (cum_sum, moving_avg, pct_change, row_number)
    let win_resp = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "tenant_id"], "acme"],
                "breakout": [["field", "order_date"]],
                "aggregation": [
                    ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}],
                    ["aggregation-options", ["cum_sum", ["sum", ["field", "revenue"]], {"order-by": [["asc", ["field", "order_date"]]]}], {"display-name": "cum_rev"}],
                    ["aggregation-options", ["moving-avg", ["sum", ["field", "revenue"]], 2, {"order-by": [["asc", ["field", "order_date"]]]}], {"display-name": "ma2"}],
                    ["aggregation-options", ["pct-change", ["sum", ["field", "revenue"]], "mom", {"as-percent": true, "order-by": [["asc", ["field", "order_date"]]]}], {"display-name": "mom_pct"}]
                ],
                "order-by": [["asc", ["field", "order_date"]]]
            }
        })),
    );
    assert_eq!(win_resp.status, 200);
    let win_j: Value = serde_json::from_slice(&win_resp.body).expect("win json");
    assert_eq!(win_j["row_count"], 3);
    assert_eq!(win_j["data"]["rows"][2][2], json!(550.0)); // cum_sum
    assert_eq!(win_j["data"]["rows"][2][3], json!(225.0)); // 2-period moving avg (150+300)/2
    assert_eq!(win_j["data"]["rows"][2][4], json!(100.0)); // +100% MoM

    // 2. POST /api/dataset/cohort (live matrix + compile_only all 6 warehouses)
    let cohort_resp = http_call(
        port,
        "POST",
        "/api/dataset/cohort",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "source_table": "events",
            "entity_column": "user_id",
            "timestamp_column": "event_date",
            "cohort_unit": "month",
            "max_periods": 3
        })),
    );
    assert_eq!(cohort_resp.status, 200);
    let cohort_j: Value = serde_json::from_slice(&cohort_resp.body).expect("cohort json");
    assert_eq!(cohort_j["total_entities"], 3);
    assert_eq!(cohort_j["cohorts"][0]["cohort_period"], "2025-01-01");
    assert_eq!(cohort_j["cohorts"][0]["cohort_size"], 3);
    assert_eq!(cohort_j["cohorts"][0]["periods"][0]["retention_pct"], 100.0);

    let cohort_all6 = http_call(
        port,
        "POST",
        "/api/dataset/cohort",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "source_table": "events",
            "entity_column": "user_id",
            "timestamp_column": "event_date",
            "cohort_unit": "month",
            "max_periods": 6,
            "dialect": "all",
            "compile_only": true
        })),
    );
    assert_eq!(cohort_all6.status, 200);
    let all6_j: Value = serde_json::from_slice(&cohort_all6.body).expect("all6");
    assert_eq!(
        all6_j["compiled_dialects"]
            .as_object()
            .expect("dialects")
            .len(),
        6
    );

    // 3. POST /api/dataset/explain returns PerformanceAdvisorReport (`advisor`)
    let exp_resp = http_call(
        port,
        "POST",
        "/api/dataset/explain",
        Some(&admin_tok),
        Some(&json!({
            "database": 1,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"],
                "order-by": [["desc", ["field", "revenue"]]]
            }
        })),
    );
    assert_eq!(exp_resp.status, 200);
    let exp_j: Value = serde_json::from_slice(&exp_resp.body).expect("exp");
    assert_eq!(exp_j["read_only_rolled_back"], true);
    assert!(
        exp_j["advisor"]["query_cost_score"]
            .as_f64()
            .expect("score")
            > 0.0
    );
    assert!(!exp_j["advisor"]["index_recommendations"]
        .as_array()
        .expect("recs")
        .is_empty());

    // 4. CLI `cohort` & `explain` subcommands
    let cli_cohort = Command::new(bin)
        .args([
            "cohort",
            "--db",
            db_path.to_str().expect("db"),
            "--table",
            "events",
            "--entity",
            "user_id",
            "--timestamp",
            "event_date",
            "--unit",
            "month",
            "--max-periods",
            "3",
        ])
        .output()
        .expect("cli cohort");
    assert!(cli_cohort.status.success());
    let cli_cj: Value = serde_json::from_slice(&cli_cohort.stdout).expect("cli cohort json");
    assert_eq!(cli_cj["total_entities"], 3);

    let mbql_file = dir.join("explain_q.json");
    std::fs::write(
        &mbql_file,
        serde_json::to_string(&json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"]
            }
        }))
        .expect("ser"),
    )
    .expect("write");
    let cli_exp = Command::new(bin)
        .args([
            "explain",
            "--db",
            db_path.to_str().expect("db"),
            "--mbql",
            mbql_file.to_str().expect("q"),
        ])
        .output()
        .expect("cli explain");
    assert!(cli_exp.status.success());
    let cli_ej: Value = serde_json::from_slice(&cli_exp.stdout).expect("cli exp json");
    assert_eq!(cli_ej["read_only_rolled_back"], true);
    assert!(cli_ej["advisor"]["performance_grade"].is_string());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pass14_http_cache_materialize_drift_and_profile() {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("metabase_rs_pass14_http_{ts}"));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("analytics.sqlite");
    let meta_path = dir.join("meta.sqlite");

    let eng = SqliteEngine::open(&db_path).expect("sqlite");
    eng.execute_batch(
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            email TEXT NOT NULL,
            status TEXT,
            revenue REAL,
            created_at TEXT NOT NULL
        );
        INSERT INTO orders VALUES
            (1, 'acme',   'alice@acme.io', 'paid',     200.0, '2026-12-09T10:00:00Z'),
            (2, 'acme',   'bob@acme.io',   'paid',     NULL,  '2026-12-10T09:00:00Z'),
            (3, 'acme',   'alice@acme.io', 'pending',  150.0, '2026-12-10T10:00:00Z'),
            (4, 'globex', 'ceo@globex.de', 'paid',     900.0, '2026-12-10T11:00:00Z');
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            sku TEXT NOT NULL,
            price REAL NOT NULL
        );
        INSERT INTO products VALUES (1, 'PRO', 100.0), (2, 'ENT', 400.0);",
    )
    .expect("seed");
    drop(eng);

    let bin = env!("CARGO_BIN_EXE_metabase-rs");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db_path.to_str().expect("db"),
            "--meta-db",
            meta_path.to_str().expect("meta"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn metabase-rs serve");
    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).expect("ready line");
    let port: u16 = ready_line
        .split("http://127.0.0.1:")
        .nth(1)
        .expect("port prefix")
        .split_whitespace()
        .next()
        .expect("port tok")
        .parse()
        .expect("port u16");
    let _guard = ServerGuard {
        child,
        temp_files: vec![db_path.clone(), meta_path.clone()],
    };

    let login = http_call(
        port,
        "POST",
        "/api/session",
        None,
        Some(&json!({"username": "admin@metabase.local", "password": "metabase"})),
    );
    assert_eq!(login.status, 200);
    let admin_tok = serde_json::from_slice::<Value>(&login.body).expect("login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // Provision sandboxed & PII-masked Acme and Globex users
    let grp_resp = http_call(
        port,
        "POST",
        "/api/permissions/group",
        Some(&admin_tok),
        Some(&json!({"name": "Tenant Analysts"})),
    );
    assert_eq!(grp_resp.status, 200);
    let grp_id = serde_json::from_slice::<Value>(&grp_resp.body).expect("grp")["id"]
        .as_i64()
        .expect("gid");

    let acme_u = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_tok),
        Some(
            &json!({"email": "alice@acme.io", "first_name": "Alice", "last_name": "A", "password": "pw-user-1", "is_superuser": false}),
        ),
    );
    assert_eq!(acme_u.status, 200);
    let acme_uid = serde_json::from_slice::<Value>(&acme_u.body).expect("u")["id"]
        .as_i64()
        .expect("uid");

    let globex_u = http_call(
        port,
        "POST",
        "/api/user",
        Some(&admin_tok),
        Some(
            &json!({"email": "ceo@globex.de", "first_name": "Hans", "last_name": "G", "password": "pw-user-2", "is_superuser": false}),
        ),
    );
    assert_eq!(globex_u.status, 200);
    let globex_uid = serde_json::from_slice::<Value>(&globex_u.body).expect("u2")["id"]
        .as_i64()
        .expect("uid2");

    for (uid, tenant) in [(acme_uid, "acme"), (globex_uid, "globex")] {
        assert_eq!(
            http_call(
                port,
                "POST",
                "/api/permissions/membership",
                Some(&admin_tok),
                Some(&json!({"user_id": uid, "group_id": grp_id})),
            )
            .status,
            200
        );
        assert_eq!(
            http_call(
                port,
                "PUT",
                &format!("/api/user/{uid}/attributes"),
                Some(&admin_tok),
                Some(&json!({"tenant_id": tenant})),
            )
            .status,
            200
        );
    }
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/table",
            Some(&admin_tok),
            Some(&json!({"group_id": grp_id, "database_id": 1, "table_name": "orders", "access": "read"})),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/sandbox",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "tenant_id",
                "attribute_key": "tenant_id",
                "allowed_fields": ["id", "tenant_id", "email", "status", "created_at"]
            })),
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            port,
            "PUT",
            "/api/permissions/masking",
            Some(&admin_tok),
            Some(&json!({
                "group_id": grp_id,
                "database_id": 1,
                "table_name": "orders",
                "column_name": "email",
                "strategy": "email_mask"
            })),
        )
        .status,
        200
    );

    let acme_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "alice@acme.io", "password": "pw-user-1"})),
        )
        .body,
    )
    .expect("acme login")["id"]
        .as_str()
        .expect("tok")
        .to_string();
    let globex_tok = serde_json::from_slice::<Value>(
        &http_call(
            port,
            "POST",
            "/api/session",
            None,
            Some(&json!({"username": "ceo@globex.de", "password": "pw-user-2"})),
        )
        .body,
    )
    .expect("globex login")["id"]
        .as_str()
        .expect("tok")
        .to_string();

    // 1. Zero cross-tenant / cross-role cache poisoning over HTTP + per-table invalidation!
    let orders_q = json!({
        "database": 1,
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"], ["field", "tenant_id"], ["field", "email"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let products_q = json!({
        "database": 1,
        "type": "query",
        "query": { "source-table": "products", "order-by": [["asc", ["field", "id"]]] }
    });

    // Admin warms orders & products caches
    let r_adm1 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&orders_q),
    );
    assert_eq!(r_adm1.status, 200);
    assert_eq!(
        r_adm1.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );
    let adm_j: Value = serde_json::from_slice(&r_adm1.body).expect("adm");
    assert_eq!(adm_j["row_count"], 4);

    let r_adm2 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&orders_q),
    );
    assert_eq!(
        r_adm2.headers.get("x-metabase-cache").map(String::as_str),
        Some("HIT")
    );

    let r_prod1 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&products_q),
    );
    assert_eq!(r_prod1.status, 200);
    assert_eq!(
        r_prod1.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );

    // Acme runs identical query -> MUST be MISS (NEVER receives Admin's 4 rows / raw emails!)
    let r_acme1 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&acme_tok),
        Some(&orders_q),
    );
    assert_eq!(r_acme1.status, 200);
    assert_eq!(
        r_acme1.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );
    let acme_body = String::from_utf8_lossy(&r_acme1.body);
    assert!(!acme_body.contains("globex"));
    assert!(!acme_body.contains("alice@acme.io"));
    assert!(acme_body.contains("a***@acme.io"));

    // Globex runs identical query -> MUST be MISS (ONLY Globex's 1 row, masked!)
    let r_glob1 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&globex_tok),
        Some(&orders_q),
    );
    assert_eq!(r_glob1.status, 200);
    assert_eq!(
        r_glob1.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );
    let glob_j: Value = serde_json::from_slice(&r_glob1.body).expect("glob");
    assert_eq!(glob_j["row_count"], 1);
    assert!(!String::from_utf8_lossy(&r_glob1.body).contains("acme"));

    // Acme repeats -> HIT!
    let r_acme2 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&acme_tok),
        Some(&orders_q),
    );
    assert_eq!(
        r_acme2.headers.get("x-metabase-cache").map(String::as_str),
        Some("HIT")
    );

    // GET /api/cache/stats reports tracked_tables for both `orders` and `products`
    let stats_resp = http_call(port, "GET", "/api/cache/stats", Some(&admin_tok), None);
    assert_eq!(stats_resp.status, 200);
    let stats_j: Value = serde_json::from_slice(&stats_resp.body).expect("stats");
    assert!(stats_j["hits"].as_u64().expect("hits") >= 2);
    assert!(stats_j["tracked_tables"]["orders"].as_u64().expect("ord") >= 3);
    assert!(stats_j["tracked_tables"]["products"].as_u64().expect("prd") >= 1);

    // POST /api/cache/invalidate per-table (`orders` only) -> products stays HIT!
    assert_eq!(
        http_call(
            port,
            "POST",
            "/api/cache/invalidate",
            Some(&acme_tok),
            Some(&json!({"database_id": 1, "table": "orders"})),
        )
        .status,
        403
    );
    let inv_resp = http_call(
        port,
        "POST",
        "/api/cache/invalidate",
        Some(&admin_tok),
        Some(&json!({"database_id": 1, "table": "orders"})),
    );
    assert_eq!(inv_resp.status, 200);
    let inv_j: Value = serde_json::from_slice(&inv_resp.body).expect("inv");
    assert_eq!(inv_j["scope"], "table");
    assert!(inv_j["invalidated"].as_u64().expect("inv count") >= 3);

    // `orders` is now MISS while `products` is STILL HIT!
    let r_prod2 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&products_q),
    );
    assert_eq!(
        r_prod2.headers.get("x-metabase-cache").map(String::as_str),
        Some("HIT")
    );
    let r_adm3 = http_call(
        port,
        "POST",
        "/api/dataset",
        Some(&admin_tok),
        Some(&orders_q),
    );
    assert_eq!(
        r_adm3.headers.get("x-metabase-cache").map(String::as_str),
        Some("MISS")
    );

    // 2. POST /api/model/{id}/materialize + atomic refresh + lineage tracking
    let model_resp = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_tok),
        Some(&json!({
            "name": "Tenant Paid Summary",
            "database_id": 1,
            "is_model": true,
            "display": "table",
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "tenant_id"]],
                    "aggregation": [["count"]]
                }
            }
        })),
    );
    assert_eq!(model_resp.status, 200);
    let model_id = serde_json::from_slice::<Value>(&model_resp.body).expect("m")["id"]
        .as_i64()
        .expect("mid");

    let child_resp = http_call(
        port,
        "POST",
        "/api/card",
        Some(&admin_tok),
        Some(&json!({
            "name": "Child Paid Count",
            "database_id": 1,
            "display": "bar",
            "dataset_query": {
                "database": 1,
                "type": "query",
                "query": { "source-table": format!("card__{model_id}") }
            }
        })),
    );
    assert_eq!(child_resp.status, 200);
    let child_id = serde_json::from_slice::<Value>(&child_resp.body).expect("c")["id"]
        .as_i64()
        .expect("cid");

    let mat_resp = http_call(
        port,
        "POST",
        &format!("/api/model/{model_id}/materialize"),
        Some(&admin_tok),
        Some(&json!({"target_table": "tenant_paid_summary", "storage_kind": "table"})),
    );
    assert_eq!(mat_resp.status, 200);
    let mat_j: Value = serde_json::from_slice(&mat_resp.body).expect("mat");
    assert_eq!(mat_j["storage_kind"], "table");
    assert_eq!(mat_j["atomic_swap"], true);
    assert_eq!(mat_j["refresh_count"], 1);
    assert_eq!(mat_j["record"]["row_count"], 2);
    assert!(mat_j["lineage_downstream_assets"]
        .as_array()
        .expect("down")
        .iter()
        .any(|v| v == &json!(format!("card:{child_id}"))));

    // 3. POST /api/table/{id}/profile (Admin + Sandboxed/Masked + Assertions)
    let meta_resp = http_call(
        port,
        "GET",
        "/api/database/1/metadata",
        Some(&admin_tok),
        None,
    );
    assert_eq!(meta_resp.status, 200);
    let meta_j: Value = serde_json::from_slice(&meta_resp.body).expect("meta");
    let orders_tbl_id = meta_j["tables"]
        .as_array()
        .expect("tables")
        .iter()
        .find(|t| t["name"] == "orders")
        .expect("orders")["id"]
        .as_i64()
        .expect("tid");

    let prof_resp = http_call(
        port,
        "POST",
        &format!("/api/table/{orders_tbl_id}/profile"),
        Some(&admin_tok),
        Some(&json!({
            "freshness_column": "created_at",
            "reference_now_unix": 1796904000,
            "key_columns": ["email"],
            "assertions": [
                {"rule": "not_null", "column": "revenue"},
                {"rule": "unique", "columns": ["id"]},
                {"rule": "accepted_values", "column": "status", "values": ["paid", "refunded"]},
                {"rule": "row_count_between", "min": 1, "max": 10}
            ]
        })),
    );
    assert_eq!(prof_resp.status, 200);
    let prof_j: Value = serde_json::from_slice(&prof_resp.body).expect("prof");
    assert_eq!(prof_j["row_count"], 4);
    assert_eq!(prof_j["assertions_passed"], 2);
    assert_eq!(prof_j["assertions_failed"], 2);
    assert_eq!(prof_j["duplicate_keys"]["duplicate_key_groups"], 1);

    // Sandboxed Acme user profiling orders sees ONLY 3 rows + masked emails, and is denied `revenue`
    let sb_prof = http_call(
        port,
        "POST",
        &format!("/api/table/{orders_tbl_id}/profile"),
        Some(&acme_tok),
        Some(&json!({})),
    );
    assert_eq!(sb_prof.status, 200);
    let sb_j: Value = serde_json::from_slice(&sb_prof.body).expect("sb_prof");
    assert_eq!(sb_j["sandboxed"], true);
    assert_eq!(sb_j["row_count"], 3);
    assert!(!String::from_utf8_lossy(&sb_prof.body).contains("alice@acme.io"));

    let sb_denied = http_call(
        port,
        "POST",
        &format!("/api/table/{orders_tbl_id}/profile"),
        Some(&acme_tok),
        Some(&json!({"columns": ["revenue"]})),
    );
    assert_eq!(sb_denied.status, 403);

    // 4. POST /api/database/1/drift (clean initially -> ALTER TABLE DROP COLUMN -> detects breaking drift!)
    assert_eq!(
        http_call(port, "POST", "/api/database/1/drift", Some(&acme_tok), None).status,
        403
    );
    let clean_drift = http_call(
        port,
        "POST",
        "/api/database/1/drift",
        Some(&admin_tok),
        Some(&json!({"table_filter": ["orders", "products"]})),
    );
    assert_eq!(clean_drift.status, 200);
    let clean_j: Value = serde_json::from_slice(&clean_drift.body).expect("clean");
    assert_eq!(clean_j["has_drift"], false);

    // Drop `status` column live in SQLite & check drift with lineage impact!
    let eng2 = SqliteEngine::open(&db_path).expect("sqlite2");
    eng2.execute_batch("ALTER TABLE orders DROP COLUMN status;")
        .expect("drop col");
    drop(eng2);

    let broken_drift = http_call(
        port,
        "POST",
        "/api/database/1/drift",
        Some(&admin_tok),
        Some(&json!({"table_filter": ["orders", "products"]})),
    );
    assert_eq!(broken_drift.status, 200);
    let broken_j: Value = serde_json::from_slice(&broken_drift.body).expect("broken");
    assert_eq!(broken_j["has_drift"], true);
    assert_eq!(broken_j["has_breaking_drift"], true);
    assert_eq!(broken_j["dropped_columns"], 1);
    assert!(broken_j["broken_assets"]["models"]
        .as_array()
        .expect("models")
        .iter()
        .any(|m| m["entity_id"] == json!(model_id)));
    assert!(broken_j["broken_assets"]["cards"]
        .as_array()
        .expect("cards")
        .iter()
        .any(|c| c["entity_id"] == json!(child_id)));

    let _ = std::fs::remove_dir_all(&dir);
}
