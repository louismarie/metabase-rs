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
