use metabase_rs_core::{
    apply_parameters_to_dataset_query, dataset_to_csv, dataset_to_json, dataset_to_xlsx,
    evaluate_alert, AddDashcardInput, AlertChannelType, AlertConditionType, Catalog,
    CreateAlertInput, CreateCardInput, CreateDashboardInput, Dialect, FieldMetadata,
    GoalComparison, ParameterMapping, PermissionLevel, PostgresConfig, PostgresDriver, QueryError,
    RecordingSink, TableMetadata, TableSandboxPolicy,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct OracleCaseResult {
    pub id: String,
    pub category: String,
    pub description: String,
    pub passed: bool,
    pub elapsed_us: u128,
    pub detail: String,
}

struct DockerPostgresGuard {
    container_id: Option<String>,
    config: PostgresConfig,
}

impl DockerPostgresGuard {
    fn start() -> Result<Self, Box<dyn std::error::Error>> {
        if let Ok(url) = std::env::var("METABASE_RS_PG_URL") {
            if !url.trim().is_empty() {
                let config = PostgresConfig::from_uri(&url)?;
                return Ok(Self {
                    container_id: None,
                    config,
                });
            }
        }

        let image =
            std::env::var("METABASE_RS_PG_IMAGE").unwrap_or_else(|_| "postgres:16-alpine".into());
        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "-p",
                "127.0.0.1:0:5432",
                "-e",
                "POSTGRES_USER=metabase",
                "-e",
                "POSTGRES_PASSWORD=metabase",
                "-e",
                "POSTGRES_DB=metabase_oracle",
                &image,
            ])
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(
                format!("failed to start Docker postgres container ({image}): {stderr}").into(),
            );
        }

        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if container_id.is_empty() {
            return Err("docker run returned empty container id".into());
        }

        let mut guard = Self {
            container_id: Some(container_id.clone()),
            config: PostgresConfig {
                host: "127.0.0.1".to_string(),
                port: 5432,
                dbname: "metabase_oracle".to_string(),
                user: "metabase".to_string(),
                password: "metabase".to_string(),
                sslmode: Some("disable".to_string()),
            },
        };

        let port_out = Command::new("docker")
            .args(["port", &container_id, "5432/tcp"])
            .output()?;
        if !port_out.status.success() {
            return Err("failed to inspect mapped Docker port for PostgreSQL".into());
        }
        let port_str = String::from_utf8_lossy(&port_out.stdout);
        let mapped_port = port_str
            .lines()
            .next()
            .and_then(|line| line.rsplit_once(':'))
            .and_then(|(_, p)| p.trim().parse::<u16>().ok())
            .ok_or_else(|| format!("unable to parse docker port output: {port_str}"))?;
        guard.config.port = mapped_port;

        // Wait until PostgreSQL 16 accepts queries.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(driver) = PostgresDriver::connect_config(&guard.config) {
                if driver.ping().is_ok() {
                    break;
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "PostgreSQL 16 container {} did not become ready on 127.0.0.1:{} within 30s",
                    container_id, guard.config.port
                )
                .into());
            }
            thread::sleep(Duration::from_millis(250));
        }

        Ok(guard)
    }
}

impl Drop for DockerPostgresGuard {
    fn drop(&mut self) {
        if let Some(cid) = &self.container_id {
            let _ = Command::new("docker").args(["rm", "-f", cid]).output();
        }
    }
}

const B2B_PG_SCHEMA_AND_SEED: &str = r#"
DROP TABLE IF EXISTS order_items CASCADE;
DROP TABLE IF EXISTS orders CASCADE;
DROP TABLE IF EXISTS products CASCADE;
DROP TABLE IF EXISTS customers CASCADE;

CREATE TABLE customers (
    id SERIAL PRIMARY KEY,
    external_id UUID NOT NULL,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    country TEXT NOT NULL,
    tier TEXT NOT NULL,
    is_active BOOLEAN NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE products (
    id SERIAL PRIMARY KEY,
    sku TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    unit_price NUMERIC(12, 2) NOT NULL,
    unit_cost NUMERIC(12, 2) NOT NULL
);

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    status TEXT NOT NULL,
    revenue NUMERIC(12, 2) NOT NULL,
    cost NUMERIC(12, 2) NOT NULL,
    note TEXT,
    order_date DATE NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE order_items (
    id SERIAL PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL,
    line_total NUMERIC(12, 2) NOT NULL
);

INSERT INTO customers (id, external_id, tenant_id, name, email, country, tier, is_active, created_at) VALUES
    (1, '11111111-1111-1111-1111-111111111111', 'acme', 'Acme Corp', 'ops@acme.io', 'FR', 'enterprise', TRUE,  '2024-12-01 09:00:00'),
    (2, '22222222-2222-2222-2222-222222222222', 'acme', 'Acme Labs', 'billing@acme.io', 'US', 'pro', TRUE, '2024-12-15 10:30:00'),
    (3, '33333333-3333-3333-3333-333333333333', 'globex', 'Globex GmbH', 'finance@globex.de', 'DE', 'enterprise', TRUE, '2025-01-05 08:00:00'),
    (4, '44444444-4444-4444-4444-444444444444', 'globex', 'Globex UK', 'uk@globex.de', 'UK', 'free', FALSE, '2025-01-20 14:15:00');

INSERT INTO products (id, sku, name, category, unit_price, unit_cost) VALUES
    (1, 'BI-PRO',  'Analytics Pro Seat', 'SaaS', 100.00, 20.00),
    (2, 'BI-ENT',  'Enterprise Cluster', 'Enterprise', 400.00, 120.00),
    (3, 'BI-SUP',  'Priority Support',   'Services', 150.00, 50.00);

INSERT INTO orders (id, tenant_id, customer_id, status, revenue, cost, note, order_date, created_at) VALUES
    (101, 'acme',   1, 'paid',     400.00, 120.00, 'Enterprise annual', '2025-01-15', '2025-01-15 10:00:00'),
    (102, 'acme',   1, 'paid',     250.00,  70.00, NULL,                '2025-02-10', '2025-02-10 11:30:00'),
    (103, 'acme',   2, 'paid',     300.00,  60.00, 'VIP, rush',         '2025-02-20', '2025-02-20 15:45:00'),
    (104, 'acme',   2, 'refunded', 100.00,  20.00, 'Cancelled order',   '2025-02-25', '2025-02-25 16:00:00'),
    (105, 'globex', 3, 'paid',     800.00, 240.00, 'Multi-year',        '2025-03-05', '2025-03-05 09:20:00'),
    (106, 'globex', 4, 'paid',     150.00,  50.00, NULL,                '2025-03-12', '2025-03-12 13:10:00');

INSERT INTO order_items (id, order_id, product_id, quantity, line_total) VALUES
    (1, 101, 2, 1, 400.00),
    (2, 102, 1, 1, 100.00),
    (3, 102, 3, 1, 150.00),
    (4, 103, 1, 3, 300.00),
    (5, 104, 1, 1, 100.00),
    (6, 105, 2, 2, 800.00),
    (7, 106, 3, 1, 150.00);
"#;

fn run_oracle_case<F>(id: &str, category: &str, description: &str, f: F) -> OracleCaseResult
where
    F: FnOnce() -> Result<String, String>,
{
    let t0 = Instant::now();
    match f() {
        Ok(detail) => OracleCaseResult {
            id: id.to_string(),
            category: category.to_string(),
            description: description.to_string(),
            passed: true,
            elapsed_us: t0.elapsed().as_micros(),
            detail,
        },
        Err(err) => OracleCaseResult {
            id: id.to_string(),
            category: category.to_string(),
            description: description.to_string(),
            passed: false,
            elapsed_us: t0.elapsed().as_micros(),
            detail: err,
        },
    }
}

pub fn run_live_postgres_oracle_suite() -> Result<Vec<OracleCaseResult>, Box<dyn std::error::Error>>
{
    let guard = DockerPostgresGuard::start()?;
    let driver = PostgresDriver::connect_config(&guard.config)?;
    driver.execute_batch(B2B_PG_SCHEMA_AND_SEED)?;

    let catalog = Catalog::in_memory()?;
    let pg_db = catalog.register_postgres_database("Live Postgres 16", &guard.config)?;
    let meta = catalog.sync_postgres_driver(pg_db.id, &driver)?;
    let admin = catalog.ensure_admin_user("admin@pgoracle.local", "oracle-pass")?;

    let mut results = Vec::new();

    // PG-01: Live information_schema + pg_catalog introspection & Metabase type/PK/FK mapping
    results.push(run_oracle_case(
        "pg_01_live_introspection_types_pk_fk",
        "Live PG16 Oracle",
        "PostgreSQL 16 information_schema + pg_catalog introspection (Integer/Text/DateTime/Decimal/Boolean/UUID, PK/FK)",
        || {
            let names: Vec<&str> = meta.tables.iter().map(|t| t.name.as_str()).collect();
            if names != vec!["customers", "order_items", "orders", "products"] {
                return Err(format!("unexpected introspected tables: {names:?}"));
            }
            let customers = meta
                .tables
                .iter()
                .find(|t| t.name == "customers")
                .ok_or("missing customers")?;
            fn find_f<'a>(tbl: &'a TableMetadata, col: &str) -> Result<&'a FieldMetadata, String> {
                tbl.fields
                    .iter()
                    .find(|f| f.name == col)
                    .ok_or_else(|| format!("missing {}.{}", tbl.name, col))
            }
            if find_f(customers, "id")?.base_type != "type/Integer"
                || find_f(customers, "id")?.semantic_type.as_deref() != Some("type/PK")
            {
                return Err("customers.id PK/Integer mismatch".into());
            }
            if find_f(customers, "external_id")?.base_type != "type/UUID" {
                return Err(format!(
                    "customers.external_id expected type/UUID, got {}",
                    find_f(customers, "external_id")?.base_type
                ));
            }
            if find_f(customers, "is_active")?.base_type != "type/Boolean" {
                return Err("customers.is_active expected type/Boolean".into());
            }
            if find_f(customers, "created_at")?.base_type != "type/DateTime" {
                return Err("customers.created_at expected type/DateTime".into());
            }
            if find_f(customers, "email")?.semantic_type.as_deref() != Some("type/Email") {
                return Err("customers.email expected type/Email".into());
            }

            let orders = meta
                .tables
                .iter()
                .find(|t| t.name == "orders")
                .ok_or("missing orders")?;
            let rev = find_f(orders, "revenue")?;
            if rev.base_type != "type/Decimal" || rev.semantic_type.as_deref() != Some("type/Currency") {
                return Err(format!(
                    "orders.revenue expected type/Decimal + type/Currency, got {} / {:?}",
                    rev.base_type, rev.semantic_type
                ));
            }
            let fk = find_f(orders, "customer_id")?;
            if fk.semantic_type.as_deref() != Some("type/FK") || fk.fk_target_field_id.is_none() {
                return Err("orders.customer_id FK resolution failed".into());
            }
            Ok(format!(
                "4 tables introspected (row_counts: customers={}, orders={}), UUID/Boolean/Decimal/DateTime/PK/FK verified",
                customers.row_count, orders.row_count
            ))
        },
    ));

    // PG-02: MBQL aggregation + filter + group-by + order-by + limit on live PG16
    results.push(run_oracle_case(
        "pg_02_mbql_aggregation_rollup",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 MBQL filtered aggregation rollup (status='paid') with exact totals",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "tenant_id"]],
                    "aggregation": [
                        ["count"],
                        ["sum", ["field", "revenue"]],
                        ["avg", ["field", "revenue"]]
                    ],
                    "order-by": [["desc", ["aggregation", 1]]]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            if resp.status != "completed" || resp.row_count != 2 {
                return Err(format!(
                    "unexpected status/rows: {} / {}",
                    resp.status, resp.row_count
                ));
            }
            let expected = [
                [json!("acme"), json!(3), json!(950.0)],
                [json!("globex"), json!(2), json!(950.0)],
            ];
            for (i, exp) in expected.iter().enumerate() {
                let row = resp.data.rows.get(i).ok_or("missing row")?;
                if row.first() != exp.first()
                    || row.get(1) != exp.get(1)
                    || row.get(2) != exp.get(2)
                {
                    return Err(format!("row[{i}] mismatch: expected {exp:?}, got {row:?}"));
                }
            }
            Ok(format!(
                "2 tenant rollups exact (acme=950.0, globex=950.0), {}ms",
                resp.running_time
            ))
        },
    ));

    // PG-03: Multi-table JOIN (orders + customers) + calculated profit expression
    results.push(run_oracle_case(
        "pg_03_mbql_joins_profit_expression",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 INNER JOIN (orders -> customers) with calculated profit expression",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "joins": [{
                        "strategy": "inner-join",
                        "source-table": "customers",
                        "alias": "c",
                        "condition": ["=", ["field", "customer_id"], ["field", "id", {"join-alias": "c"}]]
                    }],
                    "expressions": {
                        "profit": ["-", ["field", "revenue"], ["field", "cost"]]
                    },
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "country", {"join-alias": "c"}]],
                    "aggregation": [
                        ["aggregation-options", ["sum", ["expression", "profit"]], {"display-name": "Total Profit"}]
                    ],
                    "order-by": [["desc", ["aggregation", 0]]]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!("DE"), json!(560.0)],
                vec![json!("FR"), json!(460.0)],
                vec![json!("US"), json!(240.0)],
                vec![json!("UK"), json!(100.0)],
            ];
            if resp.data.rows != expected {
                return Err(format!(
                    "join profit rows mismatch: expected {expected:?}, got {:?}",
                    resp.data.rows
                ));
            }
            Ok(format!(
                "4 joined country profits exact (DE=560, FR=460, US=240, UK=100), {}ms",
                resp.running_time
            ))
        },
    ));

    // PG-04: 3-table JOIN (order_items -> orders -> products)
    results.push(run_oracle_case(
        "pg_04_mbql_three_table_join",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 3-table JOIN (order_items + orders + products) by product category",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "order_items",
                    "joins": [
                        {
                            "strategy": "inner-join",
                            "source-table": "orders",
                            "alias": "o",
                            "condition": ["=", ["field", "order_id"], ["field", "id", {"join-alias": "o"}]]
                        },
                        {
                            "strategy": "inner-join",
                            "source-table": "products",
                            "alias": "p",
                            "condition": ["=", ["field", "product_id"], ["field", "id", {"join-alias": "p"}]]
                        }
                    ],
                    "filter": ["=", ["field", "status", {"join-alias": "o"}], "paid"],
                    "breakout": [["field", "category", {"join-alias": "p"}]],
                    "aggregation": [
                        ["sum", ["field", "quantity"]],
                        ["sum", ["field", "line_total"]]
                    ],
                    "order-by": [["desc", ["aggregation", 1]]]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!("Enterprise"), json!(3), json!(1200.0)],
                vec![json!("SaaS"), json!(4), json!(400.0)],
                vec![json!("Services"), json!(2), json!(300.0)],
            ];
            if resp.data.rows != expected {
                return Err(format!("3-table join mismatch: expected {expected:?}, got {:?}", resp.data.rows));
            }
            Ok("3-table join exact (Enterprise=1200, SaaS=400, Services=300)".into())
        },
    ));

    // PG-05: Temporal DATE_TRUNC('month', created_at) + cum-sum & cum-count window functions
    results.push(run_oracle_case(
        "pg_05_mbql_date_trunc_and_window_cum_sum",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 DATE_TRUNC('month', ...) + SUM() OVER() cum-sum & cum-count",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "created_at", {"temporal-unit": "month"}]],
                    "aggregation": [
                        ["sum", ["field", "revenue"]],
                        ["cum-sum", ["field", "revenue"]],
                        ["cum-count"]
                    ],
                    "order-by": [["asc", ["field", "created_at", {"temporal-unit": "month"}]]]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!("2025-01-01T00:00:00Z"), json!(400.0), json!(400.0), json!(1)],
                vec![json!("2025-02-01T00:00:00Z"), json!(550.0), json!(950.0), json!(3)],
                vec![json!("2025-03-01T00:00:00Z"), json!(950.0), json!(1900.0), json!(5)],
            ];
            if resp.data.rows != expected {
                return Err(format!(
                    "DATE_TRUNC + cum-sum mismatch: expected {expected:?}, got {:?}",
                    resp.data.rows
                ));
            }
            Ok("3 monthly buckets with running totals (400 -> 950 -> 1900) & cum_count (1 -> 3 -> 5)".into())
        },
    ));

    // PG-06: Multi-stage CTE pipeline (WITH "stage_0" AS (...)) on live PG16
    results.push(run_oracle_case(
        "pg_06_mbql_multistage_cte_pipeline",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 2-stage CTE pipeline (WITH stage_0 AS ...) + post-aggregation filter",
        || {
            let req = json!({
                "type": "query",
                "stages": [
                    {
                        "source-table": "orders",
                        "filter": ["=", ["field", "status"], "paid"],
                        "breakout": [["field", "customer_id"]],
                        "aggregation": [
                            ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "cust_rev"}]
                        ]
                    },
                    {
                        "fields": [["field", "customer_id"], ["field", "cust_rev"]],
                        "filter": [">=", ["field", "cust_rev"], 350.0],
                        "order-by": [["desc", ["field", "cust_rev"]]]
                    }
                ]
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!(3), json!(800.0)],
                vec![json!(1), json!(650.0)],
            ];
            if resp.data.rows != expected {
                return Err(format!("CTE pipeline mismatch: expected {expected:?}, got {:?}", resp.data.rows));
            }
            Ok("2-stage CTE filtered high-value customers exact (id=3: 800, id=1: 650)".into())
        },
    ));

    // PG-07: CASE, COALESCE, CONCAT, SUBSTRING, ILIKE on live PG16
    results.push(run_oracle_case(
        "pg_07_mbql_case_coalesce_ilike_strings",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 CASE, COALESCE, CONCAT, SUBSTRING, and case-insensitive ILIKE",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "customers",
                    "expressions": {
                        "tier_label": [
                            "case",
                            [[["=", ["field", "tier"], "enterprise"], "ENT"]],
                            {"default": "STD"}
                        ],
                        "tag": ["concat", ["field", "country"], "-", ["substring", ["field", "name"], 1, 4]]
                    },
                    "fields": [
                        ["field", "id"],
                        ["expression", "tier_label"],
                        ["expression", "tag"]
                    ],
                    "filter": ["contains", ["field", "email"], "ACME", {"case-sensitive": false}],
                    "order-by": [["asc", ["field", "id"]]]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!(1), json!("ENT"), json!("FR-Acme")],
                vec![json!(2), json!("STD"), json!("US-Acme")],
            ];
            if resp.data.rows != expected {
                return Err(format!("CASE/CONCAT/ILIKE mismatch: expected {expected:?}, got {:?}", resp.data.rows));
            }
            Ok("ILIKE matched 2 Acme customers with exact CASE + CONCAT + SUBSTRING output".into())
        },
    ));

    // PG-08: Relative INTERVAL time-interval filter with as-of on live PG16
    results.push(run_oracle_case(
        "pg_08_mbql_relative_interval_filter",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 relative INTERVAL filter (last 30 days as-of 2025-03-15)",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": [
                        "and",
                        ["=", ["field", "status"], "paid"],
                        ["time-interval", ["field", "order_date"], -30, "day", {"as-of": "2025-03-15"}]
                    ],
                    "fields": [["field", "id"], ["field", "order_date"], ["field", "revenue"]],
                    "order-by": [["asc", ["field", "id"]]]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!(103), json!("2025-02-20"), json!(300.0)],
                vec![json!(105), json!("2025-03-05"), json!(800.0)],
                vec![json!(106), json!("2025-03-12"), json!(150.0)],
            ];
            if resp.data.rows != expected {
                return Err(format!("time-interval mismatch: expected {expected:?}, got {:?}", resp.data.rows));
            }
            Ok("INTERVAL '30 day' returned exact 3 orders in [2025-02-13, 2025-03-15)".into())
        },
    ));

    // PG-09: UUID & Boolean parameter binding on live PG16
    results.push(run_oracle_case(
        "pg_09_mbql_uuid_and_boolean_binding",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 UUID + Boolean parameter binding and exact typed column return",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "customers",
                    "fields": [["field", "id"], ["field", "external_id"], ["field", "is_active"]],
                    "filter": [
                        "and",
                        ["=", ["field", "external_id"], "11111111-1111-1111-1111-111111111111"],
                        ["=", ["field", "is_active"], true]
                    ]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let expected = vec![vec![
                json!(1),
                json!("11111111-1111-1111-1111-111111111111"),
                json!(true),
            ]];
            if resp.data.rows != expected {
                return Err(format!(
                    "UUID/bool mismatch: expected {expected:?}, got {:?}",
                    resp.data.rows
                ));
            }
            let col_types: Vec<&str> = resp
                .data
                .cols
                .iter()
                .map(|c| c.base_type.as_str())
                .collect();
            if col_types != vec!["type/Integer", "type/UUID", "type/Boolean"] {
                return Err(format!("unexpected col types: {col_types:?}"));
            }
            Ok("UUID + Boolean binary binding and roundtrip exact".into())
        },
    ));

    // PG-10: Native SQL with [[optional]] clauses & typed coercion ($1, $2, ...) on live PG16
    results.push(run_oracle_case(
        "pg_10_native_sql_optional_clauses_coercion",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 Native SQL [[optional]] clauses with $1/$2 typed number/date/text coercion",
        || {
            let tpl = "SELECT id, revenue FROM orders WHERE status = {{status}} [[AND order_date >= {{since}} AND revenue >= {{min_rev}}]] ORDER BY id ASC";
            let tags: BTreeMap<String, metabase_rs_core::TemplateTag> = serde_json::from_value(json!({
                "status": {"name": "status", "type": "text", "required": true},
                "since": {"name": "since", "type": "date"},
                "min_rev": {"name": "min_rev", "type": "number"}
            }))
            .map_err(|e| e.to_string())?;

            // All vars bound
            let mut vars1 = BTreeMap::new();
            vars1.insert("status".into(), json!("paid"));
            vars1.insert("since".into(), json!("2025-02-15"));
            vars1.insert("min_rev".into(), json!("300"));
            let r1 = driver
                .execute_native(tpl, &vars1, &tags)
                .map_err(|e| e.to_string())?;
            if r1.data.rows != vec![vec![json!(103), json!(300.0)], vec![json!(105), json!(800.0)]]
            {
                return Err(format!("bound native rows mismatch: {:?}", r1.data.rows));
            }

            // Optional clause dropped when one var is missing
            let mut vars2 = BTreeMap::new();
            vars2.insert("status".into(), json!("refunded"));
            vars2.insert("since".into(), json!("2025-01-01"));
            let r2 = driver
                .execute_native(tpl, &vars2, &tags)
                .map_err(|e| e.to_string())?;
            if r2.data.rows != vec![vec![json!(104), json!(100.0)]] {
                return Err(format!("dropped optional native rows mismatch: {:?}", r2.data.rows));
            }
            Ok("Native SQL bound (2 rows) & dropped optional clause (1 row) verified on PG16".into())
        },
    ));

    // PG-11: SQL Injection adversarial payloads on live PG16
    results.push(run_oracle_case(
        "pg_11_sqli_defense_live_postgres",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 adversarial SQL-injection payloads safely parameterized (zero drop/leak)",
        || {
            let payload = "' OR 1=1; DROP TABLE orders; --";
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], payload]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            if resp.row_count != 0 {
                return Err(format!("SQLi leaked {} rows!", resp.row_count));
            }
            // Confirm orders table still has all 6 rows!
            let check = driver
                .execute_mbql(&json!({
                    "query": {"source-table": "orders", "aggregation": [["count"]]}
                }))
                .map_err(|e| e.to_string())?;
            if check.data.rows != vec![vec![json!(6)]] {
                return Err(format!("orders table damaged after SQLi test: {:?}", check.data.rows));
            }
            Ok("0 rows leaked, orders table intact (6 rows) under SQLi payload".into())
        },
    ));

    // PG-12: Table-level RBAC enforcement against live PG16 catalog
    results.push(run_oracle_case(
        "pg_12_rbac_enforcement_live_postgres",
        "Live PG16 Oracle",
        "Table-level RBAC + DDL/multi-statement blocking enforced before PostgreSQL 16 execution",
        || {
            let grp = catalog
                .create_group("PG Analysts")
                .map_err(|e| e.to_string())?;
            let analyst = catalog
                .create_user("analyst@pgoracle.local", "Ana", "Pg", "pw123", false)
                .map_err(|e| e.to_string())?;
            catalog
                .add_user_to_group(analyst.id, grp.id)
                .map_err(|e| e.to_string())?;
            let analyst = catalog.get_user(analyst.id).map_err(|e| e.to_string())?;

            catalog
                .set_table_permission(grp.id, pg_db.id, "orders", PermissionLevel::Read)
                .map_err(|e| e.to_string())?;
            catalog
                .set_table_permission(grp.id, pg_db.id, "customers", PermissionLevel::Deny)
                .map_err(|e| e.to_string())?;
            catalog
                .set_native_permission(grp.id, pg_db.id, PermissionLevel::Read)
                .map_err(|e| e.to_string())?;

            // Allowed table executes on PG16
            let ok_prep = catalog
                .authorize_and_prepare_query(
                    Some(&analyst),
                    pg_db.id,
                    &json!({"type": "query", "query": {"source-table": "orders", "aggregation": [["count"]]}}),
                    Dialect::Postgres,
                )
                .map_err(|e| e.to_string())?;
            let ok_resp = driver
                .execute_compiled(&ok_prep.compiled)
                .map_err(|e| e.to_string())?;
            if ok_resp.data.rows != vec![vec![json!(6)]] {
                return Err("allowed RBAC query row mismatch".into());
            }

            // Denied table blocked
            let denied = catalog.authorize_and_prepare_query(
                Some(&analyst),
                pg_db.id,
                &json!({"type": "query", "query": {"source-table": "customers", "aggregation": [["count"]]}}),
                Dialect::Postgres,
            );
            if !matches!(denied, Err(QueryError::Forbidden(_))) {
                return Err("expected Forbidden for denied customers table".into());
            }

            // DDL native SQL blocked
            let ddl = catalog.authorize_and_prepare_query(
                Some(&analyst),
                pg_db.id,
                &json!({"type": "native", "native": {"query": "DROP TABLE orders"}}),
                Dialect::Postgres,
            );
            if !matches!(ddl, Err(QueryError::Forbidden(_))) {
                return Err("expected Forbidden for DROP TABLE".into());
            }
            Ok("RBAC allowed orders (6 rows), blocked customers & DROP TABLE".into())
        },
    ));

    // PG-13: Row-level & Field-level Sandboxing on BOTH MBQL and Native SQL against live PG16
    results.push(run_oracle_case(
        "pg_13_row_and_field_sandboxing_live_postgres",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 row-level (tenant_id=$N) + field-level sandboxing on MBQL and wrapped Native SQL",
        || {
            let tenant_grp = catalog
                .create_group("Tenant Sandboxed")
                .map_err(|e| e.to_string())?;
            let acme_u = catalog
                .create_user("acme@pgoracle.local", "Acme", "User", "pw123", false)
                .map_err(|e| e.to_string())?;
            let globex_u = catalog
                .create_user("globex@pgoracle.local", "Globex", "User", "pw123", false)
                .map_err(|e| e.to_string())?;
            catalog
                .add_user_to_group(acme_u.id, tenant_grp.id)
                .map_err(|e| e.to_string())?;
            catalog
                .add_user_to_group(globex_u.id, tenant_grp.id)
                .map_err(|e| e.to_string())?;
            catalog
                .set_user_attribute(acme_u.id, "tenant_id", "acme")
                .map_err(|e| e.to_string())?;
            catalog
                .set_user_attribute(globex_u.id, "tenant_id", "globex")
                .map_err(|e| e.to_string())?;
            let acme_u = catalog.get_user(acme_u.id).map_err(|e| e.to_string())?;
            let globex_u = catalog.get_user(globex_u.id).map_err(|e| e.to_string())?;

            catalog
                .set_table_permission(tenant_grp.id, pg_db.id, "orders", PermissionLevel::Read)
                .map_err(|e| e.to_string())?;
            catalog
                .set_native_permission(tenant_grp.id, pg_db.id, PermissionLevel::Read)
                .map_err(|e| e.to_string())?;
            catalog
                .set_table_sandbox(&TableSandboxPolicy {
                    group_id: tenant_grp.id,
                    database_id: pg_db.id,
                    table_name: "orders".into(),
                    column_name: "tenant_id".into(),
                    attribute_key: "tenant_id".into(),
                    allowed_fields: Some(vec![
                        "id".into(),
                        "tenant_id".into(),
                        "status".into(),
                        "revenue".into(),
                    ]),
                })
                .map_err(|e| e.to_string())?;

            // MBQL row-level isolation
            let mbql = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "aggregation": [["count"], ["sum", ["field", "revenue"]]]
                }
            });
            let p_acme = catalog
                .authorize_and_prepare_query(Some(&acme_u), pg_db.id, &mbql, Dialect::Postgres)
                .map_err(|e| e.to_string())?;
            let p_globex = catalog
                .authorize_and_prepare_query(Some(&globex_u), pg_db.id, &mbql, Dialect::Postgres)
                .map_err(|e| e.to_string())?;
            if p_acme.cache_key == p_globex.cache_key {
                return Err("tenant cache keys collided!".into());
            }
            let r_acme = driver
                .execute_compiled(&p_acme.compiled)
                .map_err(|e| e.to_string())?;
            let r_globex = driver
                .execute_compiled(&p_globex.compiled)
                .map_err(|e| e.to_string())?;
            if r_acme.data.rows != vec![vec![json!(3), json!(950.0)]]
                || r_globex.data.rows != vec![vec![json!(2), json!(950.0)]]
            {
                return Err(format!(
                    "MBQL sandbox mismatch: acme={:?} globex={:?}",
                    r_acme.data.rows, r_globex.data.rows
                ));
            }

            // Field-level sandbox blocks hidden `cost` column
            let forbidden_field = catalog.authorize_and_prepare_query(
                Some(&acme_u),
                pg_db.id,
                &json!({"type": "query", "query": {"source-table": "orders", "fields": [["field", "cost"]]}}),
                Dialect::Postgres,
            );
            if !matches!(forbidden_field, Err(QueryError::Forbidden(_))) {
                return Err("expected Forbidden for hidden 'cost' column".into());
            }

            // Native SQL wrapped with WHERE "tenant_id" = $2 resists OR 1=1
            let native_req = json!({
                "type": "native",
                "native": {
                    "query": "SELECT id, tenant_id, revenue FROM orders WHERE status = {{s}} OR 1=1 ORDER BY id ASC",
                    "template-tags": {"s": {"name": "s", "type": "text"}}
                },
                "parameters": [{"target": ["variable", ["template-tag", "s"]], "value": "paid"}]
            });
            let p_nat = catalog
                .authorize_and_prepare_query(Some(&globex_u), pg_db.id, &native_req, Dialect::Postgres)
                .map_err(|e| e.to_string())?;
            let r_nat = driver
                .execute_compiled(&p_nat.compiled)
                .map_err(|e| e.to_string())?;
            let expected_globex = vec![
                vec![json!(105), json!("globex"), json!(800.0)],
                vec![json!(106), json!("globex"), json!(150.0)],
            ];
            if r_nat.data.rows != expected_globex {
                return Err(format!(
                    "wrapped native PG16 sandbox mismatch: expected {expected_globex:?}, got {:?}",
                    r_nat.data.rows
                ));
            }
            Ok("MBQL + wrapped Native SQL ($2) + field-level sandbox verified live on PG16".into())
        },
    ));

    // PG-14: Streaming CSV, JSON, and OpenXML XLSX exports directly from live PG16
    results.push(run_oracle_case(
        "pg_14_streaming_csv_json_xlsx_exports",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 streaming CSV, row-object JSON, and deterministic OpenXML XLSX exports",
        || {
            let req = json!({
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "fields": [["field", "id"], ["field", "note"], ["field", "revenue"]],
                    "filter": ["=", ["field", "id"], 103]
                }
            });
            let resp = driver
                .execute_dataset_request(&req)
                .map_err(|e| e.to_string())?;
            let csv = dataset_to_csv(&resp).map_err(|e| e.to_string())?;
            if csv != "id,note,revenue\n103,\"VIP, rush\",300\n"
                && csv != "id,note,revenue\n103,\"VIP, rush\",300.0\n"
            {
                return Err(format!("unexpected CSV output: {csv:?}"));
            }
            let rows_json: Value =
                serde_json::from_str(&dataset_to_json(&resp).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if rows_json[0]["note"] != "VIP, rush" || rows_json[0]["id"] != 103 {
                return Err(format!("unexpected JSON export: {rows_json}"));
            }
            let xlsx = dataset_to_xlsx(&resp).map_err(|e| e.to_string())?;
            if !xlsx.starts_with(b"PK\x03\x04") {
                return Err("XLSX missing ZIP header".into());
            }
            let xlsx_txt = String::from_utf8_lossy(&xlsx);
            if !xlsx_txt.contains("VIP, rush") {
                return Err("XLSX missing cell content".into());
            }
            Ok(format!(
                "CSV ({}B), JSON, and XLSX ({}B PK zip) exact from live PG16",
                csv.len(),
                xlsx.len()
            ))
        },
    ));

    // PG-15: Saved Model (`card__<id>`) + Dashboard Parameter Mapping + Alert/Pulse Webhook Sink on live PG16
    results.push(run_oracle_case(
        "pg_15_saved_model_dashboard_alert_live_postgres",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 Saved Model (card__id) + Dashboard params + Goal Alert evaluation & sink",
        || {
            let model = catalog
                .create_card(
                    &CreateCardInput {
                        name: "Paid Orders Model".into(),
                        description: Some("Reusable paid orders model".into()),
                        collection_id: None,
                        database_id: Some(pg_db.id),
                        dataset_query: json!({
                            "database": pg_db.id,
                            "type": "query",
                            "query": {
                                "source-table": "orders",
                                "fields": [["field", "tenant_id"], ["field", "revenue"], ["field", "cost"]],
                                "filter": ["=", ["field", "status"], "paid"]
                            }
                        }),
                        display: "table".into(),
                        visualization_settings: json!({}),
                        is_model: true,
                    },
                    Some(admin.id),
                )
                .map_err(|e| e.to_string())?;

            let kpi_card = catalog
                .create_card(
                    &CreateCardInput {
                        name: "Tenant Paid Revenue".into(),
                        description: None,
                        collection_id: None,
                        database_id: Some(pg_db.id),
                        dataset_query: json!({
                            "database": pg_db.id,
                            "type": "query",
                            "query": {
                                "source-table": format!("card__{}", model.id),
                                "aggregation": [["sum", ["field", "revenue"]]]
                            }
                        }),
                        display: "scalar".into(),
                        visualization_settings: json!({}),
                        is_model: false,
                    },
                    Some(admin.id),
                )
                .map_err(|e| e.to_string())?;

            let dash = catalog
                .create_dashboard(
                    &CreateDashboardInput {
                        name: "PG16 Exec Dashboard".into(),
                        description: None,
                        collection_id: None,
                        parameters: vec![json!({"id": "p_tenant", "type": "category"})],
                    },
                    Some(admin.id),
                )
                .map_err(|e| e.to_string())?;

            let dc = catalog
                .add_card_to_dashboard(
                    dash.id,
                    &AddDashcardInput {
                        card_id: kpi_card.id,
                        row: 0,
                        col: 0,
                        size_x: 6,
                        size_y: 4,
                        parameter_mappings: vec![ParameterMapping {
                            parameter_id: "p_tenant".into(),
                            card_id: Some(kpi_card.id),
                            target: json!(["dimension", ["field", "tenant_id"]]),
                        }],
                        visualization_settings: json!({}),
                    },
                )
                .map_err(|e| e.to_string())?;

            let eff = apply_parameters_to_dataset_query(
                &kpi_card.dataset_query,
                &dc.parameter_mappings,
                &[json!({"id": "p_tenant", "value": "acme"})],
            )
            .map_err(|e| e.to_string())?;
            let prep = catalog
                .authorize_and_prepare_query(Some(&admin), pg_db.id, &eff, Dialect::Postgres)
                .map_err(|e| e.to_string())?;
            let resp = driver
                .execute_compiled(&prep.compiled)
                .map_err(|e| e.to_string())?;
            if resp.data.rows != vec![vec![json!(950.0)]] {
                return Err(format!("model+dashboard param mismatch: {:?}", resp.data.rows));
            }

            let alert = catalog
                .create_alert(
                    &CreateAlertInput {
                        name: "Acme Revenue Goal".into(),
                        card_id: kpi_card.id,
                        condition: AlertConditionType::Goal,
                        goal_value: Some(900.0),
                        goal_comparison: GoalComparison::AboveOrEqual,
                        channel_type: AlertChannelType::Webhook,
                        channel_target: "mock://revenue-hook".into(),
                        enabled: true,
                    },
                    Some(admin.id),
                )
                .map_err(|e| e.to_string())?;
            let sink = RecordingSink::new();
            let eval = evaluate_alert(&alert, &kpi_card.name, &resp, &sink)
                .map_err(|e| e.to_string())?;
            if !eval.triggered || !eval.delivered || sink.recorded().len() != 1 {
                return Err("goal alert failed to trigger/deliver on live PG16 result".into());
            }
            Ok("Saved Model card__id -> dashboard filter (950.0) -> Goal Alert triggered & delivered".into())
        },
    ));

    // PG-16: Numeric catalog ID resolution (`source-table: <id>`, `["field", <id>]`) on live PG16
    results.push(run_oracle_case(
        "pg_16_numeric_catalog_id_resolution",
        "Live PG16 Oracle",
        "Live PostgreSQL 16 MBQL execution using numeric catalog table & field IDs",
        || {
            let orders_tbl = meta
                .tables
                .iter()
                .find(|t| t.name == "orders")
                .ok_or("missing orders table")?;
            let status_fld = orders_tbl
                .fields
                .iter()
                .find(|f| f.name == "status")
                .ok_or("missing status field")?;
            let rev_fld = orders_tbl
                .fields
                .iter()
                .find(|f| f.name == "revenue")
                .ok_or("missing revenue field")?;

            let id_query = json!({
                "database": pg_db.id,
                "type": "query",
                "query": {
                    "source-table": orders_tbl.id,
                    "breakout": [["field", status_fld.id]],
                    "aggregation": [["count"], ["sum", ["field", rev_fld.id]]],
                    "order-by": [["asc", ["field", status_fld.id]]]
                }
            });
            let prep = catalog
                .authorize_and_prepare_query(Some(&admin), pg_db.id, &id_query, Dialect::Postgres)
                .map_err(|e| e.to_string())?;
            let resp = driver
                .execute_compiled(&prep.compiled)
                .map_err(|e| e.to_string())?;
            let expected = vec![
                vec![json!("paid"), json!(5), json!(1900.0)],
                vec![json!("refunded"), json!(1), json!(100.0)],
            ];
            if resp.data.rows != expected {
                return Err(format!(
                    "numeric ID PG16 mismatch: expected {expected:?}, got {:?}",
                    resp.data.rows
                ));
            }
            Ok(format!(
                "Resolved table_id={} & field_ids=({},{}) -> paid=1900.0, refunded=100.0",
                orders_tbl.id, status_fld.id, rev_fld.id
            ))
        },
    ));

    Ok(results)
}
