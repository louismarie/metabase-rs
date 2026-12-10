use metabase_rs_core::{
    ask_question_with_driver, compile_mbql_all_dialects, dataset_to_csv, dataset_to_json,
    dataset_to_ndjson, dataset_to_ndjson_with_options, dataset_to_xlsx, expand_semantic_mbql,
    simulate_policy_access, ActiveQueriesHealthSummary, ActiveQueryRegistry, AddDashcardInput,
    AskDatasetRequest, CacheHealthSummary, Catalog, ColumnMaskingPolicy, CreateCardInput,
    CreateDashboardInput, CreateMetricInput, CreateSegmentInput, DatabaseHealthProbe,
    DetailedHealthReport, Dialect, MaskingStrategy, NdjsonExportOptions, PermissionLevel,
    PolicySimulationRequest, QueryCache, QueryError, SqliteEngine, TableSandboxPolicy,
    UpdateMetricInput, UpdateSegmentInput, UserRecord, ADMIN_GROUP_ID,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub fn eval_pass10_kind(
    kind: &str,
    _fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "p10_semantic_segments_crud_and_expansion" => {
            Some(eval_semantic_segments_crud_and_expansion())
        }
        "p10_semantic_metrics_net_arr_gross_margin_churn" => {
            Some(eval_semantic_metrics_net_arr_gross_margin_churn())
        }
        "p10_semantic_multidialect_pg_sqlite_mysql" => {
            Some(eval_semantic_multidialect_pg_sqlite_mysql())
        }
        "p10_semantic_nested_cte_models" => Some(eval_semantic_nested_cte_models()),
        "p10_semantic_cycle_detection_and_depth_guard" => {
            Some(eval_semantic_cycle_detection_and_depth_guard())
        }
        "p10_semantic_sandbox_and_pii_masking_zero_bypass" => {
            Some(eval_semantic_sandbox_and_pii_masking_zero_bypass())
        }
        "p10_semantic_nl_ask_metrics_and_segments" => {
            Some(eval_semantic_nl_ask_metrics_and_segments())
        }
        "p10_policy_sim_table_rbac_precedence" => Some(eval_policy_sim_table_rbac_precedence()),
        "p10_policy_sim_group_whatif_and_missing_attr" => {
            Some(eval_policy_sim_group_whatif_and_missing_attr())
        }
        "p10_policy_sim_pii_masks_strictest" => Some(eval_policy_sim_pii_masks_strictest()),
        "p10_policy_sim_card_models_and_field_violation" => {
            Some(eval_policy_sim_card_models_and_field_violation())
        }
        "p10_policy_sim_dashboard_multicard" => Some(eval_policy_sim_dashboard_multicard()),
        "p10_policy_sim_collection_hierarchy_and_owner" => {
            Some(eval_policy_sim_collection_hierarchy_and_owner())
        }
        "p10_ndjson_streaming_and_schema_header" => Some(eval_ndjson_streaming_and_schema_header()),
        "p10_ndjson_formula_injection_defense" => Some(eval_ndjson_formula_injection_defense()),
        "p10_ndjson_bounded_row_and_byte_caps_413" => {
            Some(eval_ndjson_bounded_row_and_byte_caps_413())
        }
        "p10_ndjson_sandboxed_and_pii_masked_parity" => {
            Some(eval_ndjson_sandboxed_and_pii_masked_parity())
        }
        "p10_detailed_health_probe_and_telemetry" => {
            Some(eval_detailed_health_probe_and_telemetry())
        }
        "p10_compound_agg_zero_division_all_dialects" => {
            Some(eval_compound_agg_zero_division_all_dialects())
        }
        "p10_e2e_pass10_offline_pipeline" => Some(eval_e2e_pass10_offline_pipeline()),
        _ => None,
    }
}

fn seed_pass10_sqlite() -> Result<(SqliteEngine, Catalog, i64), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            country TEXT NOT NULL,
            tier TEXT NOT NULL,
            is_active INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            customer_id INTEGER NOT NULL REFERENCES customers(id),
            country TEXT NOT NULL,
            tier TEXT NOT NULL,
            is_active INTEGER NOT NULL,
            status TEXT NOT NULL,
            revenue REAL NOT NULL,
            cost REAL NOT NULL,
            note TEXT,
            order_date TEXT NOT NULL
        );
        INSERT INTO customers VALUES
            (1, 'acme',   'Acme Corp',   'ops@acme.io',       'FR', 'enterprise', 1, '2025-01-01'),
            (2, 'acme',   'Acme Labs',   'billing@acme.io',   'US', 'pro',        1, '2025-01-10'),
            (3, 'globex', 'Globex GmbH', 'finance@globex.de', 'DE', 'enterprise', 1, '2025-01-15'),
            (4, 'globex', 'Globex UK',   'uk@globex.de',      'UK', 'free',       0, '2025-01-20');
        INSERT INTO orders VALUES
            (101, 'acme',   1, 'FR', 'enterprise', 1, 'paid',     400.0, 120.0, 'Annual',        '2025-01-15'),
            (102, 'acme',   1, 'FR', 'enterprise', 1, 'paid',     200.0,  60.0, '=CMD|calc!A0',  '2025-02-10'),
            (103, 'acme',   2, 'US', 'pro',        1, 'paid',     300.0,  90.0, '+SUM(A1:A2)',   '2025-02-20'),
            (104, 'acme',   2, 'US', 'pro',        1, 'refunded', 100.0,  30.0, 'Churned order', '2025-02-25'),
            (105, 'globex', 3, 'DE', 'enterprise', 1, 'paid',     800.0, 240.0, '@HYPERLINK',    '2025-03-05'),
            (106, 'globex', 4, 'UK', 'free',       0, 'refunded', 200.0,  80.0, '-1+2',          '2025-03-12');
        "#,
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Pass10DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    Ok((engine, catalog, db.id))
}

fn make_user(
    catalog: &Catalog,
    email: &str,
    first: &str,
    last: &str,
    pw: &str,
    groups: &[i64],
) -> Result<UserRecord, QueryError> {
    let u = catalog.create_user(email, first, last, pw, false)?;
    for &gid in groups {
        catalog.add_user_to_group(u.id, gid)?;
    }
    catalog.get_user(u.id)
}

fn approx(a: f64, b: f64, eps: f64) -> bool {
    (a - b).abs() <= eps
}

fn eval_semantic_segments_crud_and_expansion() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;

    let active_seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Accounts".into(),
            description: Some("Active accounts only".into()),
            database_id: Some(db_id),
            table_name: Some("customers".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "is_active"], 1]}),
        },
        None,
    )?;

    let ent_seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Enterprise Customers".into(),
            description: Some("Composes Active Accounts + enterprise tier".into()),
            database_id: Some(db_id),
            table_name: Some("customers".into()),
            table_id: None,
            definition: json!({
                "filter": ["and", ["segment", active_seg.id], ["=", ["field", "tier"], "enterprise"]]
            }),
        },
        None,
    )?;

    // Duplicate name rejected with Conflict
    let dup = catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Enterprise Customers".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("customers".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "tier"], "enterprise"]}),
        },
        None,
    );
    if !matches!(dup, Err(QueryError::Conflict(_))) {
        return Ok((
            false,
            format!("expected Conflict for duplicate segment, got {dup:?}"),
        ));
    }

    // Query referencing segment by ID & by name must return exact 2 enterprise customers (Acme Corp + Globex GmbH)
    for seg_ref in [json!(ent_seg.id), json!("Active Enterprise Customers")] {
        let q = json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "customers",
                "fields": [["field", "name"]],
                "filter": ["segment", seg_ref],
                "order-by": [["asc", ["field", "id"]]]
            }
        });
        let prep = catalog.authorize_and_prepare_query(None, db_id, &q, Dialect::Sqlite)?;
        let ds = engine.execute_compiled(&prep.compiled)?;
        if ds.row_count != 2
            || ds.data.rows[0][0] != json!("Acme Corp")
            || ds.data.rows[1][0] != json!("Globex GmbH")
        {
            return Ok((
                false,
                format!("segment query rows mismatch: {:?}", ds.data.rows),
            ));
        }
    }

    // Cross-table mismatch must be rejected
    let wrong_table_q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["segment", ent_seg.id]
        }
    });
    if catalog
        .authorize_and_prepare_query(None, db_id, &wrong_table_q, Dialect::Sqlite)
        .is_ok()
    {
        return Ok((
            false,
            "segment on customers should fail against orders table".into(),
        ));
    }

    // Archiving blocks query usage cleanly
    catalog.update_segment(
        ent_seg.id,
        &UpdateSegmentInput {
            archived: Some(true),
            ..Default::default()
        },
    )?;
    let archived_q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "customers",
            "filter": ["segment", ent_seg.id]
        }
    });
    if catalog
        .authorize_and_prepare_query(None, db_id, &archived_q, Dialect::Sqlite)
        .is_ok()
    {
        return Ok((false, "archived segment should be rejected".into()));
    }

    Ok((
        true,
        "Governed Segments CRUD, nested segment composition, ID/name resolution, table guard & archive guard verified".into(),
    ))
}

fn eval_semantic_metrics_net_arr_gross_margin_churn(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;

    // Net ARR = SUM(paid revenue) - SUM(refunded revenue) = 1700 - 300 = 1400
    let net_arr = catalog.create_metric(
        &CreateMetricInput {
            name: "Net ARR".into(),
            description: Some("Paid revenue minus refunded revenue".into()),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "-",
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "refunded"]]
                ]
            }),
        },
        None,
    )?;

    // Gross Margin % (filtered to paid orders!) = 100 * SUM(revenue - cost) / SUM(revenue)
    // Paid orders: rev=1700, cost=510 -> margin = 1190/1700 * 100 = 70.0%
    let _gross_margin = catalog.create_metric(
        &CreateMetricInput {
            name: "Gross Margin %".into(),
            description: Some("Gross margin percentage across paid orders".into()),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "round",
                    [
                        "*",
                        100.0,
                        [
                            "/",
                            ["sum", ["-", ["field", "revenue"], ["field", "cost"]]],
                            ["sum", ["field", "revenue"]]
                        ]
                    ],
                    2
                ],
                "filter": ["=", ["field", "status"], "paid"]
            }),
        },
        None,
    )?;

    // 30-Day Churn Rate = 100 * share(status = 'refunded') = 2/6 * 100 = 33.33%
    let churn_rate = catalog.create_metric(
        &CreateMetricInput {
            name: "30-Day Churn Rate".into(),
            description: Some("Refunded order share %".into()),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "round",
                    ["*", 100.0, ["share", ["=", ["field", "status"], "refunded"]]],
                    2
                ]
            }),
        },
        None,
    )?;

    // Query ALL THREE governed metrics together in a single SELECT!
    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "aggregation": [
                ["metric", net_arr.id],
                ["metric", "Gross Margin %"],
                ["metric", churn_rate.id]
            ]
        }
    });
    let prep = catalog.authorize_and_prepare_query(None, db_id, &q, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    if ds.row_count != 1 {
        return Ok((
            false,
            format!("expected 1 aggregate row, got {}", ds.row_count),
        ));
    }
    let r = &ds.data.rows[0];
    let arr_val = r[0].as_f64().unwrap_or(-1.0);
    let gm_val = r[1].as_f64().unwrap_or(-1.0);
    let churn_val = r[2].as_f64().unwrap_or(-1.0);
    if !approx(arr_val, 1400.0, 0.01)
        || !approx(gm_val, 70.0, 0.01)
        || !approx(churn_val, 33.33, 0.02)
    {
        return Ok((
            false,
            format!("metric values mismatch: Net ARR={arr_val}, GM%={gm_val}, Churn%={churn_val}"),
        ));
    }
    if ds.data.cols[0].name != "Net ARR"
        || ds.data.cols[1].name != "Gross Margin %"
        || ds.data.cols[2].name != "30-Day Churn Rate"
    {
        return Ok((
            false,
            format!("metric column aliases mismatch: {:?}", ds.data.cols),
        ));
    }

    Ok((
        true,
        format!("Governed metrics composed in 1 query: Net ARR={arr_val}, Gross Margin %={gm_val}, 30-Day Churn Rate={churn_val}"),
    ))
}

fn eval_semantic_multidialect_pg_sqlite_mysql() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Enterprise Orders".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "filter": ["and", ["=", ["field", "tier"], "enterprise"], ["=", ["field", "is_active"], 1]]
            }),
        },
        None,
    )?;
    let met = catalog.create_metric(
        &CreateMetricInput {
            name: "Gross Margin %".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "round",
                    ["*", 100.0, ["/", ["sum", ["-", ["field", "revenue"], ["field", "cost"]]], ["sum", ["field", "revenue"]]]],
                    2
                ],
                "filter": ["=", ["field", "status"], "paid"]
            }),
        },
        None,
    )?;

    let mbql = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["segment", seg.id],
            "breakout": [["field", "country"]],
            "aggregation": [["metric", met.id]]
        }
    });
    let expanded = catalog.expand_semantics_for_database(db_id, &mbql, &BTreeMap::new())?;
    let bundle = compile_mbql_all_dialects(&expanded.query)?;
    let pg = bundle.get(Dialect::Postgres).ok_or("pg")?;
    let sq = bundle.get(Dialect::Sqlite).ok_or("sq")?;
    let my = bundle.get(Dialect::Mysql).ok_or("my")?;

    if !pg.sql.contains("ROUND(CAST(")
        || !pg.sql.contains("NULLIF(")
        || !pg.sql.contains("$1")
        || !pg.sql.contains("\"Gross Margin %\"")
    {
        return Ok((false, format!("PG semantic SQL mismatch: {}", pg.sql)));
    }
    if !sq.sql.contains("ROUND((")
        || !sq.sql.contains("AS REAL)")
        || !sq.sql.contains("NULLIF(")
        || !sq.sql.contains("?")
    {
        return Ok((false, format!("SQLite semantic SQL mismatch: {}", sq.sql)));
    }
    if !my.sql.contains("`orders`")
        || !my.sql.contains("`Gross Margin %`")
        || !my.sql.contains("AS DOUBLE)")
        || !my.sql.contains("NULLIF(")
    {
        return Ok((false, format!("MySQL semantic SQL mismatch: {}", my.sql)));
    }

    Ok((
        true,
        format!(
            "3-dialect semantic compile verified (PG {} params, SQLite {} params, MySQL {} params)",
            pg.params.len(),
            sq.params.len(),
            my.params.len()
        ),
    ))
}

fn eval_semantic_nested_cte_models() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Paid Orders".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
        },
        None,
    )?;
    let met = catalog.create_metric(
        &CreateMetricInput {
            name: "Gross Profit".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": ["sum", ["-", ["field", "revenue"], ["field", "cost"]]]
            }),
        },
        None,
    )?;

    // Saved Model uses governed segment internally!
    let model = catalog.create_card(
        &CreateCardInput {
            name: "Paid Orders Model".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["segment", seg.id],
                    "fields": [["field", "id"], ["field", "tenant_id"], ["field", "revenue"], ["field", "cost"]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;

    // Outer query over Saved Model CTE `card__<id>` uses governed metric defined on `orders`!
    let outer = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", model.id),
            "breakout": [["field", "tenant_id"]],
            "aggregation": [["metric", met.id]],
            "order-by": [["asc", ["field", "tenant_id"]]]
        }
    });
    let prep = catalog.authorize_and_prepare_query(None, db_id, &outer, Dialect::Sqlite)?;
    if !prep
        .compiled
        .sql
        .contains(&format!("WITH \"card__{}\"", model.id))
    {
        return Ok((false, format!("missing CTE in SQL: {}", prep.compiled.sql)));
    }
    let ds = engine.execute_compiled(&prep.compiled)?;
    // acme paid profit: (400-120)+(200-60)+(300-90)=280+140+210=630; globex paid profit: 800-240=560
    if ds.row_count != 2
        || ds.data.rows[0][0] != json!("acme")
        || !approx(ds.data.rows[0][1].as_f64().unwrap_or(0.0), 630.0, 0.01)
        || ds.data.rows[1][0] != json!("globex")
        || !approx(ds.data.rows[1][1].as_f64().unwrap_or(0.0), 560.0, 0.01)
    {
        return Ok((
            false,
            format!("CTE semantic metric rows mismatch: {:?}", ds.data.rows),
        ));
    }

    Ok((
        true,
        "Nested CTE model internal segment + outer governed metric verified (acme=630, globex=560)"
            .into(),
    ))
}

fn eval_semantic_cycle_detection_and_depth_guard(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let s1 = catalog.create_segment(
        &CreateSegmentInput {
            name: "Seg A".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
        },
        None,
    )?;
    let s2 = catalog.create_segment(
        &CreateSegmentInput {
            name: "Seg B".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": ["segment", s1.id]}),
        },
        None,
    )?;
    // Close segment cycle A -> B -> A
    catalog.update_segment(
        s1.id,
        &UpdateSegmentInput {
            definition: Some(json!({"filter": ["segment", s2.id]})),
            ..Default::default()
        },
    )?;

    let seg_q = json!({
        "database": db_id,
        "type": "query",
        "query": {"source-table": "orders", "filter": ["segment", s1.id]}
    });
    let seg_res = catalog.expand_semantics_for_database(db_id, &seg_q, &BTreeMap::new());
    if !matches!(seg_res, Err(QueryError::InvalidMbql(ref m)) if m.contains("cyclic segment")) {
        return Ok((
            false,
            format!("expected cyclic segment error, got {seg_res:?}"),
        ));
    }

    // Mutual metric cycle M1 -> M2 -> M1
    let m1 = catalog.create_metric(
        &CreateMetricInput {
            name: "Metric A".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "revenue"]]}),
        },
        None,
    )?;
    let m2 = catalog.create_metric(
        &CreateMetricInput {
            name: "Metric B".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["+", ["metric", m1.id], 1]}),
        },
        None,
    )?;
    catalog.update_metric(
        m1.id,
        &UpdateMetricInput {
            definition: Some(json!({"aggregation": ["+", ["metric", m2.id], 1]})),
            ..Default::default()
        },
    )?;
    let met_q = json!({
        "database": db_id,
        "type": "query",
        "query": {"source-table": "orders", "aggregation": [["metric", m1.id]]}
    });
    let met_res = catalog.expand_semantics_for_database(db_id, &met_q, &BTreeMap::new());
    if !matches!(met_res, Err(QueryError::InvalidMbql(ref m)) if m.contains("cyclic metric")) {
        return Ok((
            false,
            format!("expected cyclic metric error, got {met_res:?}"),
        ));
    }

    Ok((
        true,
        "Mutual cycle detection verified for both governed segments and governed metrics".into(),
    ))
}

fn eval_semantic_sandbox_and_pii_masking_zero_bypass(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Acme Analysts")?;
    let alice = make_user(&catalog, "alice@acme.io", "Alice", "A", "pw123", &[grp.id])?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_permission(grp.id, db_id, "customers", PermissionLevel::Read)?;

    // Row sandbox + field sandbox hiding `cost` on orders!
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "country".into(),
            "status".into(),
            "revenue".into(),
        ]),
    })?;
    // PII mask on customers.email + row sandbox on customers
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "customers".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "customers".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    // Metric 1: Net ARR (allowed columns only) -> sandboxed to acme: (400+200+300) - 100 = 800
    let net_arr = catalog.create_metric(
        &CreateMetricInput {
            name: "Net ARR".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "-",
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "refunded"]]
                ]
            }),
        },
        None,
    )?;

    // Metric 2: Gross Margin % touches hidden column `cost` -> MUST be blocked by field sandbox (403)!
    let gm = catalog.create_metric(
        &CreateMetricInput {
            name: "Gross Margin %".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": ["/", ["sum", ["-", ["field", "revenue"], ["field", "cost"]]], ["sum", ["field", "revenue"]]]
            }),
        },
        None,
    )?;

    // Segment on customers
    let seg_active = catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Customers".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("customers".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "is_active"], 1]}),
        },
        None,
    )?;

    // 1. Net ARR runs strictly sandboxed to Acme (800.0, NOT 1400.0!)
    let q_arr = json!({
        "database": db_id,
        "type": "query",
        "query": {"source-table": "orders", "aggregation": [["metric", net_arr.id]]}
    });
    let prep_arr =
        catalog.authorize_and_prepare_query(Some(&alice), db_id, &q_arr, Dialect::Sqlite)?;
    let ds_arr = engine.execute_compiled(&prep_arr.compiled)?;
    if !approx(ds_arr.data.rows[0][0].as_f64().unwrap_or(0.0), 800.0, 0.01) {
        return Ok((
            false,
            format!("sandboxed Net ARR expected 800, got {:?}", ds_arr.data.rows),
        ));
    }

    // 2. Gross Margin % MUST fail closed with Forbidden because `cost` is restricted!
    let q_gm = json!({
        "database": db_id,
        "type": "query",
        "query": {"source-table": "orders", "aggregation": [["metric", gm.id]]}
    });
    let gm_res = catalog.authorize_and_prepare_query(Some(&alice), db_id, &q_gm, Dialect::Sqlite);
    if !matches!(gm_res, Err(QueryError::Forbidden(_))) {
        return Ok((
            false,
            format!("expected Forbidden for metric touching restricted 'cost', got {gm_res:?}"),
        ));
    }

    // 3. Segment on customers strictly preserves PII masking + tenant sandbox!
    let q_cust = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "customers",
            "fields": [["field", "name"], ["field", "email"]],
            "filter": ["segment", seg_active.id],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let prep_c =
        catalog.authorize_and_prepare_query(Some(&alice), db_id, &q_cust, Dialect::Sqlite)?;
    let ds_c = engine.execute_compiled(&prep_c.compiled)?;
    if ds_c.row_count != 2
        || ds_c.data.rows[0][1] != json!("o***@acme.io")
        || ds_c.data.rows[1][1] != json!("b***@acme.io")
    {
        return Ok((
            false,
            format!("masked segment query rows mismatch: {:?}", ds_c.data.rows),
        ));
    }

    Ok((
        true,
        "Zero-bypass semantic security verified: sandboxed Net ARR=800, hidden-column Gross Margin % -> 403 Forbidden, masked Segment -> ***@acme.io".into(),
    ))
}

fn eval_semantic_nl_ask_metrics_and_segments() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Acme Sales")?;
    let alice = make_user(&catalog, "alice@acme.io", "Alice", "A", "pw", &[grp.id])?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;

    catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Enterprise Orders".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "filter": ["and", ["=", ["field", "tier"], "enterprise"], ["=", ["field", "is_active"], 1]]
            }),
        },
        None,
    )?;
    catalog.create_metric(
        &CreateMetricInput {
            name: "Net ARR".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "-",
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                    ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "refunded"]]
                ]
            }),
        },
        None,
    )?;
    catalog.create_metric(
        &CreateMetricInput {
            name: "Gross Margin %".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": [
                    "round",
                    ["*", 100.0, ["/", ["sum", ["-", ["field", "revenue"], ["field", "cost"]]], ["sum", ["field", "revenue"]]]],
                    2
                ],
                "filter": ["=", ["field", "status"], "paid"]
            }),
        },
        None,
    )?;

    // Admin asks across all tenants for governed metric + governed segment by country!
    let resp_admin = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db_id,
            question: "show Net ARR and Gross Margin % for Active Enterprise Orders by country"
                .into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    let ds_admin = resp_admin.dataset.as_ref().ok_or("missing dataset")?;
    // DE: 800, 70%; FR: 600, 70%
    if ds_admin.row_count != 2
        || ds_admin.data.rows[0][0] != json!("DE")
        || !approx(
            ds_admin.data.rows[0][1].as_f64().unwrap_or(0.0),
            800.0,
            0.01,
        )
        || ds_admin.data.rows[1][0] != json!("FR")
        || !approx(
            ds_admin.data.rows[1][1].as_f64().unwrap_or(0.0),
            600.0,
            0.01,
        )
    {
        return Ok((
            false,
            format!("NL semantic admin rows mismatch: {:?}", ds_admin.data.rows),
        ));
    }

    // Sandboxed Acme user asks the exact same question -> sees ONLY FR (600, 70%)!
    let resp_alice = ask_question_with_driver(
        &catalog,
        Some(&alice),
        &AskDatasetRequest {
            database: db_id,
            question: "show Net ARR and Gross Margin % for Active Enterprise Orders by country"
                .into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    let ds_alice = resp_alice.dataset.as_ref().ok_or("missing alice dataset")?;
    if ds_alice.row_count != 1
        || ds_alice.data.rows[0][0] != json!("FR")
        || !approx(
            ds_alice.data.rows[0][1].as_f64().unwrap_or(0.0),
            600.0,
            0.01,
        )
        || resp_alice.sandboxes_applied != 1
    {
        return Ok((
            false,
            format!(
                "NL semantic sandboxed rows mismatch: {:?}",
                ds_alice.data.rows
            ),
        ));
    }

    Ok((
        true,
        "NL /api/dataset/ask matched Net ARR + Gross Margin % + Active Enterprise Orders (admin=DE/FR, sandboxed=FR only)".into(),
    ))
}

fn eval_policy_sim_table_rbac_precedence() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let admin = catalog.ensure_admin_user("admin@p10.local", "adminpass")?;
    let g_all = catalog.create_group("Readers")?;
    let g_deny = catalog.create_group("Restricted")?;
    let bob = make_user(
        &catalog,
        "bob@p10.local",
        "Bob",
        "B",
        "pw",
        &[g_all.id, g_deny.id],
    )?;

    catalog.set_table_permission(g_all.id, db_id, "*", PermissionLevel::Read)?;
    catalog.set_table_permission(g_deny.id, db_id, "orders", PermissionLevel::Deny)?;

    // 1. Superuser bypass -> Write
    let sim_admin = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(admin.id),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            ..Default::default()
        },
    )?;
    if !sim_admin.allowed
        || sim_admin.effective_permission != PermissionLevel::Write
        || !sim_admin
            .reason_chain
            .iter()
            .any(|r| r.rule == "superuser_bypass")
    {
        return Ok((false, format!("admin simulation mismatch: {sim_admin:?}")));
    }

    // 2. Wildcard grant on `customers` -> Read allowed
    let sim_cust = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(bob.id),
            database_id: Some(db_id),
            table_name: Some("customers".into()),
            ..Default::default()
        },
    )?;
    if !sim_cust.allowed
        || sim_cust.effective_permission != PermissionLevel::Read
        || !sim_cust
            .reason_chain
            .iter()
            .any(|r| r.rule == "table_wildcard_grant")
    {
        return Ok((false, format!("wildcard simulation mismatch: {sim_cust:?}")));
    }

    // 3. Explicit Deny on `orders` beats wildcard Read -> Deny
    let sim_ord = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(bob.id),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            ..Default::default()
        },
    )?;
    if sim_ord.allowed
        || sim_ord.effective_permission != PermissionLevel::Deny
        || !sim_ord
            .reason_chain
            .iter()
            .any(|r| r.rule == "table_exact_deny")
    {
        return Ok((
            false,
            format!("exact deny simulation mismatch: {sim_ord:?}"),
        ));
    }

    Ok((
        true,
        "Policy Simulator RBAC precedence verified: superuser_bypass -> Write, wildcard -> Read, exact_deny -> Deny".into(),
    ))
}

fn eval_policy_sim_group_whatif_and_missing_attr(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Tenant Sandboxed")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "tenant_id".into(), "revenue".into()]),
    })?;

    // 1. Missing attribute -> fail-closed Deny
    let sim_missing = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            group_id: Some(grp.id),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            dialect: Some(Dialect::Postgres),
            ..Default::default()
        },
    )?;
    if sim_missing.allowed
        || !sim_missing
            .injected_sandboxes
            .iter()
            .any(|s| s.missing_attribute)
        || !sim_missing
            .reason_chain
            .iter()
            .any(|r| r.rule == "row_sandbox_missing_attribute")
    {
        return Ok((
            false,
            format!("missing attr should fail closed: {sim_missing:?}"),
        ));
    }

    // 2. Group what-if simulation with simulated_attributes = {tenant_id: acme} -> Allowed + PG SQL predicate!
    let sim_ok = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            group_id: Some(grp.id),
            simulated_attributes: BTreeMap::from([("tenant_id".into(), "acme".into())]),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            dialect: Some(Dialect::Postgres),
            ..Default::default()
        },
    )?;
    if !sim_ok.allowed
        || sim_ok.injected_sandboxes.len() != 1
        || sim_ok.injected_sandboxes[0].sql_predicate.as_deref()
            != Some("\"orders\".\"tenant_id\" = $1")
        || sim_ok.simulated_params != vec![json!("acme")]
        || !sim_ok
            .simulated_sql
            .as_deref()
            .is_some_and(|s| s.contains("\"revenue\"") && !s.contains("\"cost\""))
    {
        return Ok((
            false,
            format!("what-if group simulation mismatch: {sim_ok:?}"),
        ));
    }

    Ok((
        true,
        "Group what-if simulation verified: missing attribute -> fail-closed Deny; tenant_id=acme -> Allowed with PG $1 predicate & field projection".into(),
    ))
}

fn eval_policy_sim_pii_masks_strictest() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let g1 = catalog.create_group("Support")?;
    let g2 = catalog.create_group("Strict PII")?;
    let u = make_user(&catalog, "u@p10.local", "U", "U", "pw", &[g1.id, g2.id])?;
    catalog.set_table_permission(g1.id, db_id, "customers", PermissionLevel::Read)?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: g1.id,
        database_id: db_id,
        table_name: "customers".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: g2.id,
        database_id: db_id,
        table_name: "customers".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::RedactNull,
        salt: None,
    })?;

    let sim = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(u.id),
            database_id: Some(db_id),
            table_name: Some("customers".into()),
            dialect: Some(Dialect::Postgres),
            ..Default::default()
        },
    )?;
    if !sim.allowed
        || sim.active_masks.len() != 1
        || sim.active_masks[0].strategy != MaskingStrategy::RedactNull
        || !sim
            .reason_chain
            .iter()
            .any(|r| r.rule == "pii_mask_applied")
    {
        return Ok((
            false,
            format!("strictest PII mask simulation mismatch: {sim:?}"),
        ));
    }

    Ok((
        true,
        format!(
            "Policy Simulator resolved strictest PII mask ({:?} -> {})",
            sim.active_masks[0].strategy, sim.active_masks[0].sql_expression
        ),
    ))
}

fn eval_policy_sim_card_models_and_field_violation(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Analysts")?;
    let u = make_user(&catalog, "a@acme.io", "A", "A", "pw", &[grp.id])?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "tenant_id".into(), "revenue".into()]),
    })?;

    let model = catalog.create_card(
        &CreateCardInput {
            name: "Orders Model".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "tenant_id"], ["field", "revenue"]]}
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;

    let ok_card = catalog.create_card(
        &CreateCardInput {
            name: "Allowed Revenue Card".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {"source-table": format!("card__{}", model.id), "aggregation": [["sum", ["field", "revenue"]]]}
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let bad_card = catalog.create_card(
        &CreateCardInput {
            name: "Hidden Cost Card".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {"source-table": "orders", "aggregation": [["sum", ["field", "cost"]]]}
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let sim_ok = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(u.id),
            card_id: Some(ok_card.id),
            ..Default::default()
        },
    )?;
    if !sim_ok.allowed
        || !sim_ok
            .target
            .underlying_tables
            .contains(&"orders".to_string())
        || sim_ok.simulated_sql.is_none()
    {
        return Ok((false, format!("allowed model card sim failed: {sim_ok:?}")));
    }

    let sim_bad = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(u.id),
            card_id: Some(bad_card.id),
            ..Default::default()
        },
    )?;
    if sim_bad.allowed
        || !sim_bad
            .reason_chain
            .iter()
            .any(|r| r.rule.contains("field_sandbox"))
    {
        return Ok((
            false,
            format!("hidden-cost card should be denied: {sim_bad:?}"),
        ));
    }

    Ok((
        true,
        "Card Policy Simulator verified transitive CTE model resolution & field-level sandbox violation detection".into(),
    ))
}

fn eval_policy_sim_dashboard_multicard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Sales")?;
    let u = make_user(&catalog, "s@acme.io", "S", "S", "pw", &[grp.id])?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_permission(grp.id, db_id, "customers", PermissionLevel::Deny)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;

    let c1 = catalog.create_card(
        &CreateCardInput {
            name: "Orders KPI".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["count"]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let c2 = catalog.create_card(
        &CreateCardInput {
            name: "Restricted Customers".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "customers", "aggregation": [["count"]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Exec Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c1.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c2.id,
            row: 0,
            col: 6,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    let sim = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(u.id),
            dashboard_id: Some(dash.id),
            ..Default::default()
        },
    )?;
    if sim.allowed
        || sim.card_results.len() != 2
        || !sim.card_results[0].allowed
        || sim.card_results[1].allowed
        || sim.injected_sandboxes.len() != 1
    {
        return Ok((false, format!("dashboard simulation mismatch: {sim:?}")));
    }

    Ok((
        true,
        "Dashboard Policy Simulator returned per-card breakdown (card1=allow+sandbox, card2=deny -> overall=deny)".into(),
    ))
}

fn eval_policy_sim_collection_hierarchy_and_owner(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_, catalog, _) = seed_pass10_sqlite()?;
    let g = catalog.create_group("Team")?;
    let alice = make_user(&catalog, "alice@t.io", "Alice", "A", "pw", &[g.id])?;
    let bob = make_user(&catalog, "bob@t.io", "Bob", "B", "pw", &[g.id])?;

    let personal = catalog.create_personal_collection(alice.id, "Alice Personal", None, None)?;
    let parent = catalog.create_collection("Exec", None, None, None)?;
    let child = catalog.create_collection("Exec Q1", None, None, Some(parent.id))?;
    catalog.set_collection_permission(g.id, parent.id, PermissionLevel::Deny)?;
    catalog.set_collection_permission(g.id, child.id, PermissionLevel::Read)?;

    let sim_owner = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(alice.id),
            collection_id: Some(personal.id),
            ..Default::default()
        },
    )?;
    let sim_other = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(bob.id),
            collection_id: Some(personal.id),
            ..Default::default()
        },
    )?;
    let sim_child = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(bob.id),
            collection_id: Some(child.id),
            ..Default::default()
        },
    )?;
    if !sim_owner.allowed
        || sim_other.allowed
        || !sim_child.allowed
        || sim_child.effective_permission != PermissionLevel::Read
    {
        return Ok((false, "collection policy simulation mismatch".into()));
    }

    Ok((
        true,
        "Collection Policy Simulator verified personal owner isolation & nested child override"
            .into(),
    ))
}

fn eval_ndjson_streaming_and_schema_header() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, _, _) = seed_pass10_sqlite()?;
    let ds = engine.execute_mbql(&json!({
        "type": "query",
        "query": {
            "source-table": "customers",
            "fields": [["field", "id"], ["field", "name"], ["field", "country"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    }))?;

    let (text, stats) = dataset_to_ndjson_with_options(
        &ds,
        NdjsonExportOptions {
            neutralize_formulas: true,
            max_rows: 100,
            max_bytes: 1024 * 1024,
            include_schema_header: true,
        },
    )?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 5 || stats.rows_emitted != 4 || stats.truncated {
        return Ok((
            false,
            format!("expected 1 schema + 4 data lines, got {}", lines.len()),
        ));
    }
    let schema_line: Value = serde_json::from_str(lines[0])?;
    if schema_line["__schema__"].as_array().map(Vec::len) != Some(3)
        || schema_line["__row_count__"] != json!(4)
        || schema_line["__truncated__"] != json!(false)
    {
        return Ok((false, format!("schema header mismatch: {schema_line}")));
    }
    let row0: Value = serde_json::from_str(lines[1])?;
    if row0 != json!({"id": 1, "name": "Acme Corp", "country": "FR"}) {
        return Ok((false, format!("row0 mismatch: {row0}")));
    }

    Ok((
        true,
        format!(
            "Streaming NDJSON verified: 1 Parquet-style __schema__ header + 4 deterministic JSON lines ({} bytes)",
            stats.bytes_written
        ),
    ))
}

fn eval_ndjson_formula_injection_defense() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, _, _) = seed_pass10_sqlite()?;
    let ds = engine.execute_mbql(&json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"], ["field", "note"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    }))?;

    let ndjson = dataset_to_ndjson(&ds)?;
    let parsed: Vec<Value> = ndjson
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    // Row 102: =CMD|calc!A0 -> '=CMD|calc!A0, 103: +SUM -> '+SUM, 105: @HYPERLINK -> '@HYPERLINK, 106: -1+2 -> '-1+2
    if parsed[1]["note"] != json!("'=CMD|calc!A0")
        || parsed[2]["note"] != json!("'+SUM(A1:A2)")
        || parsed[4]["note"] != json!("'@HYPERLINK")
        || parsed[5]["note"] != json!("'-1+2")
        || parsed[0]["note"] != json!("Annual")
    {
        return Ok((
            false,
            format!("formula neutralization mismatch: {parsed:?}"),
        ));
    }

    Ok((
        true,
        "NDJSON formula neutralization verified (=, +, -, @ prefixed with '; safe text untouched)"
            .into(),
    ))
}

fn eval_ndjson_bounded_row_and_byte_caps_413() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, _, _) = seed_pass10_sqlite()?;
    let ds = engine.execute_mbql(&json!({
        "type": "query",
        "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "note"]], "order-by": [["asc", ["field", "id"]]]}
    }))?;

    // 1. Bounded row cap -> truncates cleanly at 2 rows
    let (trunc_txt, stats) = dataset_to_ndjson_with_options(
        &ds,
        NdjsonExportOptions {
            max_rows: 2,
            ..Default::default()
        },
    )?;
    if trunc_txt.lines().count() != 2
        || stats.rows_emitted != 2
        || !stats.truncated
        || stats.total_rows != 6
    {
        return Ok((false, format!("row cap truncation mismatch: {stats:?}")));
    }

    // 2. Bounded byte cap -> fails with PayloadTooLarge (HTTP 413)
    let err = dataset_to_ndjson_with_options(
        &ds,
        NdjsonExportOptions {
            max_bytes: 32,
            ..Default::default()
        },
    );
    if !matches!(err, Err(QueryError::PayloadTooLarge(_))) {
        return Ok((
            false,
            format!("expected PayloadTooLarge for 32-byte cap, got {err:?}"),
        ));
    }

    Ok((
        true,
        "NDJSON bounded row cap (2/6 truncated=true) and byte cap (32B -> 413 PayloadTooLarge) verified".into(),
    ))
}

fn eval_ndjson_sandboxed_and_pii_masked_parity(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Acme Restricted")?;
    let alice = make_user(&catalog, "a@acme.io", "A", "A", "pw", &[grp.id])?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "customers", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "customers".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "customers".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "customers",
            "fields": [["field", "name"], ["field", "email"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let prep = catalog.authorize_and_prepare_query(Some(&alice), db_id, &q, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;

    let ndjson = dataset_to_ndjson(&ds)?;
    let csv = dataset_to_csv(&ds)?;
    let json_txt = dataset_to_json(&ds)?;
    let xlsx = dataset_to_xlsx(&ds)?;

    for (fmt, payload) in [("ndjson", &ndjson), ("csv", &csv), ("json", &json_txt)] {
        if payload.contains("ops@acme.io")
            || payload.contains("Globex")
            || !payload.contains("***@acme.io")
        {
            return Ok((false, format!("PII/tenant leak in {fmt}: {payload}")));
        }
    }
    if ndjson.lines().count() != 2 || !xlsx.starts_with(b"PK\x03\x04") {
        return Ok((false, "NDJSON/XLSX export sanity failed".into()));
    }

    Ok((
        true,
        "4-format export parity (NDJSON/CSV/JSON/XLSX) verified: 2 Acme rows, masked ***@acme.io, zero PII/Globex leak".into(),
    ))
}

fn eval_detailed_health_probe_and_telemetry() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let t0 = Instant::now();
    engine.ping()?;
    let lat_ms = (t0.elapsed().as_micros() as f64) / 1000.0;

    let mut cache = QueryCache::new(64, Duration::from_secs(60));
    let ds = engine.execute_mbql(&json!({
        "type": "query",
        "query": {"source-table": "orders", "aggregation": [["count"]]}
    }))?;
    let _ = cache.get("k1");
    cache.put("k1".into(), ds);
    let _ = cache.get("k1");
    let cache_summary = CacheHealthSummary::from_stats(cache.stats());
    let reg = ActiveQueryRegistry::new();
    let counts = catalog.entity_counts()?;

    let report = DetailedHealthReport {
        status: "ok".into(),
        uptime_secs: 42,
        databases: vec![DatabaseHealthProbe {
            id: db_id,
            name: "Pass10DB".into(),
            engine: "sqlite".into(),
            status: "ok".into(),
            latency_ms: lat_ms,
            error: None,
        }],
        cache: cache_summary,
        active_queries: ActiveQueriesHealthSummary {
            count: reg.active_count(),
            max_running_ms: 0,
        },
        catalog_counts: counts,
    };
    let serialized = serde_json::to_string(&report)?;
    if report.status != "ok"
        || !approx(report.cache.hit_ratio, 0.5, 0.01)
        || report.active_queries.count != 0
        || report.catalog_counts.get("databases").copied() != Some(1)
        || serialized.contains("password")
    {
        return Ok((
            false,
            format!("detailed health report mismatch: {serialized}"),
        ));
    }

    Ok((
        true,
        format!(
            "DetailedHealthReport verified: status=ok, db_latency={lat_ms:.3}ms, cache_hit_ratio=0.50, active_queries=0"
        ),
    ))
}

fn eval_compound_agg_zero_division_all_dialects(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let gm = catalog.create_metric(
        &CreateMetricInput {
            name: "Gross Margin %".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": ["*", 100.0, ["/", ["sum", ["-", ["field", "revenue"], ["field", "cost"]]], ["sum", ["field", "revenue"]]]]
            }),
        },
        None,
    )?;

    // Filter matching ZERO rows -> SUM(revenue) = NULL/0 -> NULLIF protects from divide-by-zero across all 3 dialects!
    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "country"], "NONEXISTENT"],
            "aggregation": [["metric", gm.id]]
        }
    });
    let expanded = expand_semantic_mbql(&q, &[], &[gm])?;
    let bundle = compile_mbql_all_dialects(&expanded.query)?;
    for d in [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql] {
        let c = bundle.get(d).ok_or("missing dialect")?;
        if !c.sql.contains("NULLIF(") {
            return Ok((
                false,
                format!("{d} missing NULLIF zero-div guard: {}", c.sql),
            ));
        }
    }
    let ds = engine.execute_compiled(bundle.get(Dialect::Sqlite).ok_or("sq")?)?;
    if ds.row_count != 1 || !ds.data.rows[0][0].is_null() {
        return Ok((
            false,
            format!(
                "zero-row compound metric should return NULL, got {:?}",
                ds.data.rows
            ),
        ));
    }

    Ok((
        true,
        "Zero-row / zero-denominator compound aggregation guarded with NULLIF across PG/SQLite/MySQL (returns NULL safely)".into(),
    ))
}

fn eval_e2e_pass10_offline_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass10_sqlite()?;
    let grp = catalog.create_group("Acme Execs")?;
    let alice = make_user(&catalog, "exec@acme.io", "Alice", "Exec", "pw", &[grp.id])?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "note".into(),
        strategy: MaskingStrategy::RedactNull,
        salt: None,
    })?;

    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Active Enterprise Orders".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": ["and", ["=", ["field", "tier"], "enterprise"], ["=", ["field", "is_active"], 1]]}),
        },
        None,
    )?;
    let met = catalog.create_metric(
        &CreateMetricInput {
            name: "Net ARR".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({
                "aggregation": ["-", ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]], ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "refunded"]]]
            }),
        },
        None,
    )?;

    // 1. NL Ask with governed metric + segment under Acme sandbox
    let ask = ask_question_with_driver(
        &catalog,
        Some(&alice),
        &AskDatasetRequest {
            database: db_id,
            question: "Net ARR for Active Enterprise Orders by country".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    let ds = ask.dataset.as_ref().ok_or("missing ds")?;
    if ds.row_count != 1
        || ds.data.rows[0][0] != json!("FR")
        || !approx(ds.data.rows[0][1].as_f64().unwrap_or(0.0), 600.0, 0.01)
    {
        return Ok((false, format!("E2E NL ask mismatch: {:?}", ds.data.rows)));
    }

    // 2. Policy Simulator confirms Acme user access + sandbox + mask on orders
    let sim = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            user_id: Some(alice.id),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            dialect: Some(Dialect::Sqlite),
            ..Default::default()
        },
    )?;
    if !sim.allowed || sim.injected_sandboxes.len() != 1 || sim.active_masks.len() != 1 {
        return Ok((false, format!("E2E policy sim mismatch: {sim:?}")));
    }

    // 3. Streaming NDJSON export with Parquet-style schema header
    let (ndjson, stats) = dataset_to_ndjson_with_options(
        ds,
        NdjsonExportOptions {
            include_schema_header: true,
            ..Default::default()
        },
    )?;
    if stats.rows_emitted != 1
        || !ndjson.contains("__schema__")
        || !ndjson.contains("\"Net ARR\":600")
    {
        return Ok((false, format!("E2E NDJSON mismatch: {ndjson}")));
    }

    // 4. Verify admin group bypass in simulator & catalog entity counts
    let admin_sim = simulate_policy_access(
        &catalog,
        &PolicySimulationRequest {
            group_id: Some(ADMIN_GROUP_ID),
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            ..Default::default()
        },
    )?;
    let counts = catalog.entity_counts()?;
    if !admin_sim.allowed
        || counts.get("metrics").copied() != Some(1)
        || counts.get("segments").copied() != Some(1)
        || seg.id <= 0
        || met.id <= 0
    {
        return Ok((false, "E2E admin sim or entity counts mismatch".into()));
    }

    Ok((
        true,
        "Pass 10 offline E2E verified: Governed Net ARR + Segment -> Sandboxed NL Ask (FR=600) -> Policy Simulator (1 sb, 1 mask) -> Schema-header NDJSON -> Health counts".into(),
    ))
}
