use metabase_rs_core::{
    build_lineage_graph, expand_sql_snippets_map, extract_filter_columns,
    get_collection_permission_graph, inline_sql_literals_for_ddl, parse_postgres_explain_json,
    persist_model_sqlite, persisted_view_name_for_model, refresh_model_sqlite,
    unpersist_model_sqlite, update_collection_permission_graph, validate_persist_schema,
    AddDashcardInput, AlertChannelType, AlertConditionType, Catalog, CompiledSql, CreateAlertInput,
    CreateCardInput, CreateDashboardInput, CreateSnippetInput, Dialect, GoalComparison,
    PermissionLevel, QueryError, SqlValue, SqliteEngine, TableSandboxPolicy,
    UpdatePermissionGraphInput, UpdateSnippetInput,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn eval_pass7_kind(
    kind: &str,
    fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "explain_pg_seq_scan_advisor" => Some(eval_explain_pg_seq_scan_advisor(fixture)),
        "explain_pg_indexed_plan" => Some(eval_explain_pg_indexed_plan(fixture)),
        "explain_live_sqlite_plan" => Some(eval_explain_live_sqlite_plan()),
        "explain_rbac_sandbox_dml_guard" => Some(eval_explain_rbac_sandbox_dml_guard()),
        "model_persist_ddl_literal_safety" => Some(eval_model_persist_ddl_literal_safety()),
        "model_persist_sqlite_routing_refresh" => Some(eval_model_persist_sqlite_routing_refresh()),
        "model_persist_row_field_sandbox" => Some(eval_model_persist_row_field_sandbox()),
        "model_persist_aggregated_fallback" => Some(eval_model_persist_aggregated_fallback()),
        "lineage_full_dag" => Some(eval_lineage_full_dag()),
        "lineage_column_impact_orders_amount" => Some(eval_lineage_column_impact_orders_amount()),
        "lineage_cycle_detection" => Some(eval_lineage_cycle_detection()),
        "lineage_snippet_and_rbac_filter" => Some(eval_lineage_snippet_and_rbac_filter()),
        "snippets_nested_live_sqlite" => Some(eval_snippets_nested_live_sqlite()),
        "snippets_cycle_and_archive_guard" => Some(eval_snippets_cycle_and_archive_guard()),
        "snippets_param_scoping_optional" => Some(eval_snippets_param_scoping_optional()),
        "snippets_rbac_sandbox_collection" => Some(eval_snippets_rbac_sandbox_collection()),
        "perm_graph_hierarchy_inheritance" => Some(eval_perm_graph_hierarchy_inheritance()),
        "perm_graph_revision_admin_guard" => Some(eval_perm_graph_revision_admin_guard()),
        "perm_graph_e2e_enforcement" => Some(eval_perm_graph_e2e_enforcement()),
        "e2e_pass7_pipeline" => Some(eval_e2e_pass7_pipeline()),
        _ => None,
    }
}

fn seed_pass7_sqlite() -> Result<SqliteEngine, Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            country TEXT NOT NULL,
            tier TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            customer_id INTEGER NOT NULL REFERENCES customers(id),
            status TEXT NOT NULL,
            amount REAL NOT NULL,
            secret_cost REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO customers VALUES
            (1, 'acme', 'Acme FR', 'FR', 'enterprise'),
            (2, 'acme', 'Acme US', 'US', 'pro'),
            (3, 'globex', 'Globex DE', 'DE', 'enterprise');
        INSERT INTO orders VALUES
            (101, 'acme',   1, 'paid',     400.0, 120.0, '2025-01-15'),
            (102, 'acme',   2, 'paid',     250.0,  70.0, '2025-02-10'),
            (103, 'acme',   2, 'refunded',  90.0,  20.0, '2025-02-20'),
            (104, 'globex', 3, 'paid',     850.0, 260.0, '2025-03-05');
        "#,
    )?;
    Ok(engine)
}

fn eval_explain_pg_seq_scan_advisor(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let plan = fixture
        .get("raw_plan")
        .ok_or("missing raw_plan in fixture")?;
    let sql = fixture
        .get("sql")
        .and_then(Value::as_str)
        .unwrap_or("SELECT * FROM orders");
    let summary = parse_postgres_explain_json(plan, sql, true, true)?;
    if (summary.total_cost - 512.75).abs() > 1e-6 || summary.actual_time_ms != Some(6.12) {
        return Ok((
            false,
            format!(
                "cost/time mismatch: cost={}, time={:?}",
                summary.total_cost, summary.actual_time_ms
            ),
        ));
    }
    if summary.seq_scans.len() != 1 || summary.index_recommendations.len() != 1 {
        return Ok((
            false,
            format!(
                "expected 1 seq scan & 1 recommendation, got scans={} recs={}",
                summary.seq_scans.len(),
                summary.index_recommendations.len()
            ),
        ));
    }
    let rec = &summary.index_recommendations[0];
    if rec.table != "orders" || rec.columns != vec!["status", "tenant_id"] {
        return Ok((false, format!("unexpected recommendation: {rec:?}")));
    }
    if !rec.create_index_sql.contains(
        r#"CREATE INDEX "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id");"#,
    ) {
        return Ok((false, format!("unexpected DDL: {}", rec.create_index_sql)));
    }
    let cols_ilike = extract_filter_columns(
        "(o.email ~~* '%@acme.io'::text) AND (o.amount >= '100'::numeric)",
        "orders",
        Some("o"),
    );
    if cols_ilike != vec!["amount", "email"] {
        return Ok((false, format!("filter extraction mismatch: {cols_ilike:?}")));
    }
    Ok((
        true,
        format!(
            "PG JSON plan parsed: cost={:.2}, time={:.2}ms, rec={}",
            summary.total_cost,
            summary.actual_time_ms.unwrap_or(0.0),
            rec.create_index_sql
        ),
    ))
}

fn eval_explain_pg_indexed_plan(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let plan = fixture.get("raw_plan").ok_or("missing raw_plan")?;
    let summary =
        parse_postgres_explain_json(plan, "SELECT * FROM orders WHERE status = $1", true, true)?;
    if !summary.seq_scans.is_empty() || !summary.index_recommendations.is_empty() {
        return Ok((
            false,
            format!(
                "indexed plan should emit zero seq_scans/recommendations, got {:?}",
                summary.index_recommendations
            ),
        ));
    }
    if !summary.node_types.contains(&"Index Scan".to_string())
        || summary.actual_time_ms != Some(0.14)
    {
        return Ok((
            false,
            format!("unexpected indexed plan nodes: {:?}", summary.node_types),
        ));
    }
    Ok((
        true,
        format!(
            "Index Scan plan verified: cost={:.2}, time=0.14ms, 0 spurious recommendations",
            summary.total_cost
        ),
    ))
}

fn eval_explain_live_sqlite_plan() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Explain DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["and", ["=", ["field", "status"], "paid"], ["=", ["field", "tenant_id"], "acme"]],
            "aggregation": [["sum", ["field", "amount"]]]
        }
    });
    let prep = catalog.authorize_and_prepare_query(None, db.id, &q, Dialect::Sqlite)?;
    let before = engine.explain_compiled(&prep.compiled, true)?;
    if !before.read_only_rolled_back
        || before.seq_scans.len() != 1
        || before.index_recommendations.len() != 1
    {
        return Ok((
            false,
            format!("expected 1 SQLite SCAN & 1 rec before index, got {before:?}"),
        ));
    }

    // Apply the exact emitted CREATE INDEX recommendation and re-explain!
    let ddl = &before.index_recommendations[0].create_index_sql;
    engine.execute_batch(ddl)?;
    let after = engine.explain_compiled(&prep.compiled, true)?;
    if !after.seq_scans.is_empty()
        || !after.index_recommendations.is_empty()
        || !after.node_types.contains(&"Index Scan".to_string())
    {
        return Ok((
            false,
            format!("expected Index Scan & 0 recs after applying '{ddl}', got {after:?}"),
        ));
    }
    Ok((
        true,
        format!("SQLite EXPLAIN: SCAN -> applied `{ddl}` -> Index Scan (0 recs)"),
    ))
}

fn eval_explain_rbac_sandbox_dml_guard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Guard DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("Limited")?;
    let u = catalog.create_user("lim@p7.local", "L", "U", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    let u = catalog.get_user(u.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "status".into(),
            "amount".into(),
        ]),
    })?;

    // Disallowed table `customers` -> Forbidden
    let q_customers =
        json!({"database": db.id, "type": "query", "query": {"source-table": "customers"}});
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&u), db.id, &q_customers, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "EXPLAIN failed to block unauthorized table".into()));
    }
    // Disallowed field `secret_cost` -> Forbidden
    let q_secret = json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "secret_cost"]]}});
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&u), db.id, &q_secret, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "EXPLAIN failed to block sandbox-hidden column".into(),
        ));
    }
    // Write DML DELETE -> Forbidden by explain_compiled + zero rows deleted!
    let del_sql = CompiledSql {
        dialect: Dialect::Sqlite,
        sql: "DELETE FROM orders WHERE id = 101".into(),
        params: vec![],
    };
    if !matches!(
        engine.explain_compiled(&del_sql, true),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "explain_compiled failed to block DELETE".into()));
    }
    let count_ds = engine
        .execute_mbql(&json!({"query": {"source-table": "orders", "aggregation": [["count"]]}}))?;
    if count_ds.data.rows != vec![vec![json!(4)]] {
        return Ok((false, "DELETE mutated row count!".into()));
    }
    Ok((
        true,
        "EXPLAIN enforced table RBAC, field sandbox, and read-only DML rejection (4/4 rows intact)"
            .into(),
    ))
}

fn eval_model_persist_ddl_literal_safety() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Reject reserved PG schemas & SQLi schema names
    for bad_schema in [
        "pg_catalog",
        "pg_temp_1",
        "information_schema",
        "bad;DROP",
        "",
    ] {
        if validate_persist_schema(bad_schema).is_ok() {
            return Ok((
                false,
                format!("failed to reject unsafe schema '{bad_schema}'"),
            ));
        }
    }
    if validate_persist_schema("metabase_cache")? != "metabase_cache" {
        return Ok((false, "valid schema rejected".into()));
    }

    // Long name truncated deterministically to <= 63 chars
    let vname = persisted_view_name_for_model(
        42,
        "Enterprise Revenue By Region And Customer Cohort With Very Long Title 2025",
        Dialect::Postgres,
    );
    if vname.len() > 63 || !vname.starts_with("model_42_") {
        return Ok((false, format!("invalid persisted view name '{vname}'")));
    }

    // SQLi literal escaping in DDL inlining
    let compiled = CompiledSql {
        dialect: Dialect::Postgres,
        sql: r#"SELECT "id", '$1' AS literal_dollar FROM "orders" WHERE "status" = $1 AND "amount" >= $2 AND "active" = $3"#.into(),
        params: vec![
            SqlValue::Text("paid'; DROP TABLE orders; --".into()),
            SqlValue::Float(125.5),
            SqlValue::Bool(true),
        ],
    };
    let ddl = inline_sql_literals_for_ddl(&compiled)?;
    if !ddl.contains("'$1' AS literal_dollar")
        || !ddl.contains("'paid''; DROP TABLE orders; --'")
        || !ddl.contains("125.5")
        || !ddl.contains("TRUE")
    {
        return Ok((false, format!("DDL inlining mismatch: {ddl}")));
    }
    Ok((
        true,
        format!("persist schema guard, 63-char view naming ({vname}), and SQLi-safe DDL literal inlining verified"),
    ))
}

fn eval_model_persist_sqlite_routing_refresh() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Persist DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@mp.local", "pw")?;

    let model = catalog.create_card(
        &CreateCardInput {
            name: "Paid Orders Snapshot".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let persisted = persist_model_sqlite(&catalog, &engine, model.id)?;
    if persisted.row_count != 3 || persisted.state != "persisted" {
        return Ok((false, format!("unexpected persisted record: {persisted:?}")));
    }

    let downstream = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", model.id),
            "aggregation": [["sum", ["field", "amount"]]]
        }
    });
    let prep1 =
        catalog.authorize_and_prepare_query(Some(&admin), db.id, &downstream, Dialect::Sqlite)?;
    if prep1.used_persisted_models != vec![model.id]
        || !prep1.compiled.sql.contains(&persisted.view_name)
    {
        return Ok((
            false,
            format!("did not route to persisted table: {}", prep1.compiled.sql),
        ));
    }
    let ds1 = engine.execute_compiled(&prep1.compiled)?;
    if ds1.data.rows != vec![vec![json!(1500.0)]] {
        return Ok((
            false,
            format!("expected 1500.0 before refresh, got {:?}", ds1.data.rows),
        ));
    }

    // Insert new paid order into base table -> snapshot stays 1500.0 until refresh!
    engine.execute_batch(
        "INSERT INTO orders VALUES (105, 'acme', 1, 'paid', 200.0, 50.0, '2025-03-10');",
    )?;
    let ds_stale = engine.execute_compiled(&prep1.compiled)?;
    if ds_stale.data.rows != vec![vec![json!(1500.0)]] {
        return Ok((false, "query did not read from persisted snapshot!".into()));
    }

    // Refresh persisted model -> immediately reflects 1700.0 (4 rows)!
    let refreshed = refresh_model_sqlite(&catalog, &engine, model.id)?;
    let ds_fresh = engine.execute_compiled(&prep1.compiled)?;
    if refreshed.row_count != 4 || ds_fresh.data.rows != vec![vec![json!(1700.0)]] {
        return Ok((
            false,
            format!("refresh mismatch: rows={:?}", ds_fresh.data.rows),
        ));
    }

    // Unpersist falls back cleanly to live CTE
    unpersist_model_sqlite(&catalog, &engine, model.id)?;
    let prep_live =
        catalog.authorize_and_prepare_query(Some(&admin), db.id, &downstream, Dialect::Sqlite)?;
    if !prep_live.used_persisted_models.is_empty() {
        return Ok((false, "expected live CTE after unpersist".into()));
    }
    Ok((
        true,
        format!(
            "model persisted ({}), routed card__{}, snapshot 1500 -> refreshed 1700 -> unpersisted",
            persisted.view_name, model.id
        ),
    ))
}

fn eval_model_persist_row_field_sandbox() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Persist SB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@psb.local", "pw")?;
    let grp = catalog.create_group("Tenants")?;
    let u_acme = catalog.create_user("acme@psb.local", "A", "U", "pw", false)?;
    let u_globex = catalog.create_user("globex@psb.local", "G", "U", "pw", false)?;
    catalog.add_user_to_group(u_acme.id, grp.id)?;
    catalog.add_user_to_group(u_globex.id, grp.id)?;
    let u_acme = catalog.get_user(u_acme.id)?;
    let u_globex = catalog.get_user(u_globex.id)?;
    catalog.set_user_attribute(u_acme.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(u_globex.id, "tenant_id", "globex")?;
    catalog.set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "status".into(),
            "amount".into(),
        ]),
    })?;

    let model = catalog.create_card(
        &CreateCardInput {
            name: "Paid Orders MultiTenant".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {"source-table": "orders", "filter": ["=", ["field", "status"], "paid"]}
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let persisted = persist_model_sqlite(&catalog, &engine, model.id)?;

    let q_sum = json!({
        "database": db.id,
        "type": "query",
        "query": {"source-table": format!("card__{}", model.id), "aggregation": [["sum", ["field", "amount"]]]}
    });
    let p_acme =
        catalog.authorize_and_prepare_query(Some(&u_acme), db.id, &q_sum, Dialect::Sqlite)?;
    let p_globex =
        catalog.authorize_and_prepare_query(Some(&u_globex), db.id, &q_sum, Dialect::Sqlite)?;
    if p_acme.used_persisted_models != vec![model.id]
        || p_globex.used_persisted_models != vec![model.id]
    {
        return Ok((
            false,
            "expected persisted view routing with sandbox on top".into(),
        ));
    }
    let ds_acme = engine.execute_compiled(&p_acme.compiled)?;
    let ds_globex = engine.execute_compiled(&p_globex.compiled)?;
    if ds_acme.data.rows != vec![vec![json!(650.0)]]
        || ds_globex.data.rows != vec![vec![json!(850.0)]]
    {
        return Ok((
            false,
            format!(
                "sandbox mismatch: acme={:?}, globex={:?}",
                ds_acme.data.rows, ds_globex.data.rows
            ),
        ));
    }

    // Implicit SELECT * on persisted model MUST NOT leak `secret_cost`
    let q_star = json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model.id)}});
    let p_star =
        catalog.authorize_and_prepare_query(Some(&u_acme), db.id, &q_star, Dialect::Sqlite)?;
    let ds_star = engine.execute_compiled(&p_star.compiled)?;
    let col_names: Vec<&str> = ds_star.data.cols.iter().map(|c| c.name.as_str()).collect();
    if col_names.contains(&"secret_cost") || ds_star.row_count != 2 {
        return Ok((
            false,
            format!(
                "secret_cost leaked or wrong rows on SELECT *: cols={col_names:?} rows={}",
                ds_star.row_count
            ),
        ));
    }

    // Explicit disallowed column MUST return 403 Forbidden
    let q_evil = json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model.id), "fields": [["field", "secret_cost"]]}});
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&u_acme), db.id, &q_evil, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "disallowed column was not blocked on persisted model!".into(),
        ));
    }

    Ok((
        true,
        format!("persisted model '{}' strictly enforced row sandbox (acme=650, globex=850) & blocked secret_cost", persisted.view_name),
    ))
}

fn eval_model_persist_aggregated_fallback() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Agg Fallback DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@afb.local", "pw")?;
    let grp = catalog.create_group("Tenants")?;
    let u_acme = catalog.create_user("acme@afb.local", "A", "U", "pw", false)?;
    catalog.add_user_to_group(u_acme.id, grp.id)?;
    let u_acme = catalog.get_user(u_acme.id)?;
    catalog.set_user_attribute(u_acme.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;

    // Aggregated model omits `tenant_id` column!
    let agg_model = catalog.create_card(
        &CreateCardInput {
            name: "Status Rollup Agg".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "status"]],
                    "aggregation": [["sum", ["field", "amount"]]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let persisted = persist_model_sqlite(&catalog, &engine, agg_model.id)?;

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", agg_model.id),
            "filter": ["=", ["field", "status"], "paid"],
            "fields": [["field", "sum"]]
        }
    });
    // Admin routes to persisted view (1500.0)
    let p_admin = catalog.authorize_and_prepare_query(Some(&admin), db.id, &q, Dialect::Sqlite)?;
    let ds_admin = engine.execute_compiled(&p_admin.compiled)?;
    if p_admin.used_persisted_models != vec![agg_model.id]
        || ds_admin.data.rows != vec![vec![json!(1500.0)]]
    {
        return Ok((
            false,
            format!(
                "admin expected persisted view 1500.0, got {:?}",
                ds_admin.data.rows
            ),
        ));
    }
    // Sandboxed tenant automatically falls back to live sandboxed CTE -> 650.0 (zero cross-tenant leak!)
    let p_acme = catalog.authorize_and_prepare_query(Some(&u_acme), db.id, &q, Dialect::Sqlite)?;
    let ds_acme = engine.execute_compiled(&p_acme.compiled)?;
    if !p_acme.used_persisted_models.is_empty() || ds_acme.data.rows != vec![vec![json!(650.0)]] {
        return Ok((
            false,
            format!(
                "tenant fallback mismatch: used={:?}, rows={:?}",
                p_acme.used_persisted_models, ds_acme.data.rows
            ),
        ));
    }
    Ok((
        true,
        format!("aggregated persisted model '{}' served admin (1500.0) & safely fell back to live sandbox CTE for tenant (650.0)", persisted.view_name),
    ))
}

fn eval_lineage_full_dag() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Lineage DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@lin.local", "pw")?;

    let m1 = catalog.create_card(
        &CreateCardInput {
            name: "M1 Base Orders".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "amount"], ["field", "status"]]}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let m2 = catalog.create_card(
        &CreateCardInput {
            name: "M2 Paid Orders".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", m1.id), "filter": ["=", ["field", "status"], "paid"]}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let c1 = catalog.create_card(
        &CreateCardInput {
            name: "C1 Revenue KPI".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", m2.id), "aggregation": [["sum", ["field", "amount"]]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let d1 = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Exec Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        Some(admin.id),
    )?;
    catalog.add_card_to_dashboard(
        d1.id,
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
    let a1 = catalog.create_alert(
        &CreateAlertInput {
            name: "Rev Drop Alert".into(),
            card_id: c1.id,
            condition: AlertConditionType::Rows,
            goal_value: None,
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/rev".into(),
            enabled: true,
            cron_schedule: None,
            attachment_format: None,
            ..Default::default()
        },
        Some(admin.id),
    )?;

    let g = build_lineage_graph(&catalog, Some(&admin))?;
    if g.has_cycles
        || g.summary.tables != 2
        || g.summary.models != 2
        || g.summary.cards != 1
        || g.summary.dashboards != 1
        || g.summary.alerts != 1
    {
        return Ok((
            false,
            format!("unexpected lineage summary: {:?}", g.summary),
        ));
    }
    let up = g.upstream_of(&format!("alert:{}", a1.id));
    if !up.contains(&format!("table:{}:orders", db.id)) || !up.contains(&format!("model:{}", m1.id))
    {
        return Ok((false, format!("missing upstream lineage for alert: {up:?}")));
    }
    Ok((
        true,
        format!(
            "4-hop DAG built deterministically: {} nodes, {} edges, 0 cycles",
            g.nodes.len(),
            g.edges.len()
        ),
    ))
}

fn eval_lineage_column_impact_orders_amount() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Impact DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@imp.local", "pw")?;

    // Card A depends on `orders.amount` -> Model -> Card -> Dashboard + Alert
    let m_amt = catalog.create_card(
        &CreateCardInput {
            name: "Orders Amount Model".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "amount"]]}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let c_amt = catalog.create_card(
        &CreateCardInput {
            name: "Total Amount Card".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", m_amt.id), "aggregation": [["sum", ["field", "amount"]]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    // Card B ONLY depends on `orders.status` (NOT `orders.amount`)
    let c_status_only = catalog.create_card(
        &CreateCardInput {
            name: "Status Count Only".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "breakout": [["field", "status"]], "aggregation": [["count"]]}}),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let d_fin = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Finance KPIs".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        Some(admin.id),
    )?;
    catalog.add_card_to_dashboard(
        d_fin.id,
        &AddDashcardInput {
            card_id: c_amt.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    let d_ops = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Ops Status".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        Some(admin.id),
    )?;
    catalog.add_card_to_dashboard(
        d_ops.id,
        &AddDashcardInput {
            card_id: c_status_only.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    let g = build_lineage_graph(&catalog, Some(&admin))?;
    let imp_amt = g.query_impact("orders", Some("amount"), Some(db.id));
    if imp_amt.impacted_models.len() != 1
        || imp_amt.impacted_cards.len() != 1
        || imp_amt.impacted_dashboards.len() != 1
        || imp_amt.impacted_dashboards[0].name != "Finance KPIs"
    {
        return Ok((false, format!("orders.amount impact mismatch: {imp_amt:?}")));
    }
    let imp_status = g.query_impact("orders", Some("status"), Some(db.id));
    if imp_status.impacted_cards.len() != 1
        || imp_status.impacted_dashboards[0].name != "Ops Status"
    {
        return Ok((
            false,
            format!("orders.status impact mismatch: {imp_status:?}"),
        ));
    }
    Ok((
        true,
        "column-level impact isolated: orders.amount -> Finance KPIs (3 assets), orders.status -> Ops Status (2 assets)".into(),
    ))
}

fn eval_lineage_cycle_detection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Cycle DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@cyc.local", "pw")?;

    // Cyclic snippet pair: S1 <-> S2
    let _s1 = catalog.create_snippet(
        &CreateSnippetInput {
            name: "S1".into(),
            description: None,
            content: "1=1 AND {{snippet: S2}}".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    let _s2 = catalog.create_snippet(
        &CreateSnippetInput {
            name: "S2".into(),
            description: None,
            content: "1=1 AND {{snippet: S1}}".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;

    // Cyclic model pair: M1 -> M2 -> M1 (card IDs 1 & 2)
    let m1 = catalog.create_card(
        &CreateCardInput {
            name: "Cycle M1".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "card__2"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let _m2 = catalog.create_card(
        &CreateCardInput {
            name: "Cycle M2".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", m1.id)}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    let g = build_lineage_graph(&catalog, Some(&admin))?;
    if !g.has_cycles || g.cycles.len() < 2 {
        return Ok((
            false,
            format!("expected >=2 cycles (model + snippet), got {:?}", g.cycles),
        ));
    }
    Ok((
        true,
        format!(
            "deterministic cycle detector caught {} cycles: {:?}",
            g.cycles.len(),
            g.cycles
        ),
    ))
}

fn eval_lineage_snippet_and_rbac_filter() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("LinRBAC DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@lrb.local", "pw")?;
    let grp_a = catalog.create_group("Team A")?;
    let grp_b = catalog.create_group("Team B")?;
    let ua = catalog.create_user("a@lrb.local", "A", "U", "pw", false)?;
    catalog.add_user_to_group(ua.id, grp_a.id)?;
    let ua = catalog.get_user(ua.id)?;

    let col_secret = catalog.create_collection("Team B Secret", None, None, None)?;
    catalog.set_collection_permission(grp_b.id, col_secret.id, PermissionLevel::Write)?;

    let snip = catalog.create_snippet(
        &CreateSnippetInput {
            name: "Active Filter".into(),
            description: None,
            content: "status = 'paid' AND amount > 100".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    let _public_card = catalog.create_card(
        &CreateCardInput {
            name: "Public Snippet Card".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "native", "native": {"query": "SELECT id, amount FROM orders WHERE {{snippet: Active Filter}}"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let _secret_card = catalog.create_card(
        &CreateCardInput {
            name: "Secret B Card".into(),
            description: None,
            collection_id: Some(col_secret.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;

    let g_admin = build_lineage_graph(&catalog, Some(&admin))?;
    let g_ua = build_lineage_graph(&catalog, Some(&ua))?;
    if g_admin.summary.cards != 2 || g_ua.summary.cards != 1 {
        return Ok((
            false,
            format!(
                "RBAC lineage filter mismatch: admin={}, ua={}",
                g_admin.summary.cards, g_ua.summary.cards
            ),
        ));
    }
    let has_snip_edge = g_ua
        .edges
        .iter()
        .any(|e| e.from == format!("snippet:{}", snip.id) && e.relation == "snippet_to_card");
    if !has_snip_edge {
        return Ok((false, "missing snippet_to_card edge in lineage".into()));
    }
    Ok((
        true,
        "lineage tracked snippet_to_card edge & hid Team B private card from Team A".into(),
    ))
}

fn eval_snippets_nested_live_sqlite() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Snip DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@sn.local", "pw")?;

    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Paid Only".into(),
            description: None,
            content: "status = 'paid'".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Active High Value".into(),
            description: None,
            content: "{{snippet: Paid Only}} AND amount >= 300".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;

    let req = json!({
        "database": db.id,
        "type": "native",
        "native": {"query": "SELECT id, amount FROM orders WHERE {{snippet: Active High Value}} ORDER BY id ASC"}
    });
    let prep = catalog.authorize_and_prepare_query(Some(&admin), db.id, &req, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    if ds.data.rows
        != vec![
            vec![json!(101), json!(400.0)],
            vec![json!(104), json!(850.0)],
        ]
    {
        return Ok((
            false,
            format!("nested snippet rows mismatch: {:?}", ds.data.rows),
        ));
    }
    Ok((
        true,
        "2-level nested SQL snippets expanded and executed live on SQLite (2 high-value rows)"
            .into(),
    ))
}

fn eval_snippets_cycle_and_archive_guard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let catalog = Catalog::in_memory()?;
    let admin = catalog.ensure_admin_user("admin@sc.local", "pw")?;
    // Direct cycle A -> A
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "SelfCycle".into(),
            description: None,
            content: "1=1 AND {{snippet: SelfCycle}}".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    // Indirect cycle X -> Y -> Z -> X
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "CycX".into(),
            description: None,
            content: "{{snippet: CycY}}".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "CycY".into(),
            description: None,
            content: "{{snippet: CycZ}}".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "CycZ".into(),
            description: None,
            content: "{{snippet: CycX}}".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    // Archived snippet
    let arch = catalog.create_snippet(
        &CreateSnippetInput {
            name: "OldRule".into(),
            description: None,
            content: "status = 'paid'".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    catalog.update_snippet(
        arch.id,
        &UpdateSnippetInput {
            archived: Some(true),
            ..Default::default()
        },
    )?;

    for (label, sql) in [
        (
            "direct cycle",
            "SELECT * FROM orders WHERE {{snippet: SelfCycle}}",
        ),
        (
            "3-hop cycle",
            "SELECT * FROM orders WHERE {{snippet: CycX}}",
        ),
        (
            "archived",
            "SELECT * FROM orders WHERE {{snippet: OldRule}}",
        ),
        (
            "missing",
            "SELECT * FROM orders WHERE {{snippet: DoesNotExist}}",
        ),
    ] {
        if !matches!(
            catalog.expand_native_sql_snippets(sql, Some(&admin)),
            Err(QueryError::InvalidNativeTemplate(_))
        ) {
            return Ok((false, format!("snippet guard failed for {label}")));
        }
    }
    // Unbalanced `[[` inside snippet rejected at creation
    if catalog
        .create_snippet(
            &CreateSnippetInput {
                name: "BadOptional".into(),
                description: None,
                content: "[[AND status = {{s}}".into(),
                collection_id: None,
            },
            Some(admin.id),
        )
        .is_ok()
    {
        return Ok((false, "unbalanced [[ snippet was not rejected".into()));
    }
    Ok((
        true,
        "direct/3-hop cycle guard, archived rejection, missing snippet error & balanced [[ check verified".into(),
    ))
}

fn eval_snippets_param_scoping_optional() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("SnipScope DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@ss.local", "pw")?;

    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Amount Band".into(),
            description: None,
            content: "amount >= {{lo}} [[AND amount <= {{hi}}]]".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;

    // Use the SAME snippet twice with isolated parameter scopes (`lo=a_lo, hi=a_hi` vs `lo=b_lo, hi=b_hi`)
    let req = json!({
        "database": db.id,
        "type": "native",
        "native": {
            "query": "SELECT id FROM orders WHERE (({{snippet: Amount Band | lo=a_lo, hi=a_hi}}) OR ({{snippet: Amount Band | lo=b_lo, hi=b_hi}})) ORDER BY id ASC",
            "template-tags": {
                "a_lo": {"name": "a_lo", "type": "number"},
                "a_hi": {"name": "a_hi", "type": "number"},
                "b_lo": {"name": "b_lo", "type": "number"},
                "b_hi": {"name": "b_hi", "type": "number"}
            },
            "params": {"a_lo": 200, "a_hi": 300, "b_lo": 800}
        }
    });
    let prep_pg =
        catalog.authorize_and_prepare_query(Some(&admin), db.id, &req, Dialect::Postgres)?;
    if prep_pg.compiled.params.len() != 3 || !prep_pg.compiled.sql.contains("$3") {
        return Ok((
            false,
            format!("scoped PG params mismatch: {:?}", prep_pg.compiled),
        ));
    }
    let prep_sq =
        catalog.authorize_and_prepare_query(Some(&admin), db.id, &req, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep_sq.compiled)?;
    if ds.data.rows != vec![vec![json!(102)], vec![json!(104)]] {
        return Ok((
            false,
            format!("scoped snippet execution mismatch: {:?}", ds.data.rows),
        ));
    }
    let mut map = BTreeMap::new();
    map.insert("X".into(), "col = {{v}}".into());
    let expanded = expand_sql_snippets_map("SELECT 1 WHERE {{snippet: X | v=outer_v}}", &map)?;
    if expanded != "SELECT 1 WHERE col = {{outer_v}}" {
        return Ok((false, format!("unexpected scoped expansion: {expanded}")));
    }
    Ok((
        true,
        "dual-invocation snippet parameter scoping + optional clause drop verified ($1..$3 & live SQLite)".into(),
    ))
}

fn eval_snippets_rbac_sandbox_collection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("SnipSB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@ssb.local", "pw")?;

    let grp_a = catalog.create_group("Team A")?;
    let grp_b = catalog.create_group("Team B")?;
    let ua = catalog.create_user("a@ssb.local", "A", "U", "pw", false)?;
    catalog.add_user_to_group(ua.id, grp_a.id)?;
    let ua = catalog.get_user(ua.id)?;
    catalog.set_user_attribute(ua.id, "tenant_id", "acme")?;
    catalog.set_native_permission(grp_a.id, db.id, PermissionLevel::Read)?;
    catalog.set_table_permission(grp_a.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp_a.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "amount".into(),
            "status".into(),
        ]),
    })?;

    // Public snippet referencing `orders` -> sandbox MUST apply to snippet-introduced table!
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Paid Orders Sub".into(),
            description: None,
            content: "FROM orders WHERE status = 'paid'".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    let q_ok = json!({"database": db.id, "type": "native", "native": {"query": "SELECT id, tenant_id, amount {{snippet: Paid Orders Sub}} ORDER BY id"}});
    let prep = catalog.authorize_and_prepare_query(Some(&ua), db.id, &q_ok, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    if ds.row_count != 2 || ds.data.rows.iter().any(|r| r[1] != json!("acme")) {
        return Ok((
            false,
            format!("sandbox bypassed via snippet! rows={:?}", ds.data.rows),
        ));
    }

    // Snippet referencing unauthorized table `customers` -> Forbidden
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Cust Table".into(),
            description: None,
            content: "FROM customers".into(),
            collection_id: None,
        },
        Some(admin.id),
    )?;
    let q_unauth = json!({"database": db.id, "type": "native", "native": {"query": "SELECT id {{snippet: Cust Table}}"}});
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&ua), db.id, &q_unauth, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "snippet-introduced unauthorized table was not blocked!".into(),
        ));
    }

    // Snippet inside Team B private collection -> Forbidden for Team A
    let col_b = catalog.create_collection("Team B Snippets", None, None, None)?;
    catalog.set_collection_permission(grp_b.id, col_b.id, PermissionLevel::Write)?;
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Private B Snippet".into(),
            description: None,
            content: "status = 'paid'".into(),
            collection_id: Some(col_b.id),
        },
        Some(admin.id),
    )?;
    let q_priv = json!({"database": db.id, "type": "native", "native": {"query": "SELECT id, tenant_id FROM orders WHERE {{snippet: Private B Snippet}}"}});
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&ua), db.id, &q_priv, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "private collection snippet was not blocked!".into()));
    }

    Ok((
        true,
        "snippet-introduced tables enforced sandbox (acme=2 rows), blocked unauthorized tables & private snippet collections".into(),
    ))
}

fn eval_perm_graph_hierarchy_inheritance() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let catalog = Catalog::in_memory()?;
    let grp_fin = catalog.create_group("Finance")?;
    let grp_exec = catalog.create_group("Executives")?;
    let grp_sales = catalog.create_group("Sales")?;
    let u_fin = catalog.create_user("fin@pg.local", "F", "U", "pw", false)?;
    let u_exec = catalog.create_user("exec@pg.local", "E", "U", "pw", false)?;
    let u_sales = catalog.create_user("sales@pg.local", "S", "U", "pw", false)?;
    catalog.add_user_to_group(u_fin.id, grp_fin.id)?;
    catalog.add_user_to_group(u_exec.id, grp_exec.id)?;
    catalog.add_user_to_group(u_sales.id, grp_sales.id)?;
    let u_fin = catalog.get_user(u_fin.id)?;
    let u_exec = catalog.get_user(u_exec.id)?;
    let u_sales = catalog.get_user(u_sales.id)?;

    let c_corp = catalog.create_collection("Corp", None, None, None)?;
    let c_fin = catalog.create_collection("Finance", None, None, Some(c_corp.id))?;
    let c_board = catalog.create_collection("Board Deck", None, None, Some(c_fin.id))?;

    let g0 = get_collection_permission_graph(&catalog)?;
    let mut groups = BTreeMap::new();
    groups.insert(
        "1".into(),
        BTreeMap::from([(c_corp.id.to_string(), "none".into())]),
    );
    groups.insert(
        grp_fin.id.to_string(),
        BTreeMap::from([
            (c_corp.id.to_string(), "read".into()),
            (c_board.id.to_string(), "none".into()),
        ]),
    );
    groups.insert(
        grp_exec.id.to_string(),
        BTreeMap::from([(c_corp.id.to_string(), "write".into())]),
    );

    let g1 = update_collection_permission_graph(
        &catalog,
        &UpdatePermissionGraphInput {
            revision: g0.revision,
            groups,
        },
    )?;

    // Finance inherits `read` on `c_fin`, overridden to `none` on `c_board`; Executives inherit `write` everywhere; Sales gets `none`.
    if g1.groups[&grp_fin.id.to_string()][&c_fin.id.to_string()] != "read"
        || g1.groups[&grp_fin.id.to_string()][&c_board.id.to_string()] != "none"
        || g1.groups[&grp_exec.id.to_string()][&c_board.id.to_string()] != "write"
        || g1.groups[&grp_sales.id.to_string()][&c_fin.id.to_string()] != "none"
    {
        return Ok((
            false,
            format!("hierarchy resolution mismatch: {:?}", g1.groups),
        ));
    }
    if catalog.effective_collection_permission(&u_fin, c_fin.id)? != PermissionLevel::Read
        || catalog.effective_collection_permission(&u_fin, c_board.id)? != PermissionLevel::Deny
        || catalog.effective_collection_permission(&u_exec, c_board.id)? != PermissionLevel::Write
        || catalog.effective_collection_permission(&u_sales, c_corp.id)? != PermissionLevel::Deny
    {
        return Ok((
            false,
            "effective_collection_permission hierarchy mismatch".into(),
        ));
    }
    Ok((
        true,
        "3-level collection hierarchy (Corp->Finance->Board) inheritance, child override & additive group resolution verified".into(),
    ))
}

fn eval_perm_graph_revision_admin_guard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let catalog = Catalog::in_memory()?;
    let c1 = catalog.create_collection("Shared", None, None, None)?;
    let g0 = get_collection_permission_graph(&catalog)?;

    // Attempt to revoke Administrators (group 2) -> InvalidMbql
    let bad_admin = UpdatePermissionGraphInput {
        revision: g0.revision,
        groups: BTreeMap::from([(
            "2".into(),
            BTreeMap::from([(c1.id.to_string(), "read".into())]),
        )]),
    };
    if !matches!(
        update_collection_permission_graph(&catalog, &bad_admin),
        Err(QueryError::InvalidMbql(_))
    ) {
        return Ok((false, "admin downgrade was not blocked".into()));
    }

    // Valid update bumps revision
    let good = UpdatePermissionGraphInput {
        revision: g0.revision,
        groups: BTreeMap::from([(
            "1".into(),
            BTreeMap::from([(c1.id.to_string(), "read".into())]),
        )]),
    };
    let g1 = update_collection_permission_graph(&catalog, &good)?;
    if g1.revision != g0.revision + 1 {
        return Ok((false, "revision did not increment".into()));
    }

    // Replaying stale revision -> 409 Conflict
    if !matches!(
        update_collection_permission_graph(&catalog, &good),
        Err(QueryError::Conflict(_))
    ) {
        return Ok((
            false,
            "stale revision was not rejected with Conflict".into(),
        ));
    }

    // Invalid level string -> InvalidMbql
    let bad_lvl = UpdatePermissionGraphInput {
        revision: g1.revision,
        groups: BTreeMap::from([(
            "1".into(),
            BTreeMap::from([(c1.id.to_string(), "superadmin".into())]),
        )]),
    };
    if !matches!(
        update_collection_permission_graph(&catalog, &bad_lvl),
        Err(QueryError::InvalidMbql(_))
    ) {
        return Ok((false, "invalid permission level was not rejected".into()));
    }
    Ok((
        true,
        "permission graph revision lock (409 Conflict), admin write lock & level validation verified".into(),
    ))
}

fn eval_perm_graph_e2e_enforcement() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("GraphE2E DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@ge2e.local", "pw")?;

    let grp_ro = catalog.create_group("Readers")?;
    let u_ro = catalog.create_user("reader@ge2e.local", "R", "U", "pw", false)?;
    catalog.add_user_to_group(u_ro.id, grp_ro.id)?;
    let u_ro = catalog.get_user(u_ro.id)?;
    catalog.set_table_permission(grp_ro.id, db.id, "orders", PermissionLevel::Read)?;

    let col_parent = catalog.create_collection("Analytics", None, None, None)?;
    let col_sub = catalog.create_collection("Analytics Sub", None, None, Some(col_parent.id))?;
    let col_locked =
        catalog.create_collection("Analytics Locked", None, None, Some(col_parent.id))?;

    let g0 = get_collection_permission_graph(&catalog)?;
    update_collection_permission_graph(
        &catalog,
        &UpdatePermissionGraphInput {
            revision: g0.revision,
            groups: BTreeMap::from([
                (
                    "1".into(),
                    BTreeMap::from([(col_parent.id.to_string(), "none".into())]),
                ),
                (
                    grp_ro.id.to_string(),
                    BTreeMap::from([
                        (col_parent.id.to_string(), "read".into()),
                        (col_locked.id.to_string(), "none".into()),
                    ]),
                ),
            ]),
        },
    )?;

    let model_sub = catalog.create_card(
        &CreateCardInput {
            name: "Readable Model".into(),
            description: None,
            collection_id: Some(col_sub.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let model_locked = catalog.create_card(
        &CreateCardInput {
            name: "Locked Model".into(),
            description: None,
            collection_id: Some(col_locked.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    // Reader can query model in inherited-read `col_sub`
    let q_ok = json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model_sub.id), "aggregation": [["count"]]}});
    let prep = catalog.authorize_and_prepare_query(Some(&u_ro), db.id, &q_ok, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    if ds.data.rows != vec![vec![json!(4)]] {
        return Ok((false, "reader failed to query readable model".into()));
    }
    // Reader CANNOT write into `col_sub`
    if !matches!(
        catalog.authorize_collection_access(Some(&u_ro), Some(col_sub.id), PermissionLevel::Write),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "read-only group granted write access".into()));
    }
    // Reader CANNOT query model in child-overridden `col_locked`
    let q_denied = json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model_locked.id)}});
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&u_ro), db.id, &q_denied, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "child-overridden locked model was accessible!".into(),
        ));
    }
    Ok((
        true,
        "collection permission graph enforced across model queries, read-only write denial & child override lockout".into(),
    ))
}

fn eval_e2e_pass7_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass7_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Pass7 E2E DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@e2e7.local", "pw")?;

    let grp = catalog.create_group("Acme Analysts")?;
    let ua = catalog.create_user("analyst@acme.io", "A", "N", "pw", false)?;
    catalog.add_user_to_group(ua.id, grp.id)?;
    let ua = catalog.get_user(ua.id)?;
    catalog.set_user_attribute(ua.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_native_permission(grp.id, db.id, PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "status".into(),
            "amount".into(),
        ]),
    })?;

    // 1. Hierarchical Collection Permission Graph
    let c_root = catalog.create_collection("Enterprise", None, None, None)?;
    let c_sub = catalog.create_collection("Revenue Analytics", None, None, Some(c_root.id))?;
    let g0 = get_collection_permission_graph(&catalog)?;
    update_collection_permission_graph(
        &catalog,
        &UpdatePermissionGraphInput {
            revision: g0.revision,
            groups: BTreeMap::from([
                (
                    "1".into(),
                    BTreeMap::from([(c_root.id.to_string(), "none".into())]),
                ),
                (
                    grp.id.to_string(),
                    BTreeMap::from([(c_root.id.to_string(), "read".into())]),
                ),
            ]),
        },
    )?;

    // 2. Reusable SQL Snippet
    catalog.create_snippet(
        &CreateSnippetInput {
            name: "Paid Orders Filter".into(),
            description: None,
            content: "status = 'paid' AND amount >= {{min_val}}".into(),
            collection_id: Some(c_sub.id),
        },
        Some(admin.id),
    )?;

    // 3. Saved Native Model using snippet -> Persisted & Refreshed
    let model = catalog.create_card(
        &CreateCardInput {
            name: "Paid Orders Snippet Model".into(),
            description: None,
            collection_id: Some(c_sub.id),
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "native",
                "native": {
                    "query": "SELECT id, tenant_id, status, amount FROM orders WHERE {{snippet: Paid Orders Filter}}",
                    "template-tags": {"min_val": {"name": "min_val", "type": "number", "default": 100}}
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    let persisted = persist_model_sqlite(&catalog, &engine, model.id)?;

    // 4. Downstream Card + Dashboard + Alert
    let kpi_q = json!({
        "database": db.id,
        "type": "query",
        "query": {"source-table": format!("card__{}", model.id), "aggregation": [["sum", ["field", "amount"]]]}
    });
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Acme Paid Total".into(),
            description: None,
            collection_id: Some(c_sub.id),
            database_id: Some(db.id),
            dataset_query: kpi_q.clone(),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "E2E Pass7 Dash".into(),
            description: None,
            collection_id: Some(c_sub.id),
            parameters: vec![],
        },
        Some(admin.id),
    )?;
    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    // 5. Sandboxed execution hits persisted model AND filters to Acme (650.0)
    let prep = catalog.authorize_and_prepare_query(Some(&ua), db.id, &kpi_q, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    if prep.used_persisted_models != vec![model.id] || ds.data.rows != vec![vec![json!(650.0)]] {
        return Ok((
            false,
            format!("E2E persisted sandbox mismatch: {:?}", ds.data.rows),
        ));
    }

    // 6. EXPLAIN Advisor on the sandboxed persisted query
    let exp = engine.explain_compiled(&prep.compiled, true)?;
    if !exp.read_only_rolled_back || exp.seq_scans.is_empty() {
        return Ok((false, format!("E2E explain mismatch: {exp:?}")));
    }

    // 7. Data Lineage Impact Analysis for `orders.amount`
    let lin = build_lineage_graph(&catalog, Some(&ua))?;
    let impact = lin.query_impact("orders", Some("amount"), Some(db.id));
    if impact.impacted_models.len() != 1
        || impact.impacted_cards.len() != 1
        || impact.impacted_dashboards.len() != 1
    {
        return Ok((false, format!("E2E lineage impact mismatch: {impact:?}")));
    }

    Ok((
        true,
        format!(
            "E2E Pass 7 verified: PermGraph -> Snippet -> PersistedModel({}) -> Sandboxed(650.0) -> EXPLAIN(scan) -> Lineage(3 impacted)",
            persisted.view_name
        ),
    ))
}
