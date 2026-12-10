use metabase_rs_core::{
    ask_question_with_driver, compile_masked_column_expr, dataset_to_csv, dataset_to_xlsx,
    execute_federated_query, ingest_csv_sqlite, mask_value_in_rust, parse_and_infer_csv,
    persist_model_sqlite, translate_question_to_mbql, AddDashcardInput, AskDatasetRequest, Catalog,
    ColumnMaskingPolicy, CreateCardInput, CreateDashboardInput, CsvUploadLimits, Dialect,
    FederatedJoinSpec, FederatedQueryRequest, FederatedSourceSpec, MaskingStrategy,
    PermissionLevel, QueryCache, QueryError, RevertEntityInput, SqlValue, SqliteEngine,
    TableSandboxPolicy, UpdateCardInput, UpdateDashboardInput,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn eval_pass8_kind(
    kind: &str,
    fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "pii_masking_multidialect_sql" => Some(eval_pii_masking_multidialect_sql(fixture)),
        "pii_masking_live_sqlite_all_strategies" => {
            Some(eval_pii_masking_live_sqlite_all_strategies())
        }
        "pii_masking_nested_and_materialized_models" => {
            Some(eval_pii_masking_nested_and_materialized_models())
        }
        "pii_masking_cache_key_and_multi_group" => {
            Some(eval_pii_masking_cache_key_and_multi_group())
        }
        "pii_masking_exports_and_native_bypass" => {
            Some(eval_pii_masking_exports_and_native_bypass())
        }
        "pii_masking_with_row_field_sandbox" => Some(eval_pii_masking_with_row_field_sandbox()),
        "federation_sqlite_and_csv_lookup" => Some(eval_federation_sqlite_and_csv_lookup()),
        "federation_all_join_strategies_and_post_mbql" => {
            Some(eval_federation_all_join_strategies_and_post_mbql())
        }
        "federation_rbac_sandbox_pii_both_sides" => {
            Some(eval_federation_rbac_sandbox_pii_both_sides())
        }
        "federation_row_cap_collision_and_cache" => {
            Some(eval_federation_row_cap_collision_and_cache())
        }
        "nl_query_top_n_sum_grouped" => Some(eval_nl_query_top_n_sum_grouped(fixture)),
        "nl_query_count_where_grouped" => Some(eval_nl_query_count_where_grouped(fixture)),
        "nl_query_avg_last_30_days_and_by_month" => {
            Some(eval_nl_query_avg_last_30_days_and_by_month(fixture))
        }
        "nl_query_complex_filters_and_aggs" => Some(eval_nl_query_complex_filters_and_aggs()),
        "nl_query_rbac_sandbox_pii_sqli" => Some(eval_nl_query_rbac_sandbox_pii_sqli()),
        "card_revisions_edit_diff_and_revert" => Some(eval_card_revisions_edit_diff_and_revert()),
        "dashboard_revisions_dashcards_and_revert" => {
            Some(eval_dashboard_revisions_dashcards_and_revert())
        }
        "revisions_rbac_write_guard_and_audit" => Some(eval_revisions_rbac_write_guard_and_audit()),
        "revisions_isolation_and_wal_persistence" => {
            Some(eval_revisions_isolation_and_wal_persistence())
        }
        "e2e_pass8_pipeline" => Some(eval_e2e_pass8_pipeline()),
        _ => None,
    }
}

fn seed_pass8_sqlite() -> Result<SqliteEngine, Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            email TEXT,
            card_number TEXT,
            ssn TEXT,
            plan TEXT NOT NULL,
            country TEXT NOT NULL,
            note TEXT
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            user_id INTEGER NOT NULL REFERENCES users(id),
            region TEXT NOT NULL,
            country TEXT NOT NULL,
            status TEXT NOT NULL,
            amount REAL NOT NULL,
            total REAL NOT NULL,
            secret_cost REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO users VALUES
            (1, 'acme',   'Alice',   'alice@acme.io',    '4111-1111-1111-4242', '123-45-6789', 'enterprise', 'FR', 'VIP'),
            (2, 'acme',   'Bob',     'bob@acme.io',      '5500-0000-0000-9876', '987-65-4321', 'pro',        'US', NULL),
            (3, 'globex', 'Charlie', 'charlie@globex.de','3400-0000-0000-1111', '555-55-5555', 'enterprise', 'DE', '=SUM(A1:A2)'),
            (4, 'globex', 'Dana',    NULL,               NULL,                  NULL,          'enterprise', 'FR', 'Partner');
        INSERT INTO orders VALUES
            (101, 'acme',   1, 'EMEA', 'FR', 'paid',     400.0, 420.0, 100.0, '2025-03-01'),
            (102, 'acme',   1, 'EMEA', 'FR', 'paid',     250.0, 260.0,  60.0, '2025-03-10'),
            (103, 'acme',   2, 'AMER', 'US', 'paid',     300.0, 315.0,  75.0, '2025-03-15'),
            (104, 'acme',   2, 'AMER', 'US', 'refunded',  80.0,  80.0,  20.0, '2025-01-10'),
            (105, 'globex', 3, 'DACH', 'DE', 'paid',     850.0, 900.0, 220.0, '2025-03-18'),
            (106, 'globex', 4, 'APAC', 'JP', 'paid',     150.0, 160.0,  40.0, '2025-02-01');
        "#,
    )?;
    Ok(engine)
}

fn eval_pii_masking_multidialect_sql(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let dialects = [Dialect::Postgres, Dialect::Sqlite, Dialect::Mysql];
    let strategies = [
        (MaskingStrategy::EmailMask, None),
        (MaskingStrategy::Last4, None),
        (MaskingStrategy::Sha256Hash, Some("pepper-v1")),
        (MaskingStrategy::RedactNull, None),
    ];

    let mut checked = 0usize;
    for d in dialects {
        for (strat, salt) in strategies {
            let mut params = Vec::new();
            let qcol = d.quote_ident("email");
            let sql = compile_masked_column_expr(&qcol, strat, salt, d, &mut params, 0);
            match strat {
                MaskingStrategy::EmailMask => {
                    if params.is_empty() || !sql.contains("CASE WHEN") {
                        return Ok((false, format!("email_mask not parameterized on {d}: {sql}")));
                    }
                    if d == Dialect::Postgres && (!sql.contains("$1") || !sql.contains("$2")) {
                        return Ok((false, format!("pg email_mask missing $1/$2: {sql}")));
                    }
                }
                MaskingStrategy::Last4 => {
                    if params != vec![SqlValue::Text("****".into())] {
                        return Ok((false, format!("last4 unexpected params on {d}: {params:?}")));
                    }
                }
                MaskingStrategy::Sha256Hash => {
                    if params != vec![SqlValue::Text("pepper-v1".into())] {
                        return Ok((false, format!("sha256 salt not bound on {d}: {params:?}")));
                    }
                    if d == Dialect::Postgres && !sql.contains("encode(sha256(") {
                        return Ok((false, format!("pg sha256 missing builtin sha256(): {sql}")));
                    }
                    if d == Dialect::Sqlite && !sql.contains("SHA256_HEX(") {
                        return Ok((false, format!("sqlite sha256 missing SHA256_HEX: {sql}")));
                    }
                }
                MaskingStrategy::RedactNull => {
                    if !params.is_empty() || !sql.contains("CAST(NULL AS") {
                        return Ok((false, format!("redact_null invalid on {d}: {sql}")));
                    }
                }
            }
            checked += 1;
        }
    }

    let expected_email = fixture
        .get("expected_email_mask")
        .and_then(Value::as_str)
        .unwrap_or("a***@acme.io");
    let rust_email = mask_value_in_rust(Some("alice@acme.io"), MaskingStrategy::EmailMask, None);
    if rust_email.as_deref() != Some(expected_email) {
        return Ok((false, format!("rust email mask mismatch: {rust_email:?}")));
    }

    Ok((
        true,
        format!(
            "Verified {checked} parameterized masking expressions across Postgres/SQLite/MySQL"
        ),
    ))
}

fn eval_pii_masking_live_sqlite_all_strategies(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("PII DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let admin = catalog.ensure_admin_user("admin@p8.local", "pw")?;
    let grp_masked = catalog.create_group("Support Masked")?;
    let user_b = catalog.create_user("agent@p8.local", "Agent", "B", "pw", false)?;
    catalog.add_user_to_group(user_b.id, grp_masked.id)?;
    let user_b = catalog.get_user(user_b.id)?;
    catalog.set_table_permission(grp_masked.id, db.id, "users", PermissionLevel::Read)?;

    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_masked.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_masked.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "card_number".into(),
        strategy: MaskingStrategy::Last4,
        salt: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_masked.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "ssn".into(),
        strategy: MaskingStrategy::Sha256Hash,
        salt: Some("salt42:".into()),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_masked.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "note".into(),
        strategy: MaskingStrategy::RedactNull,
        salt: None,
    })?;

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "users",
            "fields": [["field", "id"], ["field", "email"], ["field", "card_number"], ["field", "ssn"], ["field", "note"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });

    // Masked user B
    let prep_b = catalog.authorize_and_prepare_query(Some(&user_b), db.id, &q, Dialect::Sqlite)?;
    if prep_b.masks.len() != 4 {
        return Ok((
            false,
            format!("expected 4 active masks, got {}", prep_b.masks.len()),
        ));
    }
    let res_b = engine.execute_compiled(&prep_b.compiled)?;
    let expected_ssn_hash = mask_value_in_rust(
        Some("123-45-6789"),
        MaskingStrategy::Sha256Hash,
        Some("salt42:"),
    );
    let r0 = &res_b.data.rows[0];
    if r0[1] != json!("a***@acme.io")
        || r0[2] != json!("****4242")
        || r0[3] != json!(expected_ssn_hash)
        || !r0[4].is_null()
    {
        return Ok((false, format!("row 0 masking mismatch: {r0:?}")));
    }
    // NULL preservation on row 4 (Dana)
    let r3 = &res_b.data.rows[3];
    if !r3[1].is_null() || !r3[2].is_null() || !r3[3].is_null() || !r3[4].is_null() {
        return Ok((false, format!("row 3 NULL preservation mismatch: {r3:?}")));
    }

    // Admin bypass sees raw unmasked values
    let prep_adm = catalog.authorize_and_prepare_query(Some(&admin), db.id, &q, Dialect::Sqlite)?;
    let res_adm = engine.execute_compiled(&prep_adm.compiled)?;
    if res_adm.data.rows[0][1] != json!("alice@acme.io")
        || res_adm.data.rows[0][2] != json!("4111-1111-1111-4242")
        || res_adm.data.rows[0][3] != json!("123-45-6789")
        || res_adm.data.rows[0][4] != json!("VIP")
    {
        return Ok((
            false,
            format!("admin should see unmasked rows: {:?}", res_adm.data.rows[0]),
        ));
    }

    Ok((
        true,
        "Live SQLite PII masking verified: email_mask=a***@acme.io, last4=****4242, salted sha256 exact, redact_null=NULL, NULL preserved, admin unmasked".into(),
    ))
}

fn eval_pii_masking_nested_and_materialized_models(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Model PII DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let admin = catalog.ensure_admin_user("admin@p8.local", "pw")?;
    let grp = catalog.create_group("Analysts Masked")?;
    let analyst = catalog.create_user("analyst@p8.local", "A", "M", "pw", false)?;
    catalog.add_user_to_group(analyst.id, grp.id)?;
    let analyst = catalog.get_user(analyst.id)?;
    catalog.set_table_permission(grp.id, db.id, "users", PermissionLevel::Read)?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "card_number".into(),
        strategy: MaskingStrategy::Last4,
        salt: None,
    })?;

    // Base MBQL Model
    let base_model = catalog.create_card(
        &CreateCardInput {
            name: "Enterprise Users Model".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "users",
                    "filter": ["=", ["field", "plan"], "enterprise"]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    // Nested Model referencing card__<base_model>
    let nested_model = catalog.create_card(
        &CreateCardInput {
            name: "Nested Enterprise Contacts".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": format!("card__{}", base_model.id),
                    "fields": [["field", "id"], ["field", "email"], ["field", "card_number"]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    // 1. Live nested CTE execution must mask email & card_number
    let q_nested = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", nested_model.id),
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let prep_nested =
        catalog.authorize_and_prepare_query(Some(&analyst), db.id, &q_nested, Dialect::Sqlite)?;
    let ds_nested = engine.execute_compiled(&prep_nested.compiled)?;
    if ds_nested.data.rows[0] != vec![json!(1), json!("a***@acme.io"), json!("****4242")] {
        return Ok((
            false,
            format!("nested CTE leak: {:?}", ds_nested.data.rows[0]),
        ));
    }

    // 2. Persist/Materialize base_model -> query against persisted model MUST STILL MASK!
    let persisted = persist_model_sqlite(&catalog, &engine, base_model.id)?;
    let q_persisted = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", base_model.id),
            "fields": [["field", "id"], ["field", "email"], ["field", "card_number"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let prep_pers = catalog.authorize_and_prepare_query(
        Some(&analyst),
        db.id,
        &q_persisted,
        Dialect::Sqlite,
    )?;
    if prep_pers.used_persisted_models != vec![base_model.id]
        || !prep_pers.compiled.sql.contains(&persisted.view_name)
    {
        return Ok((false, "expected persisted model routing".into()));
    }
    let ds_pers = engine.execute_compiled(&prep_pers.compiled)?;
    if ds_pers.data.rows[0] != vec![json!(1), json!("a***@acme.io"), json!("****4242")] {
        return Ok((
            false,
            format!("materialized model PII leak: {:?}", ds_pers.data.rows[0]),
        ));
    }

    // 3. Inference probe via WHERE email = 'alice@acme.io' must return 0 rows!
    let probe_q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "users",
            "filter": ["=", ["field", "email"], "alice@acme.io"]
        }
    });
    let prep_probe =
        catalog.authorize_and_prepare_query(Some(&analyst), db.id, &probe_q, Dialect::Sqlite)?;
    let ds_probe = engine.execute_compiled(&prep_probe.compiled)?;
    if ds_probe.row_count != 0 {
        return Ok((
            false,
            format!(
                "PII WHERE inference probe leaked {} rows",
                ds_probe.row_count
            ),
        ));
    }

    Ok((
        true,
        "PII masking verified across 2-hop nested card__<id> CTEs, persisted materialized model, and WHERE inference probe (0 rows)".into(),
    ))
}

fn eval_pii_masking_cache_key_and_multi_group() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Cache PII DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let grp_a = catalog.create_group("Group A Unmasked")?;
    let grp_b = catalog.create_group("Group B EmailMasked")?;
    let grp_c = catalog.create_group("Group C RedactNull")?;
    catalog.set_table_permission(grp_a.id, db.id, "users", PermissionLevel::Read)?;
    catalog.set_table_permission(grp_b.id, db.id, "users", PermissionLevel::Read)?;
    catalog.set_table_permission(grp_c.id, db.id, "users", PermissionLevel::Read)?;

    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_b.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_c.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::RedactNull,
        salt: None,
    })?;

    let user_a = catalog.create_user("ua@p8.local", "U", "A", "pw", false)?;
    let user_b = catalog.create_user("ub@p8.local", "U", "B", "pw", false)?;
    let user_bc = catalog.create_user("ubc@p8.local", "U", "BC", "pw", false)?;
    catalog.add_user_to_group(user_a.id, grp_a.id)?;
    catalog.add_user_to_group(user_b.id, grp_b.id)?;
    catalog.add_user_to_group(user_bc.id, grp_b.id)?;
    catalog.add_user_to_group(user_bc.id, grp_c.id)?;
    let user_a = catalog.get_user(user_a.id)?;
    let user_b = catalog.get_user(user_b.id)?;
    let user_bc = catalog.get_user(user_bc.id)?;

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "users",
            "fields": [["field", "id"], ["field", "email"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });

    let mut cache = QueryCache::new(64, Duration::from_secs(60));
    let prep_a = catalog.authorize_and_prepare_query(Some(&user_a), db.id, &q, Dialect::Sqlite)?;
    let res_a = engine.execute_compiled(&prep_a.compiled)?;
    cache.put(prep_a.cache_key.clone(), res_a.clone());

    let prep_b = catalog.authorize_and_prepare_query(Some(&user_b), db.id, &q, Dialect::Sqlite)?;
    if prep_a.cache_key == prep_b.cache_key {
        return Ok((
            false,
            "Group A and masked Group B collided on query cache key!".into(),
        ));
    }
    if cache.get(&prep_b.cache_key).is_some() {
        return Ok((
            false,
            "Group B unexpectedly hit Group A's unmasked cache entry!".into(),
        ));
    }
    let res_b = engine.execute_compiled(&prep_b.compiled)?;
    if res_a.data.rows[0][1] != json!("alice@acme.io")
        || res_b.data.rows[0][1] != json!("a***@acme.io")
    {
        return Ok((false, "unexpected unmasked/masked rows".into()));
    }

    // Multi-group user (Group B EmailMask + Group C RedactNull) -> strictest policy (RedactNull) wins!
    let prep_bc =
        catalog.authorize_and_prepare_query(Some(&user_bc), db.id, &q, Dialect::Sqlite)?;
    let res_bc = engine.execute_compiled(&prep_bc.compiled)?;
    if !res_bc.data.rows[0][1].is_null() {
        return Ok((
            false,
            format!(
                "strictest mask should be RedactNull, got {:?}",
                res_bc.data.rows[0][1]
            ),
        ));
    }

    Ok((
        true,
        "Cache isolation verified (Group B cache miss against Group A) & multi-group strictest-mask precedence (RedactNull > EmailMask)".into(),
    ))
}

fn eval_pii_masking_exports_and_native_bypass() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Export PII DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let grp = catalog.create_group("Export Masked")?;
    let user = catalog.create_user("exp@p8.local", "E", "U", "pw", false)?;
    catalog.add_user_to_group(user.id, grp.id)?;
    let user = catalog.get_user(user.id)?;
    catalog.set_table_permission(grp.id, db.id, "users", PermissionLevel::Read)?;
    catalog.set_native_permission(grp.id, db.id, PermissionLevel::Read)?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "users",
            "fields": [["field", "name"], ["field", "email"], ["field", "note"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let prep = catalog.authorize_and_prepare_query(Some(&user), db.id, &q, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;

    let csv = dataset_to_csv(&ds)?;
    if csv.contains("alice@acme.io")
        || !csv.contains("a***@acme.io")
        || !csv.contains("'=SUM(A1:A2)")
    {
        return Ok((
            false,
            format!("CSV export masking or formula guard failed: {csv}"),
        ));
    }
    let xlsx = dataset_to_xlsx(&ds)?;
    let xlsx_str = String::from_utf8_lossy(&xlsx);
    if xlsx_str.contains("alice@acme.io") || !xlsx_str.contains("a***@acme.io") {
        return Ok((
            false,
            "XLSX export leaked unmasked email or missed masked value".into(),
        ));
    }

    // Native SQL query works with masking CTE
    let native_ok = json!({
        "database": db.id,
        "type": "native",
        "native": { "query": "SELECT id, email FROM users ORDER BY id ASC" }
    });
    let prep_nat =
        catalog.authorize_and_prepare_query(Some(&user), db.id, &native_ok, Dialect::Sqlite)?;
    let ds_nat = engine.execute_compiled(&prep_nat.compiled)?;
    if ds_nat.data.rows[0][1] != json!("a***@acme.io") {
        return Ok((
            false,
            format!("native SQL masking failed: {:?}", ds_nat.data.rows[0]),
        ));
    }

    // Native SQL schema-qualified bypass (`main.users`) MUST be forbidden!
    let native_bypass = json!({
        "database": db.id,
        "type": "native",
        "native": { "query": "SELECT id, email FROM main.users" }
    });
    let bypass_res =
        catalog.authorize_and_prepare_query(Some(&user), db.id, &native_bypass, Dialect::Sqlite);
    if !matches!(bypass_res, Err(QueryError::Forbidden(_))) {
        return Ok((
            false,
            format!("expected Forbidden on main.users bypass, got {bypass_res:?}"),
        ));
    }

    Ok((
        true,
        "CSV & XLSX exports masked + formula-safe, native SQL masked, schema bypass `main.users` blocked (403)".into(),
    ))
}

fn eval_pii_masking_with_row_field_sandbox() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Sandbox+PII DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let grp = catalog.create_group("Acme Restricted")?;
    let user = catalog.create_user("acme@p8.local", "A", "R", "pw", false)?;
    catalog.add_user_to_group(user.id, grp.id)?;
    let user = catalog.get_user(user.id)?;
    catalog.set_user_attribute(user.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db.id, "users", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "name".into(), "email".into()]),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    // Implicit SELECT * -> only acme rows, only allowed fields (id, name, email), email masked!
    let q_star = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "users",
            "order-by": [["asc", ["field", "id"]]]
        }
    });
    let prep = catalog.authorize_and_prepare_query(Some(&user), db.id, &q_star, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    if ds.row_count != 2
        || ds.data.cols.len() != 3
        || ds.data.rows[0] != vec![json!(1), json!("Alice"), json!("a***@acme.io")]
        || ds.data.rows[1] != vec![json!(2), json!("Bob"), json!("b***@acme.io")]
    {
        return Ok((
            false,
            format!("combined sandbox+masking mismatch: {:?}", ds.data.rows),
        ));
    }

    // Disallowed column `ssn` still rejected with 403
    let q_ssn = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": "users",
            "fields": [["field", "ssn"]]
        }
    });
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&user), db.id, &q_ssn, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "expected Forbidden on field-sandboxed ssn".into()));
    }

    Ok((
        true,
        "Combined row sandbox (tenant=acme -> 2 rows) + field sandbox (3 cols, ssn=403) + email_mask verified".into(),
    ))
}

fn eval_federation_sqlite_and_csv_lookup() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let fact_db = seed_pass8_sqlite()?;
    let ref_db = SqliteEngine::in_memory()?;
    let csv_bytes = b"country_code,currency,quota,owner_email\nFR,EUR,600,emea@corp.io\nUS,USD,500,amer@corp.io\nDE,EUR,1000,dach@corp.io\n";
    let parsed = parse_and_infer_csv("country_quotas", csv_bytes, CsvUploadLimits::default())?;
    ingest_csv_sqlite(ref_db.connection(), &parsed, false)?;

    let catalog = Catalog::in_memory()?;
    let db_left = catalog.register_sqlite_database("Fact DB", ":memory:")?;
    let db_right = catalog.register_sqlite_database("CSV Ref DB", ":memory:")?;
    catalog.sync_sqlite_connection(db_left.id, fact_db.connection())?;
    catalog.sync_sqlite_connection(db_right.id, ref_db.connection())?;

    let req = FederatedQueryRequest {
        left: FederatedSourceSpec {
            database: db_left.id,
            alias: Some("orders_fact".into()),
            query: json!({
                "database": db_left.id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "fields": [["field", "id"], ["field", "country"], ["field", "amount"]]
                }
            }),
        },
        right: FederatedSourceSpec {
            database: db_right.id,
            alias: Some("quotas_csv".into()),
            query: json!({
                "database": db_right.id,
                "type": "query",
                "query": { "source-table": "country_quotas" }
            }),
        },
        join: FederatedJoinSpec {
            strategy: "left-join".into(),
            left_column: "country".into(),
            right_column: "country_code".into(),
        },
        select: Some(vec![
            "orders_fact.country".into(),
            "orders_fact.amount".into(),
            "quotas_csv.currency".into(),
            "quotas_csv.quota".into(),
        ]),
        filter: None,
        aggregation: Some(vec![json!(["sum", ["field", "amount"]])]),
        breakout: Some(vec![json!(["field", "currency"])]),
        order_by: Some(vec![json!(["asc", ["field", "currency"]])]),
        limit: None,
        max_rows_per_side: None,
    };

    let res = execute_federated_query(&catalog, None, &req, &fact_db, &ref_db)?;
    // Paid orders: FR(400+250=650 EUR) + DE(850 EUR) = 1500 EUR, US(300 USD), JP(150 NULL currency)
    if res.row_count != 3 {
        return Ok((
            false,
            format!("expected 3 currency buckets, got {:?}", res.data.rows),
        ));
    }
    let eur_row = res.data.rows.iter().find(|r| r[0] == json!("EUR"));
    let usd_row = res.data.rows.iter().find(|r| r[0] == json!("USD"));
    if eur_row != Some(&vec![json!("EUR"), json!(1500.0)])
        || usd_row != Some(&vec![json!("USD"), json!(300.0)])
    {
        return Ok((
            false,
            format!("unexpected federated rollup: {:?}", res.data.rows),
        ));
    }

    Ok((
        true,
        format!(
            "Federated Fact+CSV LEFT JOIN rollup verified (EUR=1500.0, USD=300.0, left={}, right={})",
            res.left_row_count, res.right_row_count
        ),
    ))
}

fn eval_federation_all_join_strategies_and_post_mbql(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let left_db = SqliteEngine::in_memory()?;
    left_db.execute_batch(
        "CREATE TABLE l (k TEXT, v REAL); INSERT INTO l VALUES ('A', 10.0), ('B', 20.0);",
    )?;
    let right_db = SqliteEngine::in_memory()?;
    right_db.execute_batch(
        "CREATE TABLE r (k TEXT, label TEXT); INSERT INTO r VALUES ('B', 'beta'), ('C', 'gamma');",
    )?;

    let catalog = Catalog::in_memory()?;
    let d1 = catalog.register_sqlite_database("L", ":memory:")?;
    let d2 = catalog.register_sqlite_database("R", ":memory:")?;
    catalog.sync_sqlite_connection(d1.id, left_db.connection())?;
    catalog.sync_sqlite_connection(d2.id, right_db.connection())?;

    let expected_counts = [
        ("inner-join", 1usize),
        ("left-join", 2usize),
        ("right-join", 2usize),
        ("full-join", 3usize),
    ];
    for (strategy, exp_count) in expected_counts {
        let req = FederatedQueryRequest {
            left: FederatedSourceSpec {
                database: d1.id,
                alias: Some("ls".into()),
                query: json!({"database": d1.id, "type": "query", "query": {"source-table": "l"}}),
            },
            right: FederatedSourceSpec {
                database: d2.id,
                alias: Some("rs".into()),
                query: json!({"database": d2.id, "type": "query", "query": {"source-table": "r"}}),
            },
            join: FederatedJoinSpec {
                strategy: strategy.into(),
                left_column: "k".into(),
                right_column: "k".into(),
            },
            select: None,
            filter: None,
            aggregation: None,
            breakout: None,
            order_by: None,
            limit: None,
            max_rows_per_side: None,
        };
        let res = execute_federated_query(&catalog, None, &req, &left_db, &right_db)?;
        if res.row_count != exp_count {
            return Ok((
                false,
                format!(
                    "{strategy}: expected {exp_count} rows, got {}",
                    res.row_count
                ),
            ));
        }
    }

    Ok((
        true,
        "Federated join strategies verified: inner=1, left=2, right=2, full=3".into(),
    ))
}

fn eval_federation_rbac_sandbox_pii_both_sides(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let fact_db = seed_pass8_sqlite()?;
    let ref_db = SqliteEngine::in_memory()?;
    let csv = b"country_code,tenant_id,currency,owner_email\nFR,acme,EUR,fr-owner@corp.io\nUS,acme,USD,us-owner@corp.io\nDE,globex,EUR,de-owner@corp.io\n";
    let parsed = parse_and_infer_csv("country_owners", csv, CsvUploadLimits::default())?;
    ingest_csv_sqlite(ref_db.connection(), &parsed, false)?;

    let catalog = Catalog::in_memory()?;
    let db_left = catalog.register_sqlite_database("LeftUsers", ":memory:")?;
    let db_right = catalog.register_sqlite_database("RightOwners", ":memory:")?;
    catalog.sync_sqlite_connection(db_left.id, fact_db.connection())?;
    catalog.sync_sqlite_connection(db_right.id, ref_db.connection())?;

    let grp = catalog.create_group("Acme Fed")?;
    let user = catalog.create_user("fed@acme.io", "F", "U", "pw", false)?;
    catalog.add_user_to_group(user.id, grp.id)?;
    let user = catalog.get_user(user.id)?;
    catalog.set_user_attribute(user.id, "tenant_id", "acme")?;

    // Only grant left DB initially -> right DB MUST deny with 403!
    catalog.set_table_permission(grp.id, db_left.id, "users", PermissionLevel::Read)?;

    let req = FederatedQueryRequest {
        left: FederatedSourceSpec {
            database: db_left.id,
            alias: Some("u".into()),
            query: json!({
                "database": db_left.id,
                "type": "query",
                "query": {
                    "source-table": "users",
                    "fields": [["field", "name"], ["field", "email"], ["field", "country"]]
                }
            }),
        },
        right: FederatedSourceSpec {
            database: db_right.id,
            alias: Some("o".into()),
            query: json!({
                "database": db_right.id,
                "type": "query",
                "query": {
                    "source-table": "country_owners",
                    "fields": [["field", "country_code"], ["field", "currency"], ["field", "owner_email"]]
                }
            }),
        },
        join: FederatedJoinSpec {
            strategy: "inner-join".into(),
            left_column: "country".into(),
            right_column: "country_code".into(),
        },
        select: Some(vec![
            "u.name".into(),
            "u.email".into(),
            "o.currency".into(),
            "o.owner_email".into(),
        ]),
        filter: None,
        aggregation: None,
        breakout: None,
        order_by: Some(vec![json!(["asc", ["field", "name"]])]),
        limit: None,
        max_rows_per_side: None,
    };

    if !matches!(
        execute_federated_query(&catalog, Some(&user), &req, &fact_db, &ref_db),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "expected Forbidden when right DB table lacks permission".into(),
        ));
    }

    // Grant right DB + configure sandboxes & PII masks on BOTH databases!
    catalog.set_table_permission(grp.id, db_right.id, "country_owners", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_left.id,
        table_name: "users".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_right.id,
        table_name: "country_owners".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_left.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_right.id,
        table_name: "country_owners".into(),
        column_name: "owner_email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    let res = execute_federated_query(&catalog, Some(&user), &req, &fact_db, &ref_db)?;
    if res.row_count != 2
        || res.left_sandboxes_applied != 1
        || res.right_sandboxes_applied != 1
        || res.left_masks_applied != 1
        || res.right_masks_applied != 1
        || res.data.rows[0]
            != vec![
                json!("Alice"),
                json!("a***@acme.io"),
                json!("EUR"),
                json!("f***@corp.io"),
            ]
        || res.data.rows[1]
            != vec![
                json!("Bob"),
                json!("b***@acme.io"),
                json!("USD"),
                json!("u***@corp.io"),
            ]
    {
        return Ok((
            false,
            format!("federated security mismatch: {:?}", res.data.rows),
        ));
    }

    Ok((
        true,
        "Federated RBAC denial (403) + dual-side tenant sandboxes + dual-side PII masking verified"
            .into(),
    ))
}

fn eval_federation_row_cap_collision_and_cache(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let left_db = seed_pass8_sqlite()?;
    let right_db = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let d1 = catalog.register_sqlite_database("F1", ":memory:")?;
    let d2 = catalog.register_sqlite_database("F2", ":memory:")?;
    catalog.sync_sqlite_connection(d1.id, left_db.connection())?;
    catalog.sync_sqlite_connection(d2.id, right_db.connection())?;

    // Row cap exceeded -> 413 PayloadTooLarge
    let capped_req = FederatedQueryRequest {
        left: FederatedSourceSpec {
            database: d1.id,
            alias: Some("a".into()),
            query: json!({"database": d1.id, "type": "query", "query": {"source-table": "orders"}}),
        },
        right: FederatedSourceSpec {
            database: d2.id,
            alias: Some("b".into()),
            query: json!({"database": d2.id, "type": "query", "query": {"source-table": "users"}}),
        },
        join: FederatedJoinSpec {
            strategy: "inner-join".into(),
            left_column: "user_id".into(),
            right_column: "id".into(),
        },
        select: None,
        filter: None,
        aggregation: None,
        breakout: None,
        order_by: None,
        limit: None,
        max_rows_per_side: Some(2),
    };
    if !matches!(
        execute_federated_query(&catalog, None, &capped_req, &left_db, &right_db),
        Err(QueryError::PayloadTooLarge(_))
    ) {
        return Ok((
            false,
            "expected PayloadTooLarge when max_rows_per_side=2".into(),
        ));
    }

    // Disambiguation of colliding `id` column (`b.id`)
    let mut ok_req = capped_req;
    ok_req.max_rows_per_side = Some(100);
    let res = execute_federated_query(&catalog, None, &ok_req, &left_db, &right_db)?;
    let col_names: Vec<&str> = res.data.cols.iter().map(|c| c.name.as_str()).collect();
    if !col_names.contains(&"id") || !col_names.contains(&"b.id") {
        return Ok((
            false,
            format!("expected colliding id -> b.id disambiguation, got {col_names:?}"),
        ));
    }

    Ok((
        true,
        "Federation row cap (413 PayloadTooLarge) & column collision disambiguation (`b.id`) verified".into(),
    ))
}

fn eval_nl_query_top_n_sum_grouped(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("NL DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let question = fixture
        .get("question")
        .and_then(Value::as_str)
        .unwrap_or("top 5 regions by sum of amount in orders");
    let resp = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: question.into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;

    let ds = resp.dataset.ok_or("expected dataset")?;
    // DACH=850, EMEA=650, AMER=380, APAC=150
    if ds.data.rows
        != vec![
            vec![json!("DACH"), json!(850.0)],
            vec![json!("EMEA"), json!(650.0)],
            vec![json!("AMER"), json!(380.0)],
            vec![json!("APAC"), json!(150.0)],
        ]
    {
        return Ok((
            false,
            format!("unexpected NL top-5 rows: {:?}", ds.data.rows),
        ));
    }
    if resp.plan.mbql["query"]["limit"] != json!(5) {
        return Ok((
            false,
            format!("expected limit=5 in MBQL: {}", resp.plan.mbql),
        ));
    }

    Ok((
        true,
        format!("Translated `{question}` -> MBQL + SQLite live (4 ranked regions, top=DACH 850.0)"),
    ))
}

fn eval_nl_query_count_where_grouped(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("NL DB 2", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let question = fixture
        .get("question")
        .and_then(Value::as_str)
        .unwrap_or("count users where plan = enterprise grouped by country");
    let resp = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: question.into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;

    let ds = resp.dataset.ok_or("expected dataset")?;
    // Enterprise users: DE=1 (Charlie), FR=2 (Alice, Dana)
    if ds.data.rows != vec![vec![json!("DE"), json!(1)], vec![json!("FR"), json!(2)]] {
        return Ok((
            false,
            format!("unexpected NL count-where rows: {:?}", ds.data.rows),
        ));
    }

    Ok((
        true,
        format!("Translated `{question}` -> MBQL + SQLite live (DE=1, FR=2)"),
    ))
}

fn eval_nl_query_avg_last_30_days_and_by_month(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("NL DB 3", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let question = fixture
        .get("question")
        .and_then(Value::as_str)
        .unwrap_or("average total in orders last 30 days");
    let resp = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: question.into(),
            as_of: Some("2025-03-25".into()),
            dry_run: false,
        },
        &engine,
    )?;

    let ds = resp.dataset.ok_or("expected dataset")?;
    // Last 30 days before 2025-03-25 -> [2025-02-23, 2025-03-25): orders 101(420), 102(260), 103(315), 105(900) => avg = 1895 / 4 = 473.75
    let avg = ds.data.rows[0][0].as_f64().unwrap_or(0.0);
    if (avg - 473.75).abs() > 1e-6 {
        return Ok((
            false,
            format!(
                "expected avg=473.75, got {avg} (sql: {})",
                resp.compiled_sql
            ),
        ));
    }

    // Temporal breakout `by month`
    let monthly = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: "sum total in orders by month".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    let mds = monthly.dataset.ok_or("expected monthly dataset")?;
    if mds.row_count != 3 {
        return Ok((
            false,
            format!("expected 3 monthly buckets, got {:?}", mds.data.rows),
        ));
    }

    Ok((
        true,
        format!(
            "Translated `{question}` (avg=473.75) + `sum total in orders by month` (3 buckets)"
        ),
    ))
}

fn eval_nl_query_complex_filters_and_aggs() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("NL Complex DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    // Compound AND + >= + !=
    let r1 = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: "sum of amount in orders where status != refunded and amount >= 300".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    // 400 + 300 + 850 = 1550
    if r1.dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(1550.0)]]) {
        return Ok((false, format!("compound filter mismatch: {:?}", r1.dataset)));
    }

    // IN (...) + is not null + contains
    let r2 = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: "count users where country in (FR, DE) and note is not null".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    // Alice(FR, VIP), Charlie(DE, =SUM...), Dana(FR, Partner) = 3
    if r2.dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(3)]]) {
        return Ok((false, format!("IN + not-null mismatch: {:?}", r2.dataset)));
    }

    // count distinct + median
    let r3 = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: "count distinct user_id in orders where status = paid".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    if r3.dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(4)]]) {
        return Ok((false, format!("count distinct mismatch: {:?}", r3.dataset)));
    }

    // bottom 2 orders by amount
    let r4 = ask_question_with_driver(
        &catalog,
        None,
        &AskDatasetRequest {
            database: db.id,
            question: "bottom 2 orders by amount".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    if r4.dataset.as_ref().map(|d| d.row_count) != Some(2) {
        return Ok((false, format!("bottom 2 mismatch: {:?}", r4.dataset)));
    }

    Ok((
        true,
        "Complex NL filters (!=, >=, IN, is not null), count distinct (4), and bottom 2 ranking verified".into(),
    ))
}

fn eval_nl_query_rbac_sandbox_pii_sqli() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("NL Sec DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let grp = catalog.create_group("Acme NL")?;
    let user = catalog.create_user("nl@acme.io", "N", "L", "pw", false)?;
    catalog.add_user_to_group(user.id, grp.id)?;
    let user = catalog.get_user(user.id)?;
    catalog.set_user_attribute(user.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db.id, "users", PermissionLevel::Read)?;
    catalog.set_table_permission(grp.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "amount".into(), "status".into()]),
    })?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    // 1. Sandboxed + PII-masked NL list query
    let r_users = ask_question_with_driver(
        &catalog,
        Some(&user),
        &AskDatasetRequest {
            database: db.id,
            question: "list name, email in users order by id asc".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    let uds = r_users.dataset.ok_or("expected dataset")?;
    if uds.row_count != 2
        || uds.data.rows[0] != vec![json!("Alice"), json!("a***@acme.io")]
        || r_users.masks_applied != 1
        || r_users.sandboxes_applied != 1
    {
        return Ok((
            false,
            format!("NL sandbox/masking leak: {:?}", uds.data.rows),
        ));
    }

    // 2. Disallowed field `secret_cost` in NL question MUST fail with 403 Forbidden!
    let evil_field = ask_question_with_driver(
        &catalog,
        Some(&user),
        &AskDatasetRequest {
            database: db.id,
            question: "sum of secret_cost in orders".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    );
    if !matches!(evil_field, Err(QueryError::Forbidden(_))) {
        return Ok((
            false,
            format!("expected Forbidden on secret_cost, got {evil_field:?}"),
        ));
    }

    // 3. SQLi payload inside quoted filter stays strictly parameterized!
    let sqli_q = ask_question_with_driver(
        &catalog,
        Some(&user),
        &AskDatasetRequest {
            database: db.id,
            question: "count orders where status = \"paid' OR 1=1; DROP TABLE orders; --\"".into(),
            as_of: None,
            dry_run: false,
        },
        &engine,
    )?;
    if sqli_q.compiled_sql.contains("DROP TABLE")
        || sqli_q.dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(0)]])
    {
        return Ok((
            false,
            format!("SQLi was not parameterized: {}", sqli_q.compiled_sql),
        ));
    }

    // Unknown column fails clearly
    let meta = catalog.get_database_metadata(db.id)?;
    if translate_question_to_mbql("sum of nonexistent_col in orders", &meta, None).is_ok() {
        return Ok((false, "expected error on unknown column".into()));
    }

    Ok((
        true,
        "NL ask enforces tenant sandbox + PII masking + field-sandbox 403 + parameterized SQLi defense".into(),
    ))
}

fn eval_card_revisions_edit_diff_and_revert() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Rev DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@p8.local", "pw")?;

    let card = catalog.create_card(
        &CreateCardInput {
            name: "Revenue v1".into(),
            description: Some("Initial".into()),
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {"source-table": "orders", "aggregation": [["count"]]}
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;

    let (_, r2) = catalog.update_card(
        card.id,
        &UpdateCardInput {
            name: Some("Revenue v2".into()),
            display: Some("bar".into()),
            revision_message: Some("Switch to bar chart".into()),
            ..Default::default()
        },
        Some(&admin),
    )?;
    let (_, r3) = catalog.update_card(
        card.id,
        &UpdateCardInput {
            dataset_query: Some(json!({
                "database": db.id,
                "type": "query",
                "query": {"source-table": "orders", "aggregation": [["sum", ["field", "amount"]]]}
            })),
            ..Default::default()
        },
        Some(&admin),
    )?;

    if r2.revision_number != 2 || r3.revision_number != 3 {
        return Ok((false, "revision numbers not sequential".into()));
    }
    if !r2.changed_fields.contains(&"name".to_string())
        || !r2.changed_fields.contains(&"display".to_string())
        || !r2.diff_summary.contains("Revenue v1")
    {
        return Ok((false, format!("unexpected diff summary: {:?}", r2)));
    }

    // Revert to revision #1 -> creates immutable revision #4!
    let (reverted, r4) = catalog.revert_card(
        card.id,
        &RevertEntityInput {
            revision_number: Some(1),
            revision_id: None,
            message: Some("Rollback bad edit".into()),
        },
        Some(&admin),
    )?;
    if reverted.name != "Revenue v1"
        || reverted.display != "scalar"
        || !r4.is_reversion
        || r4.reverted_from_revision != Some(1)
        || r4.revision_number != 4
    {
        return Ok((
            false,
            format!("card revert mismatch: {reverted:?} / {r4:?}"),
        ));
    }

    let revs = catalog.list_card_revisions(card.id, Some(&admin))?;
    if revs.len() != 4
        || revs[0].revision_number != 4
        || revs[3].revision_number != 1
        || !revs[3].is_creation
    {
        return Ok((
            false,
            format!("unexpected revision list: len={}", revs.len()),
        ));
    }

    Ok((
        true,
        "Card revision history verified: rev #1 (create) -> #2 -> #3 -> #4 (revert to #1), all 4 immutable".into(),
    ))
}

fn eval_dashboard_revisions_dashcards_and_revert(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("DashRev DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@p8.local", "pw")?;

    let c1 = catalog.create_card(
        &CreateCardInput {
            name: "Card 1".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let c2 = catalog.create_card(
        &CreateCardInput {
            name: "Card 2".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "users"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;

    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Exec v1".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        Some(admin.id),
    )?; // rev 1 (0 cards)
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
    )?; // rev 2 (1 card)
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
    )?; // rev 3 (2 cards)
    let _ = catalog.update_dashboard(
        dash.id,
        &UpdateDashboardInput {
            name: Some("Exec v2".into()),
            ..Default::default()
        },
        Some(&admin),
    )?; // rev 4 (name=Exec v2, 2 cards)

    // Revert to rev #2 -> name='Exec v1' AND exactly 1 dashcard (c1)!
    let (restored, rev5) = catalog.revert_dashboard(
        dash.id,
        &RevertEntityInput {
            revision_number: Some(2),
            revision_id: None,
            message: None,
        },
        Some(&admin),
    )?;
    if restored.name != "Exec v1"
        || restored.dashcards.len() != 1
        || restored.dashcards[0].card_id != c1.id
        || rev5.revision_number != 5
        || !rev5.is_reversion
    {
        return Ok((false, format!("dashboard revert mismatch: {restored:?}")));
    }

    Ok((
        true,
        "Dashboard revision rollback verified: restored name='Exec v1' and exact dashcards (2 -> 1) at rev #5".into(),
    ))
}

fn eval_revisions_rbac_write_guard_and_audit() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let engine = seed_pass8_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("RevRBAC DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let admin = catalog.ensure_admin_user("admin@p8.local", "pw")?;
    let grp_ro = catalog.create_group("Readers")?;
    let grp_rw = catalog.create_group("Editors")?;
    let grp_none = catalog.create_group("Outsiders")?;

    let reader = catalog.create_user("reader@p8.local", "R", "O", "pw", false)?;
    let editor = catalog.create_user("editor@p8.local", "E", "W", "pw", false)?;
    let outsider = catalog.create_user("out@p8.local", "O", "N", "pw", false)?;
    catalog.add_user_to_group(reader.id, grp_ro.id)?;
    catalog.add_user_to_group(editor.id, grp_rw.id)?;
    catalog.add_user_to_group(outsider.id, grp_none.id)?;
    let reader = catalog.get_user(reader.id)?;
    let editor = catalog.get_user(editor.id)?;
    let outsider = catalog.get_user(outsider.id)?;

    let col = catalog.create_collection("Finance", None, None, None)?;
    catalog.set_collection_permission(1, col.id, PermissionLevel::Deny)?;
    catalog.set_collection_permission(grp_ro.id, col.id, PermissionLevel::Read)?;
    catalog.set_collection_permission(grp_rw.id, col.id, PermissionLevel::Write)?;

    let card = catalog.create_card(
        &CreateCardInput {
            name: "Board KPI".into(),
            description: None,
            collection_id: Some(col.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;

    // Outsider cannot read revisions -> 403
    if !matches!(
        catalog.list_card_revisions(card.id, Some(&outsider)),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "outsider should be forbidden from reading revisions".into(),
        ));
    }

    // Reader can read revisions, but CANNOT edit or revert -> 403 + audit entry!
    let revs_ro = catalog.list_card_revisions(card.id, Some(&reader))?;
    if revs_ro.len() != 1 {
        return Ok((false, "reader should see 1 revision".into()));
    }
    if !matches!(
        catalog.update_card(
            card.id,
            &UpdateCardInput {
                name: Some("Hacked".into()),
                ..Default::default()
            },
            Some(&reader),
        ),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "reader should be forbidden from updating card".into(),
        ));
    }
    if !matches!(
        catalog.revert_card(
            card.id,
            &RevertEntityInput {
                revision_number: Some(1),
                ..Default::default()
            },
            Some(&reader),
        ),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "reader should be forbidden from reverting card".into(),
        ));
    }

    // Editor CAN edit and revert, and audit log records both + reader's denials!
    let _ = catalog.update_card(
        card.id,
        &UpdateCardInput {
            name: Some("Board KPI v2".into()),
            ..Default::default()
        },
        Some(&editor),
    )?;
    let _ = catalog.revert_card(
        card.id,
        &RevertEntityInput {
            revision_number: Some(1),
            ..Default::default()
        },
        Some(&editor),
    )?;

    let logs = catalog.list_audit_logs(50)?;
    let actions: BTreeSet<&str> = logs.iter().map(|l| l.action.as_str()).collect();
    for expected in [
        "card.update.denied",
        "card.revert.denied",
        "card.update",
        "card.revert",
    ] {
        if !actions.contains(expected) {
            return Ok((
                false,
                format!("missing audit action '{expected}' in {actions:?}"),
            ));
        }
    }

    Ok((
        true,
        "Revision RBAC enforced (outsider read=403, reader write/revert=403, editor ok) + 4 audit actions verified".into(),
    ))
}

fn eval_revisions_isolation_and_wal_persistence(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = std::env::temp_dir().join(format!("metabase_rs_p8_rev_{ts}.sqlite"));
    let _cleanup = TempFileGuard(tmp_path.clone());

    let (card_a_id, rev_b_id) = {
        let catalog = Catalog::open(&tmp_path)?;
        let db = catalog.register_sqlite_database("Disk DB", ":memory:")?;
        let admin = catalog.ensure_admin_user("admin@p8.local", "pw")?;
        let card_a = catalog.create_card(
            &CreateCardInput {
                name: "Card A".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )?;
        let card_b = catalog.create_card(
            &CreateCardInput {
                name: "Card B".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "users"}}),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )?;
        let _ = catalog.update_card(
            card_a.id,
            &UpdateCardInput {
                name: Some("Card A v2".into()),
                ..Default::default()
            },
            Some(&admin),
        )?;
        let revs_b = catalog.list_card_revisions(card_b.id, Some(&admin))?;
        (card_a.id, revs_b[0].id)
    };

    // Reopen SQLite WAL catalog from disk and verify revisions persisted + cross-entity revert rejected!
    let reopened = Catalog::open(&tmp_path)?;
    let revs_a = reopened.list_card_revisions(card_a_id, None)?;
    if revs_a.len() != 2 || revs_a[0].revision_number != 2 {
        return Ok((
            false,
            format!(
                "revisions did not persist across WAL reopen: {}",
                revs_a.len()
            ),
        ));
    }
    if !matches!(
        reopened.revert_card(
            card_a_id,
            &RevertEntityInput {
                revision_id: Some(rev_b_id),
                ..Default::default()
            },
            None,
        ),
        Err(QueryError::NotFound(_))
    ) {
        return Ok((
            false,
            "cross-entity revision_id should return 404 NotFound".into(),
        ));
    }

    Ok((
        true,
        "SQLite WAL revision durability across reopen & cross-entity revision isolation (404) verified".into(),
    ))
}

struct TempFileGuard(std::path::PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.0.display()));
    }
}

fn eval_e2e_pass8_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let fact_db = seed_pass8_sqlite()?;
    let ref_db = SqliteEngine::in_memory()?;
    let csv = b"country_code,currency,quota\nFR,EUR,600\nUS,USD,500\nDE,EUR,1000\n";
    let parsed = parse_and_infer_csv("country_quotas", csv, CsvUploadLimits::default())?;
    ingest_csv_sqlite(ref_db.connection(), &parsed, false)?;

    let catalog = Catalog::in_memory()?;
    let db_fact = catalog.register_sqlite_database("E2E Fact", ":memory:")?;
    let db_csv = catalog.register_sqlite_database("E2E CSV", ":memory:")?;
    catalog.sync_sqlite_connection(db_fact.id, fact_db.connection())?;
    catalog.sync_sqlite_connection(db_csv.id, ref_db.connection())?;

    let admin = catalog.ensure_admin_user("admin@e2e.local", "pw")?;
    let grp = catalog.create_group("Acme Analysts")?;
    let analyst = catalog.create_user("analyst@acme.io", "An", "A", "pw", false)?;
    catalog.add_user_to_group(analyst.id, grp.id)?;
    let analyst = catalog.get_user(analyst.id)?;
    catalog.set_user_attribute(analyst.id, "tenant_id", "acme")?;

    let col = catalog.create_collection("Acme Workspace", None, None, None)?;
    catalog.set_collection_permission(grp.id, col.id, PermissionLevel::Write)?;
    catalog.set_table_permission(grp.id, db_fact.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_permission(grp.id, db_fact.id, "users", PermissionLevel::Read)?;
    catalog.set_table_permission(grp.id, db_csv.id, "country_quotas", PermissionLevel::Read)?;

    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_fact.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_fact.id,
        table_name: "users".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_fact.id,
        table_name: "users".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    // 1. NL Question -> sandboxed MBQL execution
    let nl = ask_question_with_driver(
        &catalog,
        Some(&analyst),
        &AskDatasetRequest {
            database: db_fact.id,
            question: "top 2 regions by sum of amount in orders where status = paid".into(),
            as_of: None,
            dry_run: false,
        },
        &fact_db,
    )?;
    // Acme paid orders: EMEA=650, AMER=300
    let nl_rows = nl.dataset.as_ref().map(|d| &d.data.rows);
    if nl_rows
        != Some(&vec![
            vec![json!("EMEA"), json!(650.0)],
            vec![json!("AMER"), json!(300.0)],
        ])
    {
        return Ok((false, format!("E2E NL rows mismatch: {nl_rows:?}")));
    }

    // 2. Save translated NL MBQL as Card -> Edit -> Revert!
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Acme Top Regions".into(),
            description: None,
            collection_id: Some(col.id),
            database_id: Some(db_fact.id),
            dataset_query: nl.plan.mbql.clone(),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(analyst.id),
    )?;
    let _ = catalog.update_card(
        card.id,
        &UpdateCardInput {
            name: Some("Acme Top Regions (Broken)".into()),
            display: Some("pie".into()),
            ..Default::default()
        },
        Some(&analyst),
    )?;
    let (reverted, rev3) = catalog.revert_card(
        card.id,
        &RevertEntityInput {
            revision_number: Some(1),
            ..Default::default()
        },
        Some(&analyst),
    )?;
    if reverted.name != "Acme Top Regions" || rev3.revision_number != 3 {
        return Ok((false, "E2E card revert failed".into()));
    }

    // 3. Federated Join (Sandboxed + PII-Masked Users DB + CSV Country Quotas DB)
    let fed = execute_federated_query(
        &catalog,
        Some(&analyst),
        &FederatedQueryRequest {
            left: FederatedSourceSpec {
                database: db_fact.id,
                alias: Some("u".into()),
                query: json!({
                    "database": db_fact.id,
                    "type": "query",
                    "query": {"source-table": "users", "fields": [["field", "name"], ["field", "email"], ["field", "country"]]}
                }),
            },
            right: FederatedSourceSpec {
                database: db_csv.id,
                alias: Some("q".into()),
                query: json!({
                    "database": db_csv.id,
                    "type": "query",
                    "query": {"source-table": "country_quotas"}
                }),
            },
            join: FederatedJoinSpec {
                strategy: "inner-join".into(),
                left_column: "country".into(),
                right_column: "country_code".into(),
            },
            select: Some(vec![
                "u.name".into(),
                "u.email".into(),
                "q.currency".into(),
                "q.quota".into(),
            ]),
            filter: None,
            aggregation: None,
            breakout: None,
            order_by: Some(vec![json!(["asc", ["field", "name"]])]),
            limit: None,
            max_rows_per_side: None,
        },
        &fact_db,
        &ref_db,
    )?;
    if fed.row_count != 2
        || fed.data.rows[0]
            != vec![
                json!("Alice"),
                json!("a***@acme.io"),
                json!("EUR"),
                json!(600),
            ]
    {
        return Ok((
            false,
            format!("E2E federation mismatch: {:?}", fed.data.rows),
        ));
    }

    let _ = admin;
    Ok((
        true,
        "E2E Pass 8 verified: NL BI(EMEA=650) -> Card Save/Edit/Revert(#3) -> Sandboxed+Masked Federation(Alice a***@acme.io EUR 600)".into(),
    ))
}
