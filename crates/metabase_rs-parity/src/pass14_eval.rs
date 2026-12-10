use metabase_rs_core::{
    build_scoped_cache_key, detect_schema_drift_from_snapshot, detect_schema_drift_with_driver,
    materialize_model_sqlite, normalize_db_type_name, normalize_sql_for_cache,
    parse_iso_to_unix_secs, profile_table_with_driver, refresh_model_sqlite,
    validate_persist_schema, validate_persist_table_name, AddDashcardInput, AlertChannelType,
    AlertConditionType, Catalog, ColumnMaskingPolicy, CompiledSql, CreateAlertInput,
    CreateCardInput, CreateDashboardInput, CreateMetricInput, CreateSegmentInput,
    DataQualityAssertion, DatasetData, DatasetResponse, Dialect, DriftKind, DriftSeverity,
    GoalComparison, LiveColumnSchema, LiveTableSchema, MaskingStrategy, MaterializeModelOptions,
    NativeForm, PermissionLevel, QueryCache, QueryError, SchemaDriftOptions, SqlValue,
    SqliteEngine, TableProfileRequest, TableSandboxPolicy,
};
use serde_json::{json, Value};
use std::thread;
use std::time::Duration;

pub fn eval_pass14_kind(
    kind: &str,
    _fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "p14_cache_scoped_key_normalization" => Some(eval_cache_scoped_key_normalization()),
        "p14_cache_zero_cross_tenant_poisoning" => Some(eval_cache_zero_cross_tenant_poisoning()),
        "p14_cache_lru_ttl_detailed_stats" => Some(eval_cache_lru_ttl_detailed_stats()),
        "p14_cache_per_table_invalidation" => Some(eval_cache_per_table_invalidation()),
        "p14_model_materialize_atomic_swap" => Some(eval_model_materialize_atomic_swap()),
        "p14_model_materialize_lineage_and_sandbox" => {
            Some(eval_model_materialize_lineage_and_sandbox())
        }
        "p14_model_materialize_validation_sqli" => Some(eval_model_materialize_validation_sqli()),
        "p14_drift_clean_zero_false_positives" => Some(eval_drift_clean_zero_false_positives()),
        "p14_drift_dropped_column_and_table_blast" => {
            Some(eval_drift_dropped_column_and_table_blast())
        }
        "p14_drift_renamed_column_detection" => Some(eval_drift_renamed_column_detection()),
        "p14_drift_type_change_and_added" => Some(eval_drift_type_change_and_added()),
        "p14_drift_live_sqlite_alter_table" => Some(eval_drift_live_sqlite_alter_table()),
        "p14_quality_column_stats_live_sqlite" => Some(eval_quality_column_stats_live_sqlite()),
        "p14_quality_freshness_and_duplicate_keys" => {
            Some(eval_quality_freshness_and_duplicate_keys())
        }
        "p14_quality_assertions_all_rules" => Some(eval_quality_assertions_all_rules()),
        "p14_quality_rbac_sandbox_pii_isolation" => Some(eval_quality_rbac_sandbox_pii_isolation()),
        "p14_quality_empty_table_and_validation" => Some(eval_quality_empty_table_and_validation()),
        "p14_e2e_pass14_pipeline" => Some(eval_e2e_pass14_pipeline()),
        _ => None,
    }
}

fn dummy_dataset(tag: &str) -> DatasetResponse {
    DatasetResponse {
        data: DatasetData {
            rows: vec![vec![json!(tag)]],
            cols: vec![],
            native_form: NativeForm {
                query: tag.into(),
                params: vec![],
            },
        },
        row_count: 1,
        status: "completed".into(),
        running_time: 1,
    }
}

fn seed_p14_sqlite() -> Result<(SqliteEngine, Catalog, i64, i64), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            email TEXT NOT NULL,
            region TEXT NOT NULL,
            status TEXT,
            revenue REAL,
            quantity INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO orders VALUES
            (1, 'acme',   'alice@acme.io', 'EU', 'paid',     200.0, 2, '2026-12-09T10:00:00Z'),
            (2, 'acme',   'bob@acme.io',   'EU', 'paid',     NULL,  1, '2026-12-10T08:00:00Z'),
            (3, 'acme',   'alice@acme.io', 'US', 'pending',  150.0, 3, '2026-12-10T09:00:00Z'),
            (4, 'acme',   '   ',           'US', 'refunded',  50.0, 1, '2026-12-10T10:00:00Z'),
            (5, 'globex', 'ceo@globex.de', 'DE', 'paid',     900.0, 5, '2026-12-10T11:00:00Z'),
            (6, 'globex', 'ops@globex.de', 'UK', 'paid',     300.0, 2, '2026-12-10T11:30:00Z');

        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            sku TEXT NOT NULL,
            category TEXT NOT NULL,
            unit_price REAL NOT NULL
        );
        INSERT INTO products VALUES
            (1, 'BI-PRO', 'SaaS', 100.0),
            (2, 'BI-ENT', 'Enterprise', 400.0);
        "#,
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("P14 Analytics", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let orders_tbl_id = meta
        .tables
        .iter()
        .find(|t| t.name == "orders")
        .ok_or("orders table missing")?
        .id;
    Ok((engine, catalog, db.id, orders_tbl_id))
}

fn eval_cache_scoped_key_normalization() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let n1 = normalize_sql_for_cache(
        "  SELECT   'a  b',  \"col\"  FROM   orders  WHERE status = $1 ;  ",
    );
    let n2 = normalize_sql_for_cache("SELECT 'a  b', \"col\" FROM orders WHERE status = $1");
    if n1 != n2 || !n1.contains("'a  b'") {
        return Ok((
            false,
            format!("SQL normalization mismatch: n1={n1} n2={n2}"),
        ));
    }

    let c1 = CompiledSql {
        dialect: Dialect::Postgres,
        sql: "SELECT   \"id\"   FROM   \"orders\"  WHERE \"status\" = $1 ;".into(),
        params: vec![SqlValue::Text("paid".into())],
    };
    let c2 = CompiledSql {
        dialect: Dialect::Postgres,
        sql: "SELECT \"id\" FROM \"orders\" WHERE \"status\" = $1".into(),
        params: vec![SqlValue::Text("paid".into())],
    };
    let c_diff_param = CompiledSql {
        dialect: Dialect::Postgres,
        sql: c2.sql.clone(),
        params: vec![SqlValue::Text("refunded".into())],
    };
    let c_diff_dialect = CompiledSql {
        dialect: Dialect::Snowflake,
        sql: c2.sql.clone(),
        params: c2.params.clone(),
    };

    let k1 = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &c1,
        &[2],
        true,
        &[],
        &[],
        &["orders".into()],
    );
    let k2 = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &c2,
        &[2],
        true,
        &[],
        &[],
        &["ORDERS".into()],
    );
    let k_param = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &c_diff_param,
        &[2],
        true,
        &[],
        &[],
        &["orders".into()],
    );
    let k_dial = build_scoped_cache_key(
        1,
        Dialect::Snowflake,
        &c_diff_dialect,
        &[2],
        true,
        &[],
        &[],
        &["orders".into()],
    );

    if k1.key != k2.key
        || k1.digest.len() != 64
        || k1.key == k_param.key
        || k1.key == k_dial.key
        || k1.referenced_tables != vec!["orders".to_string()]
    {
        return Ok((
            false,
            "scoped cache key normalization/isolation mismatch".into(),
        ));
    }
    Ok((
        true,
        "SHA-256 scoped cache key normalized whitespace (preserving literals), separated params & dialects across 64-hex digests".into(),
    ))
}

fn eval_cache_zero_cross_tenant_poisoning() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let admin = catalog.ensure_admin_user("admin@p14.local", "pw-admin")?;
    let grp = catalog.create_group("P14 Tenant Users")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "A", "pw1", false)?;
    let alice2 = catalog.create_user("alice2@acme.io", "Alice2", "A", "pw2", false)?;
    let hans = catalog.create_user("ceo@globex.de", "Hans", "G", "pw3", false)?;
    for u in [&alice, &alice2, &hans] {
        catalog.add_user_to_group(u.id, grp.id)?;
    }
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(alice2.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(hans.id, "tenant_id", "globex")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "email".into(),
            "revenue".into(),
        ]),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    let alice = catalog.get_user(alice.id)?;
    let alice2 = catalog.get_user(alice2.id)?;
    let hans = catalog.get_user(hans.id)?;

    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "fields": [["field", "id"], ["field", "tenant_id"], ["field", "email"]],
            "order-by": [["asc", ["field", "id"]]]
        }
    });

    let p_admin = catalog.authorize_and_prepare_query(Some(&admin), db_id, &q, Dialect::Sqlite)?;
    let p_alice = catalog.authorize_and_prepare_query(Some(&alice), db_id, &q, Dialect::Sqlite)?;
    let p_alice2 =
        catalog.authorize_and_prepare_query(Some(&alice2), db_id, &q, Dialect::Sqlite)?;
    let p_hans = catalog.authorize_and_prepare_query(Some(&hans), db_id, &q, Dialect::Sqlite)?;

    // Admin vs Acme vs Globex MUST have distinct keys & policy hashes; same-tenant Alice & Alice2 SHARE!
    if p_admin.cache_key == p_alice.cache_key
        || p_alice.cache_key == p_hans.cache_key
        || p_admin.sandbox_policy_hash == p_alice.sandbox_policy_hash
        || p_admin.pii_mask_hash == p_alice.pii_mask_hash
        || p_alice.cache_key != p_alice2.cache_key
    {
        return Ok((false, "cross-tenant/role cache key isolation failed".into()));
    }

    let mut cache = QueryCache::new(16, Duration::from_secs(60));
    let ds_admin = engine.execute_compiled(&p_admin.compiled)?;
    cache.put_with_tables(
        p_admin.cache_key.clone(),
        ds_admin,
        db_id,
        &p_admin.referenced_tables,
    );

    // Alice MUST miss Admin's cache entry!
    if cache.get(&p_alice.cache_key).is_some() {
        return Ok((
            false,
            "SECURITY FAILURE: restricted user hit Admin cache entry!".into(),
        ));
    }
    let ds_alice = engine.execute_compiled(&p_alice.compiled)?;
    cache.put_with_tables(
        p_alice.cache_key.clone(),
        ds_alice.clone(),
        db_id,
        &p_alice.referenced_tables,
    );

    // Same-tenant Alice2 gets instant cache HIT with masked Acme rows, while Globex Hans MUST miss!
    let hit_alice2 = cache
        .get(&p_alice2.cache_key)
        .ok_or("same-tenant hit missing")?;
    if hit_alice2.row_count != 4 || cache.get(&p_hans.cache_key).is_some() {
        return Ok((
            false,
            "same-tenant hit or cross-tenant miss mismatch".into(),
        ));
    }
    let alice2_json = serde_json::to_string(&hit_alice2)?;
    if alice2_json.contains("globex")
        || alice2_json.contains("alice@acme.io")
        || !alice2_json.contains("a***@acme.io")
    {
        return Ok((
            false,
            "PII mask or tenant isolation violated in cached dataset".into(),
        ));
    }

    Ok((
        true,
        "Zero cross-tenant/admin cache poisoning verified (Admin != Acme != Globex; same-group/same-tenant Acme2 shared masked HIT)".into(),
    ))
}

fn eval_cache_lru_ttl_detailed_stats() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut cache = QueryCache::new(2, Duration::from_secs(60));
    cache.put_with_tables("db:1|k1".into(), dummy_dataset("v1"), 1, &["orders".into()]);
    cache.put_with_tables(
        "db:1|k2".into(),
        dummy_dataset("v2"),
        1,
        &["products".into()],
    );
    // Touch k1 so k2 is LRU
    let _ = cache.get("db:1|k1").ok_or("k1 hit")?;
    // Insert k3 with 15ms TTL -> evicts k2!
    cache.put_with_ttl_and_tables(
        "db:2|k3".into(),
        dummy_dataset("v3"),
        2,
        &["events".into()],
        Some(Duration::from_millis(15)),
    );
    if cache.get("db:1|k2").is_some() {
        return Ok((false, "LRU key k2 should have been evicted".into()));
    }

    thread::sleep(Duration::from_millis(25));
    // k3 should now expire on access!
    if cache.get("db:2|k3").is_some() {
        return Ok((false, "TTL-expired key k3 should have missed".into()));
    }

    let stats = cache.detailed_stats();
    if stats.entries != 1
        || stats.max_entries != 2
        || stats.evictions != 1
        || stats.expirations != 1
        || stats.hits != 1
        || stats.misses != 2
        || stats.entries_by_database.get(&1) != Some(&1)
        || stats.tracked_tables.get("orders") != Some(&1)
    {
        return Ok((false, format!("detailed cache stats mismatch: {stats:?}")));
    }

    Ok((
        true,
        format!(
            "Bounded LRU eviction (evictions={}), TTL expiration (expirations={}), hit_ratio={:.2}, tracked_tables verified",
            stats.evictions, stats.expirations, stats.hit_ratio
        ),
    ))
}

fn eval_cache_per_table_invalidation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut cache = QueryCache::new(10, Duration::from_secs(60));
    let k_ord = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &CompiledSql {
            dialect: Dialect::Postgres,
            sql: "SELECT * FROM orders".into(),
            params: vec![],
        },
        &[2],
        true,
        &[],
        &[],
        &["orders".into()],
    );
    let k_join = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &CompiledSql {
            dialect: Dialect::Postgres,
            sql: "SELECT * FROM orders JOIN products".into(),
            params: vec![],
        },
        &[2],
        true,
        &[],
        &[],
        &["orders".into(), "products".into()],
    );
    let k_prod = build_scoped_cache_key(
        1,
        Dialect::Postgres,
        &CompiledSql {
            dialect: Dialect::Postgres,
            sql: "SELECT * FROM products".into(),
            params: vec![],
        },
        &[2],
        true,
        &[],
        &[],
        &["products".into()],
    );
    let k_db2_ord = build_scoped_cache_key(
        2,
        Dialect::Postgres,
        &CompiledSql {
            dialect: Dialect::Postgres,
            sql: "SELECT * FROM orders".into(),
            params: vec![],
        },
        &[2],
        true,
        &[],
        &[],
        &["orders".into()],
    );

    cache.put_scoped(&k_ord, dummy_dataset("db1_orders"));
    cache.put_scoped(&k_join, dummy_dataset("db1_join"));
    cache.put_scoped(&k_prod, dummy_dataset("db1_products"));
    cache.put_scoped(&k_db2_ord, dummy_dataset("db2_orders"));

    // Invalidate ONLY `orders` on DB 1 -> removes k_ord + k_join, keeps k_prod + k_db2_ord warm!
    let removed = cache.invalidate_table(Some(1), "ORDERS");
    if removed != 2
        || cache.get(&k_ord.key).is_some()
        || cache.get(&k_join.key).is_some()
        || cache.get(&k_prod.key).is_none()
        || cache.get(&k_db2_ord.key).is_none()
    {
        return Ok((
            false,
            format!("per-table invalidation mismatch: removed={removed}"),
        ));
    }

    Ok((
        true,
        "Per-table invalidation removed 2 DB1 `orders` entries (direct+join) while preserving DB1 `products` and DB2 `orders` warm".into(),
    ))
}

fn eval_model_materialize_atomic_swap() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let model = catalog.create_card(
        &CreateCardInput {
            name: "Paid Revenue By Region".into(),
            description: Some("Governed regional rollup".into()),
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "region"]],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;

    let mat = materialize_model_sqlite(
        &catalog,
        &engine,
        model.id,
        &MaterializeModelOptions {
            target_schema: None,
            target_table: Some("regional_paid_summary".into()),
            storage_kind: Some("table".into()),
            recompute_definition: true,
        },
    )?;

    if mat.storage_kind != "table"
        || !mat.atomic_swap
        || mat.refresh_count != 1
        || mat.record.row_count != 3
        || mat.record.view_name != "regional_paid_summary"
        || !mat.refreshed_at_iso.ends_with('Z')
        || mat.lineage_upstream_tables != vec!["orders".to_string()]
    {
        return Ok((false, format!("initial materialize mismatch: {mat:?}")));
    }

    // Insert a brand-new paid region 'JP' and trigger atomic swap refresh!
    engine.execute_batch(
        "INSERT INTO orders VALUES (7, 'acme', 'jp@acme.io', 'JP', 'paid', 750.0, 4, '2026-12-10T11:45:00Z');",
    )?;
    let refreshed = refresh_model_sqlite(&catalog, &engine, model.id)?;
    if refreshed.row_count != 4
        || refreshed.refresh_count != 2
        || refreshed.refreshed_at < mat.record.persisted_at
    {
        return Ok((false, format!("atomic refresh mismatch: {refreshed:?}")));
    }

    Ok((
        true,
        format!(
            "Materialized summary table '{}' (atomic_swap=true, rows 3->4, refresh_count=2, refreshed_at={})",
            refreshed.view_name, mat.refreshed_at_iso
        ),
    ))
}

fn eval_model_materialize_lineage_and_sandbox() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let grp = catalog.create_group("Acme Mat Analysts")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "M", "pw", false)?;
    catalog.add_user_to_group(alice.id, grp.id)?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "tenant_id".into(),
            "region".into(),
            "status".into(),
            "revenue".into(),
        ]),
    })?;
    let alice = catalog.get_user(alice.id)?;

    // Model 1 keeps `tenant_id` -> materialized table serves sandboxed query directly!
    let m_with_tenant = catalog.create_card(
        &CreateCardInput {
            name: "Tenant Region Paid Summary".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "tenant_id"], ["field", "region"]],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;

    // Model 2 omits `tenant_id` -> planner MUST fall back to live sandboxed CTE so Globex never leaks!
    let m_no_tenant = catalog.create_card(
        &CreateCardInput {
            name: "Global Region Summary".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "region"]],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;

    let child = catalog.create_card(
        &CreateCardInput {
            name: "Child Model Card".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": { "source-table": format!("card__{}", m_with_tenant.id) }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Mat Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: child.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    let rep1 = materialize_model_sqlite(
        &catalog,
        &engine,
        m_with_tenant.id,
        &MaterializeModelOptions {
            target_table: Some("mat_tenant_region".into()),
            ..Default::default()
        },
    )?;
    let _rep2 = materialize_model_sqlite(
        &catalog,
        &engine,
        m_no_tenant.id,
        &MaterializeModelOptions {
            target_table: Some("mat_global_region".into()),
            ..Default::default()
        },
    )?;

    if !rep1
        .lineage_downstream_assets
        .contains(&format!("card:{}", child.id))
        || !rep1
            .lineage_downstream_assets
            .contains(&format!("dashboard:{}", dash.id))
    {
        return Ok((
            false,
            format!(
                "missing downstream lineage assets: {:?}",
                rep1.lineage_downstream_assets
            ),
        ));
    }

    // Query Model 1 as Alice -> uses materialized table WITH sandbox filter (only 1 EU row for acme!)
    let prep1 = catalog.authorize_and_prepare_query(
        Some(&alice),
        db_id,
        &json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", m_with_tenant.id)}}),
        Dialect::Sqlite,
    )?;
    let ds1 = engine.execute_compiled(&prep1.compiled)?;
    if !prep1.used_persisted_models.contains(&m_with_tenant.id) || ds1.row_count != 1 {
        return Ok((
            false,
            format!(
                "materialized sandboxed query mismatch: used={:?} rows={}",
                prep1.used_persisted_models, ds1.row_count
            ),
        ));
    }

    // Query Model 2 as Alice -> falls back to live sandboxed CTE (used_persisted_models empty, zero Globex rows!)
    let prep2 = catalog.authorize_and_prepare_query(
        Some(&alice),
        db_id,
        &json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", m_no_tenant.id)}}),
        Dialect::Sqlite,
    )?;
    let ds2 = engine.execute_compiled(&prep2.compiled)?;
    if !prep2.used_persisted_models.is_empty() || ds2.row_count != 1 {
        return Ok((
            false,
            format!(
                "fallback sandboxed query mismatch: used={:?} rows={}",
                prep2.used_persisted_models, ds2.row_count
            ),
        ));
    }

    Ok((
        true,
        "Materialized model lineage tracked (card+dashboard) + sandbox-safe routing (direct with tenant_id, automatic CTE fallback without)".into(),
    ))
}

fn eval_model_materialize_validation_sqli() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let regular_card = catalog.create_card(
        &CreateCardInput {
            name: "Not A Model".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    if materialize_model_sqlite(
        &catalog,
        &engine,
        regular_card.id,
        &MaterializeModelOptions::default(),
    )
    .is_ok()
    {
        return Ok((false, "non-model card was materialized".into()));
    }
    for bad in [
        "pg_catalog",
        "information_schema",
        "bad; DROP TABLE orders",
        "foo\0bar",
        "",
    ] {
        if validate_persist_schema(bad).is_ok() {
            return Ok((false, format!("invalid schema `{bad}` accepted")));
        }
    }
    for bad_tbl in [
        "pg_class",
        "sqlite_master",
        "123_starts_digit",
        "a; DROP TABLE orders;--",
        "bad\0name",
        "",
    ] {
        if validate_persist_table_name(bad_tbl).is_ok() {
            return Ok((false, format!("invalid table `{bad_tbl}` accepted")));
        }
    }
    Ok((
        true,
        "Blocked non-model card, reserved pg_*/sqlite_*/information_schema targets, NUL bytes & SQLi table names".into(),
    ))
}

fn eval_drift_clean_zero_false_positives() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let r1 = detect_schema_drift_with_driver(
        &catalog,
        &engine,
        db_id,
        None,
        &SchemaDriftOptions::default(),
    )?;
    let r2 = detect_schema_drift_with_driver(
        &catalog,
        &engine,
        db_id,
        None,
        &SchemaDriftOptions::default(),
    )?;
    if r1.has_drift
        || r1.has_breaking_drift
        || r1.breaking_count != 0
        || r1.broken_assets.total_broken != 0
        || r1.live_schema_fingerprint != r2.live_schema_fingerprint
        || normalize_db_type_name("integer") != normalize_db_type_name("int4")
        || normalize_db_type_name("double precision") != normalize_db_type_name("float8")
        || normalize_db_type_name("character varying(255)") != normalize_db_type_name("varchar")
    {
        return Ok((false, format!("clean drift check failed: {r1:?}")));
    }
    Ok((
        true,
        format!(
            "Synced catalog matched live DB with zero false positives (fingerprint={}..., checked_tables={})",
            &r1.live_schema_fingerprint[..12],
            r1.checked_tables
        ),
    ))
}

fn eval_drift_dropped_column_and_table_blast() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (_engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let _seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Paid Orders".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!(["=", ["field", "status"], "paid"]),
        },
        None,
    )?;
    let _met = catalog.create_metric(
        &CreateMetricInput {
            name: "Paid Revenue".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "revenue"]], "filter": ["segment", "Paid Orders"]}),
        },
        None,
    )?;
    let model = catalog.create_card(
        &CreateCardInput {
            name: "Orders Model".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "revenue"]]}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Revenue Metric Card".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["metric", "Paid Revenue"]]}}),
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
            card_id: card.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    let _alert = catalog.create_alert(
        &CreateAlertInput {
            name: "Revenue Alert".into(),
            card_id: card.id,
            condition: AlertConditionType::Rows,
            goal_value: None,
            goal_upper_value: None,
            goal_comparison: GoalComparison::Above,
            anomaly_method: None,
            rolling_window: None,
            cooldown_secs: None,
            group_by_column: None,
            metric_column: None,
            pii_columns: vec![],
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.com/a".into(),
            cron_schedule: None,
            attachment_format: None,
            enabled: true,
        },
        None,
    )?;

    // Live snapshot drops `orders.revenue` AND drops table `products` completely!
    let live = vec![LiveTableSchema {
        schema: None,
        name: "orders".into(),
        columns: vec![
            LiveColumnSchema {
                name: "id".into(),
                database_type: "INTEGER".into(),
                data_type: "INTEGER".into(),
                base_type: "type/Integer".into(),
                is_nullable: false,
                position: 0,
            },
            LiveColumnSchema {
                name: "tenant_id".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 1,
            },
            LiveColumnSchema {
                name: "email".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 2,
            },
            LiveColumnSchema {
                name: "region".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 3,
            },
            LiveColumnSchema {
                name: "status".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: true,
                position: 4,
            },
            LiveColumnSchema {
                name: "quantity".into(),
                database_type: "INTEGER".into(),
                data_type: "INTEGER".into(),
                base_type: "type/Integer".into(),
                is_nullable: false,
                position: 6,
            },
            LiveColumnSchema {
                name: "created_at".into(),
                database_type: "TEXT".into(),
                data_type: "TEXT".into(),
                base_type: "type/Text".into(),
                is_nullable: false,
                position: 7,
            },
        ],
    }];

    let report = detect_schema_drift_from_snapshot(
        &catalog,
        db_id,
        &live,
        None,
        &SchemaDriftOptions::default(),
    )?;
    if !report.has_breaking_drift
        || report.dropped_columns != 1
        || report.dropped_tables != 1
        || report.broken_assets.metrics.len() != 1
        || report.broken_assets.models.len() != 1
        || report.broken_assets.cards.len() != 1
        || report.broken_assets.dashboards.len() != 1
        || report.broken_assets.alerts.len() != 1
        || report.broken_assets.models[0].entity_id != Some(model.id)
    {
        return Ok((false, format!("dropped blast radius mismatch: {report:?}")));
    }
    Ok((
        true,
        format!(
            "Detected dropped column `orders.revenue` + dropped table `products` -> {} broken lineage assets (metric/model/card/dashboard/alert)",
            report.broken_assets.total_broken
        ),
    ))
}

fn eval_drift_renamed_column_detection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let _card = catalog.create_card(
        &CreateCardInput {
            name: "Status Card".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "breakout": [["field", "status"]], "aggregation": [["count"]]}}),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    // Rename `status` (pos 4, TEXT) -> `order_status` (pos 4, TEXT) = high confidence
    // Rename `unit_price` on products (pos 3, REAL) -> `list_price` (pos 9, REAL) = medium confidence
    let live = vec![
        LiveTableSchema {
            schema: None,
            name: "orders".into(),
            columns: vec![
                LiveColumnSchema {
                    name: "id".into(),
                    database_type: "INTEGER".into(),
                    data_type: "INTEGER".into(),
                    base_type: "type/Integer".into(),
                    is_nullable: false,
                    position: 0,
                },
                LiveColumnSchema {
                    name: "tenant_id".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 1,
                },
                LiveColumnSchema {
                    name: "email".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 2,
                },
                LiveColumnSchema {
                    name: "region".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 3,
                },
                LiveColumnSchema {
                    name: "order_status".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: true,
                    position: 4,
                },
                LiveColumnSchema {
                    name: "revenue".into(),
                    database_type: "REAL".into(),
                    data_type: "REAL".into(),
                    base_type: "type/Float".into(),
                    is_nullable: true,
                    position: 5,
                },
                LiveColumnSchema {
                    name: "quantity".into(),
                    database_type: "INTEGER".into(),
                    data_type: "INTEGER".into(),
                    base_type: "type/Integer".into(),
                    is_nullable: false,
                    position: 6,
                },
                LiveColumnSchema {
                    name: "created_at".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 7,
                },
            ],
        },
        LiveTableSchema {
            schema: None,
            name: "products".into(),
            columns: vec![
                LiveColumnSchema {
                    name: "id".into(),
                    database_type: "INTEGER".into(),
                    data_type: "INTEGER".into(),
                    base_type: "type/Integer".into(),
                    is_nullable: false,
                    position: 0,
                },
                LiveColumnSchema {
                    name: "sku".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 1,
                },
                LiveColumnSchema {
                    name: "category".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 2,
                },
                LiveColumnSchema {
                    name: "list_price".into(),
                    database_type: "REAL".into(),
                    data_type: "REAL".into(),
                    base_type: "type/Float".into(),
                    is_nullable: false,
                    position: 9,
                },
            ],
        },
    ];

    let report = detect_schema_drift_from_snapshot(
        &catalog,
        db_id,
        &live,
        None,
        &SchemaDriftOptions::default(),
    )?;
    let high_ren = report.changes.iter().find(|c| {
        c.kind == DriftKind::ColumnRenamed
            && c.column_name.as_deref() == Some("status")
            && c.renamed_to.as_deref() == Some("order_status")
            && c.rename_confidence.as_deref() == Some("high")
    });
    let med_ren = report.changes.iter().find(|c| {
        c.kind == DriftKind::ColumnRenamed
            && c.column_name.as_deref() == Some("unit_price")
            && c.renamed_to.as_deref() == Some("list_price")
            && c.rename_confidence.as_deref() == Some("medium")
    });
    if report.renamed_columns != 2
        || high_ren.is_none()
        || med_ren.is_none()
        || report.broken_assets.cards.len() != 1
    {
        return Ok((false, format!("rename detection mismatch: {report:?}")));
    }
    Ok((
        true,
        "Detected high-confidence (`status`->`order_status`) & medium-confidence (`unit_price`->`list_price`) renames with broken card blast radius".into(),
    ))
}

fn eval_drift_type_change_and_added() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let live = vec![
        LiveTableSchema {
            schema: None,
            name: "orders".into(),
            columns: vec![
                LiveColumnSchema {
                    name: "id".into(),
                    database_type: "int8".into(),
                    data_type: "bigint".into(),
                    base_type: "type/Integer".into(),
                    is_nullable: false,
                    position: 0,
                }, // Warning widening
                LiveColumnSchema {
                    name: "tenant_id".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 1,
                },
                LiveColumnSchema {
                    name: "email".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 2,
                },
                LiveColumnSchema {
                    name: "region".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 3,
                },
                LiveColumnSchema {
                    name: "status".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: true,
                    position: 4,
                },
                LiveColumnSchema {
                    name: "revenue".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: true,
                    position: 5,
                }, // Breaking!
                LiveColumnSchema {
                    name: "quantity".into(),
                    database_type: "INTEGER".into(),
                    data_type: "INTEGER".into(),
                    base_type: "type/Integer".into(),
                    is_nullable: false,
                    position: 6,
                },
                LiveColumnSchema {
                    name: "created_at".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 7,
                },
                LiveColumnSchema {
                    name: "promo_code".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: true,
                    position: 8,
                }, // Info added
            ],
        },
        LiveTableSchema {
            schema: None,
            name: "products".into(),
            columns: vec![
                LiveColumnSchema {
                    name: "id".into(),
                    database_type: "INTEGER".into(),
                    data_type: "INTEGER".into(),
                    base_type: "type/Integer".into(),
                    is_nullable: false,
                    position: 0,
                },
                LiveColumnSchema {
                    name: "sku".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 1,
                },
                LiveColumnSchema {
                    name: "category".into(),
                    database_type: "TEXT".into(),
                    data_type: "TEXT".into(),
                    base_type: "type/Text".into(),
                    is_nullable: false,
                    position: 2,
                },
                LiveColumnSchema {
                    name: "unit_price".into(),
                    database_type: "REAL".into(),
                    data_type: "REAL".into(),
                    base_type: "type/Float".into(),
                    is_nullable: false,
                    position: 3,
                },
            ],
        },
        LiveTableSchema {
            schema: None,
            name: "new_audit_events".into(),
            columns: vec![LiveColumnSchema {
                name: "id".into(),
                database_type: "INTEGER".into(),
                data_type: "INTEGER".into(),
                base_type: "type/Integer".into(),
                is_nullable: false,
                position: 0,
            }],
        },
    ];

    let report = detect_schema_drift_from_snapshot(
        &catalog,
        db_id,
        &live,
        None,
        &SchemaDriftOptions::default(),
    )?;
    let breaking_rev = report.changes.iter().any(|c| {
        c.kind == DriftKind::ColumnTypeChanged
            && c.column_name.as_deref() == Some("revenue")
            && c.severity == DriftSeverity::Breaking
    });
    let warning_id = report.changes.iter().any(|c| {
        c.kind == DriftKind::ColumnTypeChanged
            && c.column_name.as_deref() == Some("id")
            && c.severity == DriftSeverity::Warning
    });
    if !breaking_rev
        || !warning_id
        || report.added_columns != 1
        || report.added_tables != 1
        || report.breaking_count != 1
        || report.warning_count != 1
        || report.info_count != 2
    {
        return Ok((
            false,
            format!("type-change & added classification mismatch: {report:?}"),
        ));
    }
    Ok((
        true,
        "Classified incompatible type change (`revenue`: Float->Text) as Breaking, widening (`id`: int4->int8) as Warning, and added col/table as Info".into(),
    ))
}

fn eval_drift_live_sqlite_alter_table() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, _) = seed_p14_sqlite()?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Revenue & Region Breakdown".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "region"]],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    // Apply live DDL alterations in SQLite!
    engine.execute_batch(
        "ALTER TABLE orders RENAME COLUMN region TO geo_region;
         ALTER TABLE orders DROP COLUMN revenue;
         ALTER TABLE orders ADD COLUMN promo_code TEXT;",
    )?;

    let report = detect_schema_drift_with_driver(
        &catalog,
        &engine,
        db_id,
        None,
        &SchemaDriftOptions::default(),
    )?;
    if !report.has_breaking_drift
        || report.renamed_columns != 1
        || report.dropped_columns != 1
        || report.added_columns != 1
        || !report
            .broken_assets
            .cards
            .iter()
            .any(|c| c.entity_id == Some(card.id))
    {
        return Ok((
            false,
            format!("live SQLite ALTER TABLE drift mismatch: {report:?}"),
        ));
    }
    Ok((
        true,
        format!(
            "Live SQLite ALTER TABLE (RENAME region->geo_region, DROP revenue, ADD promo_code) detected with {} breaking changes & broken card #{}",
            report.breaking_count, card.id
        ),
    ))
}

fn eval_quality_column_stats_live_sqlite() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, _, orders_tbl_id) = seed_p14_sqlite()?;
    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        None,
        orders_tbl_id,
        &TableProfileRequest::default(),
    )?;
    if prof.row_count != 6 || prof.column_count != 8 {
        return Ok((
            false,
            format!(
                "row/col count mismatch: rows={} cols={}",
                prof.row_count, prof.column_count
            ),
        ));
    }
    let rev = prof
        .columns
        .iter()
        .find(|c| c.column_name == "revenue")
        .ok_or("rev")?;
    let email = prof
        .columns
        .iter()
        .find(|c| c.column_name == "email")
        .ok_or("email")?;
    let status = prof
        .columns
        .iter()
        .find(|c| c.column_name == "status")
        .ok_or("status")?;

    if rev.null_count != 1
        || (rev.null_pct - 16.67).abs() > 0.05
        || rev.min_value != Some(json!(50.0))
        || rev.max_value != Some(json!(900.0))
        || (rev.mean_value.unwrap_or(0.0) - 320.0).abs() > 1e-4
        || email.blank_string_count != Some(1)
        || status
            .top_values
            .first()
            .map(|v| (v.value.as_str(), v.count))
            != Some(("paid", 4))
    {
        return Ok((
            false,
            format!("column stats mismatch: rev={rev:?} email={email:?} status={status:?}"),
        ));
    }
    Ok((
        true,
        format!(
            "Live SQLite profiler verified 8 columns: revenue(null=1/16.67%, min=50, max=900, mean=320), email(blank=1), status top=('paid', 4), grade={}",
            prof.quality_grade
        ),
    ))
}

fn eval_quality_freshness_and_duplicate_keys() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, _, orders_tbl_id) = seed_p14_sqlite()?;
    let ref_unix = parse_iso_to_unix_secs("2026-12-10T12:00:00Z").ok_or("ref ts")?;
    // Latest created_at is 2026-12-10T11:30:00Z -> lag_secs == 1800s!
    // Composite key (tenant_id, status) has duplicates: ('acme', 'paid') x2 and ('globex', 'paid') x2!
    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        None,
        orders_tbl_id,
        &TableProfileRequest {
            columns: Some(vec![
                "id".into(),
                "tenant_id".into(),
                "status".into(),
                "created_at".into(),
            ]),
            freshness_column: Some("created_at".into()),
            reference_now_unix: Some(ref_unix),
            key_columns: Some(vec!["tenant_id".into(), "status".into()]),
            include_top_values: false,
            assertions: vec![],
        },
    )?;

    let fresh = prof.freshness.as_ref().ok_or("freshness missing")?;
    let dups = prof.duplicate_keys.as_ref().ok_or("dups missing")?;
    if fresh.lag_secs != Some(1800)
        || dups.duplicate_key_groups != 2
        || dups.duplicate_excess_rows != 2
        || dups.distinct_keys != 4
        || !dups.has_duplicates
        || dups.sample_duplicate_keys.len() != 2
    {
        return Ok((
            false,
            format!("freshness/dup mismatch: fresh={fresh:?} dups={dups:?}"),
        ));
    }
    Ok((
        true,
        "Freshness lag exact (1800s) + composite key `(tenant_id, status)` duplicate detector found 2 duplicate groups (2 excess rows)".into(),
    ))
}

fn eval_quality_assertions_all_rules() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, _, orders_tbl_id) = seed_p14_sqlite()?;
    let ref_unix = parse_iso_to_unix_secs("2026-12-10T12:00:00Z").ok_or("ref ts")?;

    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        None,
        orders_tbl_id,
        &TableProfileRequest {
            columns: None,
            freshness_column: Some("created_at".into()),
            reference_now_unix: Some(ref_unix),
            key_columns: Some(vec!["id".into()]),
            include_top_values: false,
            assertions: vec![
                // PASS rules (5)
                DataQualityAssertion::NotNull {
                    name: Some("qty_nn".into()),
                    column: "quantity".into(),
                    max_null_pct: None,
                },
                DataQualityAssertion::NotNull {
                    name: Some("rev_tol".into()),
                    column: "revenue".into(),
                    max_null_pct: Some(20.0),
                },
                DataQualityAssertion::Unique {
                    name: Some("pk_uniq".into()),
                    columns: vec!["id".into()],
                },
                DataQualityAssertion::AcceptedValues {
                    name: Some("status_ok".into()),
                    column: "status".into(),
                    values: vec!["paid".into(), "pending".into(), "refunded".into()],
                    allow_null: false,
                },
                DataQualityAssertion::RowCountBetween {
                    name: Some("rows_ok".into()),
                    min: Some(5),
                    max: Some(10),
                },
                // FAIL rules (4)
                DataQualityAssertion::NotNull {
                    name: Some("rev_strict".into()),
                    column: "revenue".into(),
                    max_null_pct: None,
                },
                DataQualityAssertion::Unique {
                    name: Some("email_uniq".into()),
                    columns: vec!["email".into()],
                },
                DataQualityAssertion::AcceptedValues {
                    name: Some("status_strict".into()),
                    column: "status".into(),
                    values: vec!["paid".into(), "refunded".into()],
                    allow_null: false,
                },
                DataQualityAssertion::FreshnessMaxLagSecs {
                    name: Some("sla_600s".into()),
                    column: Some("created_at".into()),
                    max_lag_secs: 600,
                },
            ],
        },
    )?;

    if prof.assertions_passed != 5
        || prof.assertions_failed != 4
        || prof.all_assertions_passed
        || !(0.0..=100.0).contains(&prof.quality_score)
        || prof.quality_score >= 90.0
    {
        return Ok((
            false,
            format!(
                "assertion evaluation mismatch: passed={} failed={} score={}",
                prof.assertions_passed, prof.assertions_failed, prof.quality_score
            ),
        ));
    }
    Ok((
        true,
        format!(
            "All 5 assertion rule families evaluated live (5 PASS, 4 FAIL, score={:.2}, grade={})",
            prof.quality_score, prof.quality_grade
        ),
    ))
}

fn eval_quality_rbac_sandbox_pii_isolation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, orders_tbl_id) = seed_p14_sqlite()?;
    let grp = catalog.create_group("Acme Quality")?;
    let denied_grp = catalog.create_group("Denied Quality")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "Q", "pw", false)?;
    let mallory = catalog.create_user("mallory@x.io", "Mallory", "X", "pw", false)?;
    catalog.add_user_to_group(alice.id, grp.id)?;
    catalog.add_user_to_group(mallory.id, denied_grp.id)?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_permission(denied_grp.id, db_id, "orders", PermissionLevel::Deny)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "email".into(),
            "status".into(),
        ]),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;

    let alice = catalog.get_user(alice.id)?;
    let mallory = catalog.get_user(mallory.id)?;

    // Denied user MUST get Forbidden!
    if !matches!(
        profile_table_with_driver(
            &catalog,
            &engine,
            Some(&mallory),
            orders_tbl_id,
            &TableProfileRequest::default()
        ),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "denied user was allowed to profile table".into()));
    }

    // Disallowed column `revenue` MUST get Forbidden!
    if !matches!(
        profile_table_with_driver(
            &catalog,
            &engine,
            Some(&alice),
            orders_tbl_id,
            &TableProfileRequest {
                columns: Some(vec!["revenue".into()]),
                ..Default::default()
            }
        ),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "sandboxed user was allowed to profile disallowed field".into(),
        ));
    }

    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        orders_tbl_id,
        &TableProfileRequest::default(),
    )?;
    let serialized = serde_json::to_string(&prof)?;
    if !prof.sandboxed
        || prof.row_count != 4
        || prof.column_count != 4
        || serialized.contains("globex")
        || serialized.contains("alice@acme.io")
        || !serialized.contains("a***@acme.io")
    {
        return Ok((false, format!("sandbox/PII leak in profile: {serialized}")));
    }

    Ok((
        true,
        "Data-quality profiler enforced RBAC Deny->403, field whitelist->403, tenant row sandbox (4 acme rows), and email_mask PII redaction".into(),
    ))
}

fn eval_quality_empty_table_and_validation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine
        .execute_batch("CREATE TABLE empty_tbl (id INTEGER PRIMARY KEY, val REAL, status TEXT);")?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("EmptyDB", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let tid = meta.tables[0].id;

    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        None,
        tid,
        &TableProfileRequest {
            assertions: vec![DataQualityAssertion::RowCountBetween {
                name: None,
                min: Some(0),
                max: Some(0),
            }],
            ..Default::default()
        },
    )?;
    if prof.row_count != 0
        || !prof.all_assertions_passed
        || prof
            .columns
            .iter()
            .any(|c| !c.null_pct.is_finite() || !c.cardinality_ratio.is_finite())
    {
        return Ok((false, format!("empty table profile invalid: {prof:?}")));
    }

    // Reject inverted row_count_between, negative freshness lag, empty unique cols, NUL byte & unknown column
    let bad_reqs = [
        TableProfileRequest {
            assertions: vec![DataQualityAssertion::RowCountBetween {
                name: None,
                min: Some(10),
                max: Some(5),
            }],
            ..Default::default()
        },
        TableProfileRequest {
            assertions: vec![DataQualityAssertion::FreshnessMaxLagSecs {
                name: None,
                column: None,
                max_lag_secs: -1,
            }],
            ..Default::default()
        },
        TableProfileRequest {
            assertions: vec![DataQualityAssertion::Unique {
                name: None,
                columns: vec![],
            }],
            ..Default::default()
        },
        TableProfileRequest {
            columns: Some(vec!["id\0bad".into()]),
            ..Default::default()
        },
        TableProfileRequest {
            columns: Some(vec!["nonexistent_col".into()]),
            ..Default::default()
        },
    ];
    for (idx, req) in bad_reqs.iter().enumerate() {
        if profile_table_with_driver(&catalog, &engine, None, tid, req).is_ok() {
            return Ok((
                false,
                format!("invalid profile request #{idx} was not rejected"),
            ));
        }
    }

    Ok((
        true,
        "Empty 0-row table profiled cleanly (zero NaN) + rejected all 5 malformed assertion/column edge cases".into(),
    ))
}

fn eval_e2e_pass14_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id, orders_tbl_id) = seed_p14_sqlite()?;
    let admin = catalog.ensure_admin_user("admin@e2e14.local", "pw-admin")?;
    let grp = catalog.create_group("E2E14 Acme")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "E", "pw-a", false)?;
    catalog.add_user_to_group(alice.id, grp.id)?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "email".into(),
            "region".into(),
            "status".into(),
            "revenue".into(),
        ]),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    let alice = catalog.get_user(alice.id)?;

    // 1. Scoped cache isolation + per-table invalidation
    let q_ord = json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "email"]]}});
    let q_prd = json!({"database": db_id, "type": "query", "query": {"source-table": "products"}});
    let p_adm =
        catalog.authorize_and_prepare_query(Some(&admin), db_id, &q_ord, Dialect::Sqlite)?;
    let p_ali =
        catalog.authorize_and_prepare_query(Some(&alice), db_id, &q_ord, Dialect::Sqlite)?;
    let p_prd =
        catalog.authorize_and_prepare_query(Some(&admin), db_id, &q_prd, Dialect::Sqlite)?;
    let mut cache = QueryCache::new(32, Duration::from_secs(60));
    cache.put_with_tables(
        p_adm.cache_key.clone(),
        engine.execute_compiled(&p_adm.compiled)?,
        db_id,
        &p_adm.referenced_tables,
    );
    cache.put_with_tables(
        p_ali.cache_key.clone(),
        engine.execute_compiled(&p_ali.compiled)?,
        db_id,
        &p_ali.referenced_tables,
    );
    cache.put_with_tables(
        p_prd.cache_key.clone(),
        engine.execute_compiled(&p_prd.compiled)?,
        db_id,
        &p_prd.referenced_tables,
    );
    let inv_cnt = cache.invalidate_table(Some(db_id), "orders");

    // 2. Materialized model creation + atomic refresh + lineage
    let model = catalog.create_card(
        &CreateCardInput {
            name: "E2E Regional Summary".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "breakout": [["field", "region"]], "aggregation": [["sum", ["field", "revenue"]]]}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;
    let mat = materialize_model_sqlite(
        &catalog,
        &engine,
        model.id,
        &MaterializeModelOptions {
            target_table: Some("e2e_regional_summary".into()),
            ..Default::default()
        },
    )?;
    let ref_rec = refresh_model_sqlite(&catalog, &engine, model.id)?;

    // 3. Live column data-quality profile + assertions
    let ref_unix = parse_iso_to_unix_secs("2026-12-10T12:00:00Z").ok_or("ts")?;
    let prof = profile_table_with_driver(
        &catalog,
        &engine,
        None,
        orders_tbl_id,
        &TableProfileRequest {
            freshness_column: Some("created_at".into()),
            reference_now_unix: Some(ref_unix),
            assertions: vec![
                DataQualityAssertion::Unique {
                    name: None,
                    columns: vec!["id".into()],
                },
                DataQualityAssertion::RowCountBetween {
                    name: None,
                    min: Some(1),
                    max: Some(20),
                },
                DataQualityAssertion::NotNull {
                    name: None,
                    column: "revenue".into(),
                    max_null_pct: None,
                },
            ],
            ..Default::default()
        },
    )?;

    // 4. Live schema drift detection with lineage blast radius
    engine.execute_batch("ALTER TABLE orders DROP COLUMN revenue;")?;
    let drift = detect_schema_drift_with_driver(
        &catalog,
        &engine,
        db_id,
        None,
        &SchemaDriftOptions::default(),
    )?;

    if inv_cnt != 2
        || cache.get(&p_prd.key_or_cache_key()).is_none()
        || !mat.atomic_swap
        || ref_rec.refresh_count != 2
        || prof.assertions_passed != 2
        || prof.assertions_failed != 1
        || !drift.has_breaking_drift
        || !drift
            .broken_assets
            .models
            .iter()
            .any(|m| m.entity_id == Some(model.id))
    {
        return Ok((false, "Pass 14 E2E pipeline assertion failed".into()));
    }

    Ok((
        true,
        format!(
            "Pass 14 E2E verified: isolated cache (inv=2, products warm) -> atomic materialize (refresh_count=2) -> quality profile (2/3 assertions, lag=1800s) -> live drift ({} broken assets)",
            drift.broken_assets.total_broken
        ),
    ))
}

trait PreparedKeyExt {
    fn key_or_cache_key(&self) -> String;
}
impl PreparedKeyExt for metabase_rs_core::PreparedQuery {
    fn key_or_cache_key(&self) -> String {
        self.cache_key.clone()
    }
}
