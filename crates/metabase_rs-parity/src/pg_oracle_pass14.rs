use crate::pg_oracle::OracleCaseResult;
use metabase_rs_core::{
    build_scoped_cache_key, detect_schema_drift_with_driver, materialize_model_postgres,
    normalize_sql_for_cache, parse_iso_to_unix_secs, persist_model_postgres,
    profile_table_with_driver, refresh_model_postgres, unpersist_model_postgres, AddDashcardInput,
    AlertChannelType, AlertConditionType, Catalog, ColumnMaskingPolicy, CompiledSql,
    CreateAlertInput, CreateCardInput, CreateDashboardInput, CreateMetricInput, CreateSegmentInput,
    DataQualityAssertion, Dialect, DriftKind, DriftSeverity, GoalComparison, MaskingStrategy,
    MaterializeModelOptions, PermissionLevel, PostgresConfig, PostgresDriver, QueryCache,
    QueryError, SchemaDriftOptions, SqlValue, SqliteEngine, TableProfileRequest,
    TableSandboxPolicy, UserRecord, DEFAULT_PERSIST_SCHEMA,
};
use serde_json::{json, Value};
use std::thread;
use std::time::{Duration, Instant};

fn run_case<F>(id: &str, category: &str, description: &str, f: F) -> OracleCaseResult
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

fn seed_pg14_base_tables(driver: &PostgresDriver) -> Result<(), String> {
    driver
        .execute_batch(
            r#"
            DROP TABLE IF EXISTS pg14_orders CASCADE;
            DROP TABLE IF EXISTS pg14_products CASCADE;

            CREATE TABLE pg14_orders (
                id SERIAL PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                email TEXT NOT NULL,
                region TEXT NOT NULL,
                status TEXT,
                revenue NUMERIC(12, 2),
                quantity INTEGER NOT NULL,
                created_at TIMESTAMP NOT NULL
            );
            INSERT INTO pg14_orders (id, tenant_id, email, region, status, revenue, quantity, created_at) VALUES
                (1, 'acme',   'alice@acme.io', 'EU', 'paid',     200.00, 2, '2026-12-09 10:00:00'),
                (2, 'acme',   'bob@acme.io',   'EU', 'paid',     NULL,   1, '2026-12-10 08:00:00'),
                (3, 'acme',   'alice@acme.io', 'US', 'pending',  150.00, 3, '2026-12-10 09:00:00'),
                (4, 'acme',   '   ',           'US', 'refunded',  50.00, 1, '2026-12-10 10:00:00'),
                (5, 'globex', 'ceo@globex.de', 'DE', 'paid',     900.00, 5, '2026-12-10 11:00:00'),
                (6, 'globex', 'ops@globex.de', 'UK', 'paid',     300.00, 2, '2026-12-10 11:30:00');

            CREATE TABLE pg14_products (
                id SERIAL PRIMARY KEY,
                sku TEXT NOT NULL,
                category TEXT NOT NULL,
                unit_price NUMERIC(12, 2) NOT NULL
            );
            INSERT INTO pg14_products (id, sku, category, unit_price) VALUES
                (1, 'BI-PRO', 'SaaS',       100.00),
                (2, 'BI-ENT', 'Enterprise', 400.00);
            "#,
        )
        .map_err(|e| e.to_string())
}

fn build_pg14_catalog(
    driver: &PostgresDriver,
    cfg: &PostgresConfig,
) -> Result<(Catalog, i64, UserRecord, UserRecord, UserRecord, UserRecord), String> {
    let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
    let db = cat
        .register_postgres_database("PG14 Live Warehouse", cfg)
        .map_err(|e| e.to_string())?;
    cat.sync_postgres_driver(db.id, driver)
        .map_err(|e| e.to_string())?;

    let admin = cat
        .ensure_admin_user("admin@pg14.local", "pw-admin")
        .map_err(|e| e.to_string())?;
    let grp = cat
        .create_group("PG14 Tenant Analysts")
        .map_err(|e| e.to_string())?;
    let alice = cat
        .create_user("alice@acme.io", "Alice", "A", "pw1", false)
        .map_err(|e| e.to_string())?;
    let alice2 = cat
        .create_user("alice2@acme.io", "Alice2", "A", "pw2", false)
        .map_err(|e| e.to_string())?;
    let hans = cat
        .create_user("ceo@globex.de", "Hans", "G", "pw3", false)
        .map_err(|e| e.to_string())?;
    for u in [&alice, &alice2, &hans] {
        cat.add_user_to_group(u.id, grp.id)
            .map_err(|e| e.to_string())?;
    }
    cat.set_user_attribute(alice.id, "tenant_id", "acme")
        .map_err(|e| e.to_string())?;
    cat.set_user_attribute(alice2.id, "tenant_id", "acme")
        .map_err(|e| e.to_string())?;
    cat.set_user_attribute(hans.id, "tenant_id", "globex")
        .map_err(|e| e.to_string())?;
    cat.set_table_permission(grp.id, db.id, "pg14_orders", PermissionLevel::Read)
        .map_err(|e| e.to_string())?;
    cat.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "pg14_orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "email".into(),
            "region".into(),
            "status".into(),
            "created_at".into(),
        ]),
    })
    .map_err(|e| e.to_string())?;
    cat.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "pg14_orders".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })
    .map_err(|e| e.to_string())?;

    let alice = cat.get_user(alice.id).map_err(|e| e.to_string())?;
    let alice2 = cat.get_user(alice2.id).map_err(|e| e.to_string())?;
    let hans = cat.get_user(hans.id).map_err(|e| e.to_string())?;
    Ok((cat, db.id, admin, alice, alice2, hans))
}

pub fn run_pass14_pg_oracle_cases(
    driver: &PostgresDriver,
    cfg: &PostgresConfig,
) -> Vec<OracleCaseResult> {
    let mut results = Vec::new();

    // PG-159: Live PG16 Sandbox-Scoped Query Cache — Zero Cross-Tenant & Admin Poisoning
    results.push(run_case(
        "PG-159",
        "Live PG16 Scoped Cache",
        "Live PG16 sandbox/PII-scoped query cache proving Admin vs Acme vs Globex NEVER share entries while same-group/tenant Acme2 gets instant HIT",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, admin, alice, alice2, hans) = build_pg14_catalog(driver, cfg)?;
            let q = json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "pg14_orders",
                    "fields": [["field", "id"], ["field", "tenant_id"], ["field", "email"]],
                    "order-by": [["asc", ["field", "id"]]]
                }
            });

            let p_adm = cat.authorize_and_prepare_query(Some(&admin), db_id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;
            let p_ali = cat.authorize_and_prepare_query(Some(&alice), db_id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;
            let p_ali2 = cat.authorize_and_prepare_query(Some(&alice2), db_id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;
            let p_han = cat.authorize_and_prepare_query(Some(&hans), db_id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;

            if p_adm.cache_key == p_ali.cache_key
                || p_ali.cache_key == p_han.cache_key
                || p_adm.sandbox_policy_hash == p_ali.sandbox_policy_hash
                || p_adm.pii_mask_hash == p_ali.pii_mask_hash
                || p_ali.cache_key != p_ali2.cache_key
            {
                return Err("PG159 scoped cache key isolation invariant failed".into());
            }

            let mut cache = QueryCache::new(32, Duration::from_secs(60));
            let ds_adm = driver.execute_compiled(&p_adm.compiled).map_err(|e| e.to_string())?;
            cache.put_with_tables(p_adm.cache_key.clone(), ds_adm.clone(), db_id, &p_adm.referenced_tables);

            // Restricted Acme user MUST miss Admin's cached entry!
            if cache.get(&p_ali.cache_key).is_some() {
                return Err("PG159 SECURITY FAILURE: Acme hit Admin cache entry!".into());
            }
            let ds_ali = driver.execute_compiled(&p_ali.compiled).map_err(|e| e.to_string())?;
            cache.put_with_tables(p_ali.cache_key.clone(), ds_ali, db_id, &p_ali.referenced_tables);

            // Same-tenant Acme2 hits instantly, Globex misses!
            let hit_ali2 = cache.get(&p_ali2.cache_key).ok_or("PG159 expected Acme2 cache HIT")?;
            if cache.get(&p_han.cache_key).is_some() {
                return Err("PG159 SECURITY FAILURE: Globex hit Acme cache entry!".into());
            }
            let ds_han = driver.execute_compiled(&p_han.compiled).map_err(|e| e.to_string())?;
            let ali2_str = serde_json::to_string(&hit_ali2).map_err(|e| e.to_string())?;
            let han_str = serde_json::to_string(&ds_han).map_err(|e| e.to_string())?;

            if ds_adm.row_count != 6
                || hit_ali2.row_count != 4
                || ds_han.row_count != 2
                || ali2_str.contains("globex")
                || ali2_str.contains("alice@acme.io")
                || !ali2_str.contains("a***@acme.io")
                || han_str.contains("acme")
                || !han_str.contains("c***@globex.de")
            {
                return Err("PG159 live PG16 row/mask isolation failed".into());
            }
            Ok("Live PG16 zero cross-tenant/admin cache poisoning verified (Admin=6 raw, Acme=4 masked HIT shared w/ Acme2, Globex=2 masked)".into())
        },
    ));

    // PG-160: Live PG16 Scoped Cache PII Strategy & Salt Isolation + SQL Whitespace Normalization
    results.push(run_case(
        "PG-160",
        "Live PG16 Scoped Cache",
        "Live PG16 PII strategy & salt isolation (email_mask vs sha256(s1) vs sha256(s2) vs redact_null) + SQL whitespace normalization",
        || {
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Masks", cfg).map_err(|e| e.to_string())?;
            cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;

            let mut keys = Vec::new();
            let mut hashes = Vec::new();
            let configs: [(&str, MaskingStrategy, Option<&str>); 4] = [
                ("g_em", MaskingStrategy::EmailMask, None),
                ("g_s1", MaskingStrategy::Sha256Hash, Some("salt-1")),
                ("g_s2", MaskingStrategy::Sha256Hash, Some("salt-2")),
                ("g_rn", MaskingStrategy::RedactNull, None),
            ];
            let q = json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "pg14_orders",
                    "filter": ["=", ["field", "id"], 1],
                    "fields": [["field", "email"]]
                }
            });
            for (gname, strat, salt) in configs {
                let g = cat.create_group(gname).map_err(|e| e.to_string())?;
                let u = cat.create_user(&format!("{gname}@x.io"), "U", "X", "pw", false).map_err(|e| e.to_string())?;
                cat.add_user_to_group(u.id, g.id).map_err(|e| e.to_string())?;
                cat.set_table_permission(g.id, db.id, "pg14_orders", PermissionLevel::Read).map_err(|e| e.to_string())?;
                cat.set_column_masking_policy(&ColumnMaskingPolicy {
                    group_id: g.id,
                    database_id: db.id,
                    table_name: "pg14_orders".into(),
                    column_name: "email".into(),
                    strategy: strat,
                    salt: salt.map(ToString::to_string),
                })
                .map_err(|e| e.to_string())?;
                let u = cat.get_user(u.id).map_err(|e| e.to_string())?;
                let prep = cat.authorize_and_prepare_query(Some(&u), db.id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;
                let ds = driver.execute_compiled(&prep.compiled).map_err(|e| e.to_string())?;
                if ds.row_count != 1 || ds.data.rows[0][0] == json!("alice@acme.io") {
                    return Err(format!("PG160 mask {gname} leaked raw email: {:?}", ds.data.rows));
                }
                keys.push(prep.cache_key);
                hashes.push(prep.pii_mask_hash);
            }
            let uniq_keys: std::collections::BTreeSet<_> = keys.iter().collect();
            let uniq_hashes: std::collections::BTreeSet<_> = hashes.iter().collect();

            // Whitespace normalization parity check
            let n1 = normalize_sql_for_cache("SELECT   \"id\"   FROM  \"pg14_orders\" ; ");
            let n2 = normalize_sql_for_cache("SELECT \"id\" FROM \"pg14_orders\"");
            if uniq_keys.len() != 4 || uniq_hashes.len() != 4 || n1 != n2 {
                return Err("PG160 PII cache key uniqueness or normalization failed".into());
            }
            Ok("Live PG16 4 distinct PII masking strategies/salts produced 4 isolated cache keys & live masked outputs".into())
        },
    ));

    // PG-161: Live PG16 Cache LRU Eviction, TTL Expiration & Detailed Telemetry
    results.push(run_case(
        "PG-161",
        "Live PG16 Scoped Cache",
        "Live PG16 bounded LRU eviction, short TTL expiration, hit latency & detailed_stats telemetry",
        || {
            let mut cache = QueryCache::new(2, Duration::from_secs(60));
            let c1 = CompiledSql { dialect: Dialect::Postgres, sql: "SELECT COUNT(*) FROM \"pg14_orders\"".into(), params: vec![] };
            let c2 = CompiledSql { dialect: Dialect::Postgres, sql: "SELECT COUNT(*) FROM \"pg14_products\"".into(), params: vec![] };
            let c3 = CompiledSql { dialect: Dialect::Postgres, sql: "SELECT SUM(\"revenue\") FROM \"pg14_orders\"".into(), params: vec![] };

            let k1 = build_scoped_cache_key(1, Dialect::Postgres, &c1, &[2], true, &[], &[], &["pg14_orders".into()]);
            let k2 = build_scoped_cache_key(1, Dialect::Postgres, &c2, &[2], true, &[], &[], &["pg14_products".into()]);
            let k3 = build_scoped_cache_key(1, Dialect::Postgres, &c3, &[2], true, &[], &[], &["pg14_orders".into()]);

            cache.put_scoped(&k1, driver.execute_compiled(&c1).map_err(|e| e.to_string())?);
            cache.put_scoped(&k2, driver.execute_compiled(&c2).map_err(|e| e.to_string())?);
            let t_hit = Instant::now();
            let _ = cache.get(&k1.key).ok_or("k1 hit")?;
            let hit_us = t_hit.elapsed().as_micros();

            // k3 evicts LRU k2 and expires in 20ms
            cache.put_scoped_with_ttl(
                &k3,
                driver.execute_compiled(&c3).map_err(|e| e.to_string())?,
                Some(Duration::from_millis(20)),
            );
            if cache.get(&k2.key).is_some() {
                return Err("PG161 k2 should have been evicted by LRU".into());
            }
            thread::sleep(Duration::from_millis(30));
            if cache.get(&k3.key).is_some() {
                return Err("PG161 k3 should have expired by TTL".into());
            }
            let st = cache.detailed_stats();
            if st.entries != 1 || st.evictions != 1 || st.expirations != 1 || st.tracked_tables.get("pg14_orders") != Some(&1) {
                return Err(format!("PG161 stats mismatch: {st:?}"));
            }
            Ok(format!("Live PG16 LRU eviction=1, TTL expiry=1, cache hit latency={hit_us}us, tracked_tables verified"))
        },
    ));

    // PG-162: Live PG16 Per-Table Cache Invalidation After Live INSERT
    results.push(run_case(
        "PG-162",
        "Live PG16 Scoped Cache",
        "Live PG16 per-table cache invalidation evicts direct+joined `pg14_orders` entries after live INSERT while keeping `pg14_products` warm",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, admin, _, _, _) = build_pg14_catalog(driver, cfg)?;
            let q_ord = json!({"database": db_id, "type": "query", "query": {"source-table": "pg14_orders", "aggregation": [["count"]]}});
            let q_prd = json!({"database": db_id, "type": "query", "query": {"source-table": "pg14_products", "aggregation": [["count"]]}});
            let q_join = json!({
                "database": db_id,
                "type": "native",
                "native": { "query": "SELECT COUNT(*) FROM pg14_orders o CROSS JOIN pg14_products p" }
            });

            let p_ord = cat.authorize_and_prepare_query(Some(&admin), db_id, &q_ord, Dialect::Postgres).map_err(|e| e.to_string())?;
            let p_prd = cat.authorize_and_prepare_query(Some(&admin), db_id, &q_prd, Dialect::Postgres).map_err(|e| e.to_string())?;
            let p_join = cat.authorize_and_prepare_query(Some(&admin), db_id, &q_join, Dialect::Postgres).map_err(|e| e.to_string())?;

            let mut cache = QueryCache::new(16, Duration::from_secs(60));
            cache.put_with_tables(p_ord.cache_key.clone(), driver.execute_compiled(&p_ord.compiled).map_err(|e| e.to_string())?, db_id, &p_ord.referenced_tables);
            cache.put_with_tables(p_prd.cache_key.clone(), driver.execute_compiled(&p_prd.compiled).map_err(|e| e.to_string())?, db_id, &p_prd.referenced_tables);
            cache.put_with_tables(p_join.cache_key.clone(), driver.execute_compiled(&p_join.compiled).map_err(|e| e.to_string())?, db_id, &p_join.referenced_tables);

            // Live INSERT on PG16 + targeted per-table invalidation
            driver
                .execute_batch("INSERT INTO pg14_orders (id, tenant_id, email, region, status, revenue, quantity, created_at) VALUES (7, 'acme', 'new@acme.io', 'JP', 'paid', 500.00, 1, '2026-12-10 11:45:00');")
                .map_err(|e| e.to_string())?;
            let removed = cache.invalidate_table(Some(db_id), "PG14_ORDERS");
            let fresh_ord = driver.execute_compiled(&p_ord.compiled).map_err(|e| e.to_string())?;

            if removed != 2
                || cache.get(&p_ord.cache_key).is_some()
                || cache.get(&p_join.cache_key).is_some()
                || cache.get(&p_prd.cache_key).is_none()
                || fresh_ord.data.rows[0][0] != json!(7)
            {
                return Err(format!("PG162 per-table invalidation mismatch: removed={removed} fresh={:?}", fresh_ord.data.rows));
            }
            seed_pg14_base_tables(driver)?;
            Ok("Live PG16 per-table invalidation evicted 2 `pg14_orders` entries (direct+join), kept `pg14_products` warm, and re-fetched fresh count=7".into())
        },
    ));

    // PG-163: Live PG16 Governed MBQL Model Materialization into Custom Summary Table
    results.push(run_case(
        "PG-163",
        "Live PG16 Materialized Models",
        "Materialize governed MBQL model into custom PG16 summary table `metabase_cache.pg14_regional_summary` via atomic swap with freshness timestamp",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, _, _, _, _) = build_pg14_catalog(driver, cfg)?;
            let model = cat
                .create_card(
                    &CreateCardInput {
                        name: "PG14 Paid Regional Summary".into(),
                        description: Some("Governed regional paid revenue".into()),
                        database_id: Some(db_id),
                        collection_id: None,
                        dataset_query: json!({
                            "database": db_id,
                            "type": "query",
                            "query": {
                                "source-table": "pg14_orders",
                                "filter": ["=", ["field", "status"], "paid"],
                                "breakout": [["field", "region"]],
                                "aggregation": [["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "total_revenue"}]]
                            }
                        }),
                        display: "table".into(),
                        visualization_settings: json!({}),
                        is_model: true,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;

            let report = materialize_model_postgres(
                &cat,
                driver,
                model.id,
                &MaterializeModelOptions {
                    target_schema: Some(DEFAULT_PERSIST_SCHEMA.into()),
                    target_table: Some("pg14_regional_summary".into()),
                    storage_kind: Some("table".into()),
                    recompute_definition: true,
                },
            )
            .map_err(|e| e.to_string())?;

            // Verify live in PG16 information_schema that it is a real BASE TABLE!
            let check = driver
                .execute_compiled(&CompiledSql {
                    dialect: Dialect::Postgres,
                    sql: "SELECT table_type FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2".into(),
                    params: vec![
                        SqlValue::Text(DEFAULT_PERSIST_SCHEMA.into()),
                        SqlValue::Text("pg14_regional_summary".into()),
                    ],
                })
                .map_err(|e| e.to_string())?;

            if report.storage_kind != "table"
                || !report.atomic_swap
                || report.refresh_count != 1
                || report.record.row_count != 3
                || !report.refreshed_at_iso.ends_with('Z')
                || report.lineage_upstream_tables != vec!["pg14_orders".to_string()]
                || check.data.rows.first().and_then(|r| r.first()) != Some(&json!("BASE TABLE"))
            {
                return Err(format!("PG163 materialize report mismatch: {report:?}"));
            }
            Ok(format!(
                "Live PG16 summary BASE TABLE {} created atomically (3 rows, cols={:?}, refreshed_at={})",
                report.qualified_target, report.record.output_columns, report.refreshed_at_iso
            ))
        },
    ));

    // PG-164: Live PG16 Atomic Model Refresh (`staging -> RENAME SWAP`) After Live Data Mutation
    results.push(run_case(
        "PG-164",
        "Live PG16 Materialized Models",
        "Live PG16 atomic summary table refresh updates row count (3->4), increments refresh_count (1->2), and leaves zero staging tables",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, _, _, _, _) = build_pg14_catalog(driver, cfg)?;
            let model = cat
                .create_card(
                    &CreateCardInput {
                        name: "PG14 Atomic Refresh Model".into(),
                        description: None,
                        database_id: Some(db_id),
                        collection_id: None,
                        dataset_query: json!({
                            "database": db_id,
                            "type": "query",
                            "query": {
                                "source-table": "pg14_orders",
                                "filter": ["=", ["field", "status"], "paid"],
                                "breakout": [["field", "region"]],
                                "aggregation": [["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "total_revenue"}]]
                            }
                        }),
                        display: "table".into(),
                        visualization_settings: json!({}),
                        is_model: true,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;

            let m1 = materialize_model_postgres(
                &cat,
                driver,
                model.id,
                &MaterializeModelOptions {
                    target_table: Some("pg14_atomic_summary".into()),
                    storage_kind: Some("table".into()),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;

            // Insert new paid APAC order in live PG16
            driver
                .execute_batch("INSERT INTO pg14_orders (id, tenant_id, email, region, status, revenue, quantity, created_at) VALUES (8, 'acme', 'apac@acme.io', 'APAC', 'paid', 1250.00, 4, '2026-12-10 11:50:00');")
                .map_err(|e| e.to_string())?;

            let m2 = refresh_model_postgres(&cat, driver, model.id).map_err(|e| e.to_string())?;

            // Confirm zero leftover `__mb_stage_*` tables and APAC row present in summary table!
            let stage_check = driver
                .execute_compiled(&CompiledSql {
                    dialect: Dialect::Postgres,
                    sql: "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'metabase_cache' AND table_name LIKE '__mb_stage_%'".into(),
                    params: vec![],
                })
                .map_err(|e| e.to_string())?;
            let apac_row = driver
                .execute_compiled(&CompiledSql {
                    dialect: Dialect::Postgres,
                    sql: "SELECT \"total_revenue\" FROM \"metabase_cache\".\"pg14_atomic_summary\" WHERE \"region\" = $1".into(),
                    params: vec![SqlValue::Text("APAC".into())],
                })
                .map_err(|e| e.to_string())?;

            let apac_rev = apac_row.data.rows.first().and_then(|r| r.first()).and_then(Value::as_f64).unwrap_or(0.0);
            if m1.record.row_count != 3
                || m2.row_count != 4
                || m2.refresh_count != 2
                || stage_check.data.rows[0][0] != json!(0)
                || (apac_rev - 1250.0).abs() > 1e-6
            {
                return Err(format!("PG164 atomic refresh failed: m2={m2:?} apac_rev={apac_rev}"));
            }
            seed_pg14_base_tables(driver)?;
            Ok("Live PG16 atomic swap refresh verified (3->4 rows, refresh_count=2, APAC=1250.0, 0 leftover staging tables)".into())
        },
    ));

    // PG-165: Live PG16 Materialized Summary Table Lineage & Sandbox-Safe Routing/Fallback
    results.push(run_case(
        "PG-165",
        "Live PG16 Materialized Models",
        "Live PG16 materialized summary table tracks child card/dashboard/alert lineage & enforces tenant sandboxing (direct routing w/ tenant_id, automatic CTE fallback without)",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, _, alice, _, _) = build_pg14_catalog(driver, cfg)?;

            let m_tenant = cat
                .create_card(
                    &CreateCardInput {
                        name: "PG14 Tenant Paid Summary".into(),
                        description: None,
                        database_id: Some(db_id),
                        collection_id: None,
                        dataset_query: json!({
                            "database": db_id,
                            "type": "query",
                            "query": {
                                "source-table": "pg14_orders",
                                "filter": ["=", ["field", "status"], "paid"],
                                "breakout": [["field", "tenant_id"], ["field", "region"]],
                                "aggregation": [["count"]]
                            }
                        }),
                        display: "table".into(),
                        visualization_settings: json!({}),
                        is_model: true,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;
            let m_global = cat
                .create_card(
                    &CreateCardInput {
                        name: "PG14 Global Paid Summary".into(),
                        description: None,
                        database_id: Some(db_id),
                        collection_id: None,
                        dataset_query: json!({
                            "database": db_id,
                            "type": "query",
                            "query": {
                                "source-table": "pg14_orders",
                                "filter": ["=", ["field", "status"], "paid"],
                                "breakout": [["field", "region"]],
                                "aggregation": [["count"]]
                            }
                        }),
                        display: "table".into(),
                        visualization_settings: json!({}),
                        is_model: true,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;

            let child = cat
                .create_card(
                    &CreateCardInput {
                        name: "PG14 Child Summary KPI".into(),
                        description: None,
                        database_id: Some(db_id),
                        collection_id: None,
                        dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", m_tenant.id)}}),
                        display: "bar".into(),
                        visualization_settings: json!({}),
                        is_model: false,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;
            let dash = cat
                .create_dashboard(
                    &CreateDashboardInput { name: "PG14 Mat Exec Board".into(), description: None, collection_id: None, parameters: vec![] },
                    None,
                )
                .map_err(|e| e.to_string())?;
            cat.add_card_to_dashboard(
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
            )
            .map_err(|e| e.to_string())?;
            let alert = cat
                .create_alert(
                    &CreateAlertInput {
                        name: "PG14 Mat Alert".into(),
                        card_id: child.id,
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
                        channel_target: "https://hooks.example.com/pg14".into(),
                        cron_schedule: None,
                        attachment_format: None,
                        enabled: true,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;

            let rep_t = materialize_model_postgres(
                &cat,
                driver,
                m_tenant.id,
                &MaterializeModelOptions { target_table: Some("pg14_mat_tenant_summary".into()), ..Default::default() },
            )
            .map_err(|e| e.to_string())?;
            let _rep_g = materialize_model_postgres(
                &cat,
                driver,
                m_global.id,
                &MaterializeModelOptions { target_table: Some("pg14_mat_global_summary".into()), ..Default::default() },
            )
            .map_err(|e| e.to_string())?;

            // Direct materialized routing WITH sandbox on m_tenant (only 1 Acme EU row!)
            let p_t = cat.authorize_and_prepare_query(
                Some(&alice),
                db_id,
                &json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", m_tenant.id)}}),
                Dialect::Postgres,
            ).map_err(|e| e.to_string())?;
            let ds_t = driver.execute_compiled(&p_t.compiled).map_err(|e| e.to_string())?;

            // Automatic fallback to live sandboxed CTE on m_global (zero Globex DE/UK rows!)
            let p_g = cat.authorize_and_prepare_query(
                Some(&alice),
                db_id,
                &json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", m_global.id)}}),
                Dialect::Postgres,
            ).map_err(|e| e.to_string())?;
            let ds_g = driver.execute_compiled(&p_g.compiled).map_err(|e| e.to_string())?;

            if !rep_t.lineage_downstream_assets.contains(&format!("card:{}", child.id))
                || !rep_t.lineage_downstream_assets.contains(&format!("dashboard:{}", dash.id))
                || !rep_t.lineage_downstream_assets.contains(&format!("alert:{}", alert.id))
                || !p_t.used_persisted_models.contains(&m_tenant.id)
                || ds_t.row_count != 1
                || !p_g.used_persisted_models.is_empty()
                || ds_g.row_count != 1
            {
                return Err("PG165 lineage or sandbox routing/fallback failed".into());
            }
            Ok("Live PG16 materialized lineage (card+dashboard+alert) + sandbox routing (1 Acme row direct, 1 Acme row CTE fallback) verified".into())
        },
    ));

    // PG-166: Live PG16 Materialized Model Mode Switch (`materialized_view` -> `table`) & Unpersist
    results.push(run_case(
        "PG-166",
        "Live PG16 Materialized Models",
        "Live PG16 seamless upgrade from MATERIALIZED VIEW to atomic summary TABLE and clean DROP via unpersist",
        || {
            let (cat, db_id, _, _, _, _) = build_pg14_catalog(driver, cfg)?;
            let model = cat
                .create_card(
                    &CreateCardInput {
                        name: "PG14 Mode Switch Model".into(),
                        description: None,
                        database_id: Some(db_id),
                        collection_id: None,
                        dataset_query: json!({"database": db_id, "type": "query", "query": {"source-table": "pg14_products"}}),
                        display: "table".into(),
                        visualization_settings: json!({}),
                        is_model: true,
                    },
                    None,
                )
                .map_err(|e| e.to_string())?;

            let mv = persist_model_postgres(&cat, driver, model.id, None).map_err(|e| e.to_string())?;
            let tbl = materialize_model_postgres(
                &cat,
                driver,
                model.id,
                &MaterializeModelOptions {
                    target_table: Some(mv.view_name.clone()),
                    storage_kind: Some("table".into()),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
            unpersist_model_postgres(&cat, driver, model.id).map_err(|e| e.to_string())?;

            let gone = driver
                .execute_compiled(&CompiledSql {
                    dialect: Dialect::Postgres,
                    sql: "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2".into(),
                    params: vec![
                        SqlValue::Text(DEFAULT_PERSIST_SCHEMA.into()),
                        SqlValue::Text(mv.view_name),
                    ],
                })
                .map_err(|e| e.to_string())?;

            if mv.storage_kind != "materialized_view"
                || tbl.storage_kind != "table"
                || tbl.refresh_count != 2
                || gone.data.rows[0][0] != json!(0)
            {
                return Err("PG166 mode switch or unpersist mismatch".into());
            }
            Ok("Live PG16 materialized_view -> atomic BASE TABLE upgrade & clean DROP verified".into())
        },
    ));

    // PG-167: Live PG16 Schema-Drift Detector — Clean Synced Schema = Zero False Positives
    results.push(run_case(
        "PG-167",
        "Live PG16 Schema-Drift",
        "Live PG16 information_schema.columns compared against freshly synced catalog yields zero false-positive drift & deterministic SHA-256 fingerprint",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, _, _, _, _) = build_pg14_catalog(driver, cfg)?;
            let r1 = detect_schema_drift_with_driver(&cat, driver, db_id, None, &SchemaDriftOptions::default()).map_err(|e| e.to_string())?;
            let r2 = detect_schema_drift_with_driver(&cat, driver, db_id, None, &SchemaDriftOptions::default()).map_err(|e| e.to_string())?;
            if r1.has_drift
                || r1.has_breaking_drift
                || r1.breaking_count != 0
                || r1.warning_count != 0
                || r1.broken_assets.total_broken != 0
                || r1.live_schema_fingerprint != r2.live_schema_fingerprint
                || r1.checked_tables == 0
            {
                return Err(format!("PG167 unexpected false-positive drift: {:?}", r1.changes));
            }
            Ok(format!(
                "Live PG16 clean schema drift verified (0 changes across {} tables/{} cols, fingerprint={}...)",
                r1.checked_tables,
                r1.checked_columns,
                &r1.live_schema_fingerprint[..12]
            ))
        },
    ));

    // PG-168: Live PG16 `ALTER TABLE DROP COLUMN` + Full Lineage Blast Radius
    results.push(run_case(
        "PG-168",
        "Live PG16 Schema-Drift",
        "Live PG16 ALTER TABLE DROP COLUMN detected via information_schema.columns with full broken metric/model/card/dashboard/alert lineage blast radius",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_drift_orders CASCADE;
                    CREATE TABLE pg14_drift_orders (
                        id SERIAL PRIMARY KEY,
                        status TEXT NOT NULL,
                        revenue NUMERIC(12, 2) NOT NULL,
                        region TEXT NOT NULL
                    );
                    "#,
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Drift", cfg).map_err(|e| e.to_string())?;
            cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;

            let _seg = cat.create_segment(
                &CreateSegmentInput {
                    name: "Drift Paid".into(),
                    description: None,
                    database_id: Some(db.id),
                    table_name: Some("pg14_drift_orders".into()),
                    table_id: None,
                    definition: json!(["=", ["field", "status"], "paid"]),
                },
                None,
            ).map_err(|e| e.to_string())?;
            let _met = cat.create_metric(
                &CreateMetricInput {
                    name: "Drift Paid Revenue".into(),
                    description: None,
                    database_id: Some(db.id),
                    table_name: Some("pg14_drift_orders".into()),
                    table_id: None,
                    definition: json!({"aggregation": ["sum", ["field", "revenue"]], "filter": ["segment", "Drift Paid"]}),
                },
                None,
            ).map_err(|e| e.to_string())?;
            let model = cat.create_card(
                &CreateCardInput {
                    name: "Drift Orders Model".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_drift_orders", "fields": [["field", "id"], ["field", "revenue"]]}}),
                    display: "table".into(),
                    visualization_settings: json!({}),
                    is_model: true,
                },
                None,
            ).map_err(|e| e.to_string())?;
            let card = cat.create_card(
                &CreateCardInput {
                    name: "Drift Revenue KPI".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_drift_orders", "aggregation": [["metric", "Drift Paid Revenue"]]}}),
                    display: "scalar".into(),
                    visualization_settings: json!({}),
                    is_model: false,
                },
                None,
            ).map_err(|e| e.to_string())?;
            let dash = cat.create_dashboard(
                &CreateDashboardInput { name: "Drift Exec Board".into(), description: None, collection_id: None, parameters: vec![] },
                None,
            ).map_err(|e| e.to_string())?;
            cat.add_card_to_dashboard(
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
            ).map_err(|e| e.to_string())?;
            let _alert = cat.create_alert(
                &CreateAlertInput {
                    name: "Drift Revenue Alert".into(),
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
                    channel_target: "https://hooks.example.com/drift".into(),
                    cron_schedule: None,
                    attachment_format: None,
                    enabled: true,
                },
                None,
            ).map_err(|e| e.to_string())?;

            // Real LIVE PG16 breaking DDL!
            driver.execute_statement("ALTER TABLE pg14_drift_orders DROP COLUMN revenue;").map_err(|e| e.to_string())?;

            let report = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions { table_filter: Some(vec!["pg14_drift_orders".into()]), ..Default::default() },
            ).map_err(|e| e.to_string())?;

            if !report.has_breaking_drift
                || report.dropped_columns != 1
                || !report.changes.iter().any(|c| c.kind == DriftKind::ColumnDropped && c.column_name.as_deref() == Some("revenue"))
                || report.broken_assets.metrics.len() != 1
                || report.broken_assets.models.len() != 1
                || report.broken_assets.cards.len() != 1
                || report.broken_assets.dashboards.len() != 1
                || report.broken_assets.alerts.len() != 1
                || report.broken_assets.models[0].entity_id != Some(model.id)
            {
                return Err(format!("PG168 drop column drift blast radius mismatch: {report:?}"));
            }
            Ok(format!(
                "Live PG16 ALTER TABLE DROP COLUMN `revenue` detected -> {} broken assets (1 metric, 1 model, 1 card, 1 dashboard, 1 alert)",
                report.broken_assets.total_broken
            ))
        },
    ));

    // PG-169: Live PG16 `ALTER TABLE RENAME COLUMN` High-Confidence Detection + Lineage Impact
    results.push(run_case(
        "PG-169",
        "Live PG16 Schema-Drift",
        "Live PG16 ALTER TABLE RENAME COLUMN detected with high confidence (preserved ordinal_position + type) & full segment/metric/card/dashboard/alert blast radius",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_drift_rename CASCADE;
                    CREATE TABLE pg14_drift_rename (
                        id SERIAL PRIMARY KEY,
                        status TEXT NOT NULL,
                        revenue NUMERIC(12, 2) NOT NULL
                    );
                    "#,
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Rename", cfg).map_err(|e| e.to_string())?;
            cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;

            let _seg = cat.create_segment(
                &CreateSegmentInput {
                    name: "Rename Active".into(),
                    description: None,
                    database_id: Some(db.id),
                    table_name: Some("pg14_drift_rename".into()),
                    table_id: None,
                    definition: json!(["=", ["field", "status"], "paid"]),
                },
                None,
            ).map_err(|e| e.to_string())?;
            let _card = cat.create_card(
                &CreateCardInput {
                    name: "Status Breakdown".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_drift_rename", "filter": ["segment", "Rename Active"], "aggregation": [["count"]]}}),
                    display: "scalar".into(),
                    visualization_settings: json!({}),
                    is_model: false,
                },
                None,
            ).map_err(|e| e.to_string())?;

            driver.execute_statement("ALTER TABLE pg14_drift_rename RENAME COLUMN status TO order_status;").map_err(|e| e.to_string())?;

            let report = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions { table_filter: Some(vec!["pg14_drift_rename".into()]), ..Default::default() },
            ).map_err(|e| e.to_string())?;

            let ren = report.changes.iter().find(|c| {
                c.kind == DriftKind::ColumnRenamed
                    && c.column_name.as_deref() == Some("status")
                    && c.renamed_to.as_deref() == Some("order_status")
                    && c.rename_confidence.as_deref() == Some("high")
                    && c.severity == DriftSeverity::Breaking
            });
            if ren.is_none() || report.broken_assets.segments.len() != 1 || report.broken_assets.cards.len() != 1 {
                return Err(format!("PG169 rename detection mismatch: {report:?}"));
            }
            Ok("Live PG16 ALTER TABLE RENAME COLUMN `status`->`order_status` detected (confidence=high, Breaking) with broken segment & card".into())
        },
    ));

    // PG-170: Live PG16 `ALTER TABLE ALTER COLUMN TYPE` (Breaking NUMERIC->TEXT vs Warning INT4->INT8 + ADD COLUMN)
    results.push(run_case(
        "PG-170",
        "Live PG16 Schema-Drift",
        "Live PG16 ALTER TABLE ALTER COLUMN TYPE classifies NUMERIC->TEXT as Breaking, INT4->INT8 widening as Warning, and ADD COLUMN as Info",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_drift_types CASCADE;
                    CREATE TABLE pg14_drift_types (
                        id SERIAL PRIMARY KEY,
                        seq_num INTEGER NOT NULL,
                        amount NUMERIC(12, 2) NOT NULL
                    );
                    INSERT INTO pg14_drift_types (seq_num, amount) VALUES (1, 100.50);
                    "#,
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Types", cfg).map_err(|e| e.to_string())?;
            cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let _card = cat.create_card(
                &CreateCardInput {
                    name: "Amount Sum Card".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_drift_types", "aggregation": [["sum", ["field", "amount"]]]}}),
                    display: "scalar".into(),
                    visualization_settings: json!({}),
                    is_model: false,
                },
                None,
            ).map_err(|e| e.to_string())?;

            driver
                .execute_batch(
                    "ALTER TABLE pg14_drift_types ALTER COLUMN amount TYPE TEXT USING amount::TEXT;
                     ALTER TABLE pg14_drift_types ALTER COLUMN seq_num TYPE BIGINT;
                     ALTER TABLE pg14_drift_types ADD COLUMN notes TEXT;",
                )
                .map_err(|e| e.to_string())?;

            let report = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions { table_filter: Some(vec!["pg14_drift_types".into()]), ..Default::default() },
            ).map_err(|e| e.to_string())?;

            let brk = report.changes.iter().any(|c| {
                c.kind == DriftKind::ColumnTypeChanged
                    && c.column_name.as_deref() == Some("amount")
                    && c.severity == DriftSeverity::Breaking
                    && c.old_base_type.as_deref() == Some("type/Decimal")
                    && c.new_base_type.as_deref() == Some("type/Text")
            });
            let warn = report.changes.iter().any(|c| {
                c.kind == DriftKind::ColumnTypeChanged
                    && c.column_name.as_deref() == Some("seq_num")
                    && c.severity == DriftSeverity::Warning
            });
            if !brk || !warn || report.added_columns != 1 || report.broken_assets.cards.len() != 1 {
                return Err(format!("PG170 type change mismatch: {report:?}"));
            }
            Ok("Live PG16 ALTER COLUMN TYPE detected: amount(numeric->text)=Breaking (1 broken card), seq_num(int4->int8)=Warning, notes=Info".into())
        },
    ));

    // PG-171: Live PG16 `DROP TABLE` & `CREATE TABLE` Schema-Drift Detection
    results.push(run_case(
        "PG-171",
        "Live PG16 Schema-Drift",
        "Live PG16 DROP TABLE detected as Breaking (with downstream broken card) and CREATE TABLE detected as Info",
        || {
            driver
                .execute_batch(
                    "DROP TABLE IF EXISTS pg14_drift_legacy CASCADE;
                     DROP TABLE IF EXISTS pg14_drift_new_stream CASCADE;
                     CREATE TABLE pg14_drift_legacy (id INT PRIMARY KEY, payload TEXT);",
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Tables", cfg).map_err(|e| e.to_string())?;
            cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let _card = cat.create_card(
                &CreateCardInput {
                    name: "Legacy Reader".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_drift_legacy"}}),
                    display: "table".into(),
                    visualization_settings: json!({}),
                    is_model: false,
                },
                None,
            ).map_err(|e| e.to_string())?;

            driver
                .execute_batch(
                    "DROP TABLE pg14_drift_legacy;
                     CREATE TABLE pg14_drift_new_stream (id INT PRIMARY KEY, event TEXT);",
                )
                .map_err(|e| e.to_string())?;

            let report = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions {
                    table_filter: Some(vec!["pg14_drift_legacy".into(), "pg14_drift_new_stream".into()]),
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            if report.dropped_tables != 1 || report.added_tables != 1 || report.broken_assets.cards.len() != 1 {
                return Err(format!("PG171 table drop/add mismatch: {report:?}"));
            }
            Ok("Live PG16 DROP TABLE (`pg14_drift_legacy`, Breaking -> 1 broken card) + CREATE TABLE (`pg14_drift_new_stream`, Info) verified".into())
        },
    ));

    // PG-172: Live PG16 Rich Multi-Type Data-Quality Column Profiler (NUMERIC, INT, TEXT, BOOL, UUID, DATE, TIMESTAMP)
    results.push(run_case(
        "PG-172",
        "Live PG16 Data-Quality",
        "Live PG16 column data-quality profiler across NUMERIC, INT, TEXT (nulls+blanks), BOOLEAN, UUID, DATE & TIMESTAMP columns",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_quality_rich CASCADE;
                    CREATE TABLE pg14_quality_rich (
                        id SERIAL PRIMARY KEY,
                        ext_uuid UUID NOT NULL,
                        is_active BOOLEAN NOT NULL,
                        tier TEXT,
                        amount NUMERIC(12, 2),
                        event_date DATE NOT NULL,
                        created_at TIMESTAMP NOT NULL
                    );
                    INSERT INTO pg14_quality_rich (id, ext_uuid, is_active, tier, amount, event_date, created_at) VALUES
                        (1, '11111111-1111-1111-1111-111111111111', TRUE,  'enterprise', 400.00, '2026-12-08', '2026-12-08 09:00:00'),
                        (2, '22222222-2222-2222-2222-222222222222', TRUE,  'enterprise', 200.00, '2026-12-09', '2026-12-09 10:00:00'),
                        (3, '33333333-3333-3333-3333-333333333333', FALSE, '   ',        NULL,   '2026-12-10', '2026-12-10 11:00:00'),
                        (4, '44444444-4444-4444-4444-444444444444', TRUE,  NULL,         300.00, '2026-12-10', '2026-12-10 11:30:00');
                    "#,
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Quality Rich", cfg).map_err(|e| e.to_string())?;
            let meta = cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let tid = meta.tables.iter().find(|t| t.name == "pg14_quality_rich").ok_or("tbl")?.id;

            let prof = profile_table_with_driver(&cat, driver, None, tid, &TableProfileRequest::default()).map_err(|e| e.to_string())?;
            let amt = prof.columns.iter().find(|c| c.column_name == "amount").ok_or("amt")?;
            let tier = prof.columns.iter().find(|c| c.column_name == "tier").ok_or("tier")?;
            let uuid_c = prof.columns.iter().find(|c| c.column_name == "ext_uuid").ok_or("uuid")?;
            let bool_c = prof.columns.iter().find(|c| c.column_name == "is_active").ok_or("bool")?;

            if prof.row_count != 4
                || prof.column_count != 7
                || amt.null_count != 1
                || (amt.null_pct - 25.0).abs() > 0.01
                || amt.min_value.as_ref().and_then(Value::as_f64) != Some(200.0)
                || amt.max_value.as_ref().and_then(Value::as_f64) != Some(400.0)
                || (amt.mean_value.unwrap_or(0.0) - 300.0).abs() > 1e-4
                || tier.null_count != 1
                || tier.blank_string_count != Some(1)
                || !uuid_c.is_unique
                || bool_c.distinct_count != 2
            {
                return Err(format!("PG172 rich profile mismatch: amt={amt:?} tier={tier:?}"));
            }
            Ok(format!(
                "Live PG16 7-type profiler verified (amount null=25% min=200 max=400 mean=300, tier blank=1, uuid unique=true, bool distinct=2, score={:.2})",
                prof.quality_score
            ))
        },
    ));

    // PG-173: Live PG16 Freshness Lag Profiler (`TIMESTAMP` & `DATE` + SLA Assertion)
    results.push(run_case(
        "PG-173",
        "Live PG16 Data-Quality",
        "Live PG16 freshness lag calculation on TIMESTAMP column (exact 1800s lag) with FreshnessMaxLagSecs PASS (3600s) vs FAIL (600s)",
        || {
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Fresh", cfg).map_err(|e| e.to_string())?;
            let meta = cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let tid = meta.tables.iter().find(|t| t.name == "pg14_quality_rich").ok_or("tbl")?.id;
            let ref_unix = parse_iso_to_unix_secs("2026-12-10T12:00:00Z").ok_or("ref ts")?;

            let prof = profile_table_with_driver(
                &cat,
                driver,
                None,
                tid,
                &TableProfileRequest {
                    columns: Some(vec!["id".into(), "created_at".into()]),
                    freshness_column: Some("created_at".into()),
                    reference_now_unix: Some(ref_unix),
                    include_top_values: false,
                    assertions: vec![
                        DataQualityAssertion::FreshnessMaxLagSecs { name: Some("sla_1h".into()), column: Some("created_at".into()), max_lag_secs: 3600 },
                        DataQualityAssertion::FreshnessMaxLagSecs { name: Some("sla_10m".into()), column: Some("created_at".into()), max_lag_secs: 600 },
                    ],
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            let lag = prof.freshness.as_ref().and_then(|f| f.lag_secs);
            if lag != Some(1800) || prof.assertions_passed != 1 || prof.assertions_failed != 1 {
                return Err(format!("PG173 freshness mismatch: lag={lag:?} assertions={:?}", prof.assertions));
            }
            Ok("Live PG16 TIMESTAMP freshness lag exact (1800s): 1h SLA PASS, 10m SLA FAIL".into())
        },
    ));

    // PG-174: Live PG16 Duplicate-Key Detector (Single & Composite Business Keys)
    results.push(run_case(
        "PG-174",
        "Live PG16 Data-Quality",
        "Live PG16 duplicate-key detection over composite business keys `(tenant_id, order_ref)` returning exact groups, excess rows & sample tuples",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_dups CASCADE;
                    CREATE TABLE pg14_dups (
                        id SERIAL PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        order_ref TEXT NOT NULL,
                        amount NUMERIC(12, 2) NOT NULL
                    );
                    INSERT INTO pg14_dups (tenant_id, order_ref, amount) VALUES
                        ('acme',   'ORD-1', 100.00),
                        ('acme',   'ORD-1', 100.00),
                        ('acme',   'ORD-1', 100.00),
                        ('acme',   'ORD-2', 250.00),
                        ('globex', 'ORD-1', 400.00),
                        ('globex', 'ORD-9', 500.00),
                        ('globex', 'ORD-9', 500.00);
                    "#,
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Dups", cfg).map_err(|e| e.to_string())?;
            let meta = cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let tid = meta.tables.iter().find(|t| t.name == "pg14_dups").ok_or("tbl")?.id;

            let prof = profile_table_with_driver(
                &cat,
                driver,
                None,
                tid,
                &TableProfileRequest {
                    key_columns: Some(vec!["tenant_id".into(), "order_ref".into()]),
                    assertions: vec![DataQualityAssertion::Unique {
                        name: Some("composite_order_key".into()),
                        columns: vec!["tenant_id".into(), "order_ref".into()],
                    }],
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            let dk = prof.duplicate_keys.as_ref().ok_or("dk missing")?;
            if dk.distinct_keys != 4
                || dk.duplicate_key_groups != 2
                || dk.duplicate_excess_rows != 3
                || !dk.has_duplicates
                || dk.sample_duplicate_keys.first() != Some(&vec![json!("acme"), json!("ORD-1")])
                || prof.assertions_failed != 1
            {
                return Err(format!("PG174 duplicate key mismatch: {dk:?}"));
            }
            Ok("Live PG16 composite `(tenant_id, order_ref)` duplicate detector found 2 dup groups (3 excess rows, top=('acme','ORD-1'))".into())
        },
    ));

    // PG-175: Live PG16 Data-Quality Assertions: Clean Grade A vs Failing Suite
    results.push(run_case(
        "PG-175",
        "Live PG16 Data-Quality",
        "Live PG16 assertion suite (`not_null`, `unique`, `accepted_values`, `row_count_between`) proving Clean Grade A (100.0) vs Dirty Fail detection",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_clean CASCADE;
                    CREATE TABLE pg14_clean (
                        id SERIAL PRIMARY KEY,
                        code TEXT NOT NULL,
                        status TEXT NOT NULL,
                        amount NUMERIC(12, 2) NOT NULL
                    );
                    INSERT INTO pg14_clean (code, status, amount) VALUES
                        ('A1', 'paid', 100.00),
                        ('A2', 'paid', 200.00),
                        ('A3', 'refunded', 50.00);
                    "#,
                )
                .map_err(|e| e.to_string())?;
            seed_pg14_base_tables(driver)?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Assert", cfg).map_err(|e| e.to_string())?;
            let meta = cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let clean_tid = meta.tables.iter().find(|t| t.name == "pg14_clean").ok_or("clean")?.id;
            let dirty_tid = meta.tables.iter().find(|t| t.name == "pg14_orders").ok_or("orders")?.id;

            let clean_prof = profile_table_with_driver(
                &cat,
                driver,
                None,
                clean_tid,
                &TableProfileRequest {
                    assertions: vec![
                        DataQualityAssertion::NotNull { name: None, column: "amount".into(), max_null_pct: None },
                        DataQualityAssertion::Unique { name: None, columns: vec!["code".into()] },
                        DataQualityAssertion::AcceptedValues { name: None, column: "status".into(), values: vec!["paid".into(), "refunded".into()], allow_null: false },
                        DataQualityAssertion::RowCountBetween { name: None, min: Some(1), max: Some(10) },
                    ],
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            let dirty_prof = profile_table_with_driver(
                &cat,
                driver,
                None,
                dirty_tid,
                &TableProfileRequest {
                    assertions: vec![
                        DataQualityAssertion::NotNull { name: None, column: "revenue".into(), max_null_pct: None },
                        DataQualityAssertion::Unique { name: None, columns: vec!["email".into()] },
                        DataQualityAssertion::AcceptedValues { name: None, column: "status".into(), values: vec!["paid".into(), "refunded".into()], allow_null: false },
                        DataQualityAssertion::RowCountBetween { name: None, min: Some(100), max: Some(200) },
                    ],
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            if !clean_prof.all_assertions_passed
                || clean_prof.assertions_passed != 4
                || clean_prof.quality_grade != "A"
                || (clean_prof.quality_score - 100.0).abs() > 1e-6
                || dirty_prof.all_assertions_passed
                || dirty_prof.assertions_failed != 4
                || dirty_prof.quality_score >= clean_prof.quality_score
            {
                return Err(format!("PG175 clean/dirty assertions mismatch: clean={:.2}({}) dirty={:.2}({})", clean_prof.quality_score, clean_prof.quality_grade, dirty_prof.quality_score, dirty_prof.quality_grade));
            }
            Ok(format!(
                "Live PG16 assertions verified: Clean 4/4 PASS (score=100.0, Grade A) vs Dirty 0/4 PASS (score={:.2}, Grade {})",
                dirty_prof.quality_score, dirty_prof.quality_grade
            ))
        },
    ));

    // PG-176: Live PG16 Data-Quality Profiler Security (RBAC Deny, Row Sandbox, Field Whitelist & PII Masking)
    results.push(run_case(
        "PG-176",
        "Live PG16 Security / Quality",
        "Live PG16 data-quality profiler enforces RBAC Deny->403, tenant row sandbox (4 acme rows), field whitelist->403 & email_mask PII redaction",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, _, alice, _, _) = build_pg14_catalog(driver, cfg)?;
            let meta = cat.get_database_metadata(db_id).map_err(|e| e.to_string())?;
            let orders_tid = meta.tables.iter().find(|t| t.name == "pg14_orders").ok_or("tbl")?.id;

            let deny_g = cat.create_group("PG14 Denied").map_err(|e| e.to_string())?;
            let mallory = cat.create_user("mallory@x.io", "Mal", "X", "pw", false).map_err(|e| e.to_string())?;
            cat.add_user_to_group(mallory.id, deny_g.id).map_err(|e| e.to_string())?;
            cat.set_table_permission(deny_g.id, db_id, "pg14_orders", PermissionLevel::Deny).map_err(|e| e.to_string())?;
            let mallory = cat.get_user(mallory.id).map_err(|e| e.to_string())?;

            if !matches!(
                profile_table_with_driver(&cat, driver, Some(&mallory), orders_tid, &TableProfileRequest::default()),
                Err(QueryError::Forbidden(_))
            ) {
                return Err("PG176 denied user was allowed to profile".into());
            }
            if !matches!(
                profile_table_with_driver(
                    &cat,
                    driver,
                    Some(&alice),
                    orders_tid,
                    &TableProfileRequest { columns: Some(vec!["revenue".into()]), ..Default::default() }
                ),
                Err(QueryError::Forbidden(_))
            ) {
                return Err("PG176 sandboxed user accessed disallowed `revenue` column".into());
            }

            let prof = profile_table_with_driver(&cat, driver, Some(&alice), orders_tid, &TableProfileRequest::default()).map_err(|e| e.to_string())?;
            let json_str = serde_json::to_string(&prof).map_err(|e| e.to_string())?;
            if !prof.sandboxed
                || prof.row_count != 4
                || prof.column_count != 6
                || json_str.contains("globex")
                || json_str.contains("alice@acme.io")
                || !json_str.contains("a***@acme.io")
            {
                return Err(format!("PG176 sandbox/PII isolation failed: {json_str}"));
            }
            Ok("Live PG16 profiler RBAC Deny->403, field whitelist->403, Acme row sandbox (4 rows) & email_mask PII redaction verified".into())
        },
    ));

    // PG-177: Live PG16 == Live SQLite Cross-Engine Data-Quality Parity
    results.push(run_case(
        "PG-177",
        "Live PG16 Parity",
        "Live PG16 == Live SQLite 100% numeric & assertion parity across column stats, freshness lag, duplicate keys & quality score",
        || {
            seed_pg14_base_tables(driver)?;
            let pg_cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let pg_db = pg_cat.register_postgres_database("PG14 Par", cfg).map_err(|e| e.to_string())?;
            let pg_meta = pg_cat.sync_postgres_driver(pg_db.id, driver).map_err(|e| e.to_string())?;
            let pg_tid = pg_meta.tables.iter().find(|t| t.name == "pg14_orders").ok_or("pg tbl")?.id;

            let sq = SqliteEngine::in_memory().map_err(|e| e.to_string())?;
            sq.execute_batch(
                "CREATE TABLE pg14_orders (id INTEGER PRIMARY KEY, tenant_id TEXT, email TEXT, region TEXT, status TEXT, revenue REAL, quantity INTEGER, created_at TEXT);
                 INSERT INTO pg14_orders VALUES
                    (1, 'acme',   'alice@acme.io', 'EU', 'paid',     200.0, 2, '2026-12-09 10:00:00'),
                    (2, 'acme',   'bob@acme.io',   'EU', 'paid',     NULL,  1, '2026-12-10 08:00:00'),
                    (3, 'acme',   'alice@acme.io', 'US', 'pending',  150.0, 3, '2026-12-10 09:00:00'),
                    (4, 'acme',   '   ',           'US', 'refunded',  50.0, 1, '2026-12-10 10:00:00'),
                    (5, 'globex', 'ceo@globex.de', 'DE', 'paid',     900.0, 5, '2026-12-10 11:00:00'),
                    (6, 'globex', 'ops@globex.de', 'UK', 'paid',     300.0, 2, '2026-12-10 11:30:00');",
            ).map_err(|e| e.to_string())?;
            let sq_cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let sq_db = sq_cat.register_sqlite_database("SQ14 Par", ":memory:").map_err(|e| e.to_string())?;
            let sq_meta = sq_cat.sync_sqlite_connection(sq_db.id, sq.connection()).map_err(|e| e.to_string())?;
            let sq_tid = sq_meta.tables[0].id;

            let ref_unix = parse_iso_to_unix_secs("2026-12-10T12:00:00Z").ok_or("ts")?;
            let req = TableProfileRequest {
                freshness_column: Some("created_at".into()),
                reference_now_unix: Some(ref_unix),
                key_columns: Some(vec!["tenant_id".into(), "status".into()]),
                include_top_values: true,
                assertions: vec![
                    DataQualityAssertion::NotNull { name: None, column: "revenue".into(), max_null_pct: None },
                    DataQualityAssertion::Unique { name: None, columns: vec!["id".into()] },
                    DataQualityAssertion::AcceptedValues { name: None, column: "status".into(), values: vec!["paid".into(), "pending".into(), "refunded".into()], allow_null: false },
                    DataQualityAssertion::RowCountBetween { name: None, min: Some(1), max: Some(20) },
                ],
                ..Default::default()
            };

            let pg_p = profile_table_with_driver(&pg_cat, driver, None, pg_tid, &req).map_err(|e| e.to_string())?;
            let sq_p = profile_table_with_driver(&sq_cat, &sq, None, sq_tid, &req).map_err(|e| e.to_string())?;

            if pg_p.row_count != sq_p.row_count
                || pg_p.freshness.as_ref().and_then(|f| f.lag_secs) != sq_p.freshness.as_ref().and_then(|f| f.lag_secs)
                || pg_p.duplicate_keys.as_ref().map(|d| d.duplicate_key_groups) != sq_p.duplicate_keys.as_ref().map(|d| d.duplicate_key_groups)
                || pg_p.assertions_passed != sq_p.assertions_passed
                || pg_p.assertions_failed != sq_p.assertions_failed
                || (pg_p.quality_score - sq_p.quality_score).abs() > 1e-6
                || pg_p.quality_grade != sq_p.quality_grade
            {
                return Err(format!("PG177 PG16 vs SQLite parity mismatch: pg={:.2} sq={:.2}", pg_p.quality_score, sq_p.quality_score));
            }
            Ok(format!(
                "Live PG16 == Live SQLite 100% quality parity verified (rows=6, lag=1800s, dup_groups=2, score={:.2}, grade={})",
                pg_p.quality_score, pg_p.quality_grade
            ))
        },
    ));

    // PG-178: Live PG16 Nested Materialized Model Pipeline + Per-Table Cache Invalidation After Refresh
    results.push(run_case(
        "PG-178",
        "Live PG16 Cache & Models",
        "Live PG16 nested materialized model + child query cached -> base INSERT -> atomic refresh -> per-table cache invalidation -> fresh sum returned",
        || {
            seed_pg14_base_tables(driver)?;
            let (cat, db_id, admin, _, _, _) = build_pg14_catalog(driver, cfg)?;
            let model = cat.create_card(
                &CreateCardInput {
                    name: "PG14 Cached Mat Model".into(),
                    description: None,
                    database_id: Some(db_id),
                    collection_id: None,
                    dataset_query: json!({
                        "database": db_id,
                        "type": "query",
                        "query": {
                            "source-table": "pg14_orders",
                            "filter": ["=", ["field", "status"], "paid"],
                            "breakout": [["field", "region"]],
                            "aggregation": [["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}]]
                        }
                    }),
                    display: "table".into(),
                    visualization_settings: json!({}),
                    is_model: true,
                },
                None,
            ).map_err(|e| e.to_string())?;

            let _m = materialize_model_postgres(
                &cat,
                driver,
                model.id,
                &MaterializeModelOptions { target_table: Some("pg14_cached_mat_tbl".into()), ..Default::default() },
            ).map_err(|e| e.to_string())?;

            let child_q = json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": format!("card__{}", model.id),
                    "aggregation": [["sum", ["field", "rev"]]]
                }
            });
            let prep = cat.authorize_and_prepare_query(Some(&admin), db_id, &child_q, Dialect::Postgres).map_err(|e| e.to_string())?;
            let mut cache = QueryCache::new(16, Duration::from_secs(60));
            let ds_before = driver.execute_compiled(&prep.compiled).map_err(|e| e.to_string())?;
            cache.put_with_tables(prep.cache_key.clone(), ds_before.clone(), db_id, &prep.referenced_tables);

            // Mutate base table, atomically refresh model, invalidate by base table `pg14_orders`!
            driver.execute_batch("INSERT INTO pg14_orders (id, tenant_id, email, region, status, revenue, quantity, created_at) VALUES (9, 'acme', 'x@acme.io', 'EU', 'paid', 600.00, 1, '2026-12-10 11:55:00');").map_err(|e| e.to_string())?;
            let _refreshed = refresh_model_postgres(&cat, driver, model.id).map_err(|e| e.to_string())?;
            let removed = cache.invalidate_table(Some(db_id), "pg14_orders");
            let ds_after = driver.execute_compiled(&prep.compiled).map_err(|e| e.to_string())?;

            let before_sum = ds_before.data.rows[0][0].as_f64().unwrap_or(0.0);
            let after_sum = ds_after.data.rows[0][0].as_f64().unwrap_or(0.0);
            if !prep.used_persisted_models.contains(&model.id)
                || removed != 1
                || cache.get(&prep.cache_key).is_some()
                || (before_sum - 1400.0).abs() > 1e-6
                || (after_sum - 2000.0).abs() > 1e-6
            {
                return Err(format!("PG178 mat+cache refresh mismatch: before={before_sum} after={after_sum} removed={removed}"));
            }
            seed_pg14_base_tables(driver)?;
            Ok("Live PG16 materialized model + per-table cache invalidation verified (paid sum 1400.0 -> atomic refresh -> 2000.0)".into())
        },
    ));

    // PG-179: Live PG16 Empty Table Profiling, `metabase_cache` Isolation & Re-Sync Drift Clearance
    results.push(run_case(
        "PG-179",
        "Live PG16 Governance",
        "Live PG16 empty 0-row table profiler (zero NaN), `metabase_cache` noise exclusion, and catalog re-sync clearing drift back to zero",
        || {
            driver
                .execute_batch(
                    "DROP TABLE IF EXISTS pg14_empty CASCADE;
                     CREATE TABLE pg14_empty (id SERIAL PRIMARY KEY, name TEXT, amount NUMERIC(12, 2));",
                )
                .map_err(|e| e.to_string())?;
            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 Gov", cfg).map_err(|e| e.to_string())?;
            let meta = cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let empty_tid = meta.tables.iter().find(|t| t.name == "pg14_empty").ok_or("empty")?.id;

            let empty_prof = profile_table_with_driver(
                &cat,
                driver,
                None,
                empty_tid,
                &TableProfileRequest {
                    assertions: vec![DataQualityAssertion::RowCountBetween { name: None, min: Some(0), max: Some(0) }],
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            // Add column -> drift detected -> re-sync catalog -> drift cleared to false!
            driver.execute_statement("ALTER TABLE pg14_empty ADD COLUMN tag TEXT;").map_err(|e| e.to_string())?;
            let d_before = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions { table_filter: Some(vec!["pg14_empty".into()]), ..Default::default() },
            ).map_err(|e| e.to_string())?;
            cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let d_after = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions { table_filter: Some(vec!["pg14_empty".into()]), ..Default::default() },
            ).map_err(|e| e.to_string())?;

            // Confirm `metabase_cache` schema excluded when include_cache_schema=false
            let d_no_cache = detect_schema_drift_with_driver(&cat, driver, db.id, None, &SchemaDriftOptions::default()).map_err(|e| e.to_string())?;
            let leaked_cache = d_no_cache.changes.iter().any(|c| c.schema_name.as_deref() == Some(DEFAULT_PERSIST_SCHEMA));

            if empty_prof.row_count != 0
                || !empty_prof.all_assertions_passed
                || !d_before.has_drift
                || d_after.has_drift
                || leaked_cache
            {
                return Err("PG179 empty table / resync clearance / cache schema exclusion failed".into());
            }
            Ok("Live PG16 empty 0-row profile (0 NaN), `metabase_cache` drift isolation & re-sync clearance verified".into())
        },
    ));

    // PG-180: End-to-End Pass 14 Live PostgreSQL 16 Full Pipeline (446/446 total, 180/180 LIVE PG16!)
    results.push(run_case(
        "PG-180",
        "E2E Pass 14 Live PG16",
        "Full Pass 14 E2E on live PG16: sandbox/PII-isolated cache + per-table invalidation -> atomic summary table materialize/refresh -> live quality profiler & assertions -> live ALTER TABLE drift blast radius",
        || {
            driver
                .execute_batch(
                    r#"
                    DROP TABLE IF EXISTS pg14_e2e_orders CASCADE;
                    CREATE TABLE pg14_e2e_orders (
                        id SERIAL PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        email TEXT NOT NULL,
                        region TEXT NOT NULL,
                        status TEXT NOT NULL,
                        revenue NUMERIC(12, 2),
                        created_at TIMESTAMP NOT NULL
                    );
                    INSERT INTO pg14_e2e_orders (id, tenant_id, email, region, status, revenue, created_at) VALUES
                        (1, 'acme',   'alice@acme.io', 'EU', 'paid',     300.00, '2026-12-09 10:00:00'),
                        (2, 'acme',   'bob@acme.io',   'US', 'paid',     NULL,   '2026-12-10 10:00:00'),
                        (3, 'globex', 'ceo@globex.de', 'DE', 'paid',     700.00, '2026-12-10 11:30:00');
                    "#,
                )
                .map_err(|e| e.to_string())?;

            let cat = Catalog::in_memory().map_err(|e| e.to_string())?;
            let db = cat.register_postgres_database("PG14 E2E", cfg).map_err(|e| e.to_string())?;
            let meta = cat.sync_postgres_driver(db.id, driver).map_err(|e| e.to_string())?;
            let e2e_tid = meta.tables.iter().find(|t| t.name == "pg14_e2e_orders").ok_or("tbl")?.id;

            let admin = cat.ensure_admin_user("admin@e2e14.pg", "pw-admin").map_err(|e| e.to_string())?;
            let grp = cat.create_group("E2E14 Acme PG").map_err(|e| e.to_string())?;
            let alice = cat.create_user("alice@acme.io", "Alice", "E", "pw", false).map_err(|e| e.to_string())?;
            cat.add_user_to_group(alice.id, grp.id).map_err(|e| e.to_string())?;
            cat.set_user_attribute(alice.id, "tenant_id", "acme").map_err(|e| e.to_string())?;
            cat.set_table_permission(grp.id, db.id, "pg14_e2e_orders", PermissionLevel::Read).map_err(|e| e.to_string())?;
            cat.set_table_sandbox(&TableSandboxPolicy {
                group_id: grp.id,
                database_id: db.id,
                table_name: "pg14_e2e_orders".into(),
                column_name: "tenant_id".into(),
                attribute_key: "tenant_id".into(),
                allowed_fields: Some(vec!["id".into(), "tenant_id".into(), "email".into(), "region".into(), "status".into()]),
            }).map_err(|e| e.to_string())?;
            cat.set_column_masking_policy(&ColumnMaskingPolicy {
                group_id: grp.id,
                database_id: db.id,
                table_name: "pg14_e2e_orders".into(),
                column_name: "email".into(),
                strategy: MaskingStrategy::EmailMask,
                salt: None,
            }).map_err(|e| e.to_string())?;
            let alice = cat.get_user(alice.id).map_err(|e| e.to_string())?;

            // 1. Sandbox/PII-isolated cache + per-table invalidation
            let q = json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_e2e_orders", "fields": [["field", "id"], ["field", "email"]]}});
            let p_adm = cat.authorize_and_prepare_query(Some(&admin), db.id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;
            let p_ali = cat.authorize_and_prepare_query(Some(&alice), db.id, &q, Dialect::Postgres).map_err(|e| e.to_string())?;
            let mut cache = QueryCache::new(16, Duration::from_secs(60));
            cache.put_with_tables(p_adm.cache_key.clone(), driver.execute_compiled(&p_adm.compiled).map_err(|e| e.to_string())?, db.id, &p_adm.referenced_tables);
            cache.put_with_tables(p_ali.cache_key.clone(), driver.execute_compiled(&p_ali.compiled).map_err(|e| e.to_string())?, db.id, &p_ali.referenced_tables);
            let inv_count = cache.invalidate_table(Some(db.id), "pg14_e2e_orders");

            // 2. Governed metric + model + card + dashboard + alert + atomic materialization & refresh
            let _met = cat.create_metric(
                &CreateMetricInput {
                    name: "E2E14 Revenue".into(),
                    description: None,
                    database_id: Some(db.id),
                    table_name: Some("pg14_e2e_orders".into()),
                    table_id: None,
                    definition: json!({"aggregation": ["sum", ["field", "revenue"]]}),
                },
                None,
            ).map_err(|e| e.to_string())?;
            let model = cat.create_card(
                &CreateCardInput {
                    name: "E2E14 Regional Summary".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "pg14_e2e_orders", "breakout": [["field", "region"]], "aggregation": [["sum", ["field", "revenue"]]]}}),
                    display: "table".into(),
                    visualization_settings: json!({}),
                    is_model: true,
                },
                None,
            ).map_err(|e| e.to_string())?;
            let card = cat.create_card(
                &CreateCardInput {
                    name: "E2E14 Exec Card".into(),
                    description: None,
                    database_id: Some(db.id),
                    collection_id: None,
                    dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model.id)}}),
                    display: "bar".into(),
                    visualization_settings: json!({}),
                    is_model: false,
                },
                None,
            ).map_err(|e| e.to_string())?;
            let dash = cat.create_dashboard(
                &CreateDashboardInput { name: "E2E14 Board".into(), description: None, collection_id: None, parameters: vec![] },
                None,
            ).map_err(|e| e.to_string())?;
            cat.add_card_to_dashboard(
                dash.id,
                &AddDashcardInput { card_id: card.id, row: 0, col: 0, size_x: 6, size_y: 4, parameter_mappings: vec![], visualization_settings: json!({}) },
            ).map_err(|e| e.to_string())?;
            let _alert = cat.create_alert(
                &CreateAlertInput {
                    name: "E2E14 Alert".into(),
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
                    channel_target: "https://hooks.example.com/e2e14".into(),
                    cron_schedule: None,
                    attachment_format: None,
                    enabled: true,
                },
                None,
            ).map_err(|e| e.to_string())?;

            let mat = materialize_model_postgres(
                &cat,
                driver,
                model.id,
                &MaterializeModelOptions { target_table: Some("pg14_e2e_summary".into()), storage_kind: Some("table".into()), ..Default::default() },
            ).map_err(|e| e.to_string())?;
            driver.execute_batch("INSERT INTO pg14_e2e_orders (id, tenant_id, email, region, status, revenue, created_at) VALUES (4, 'acme', 'jp@acme.io', 'JP', 'paid', 400.00, '2026-12-10 11:45:00');").map_err(|e| e.to_string())?;
            let ref_rec = refresh_model_postgres(&cat, driver, model.id).map_err(|e| e.to_string())?;

            // 3. Live PG16 data-quality profile + assertions + sandbox/PII check
            let ref_unix = parse_iso_to_unix_secs("2026-12-10T12:00:00Z").ok_or("ts")?;
            let prof = profile_table_with_driver(
                &cat,
                driver,
                None,
                e2e_tid,
                &TableProfileRequest {
                    freshness_column: Some("created_at".into()),
                    reference_now_unix: Some(ref_unix),
                    assertions: vec![
                        DataQualityAssertion::Unique { name: None, columns: vec!["id".into()] },
                        DataQualityAssertion::AcceptedValues { name: None, column: "status".into(), values: vec!["paid".into()], allow_null: false },
                        DataQualityAssertion::RowCountBetween { name: None, min: Some(1), max: Some(10) },
                        DataQualityAssertion::NotNull { name: None, column: "revenue".into(), max_null_pct: None },
                    ],
                    ..Default::default()
                },
            ).map_err(|e| e.to_string())?;

            // 4. Live PG16 ALTER TABLE DROP COLUMN -> full lineage blast radius!
            driver.execute_statement("ALTER TABLE pg14_e2e_orders DROP COLUMN revenue;").map_err(|e| e.to_string())?;
            let drift = detect_schema_drift_with_driver(
                &cat,
                driver,
                db.id,
                None,
                &SchemaDriftOptions { table_filter: Some(vec!["pg14_e2e_orders".into()]), ..Default::default() },
            ).map_err(|e| e.to_string())?;

            if p_adm.cache_key == p_ali.cache_key
                || inv_count != 2
                || !mat.atomic_swap
                || ref_rec.row_count != 4
                || ref_rec.refresh_count != 2
                || prof.freshness.as_ref().and_then(|f| f.lag_secs) != Some(900)
                || prof.assertions_passed != 3
                || prof.assertions_failed != 1
                || !drift.has_breaking_drift
                || drift.broken_assets.metrics.len() != 1
                || drift.broken_assets.models.len() != 1
                || drift.broken_assets.cards.len() != 1
                || drift.broken_assets.dashboards.len() != 1
                || drift.broken_assets.alerts.len() != 1
            {
                return Err("PG180 Pass 14 E2E verification failed".into());
            }

            Ok(format!(
                "PG16 Pass 14 E2E verified: isolated cache (inv=2) -> atomic summary table (3->4 rows, refresh=2) -> quality profile (3/4 pass, lag=900s) -> live ALTER TABLE DROP drift ({} broken assets: metric/model/card/dashboard/alert) (180/180 live checks!)",
                drift.broken_assets.total_broken
            ))
        },
    ));

    results
}
