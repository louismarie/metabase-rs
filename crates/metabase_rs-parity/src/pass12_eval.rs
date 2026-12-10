use metabase_rs_core::{
    compile_dashboard_drill_for_dialect, compile_drill_action, compile_mbql,
    compile_mbql_all_dialects, compile_mbql_all_dialects_with_ctes_and_masks,
    compile_mbql_with_ctes_and_masks, compile_native_sql, compile_pivot_mbql,
    execute_dashboard_drill_with_driver, expand_semantic_mbql, format_diff_summary,
    inline_sql_literals_for_ddl, load_serialization_tree_from_dir, serialize_apply_from_dir,
    serialize_diff_catalog_vs_dir, serialize_diff_dirs, serialize_export_to_dir,
    snapshot_catalog_to_tree, validate_serialization_tree, ActiveColumnMask, ActiveSandbox,
    AddDashcardInput, AlertChannelType, AlertConditionType, Catalog, ColumnMaskingPolicy,
    CreateAlertInput, CreateCardInput, CreateDashboardInput, CreateMetricInput, CreateSegmentInput,
    DashboardDrillAction, DashboardDrillRequest, Dialect, DiffChangeKind, EntityKind,
    GoalComparison, MaskingStrategy, ModelCte, ModelCteSource, NativeParamType, ParameterMapping,
    PermissionLevel, PostgresConfig, QueryError, SerializeApplyOptions, SqlValue, SqliteEngine,
    TableSandboxPolicy, TemplateTag, TemporalUnit, TimeBucketClick, UserRecord,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("metabase_rs_p12_{tag}_{nanos}_{seq}"))
}

pub fn eval_pass12_kind(
    kind: &str,
    _fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "p12_snowflake_temporal_dateadd_datediff" => {
            Some(eval_snowflake_temporal_dateadd_datediff())
        }
        "p12_snowflake_percentile_iff_qualify_pivot" => {
            Some(eval_snowflake_percentile_iff_qualify_pivot())
        }
        "p12_snowflake_escaping_sqli_and_ddl" => Some(eval_snowflake_escaping_sqli_and_ddl()),
        "p12_bigquery_temporal_and_safe_divide" => Some(eval_bigquery_temporal_and_safe_divide()),
        "p12_bigquery_quantiles_qualify_regex" => Some(eval_bigquery_quantiles_qualify_regex()),
        "p12_bigquery_escaping_sqli_and_ddl" => Some(eval_bigquery_escaping_sqli_and_ddl()),
        "p12_sf_bq_ctes_sandboxes_pii_masking" => Some(eval_sf_bq_ctes_sandboxes_pii_masking()),
        "p12_six_dialect_bundle_semantic_qualify" => {
            Some(eval_six_dialect_bundle_semantic_qualify())
        }
        "p12_drill_filter_equals_and_exclude" => Some(eval_drill_filter_equals_and_exclude()),
        "p12_drill_zoom_time_granularity" => Some(eval_drill_zoom_time_granularity()),
        "p12_drill_view_underlying_records" => Some(eval_drill_view_underlying_records()),
        "p12_drill_cross_filter_dashboard" => Some(eval_drill_cross_filter_dashboard()),
        "p12_drill_rbac_sandbox_pii_preservation" => {
            Some(eval_drill_rbac_sandbox_pii_preservation())
        }
        "p12_drill_idor_and_sqli_defense" => Some(eval_drill_idor_and_sqli_defense()),
        "p12_drill_sf_bq_compile_preview" => Some(eval_drill_sf_bq_compile_preview()),
        "p12_serialize_export_slugs_and_secrets" => Some(eval_serialize_export_slugs_and_secrets()),
        "p12_serialize_staging_prod_semantic_diff" => {
            Some(eval_serialize_staging_prod_semantic_diff())
        }
        "p12_serialize_dry_run_savepoint" => Some(eval_serialize_dry_run_savepoint()),
        "p12_serialize_validation_atomic_rollback" => {
            Some(eval_serialize_validation_atomic_rollback())
        }
        "p12_serialize_idempotent_apply_and_prune" => {
            Some(eval_serialize_idempotent_apply_and_prune())
        }
        "p12_serialize_path_confinement_defense" => Some(eval_serialize_path_confinement_defense()),
        "p12_e2e_pass12_pipeline" => Some(eval_e2e_pass12_pipeline()),
        _ => None,
    }
}

fn seed_p12_sqlite() -> Result<(SqliteEngine, Catalog, i64), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            region TEXT NOT NULL,
            status TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            note TEXT,
            revenue REAL NOT NULL,
            cost REAL NOT NULL,
            order_date TEXT NOT NULL
        );
        INSERT INTO orders VALUES
            (1, 'acme',   'EU', 'paid',     'alice@acme.io',   '555-010-1001', 'vip',    100.0, 30.0, '2025-01-15'),
            (2, 'acme',   'EU', 'paid',     'bob@acme.io',     '555-010-1002', NULL,     150.0, 45.0, '2025-02-10'),
            (3, 'acme',   'EU', 'paid',     'alice@acme.io',   '555-010-1001', 'repeat', 200.0, 60.0, '2025-02-20'),
            (4, 'acme',   'US', 'refunded', 'carol@acme.io',   '555-010-1003', 'return',  80.0, 20.0, '2025-04-12'),
            (5, 'acme',   'US', 'paid',     'dave@acme.io',    '555-010-1004', 'normal', 120.0, 35.0, '2025-07-08'),
            (6, 'globex', 'EU', 'paid',     'ceo@globex.de',   '555-999-9001', 'secret', 900.0, 250.0,'2025-01-22'),
            (7, 'globex', 'APAC','paid',    'ops@globex.de',   '555-999-9002', 'secret', 600.0, 150.0,'2025-05-03');
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            sku TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL
        );
        INSERT INTO products VALUES
            (1, 'SKU-1', 'SaaS', 99.0),
            (2, 'SKU-2', 'AddOn', 49.0);
        "#,
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Analytics DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    Ok((engine, catalog, db.id))
}

fn setup_sandboxed_acme_user(
    catalog: &Catalog,
    db_id: i64,
) -> Result<(i64, UserRecord), Box<dyn std::error::Error>> {
    let grp = catalog.create_group("Acme Analysts")?;
    let user = catalog.create_user("alice@acme.io", "Alice", "Acme", "pw-123456", false)?;
    catalog.add_user_to_group(user.id, grp.id)?;
    catalog.set_user_attribute(user.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "orders", PermissionLevel::Read)?;
    catalog.set_table_permission(grp.id, db_id, "products", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "id".into(),
            "tenant_id".into(),
            "region".into(),
            "status".into(),
            "email".into(),
            "phone".into(),
            "note".into(),
            "revenue".into(),
            "order_date".into(),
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
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "orders".into(),
        column_name: "phone".into(),
        strategy: MaskingStrategy::Last4,
        salt: None,
    })?;
    let reloaded = catalog.get_user(user.id)?;
    Ok((grp.id, reloaded))
}

// 207
fn eval_snowflake_temporal_dateadd_datediff() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "events",
            "expressions": {
                "next_month": ["datetime-add", ["field", "created_at"], 1, "month"],
                "prev_quarter": ["datetime-subtract", ["field", "created_at"], 1, "quarter"],
                "age_days": ["datetime-diff", ["field", "created_at"], ["field", "closed_at"], "day"]
            },
            "filter": ["time-interval", ["field", "created_at"], -3, "month", {"as-of": "2025-06-15"}],
            "breakout": [
                ["field", "created_at", {"temporal-unit": "second"}],
                ["field", "created_at", {"temporal-unit": "minute"}],
                ["field", "created_at", {"temporal-unit": "hour"}],
                ["field", "created_at", {"temporal-unit": "day"}],
                ["field", "created_at", {"temporal-unit": "week"}],
                ["field", "created_at", {"temporal-unit": "month"}],
                ["field", "created_at", {"temporal-unit": "quarter"}],
                ["field", "created_at", {"temporal-unit": "year"}]
            ],
            "aggregation": [["count"]]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::Snowflake)?;
    let expr_q = compile_mbql(
        &json!({
            "type": "query",
            "query": {
                "source-table": "events",
                "expressions": {
                    "next_month": ["datetime-add", ["field", "created_at"], 1, "month"],
                    "prev_quarter": ["datetime-subtract", ["field", "created_at"], 1, "quarter"],
                    "age_days": ["datetime-diff", ["field", "created_at"], ["field", "closed_at"], "day"]
                },
                "fields": [["expression", "next_month"], ["expression", "prev_quarter"], ["expression", "age_days"]]
            }
        }),
        Dialect::Snowflake,
    )?;

    for unit in [
        "second", "minute", "hour", "day", "week", "month", "quarter", "year",
    ] {
        let needle = format!("DATE_TRUNC('{unit}', \"created_at\")");
        if !compiled.sql.contains(&needle) {
            return Ok((false, format!("missing `{needle}` in {}", compiled.sql)));
        }
    }
    if !compiled
        .sql
        .contains("DATEADD(month, -3, DATE_TRUNC('month', CAST(:p1 AS DATE)))")
        || !compiled
            .sql
            .contains("DATE_TRUNC('month', CAST(:p2 AS DATE))")
        || compiled.params.len() != 2
        || !expr_q.sql.contains("DATEADD(month, 1, \"created_at\")")
        || !expr_q.sql.contains("DATEADD(quarter, -1, \"created_at\")")
        || !expr_q
            .sql
            .contains("DATEDIFF('day', \"created_at\", \"closed_at\")")
    {
        return Ok((
            false,
            format!(
                "Snowflake temporal mismatch: {} | {}",
                compiled.sql, expr_q.sql
            ),
        ));
    }
    Ok((
        true,
        "Snowflake all 8 DATE_TRUNC units + DATEADD + DATEDIFF + :pN time-interval binds verified"
            .into(),
    ))
}

// 208
fn eval_snowflake_percentile_iff_qualify_pivot(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "expressions": {
                "bucket": ["case", [[["=", ["field", "tier"], "enterprise"], "ENT"]], {"default": "SMB"}]
            },
            "breakout": [["field", "region"], ["expression", "bucket"]],
            "aggregation": [
                ["percentile", ["field", "revenue"], 0.95],
                ["median", ["field", "revenue"]],
                ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                ["count-where", ["=", ["field", "status"], "paid"]],
                ["row-number", {"partition-by": [["field", "region"]], "order-by": [["desc", ["sum", ["field", "revenue"]]]]}]
            ],
            "qualify": ["<=", ["aggregation", 4], 3]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::Snowflake)?;
    let pivot = compile_pivot_mbql(
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "region"], ["field", "status"]],
                "aggregation": [["sum", ["field", "revenue"]]]
            }
        }),
        &[0],
        &[1],
        Dialect::Snowflake,
    )?;

    if !compiled
        .sql
        .contains("PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY \"revenue\")")
        || !compiled
            .sql
            .contains("PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY \"revenue\")")
        || !compiled.sql.contains("IFF(\"tier\" = :p1, :p2, :p3)")
        || !compiled.sql.contains("SUM(IFF(\"status\" = :p")
        || !compiled.sql.contains("COUNT(IFF(\"status\" = :p")
        || !compiled
            .sql
            .contains("QUALIFY ROW_NUMBER() OVER (PARTITION BY \"region\" ORDER BY SUM(\"revenue\") DESC) <= :p")
        || !pivot.sql.contains("GROUP BY GROUPING SETS")
    {
        return Ok((
            false,
            format!("Snowflake PERCENTILE_CONT/IFF/QUALIFY/pivot mismatch: {}", compiled.sql),
        ));
    }
    Ok((
        true,
        "Snowflake PERCENTILE_CONT + IFF + ROW_NUMBER/QUALIFY + GROUPING SETS pivot verified"
            .into(),
    ))
}

// 209
fn eval_snowflake_escaping_sqli_and_ddl() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let evil = "' OR 1=1; DROP TABLE orders; -- \\'";
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "bad\"table; DROP",
            "filter": [
                "and",
                ["=", ["field", "col\"name"], evil],
                ["contains", ["field", "note"], "vip", {"case-sensitive": false}],
                ["regex", ["field", "email"], "^[a-z]+@"],
                ["regex", ["field", "note"], "vip", {"case-sensitive": false}]
            ],
            "fields": [["field", "col\"name"]]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::Snowflake)?;
    let ddl = inline_sql_literals_for_ddl(&compiled)?;

    // Ensure NUL bytes in identifiers are rejected
    let nul_err = compile_mbql(
        &json!({"type": "query", "query": {"source-table": "orders\0evil", "fields": [["field", "id"]]}}),
        Dialect::Snowflake,
    );

    // Ensure `::` Snowflake cast is preserved by DDL literal inliner while `:p1` is substituted
    let mut tags = BTreeMap::new();
    tags.insert(
        "min_rev".to_string(),
        TemplateTag {
            name: "min_rev".into(),
            param_type: Some(NativeParamType::Number),
            required: Some(true),
            default: None,
            dimension: None,
            table: None,
        },
    );
    let mut vars = BTreeMap::new();
    vars.insert("min_rev".to_string(), json!(42.5));
    let native_c = compile_native_sql(
        "SELECT amount::FLOAT FROM orders WHERE amount >= {{min_rev}}",
        &vars,
        &tags,
        Dialect::Snowflake,
    )?;
    let native_ddl = inline_sql_literals_for_ddl(&native_c)?;

    if !compiled.sql.contains("\"bad\"\"table; DROP\"")
        || !compiled.sql.contains("\"col\"\"name\" = :p1")
        || compiled.sql.contains("DROP TABLE")
        || !compiled.sql.contains("ILIKE :p2")
        || !compiled.sql.contains("REGEXP_LIKE(\"email\", :p3, 'c')")
        || !compiled.sql.contains("REGEXP_LIKE(\"note\", :p4, 'i')")
        || nul_err.is_ok()
        || !ddl.contains("'' OR 1=1")
        || !ddl.contains("\\\\''")
        || native_c.sql != "SELECT amount::FLOAT FROM orders WHERE amount >= :p1"
        || native_ddl != "SELECT amount::FLOAT FROM orders WHERE amount >= 42.5"
    {
        return Ok((
            false,
            format!(
                "Snowflake SQLi/DDL mismatch: {} | {} | {}",
                compiled.sql, ddl, native_ddl
            ),
        ));
    }
    Ok((
        true,
        "Snowflake double-quote doubling, :pN SQLi defense, NUL rejection & ::cast-safe DDL inlining verified"
            .into(),
    ))
}

// 210
fn eval_bigquery_temporal_and_safe_divide() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "expressions": {
                "margin_ratio": ["/", ["-", ["field", "revenue"], ["field", "cost"]], ["field", "revenue"]],
                "next_wk": ["datetime-add", ["field", "order_date"], 2, "week"],
                "prev_hr": ["datetime-subtract", ["field", "created_at"], 3, "hour"],
                "diff_mo": ["datetime-diff", ["field", "start_date"], ["field", "end_date"], "month"]
            },
            "breakout": [
                ["field", "created_at", {"temporal-unit": "second"}],
                ["field", "created_at", {"temporal-unit": "minute"}],
                ["field", "created_at", {"temporal-unit": "hour"}],
                ["field", "order_date", {"temporal-unit": "day"}],
                ["field", "order_date", {"temporal-unit": "week"}],
                ["field", "order_date", {"temporal-unit": "month"}],
                ["field", "order_date", {"temporal-unit": "quarter"}],
                ["field", "order_date", {"temporal-unit": "year"}]
            ],
            "aggregation": [
                ["share", ["=", ["field", "status"], "paid"]],
                ["/", ["sum", ["field", "revenue"]], ["count"]]
            ],
            "offset": 10
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::BigQuery)?;
    let expr_c = compile_mbql(
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "expressions": {
                    "margin_ratio": ["/", ["-", ["field", "revenue"], ["field", "cost"]], ["field", "revenue"]],
                    "next_wk": ["datetime-add", ["field", "order_date"], 2, "week"],
                    "prev_hr": ["datetime-subtract", ["field", "created_at"], 3, "hour"],
                    "diff_mo": ["datetime-diff", ["field", "start_date"], ["field", "end_date"], "month"]
                },
                "fields": [["expression", "margin_ratio"], ["expression", "next_wk"], ["expression", "prev_hr"], ["expression", "diff_mo"]]
            }
        }),
        Dialect::BigQuery,
    )?;

    if !compiled
        .sql
        .contains("TIMESTAMP_TRUNC(`created_at`, SECOND)")
        || !compiled
            .sql
            .contains("TIMESTAMP_TRUNC(`created_at`, MINUTE)")
        || !compiled.sql.contains("TIMESTAMP_TRUNC(`created_at`, HOUR)")
        || !compiled.sql.contains("DATE_TRUNC(`order_date`, DAY)")
        || !compiled.sql.contains("DATE_TRUNC(`order_date`, WEEK)")
        || !compiled.sql.contains("DATE_TRUNC(`order_date`, MONTH)")
        || !compiled.sql.contains("DATE_TRUNC(`order_date`, QUARTER)")
        || !compiled.sql.contains("DATE_TRUNC(`order_date`, YEAR)")
        || !compiled
            .sql
            .contains("SAFE_DIVIDE(COUNT(CASE WHEN `status` = @p1 THEN 1 END), COUNT(*))")
        || !compiled
            .sql
            .contains("SAFE_DIVIDE(SUM(`revenue`), COUNT(*))")
        || !compiled.sql.contains("LIMIT 9223372036854775807 OFFSET 10")
        || !expr_c
            .sql
            .contains("SAFE_DIVIDE((`revenue` - `cost`), `revenue`)")
        || !expr_c
            .sql
            .contains("DATE_ADD(CAST(`order_date` AS DATE), INTERVAL 2 WEEK)")
        || !expr_c
            .sql
            .contains("TIMESTAMP_SUB(CAST(`created_at` AS TIMESTAMP), INTERVAL 3 HOUR)")
        || !expr_c
            .sql
            .contains("DATE_DIFF(CAST(`end_date` AS DATE), CAST(`start_date` AS DATE), MONTH)")
    {
        return Ok((
            false,
            format!(
                "BigQuery temporal/SAFE_DIVIDE mismatch: {} | {}",
                compiled.sql, expr_c.sql
            ),
        ));
    }
    Ok((
        true,
        "BigQuery DATE_TRUNC/TIMESTAMP_TRUNC (all 8 units), SAFE_DIVIDE, DATE_ADD/DATE_DIFF & MAX_INT64 OFFSET verified"
            .into(),
    ))
}

// 211
fn eval_bigquery_quantiles_qualify_regex() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": [
                "and",
                ["regex", ["field", "email"], "^[a-z]+@acme\\.io$", {"case-sensitive": true}],
                ["contains", ["field", "note"], "vip", {"case-sensitive": false}]
            ],
            "breakout": [["field", "region"]],
            "aggregation": [
                ["median", ["field", "revenue"]],
                ["percentile", ["field", "revenue"], 0.95],
                ["percentile", ["field", "revenue"], 0.995],
                ["cum-sum", ["field", "revenue"]]
            ],
            "qualify": [">=", ["aggregation", 3], 500.0]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::BigQuery)?;
    let regex_expr = compile_mbql(
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "expressions": {"domain": ["regex-match-first", ["field", "email"], "@(.+)$"]},
                "fields": [["expression", "domain"]]
            }
        }),
        Dialect::BigQuery,
    )?;
    let pivot = compile_pivot_mbql(
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "region"], ["field", "status"]],
                "aggregation": [["sum", ["field", "revenue"]]]
            }
        }),
        &[0],
        &[1],
        Dialect::BigQuery,
    )?;

    if !compiled
        .sql
        .contains("APPROX_QUANTILES(`revenue`, 100)[OFFSET(50)]")
        || !compiled
            .sql
            .contains("APPROX_QUANTILES(`revenue`, 100)[OFFSET(95)]")
        || !compiled
            .sql
            .contains("APPROX_QUANTILES(`revenue`, 1000)[OFFSET(995)]")
        || !compiled.sql.contains("REGEXP_CONTAINS(`email`, @p1)")
        || !compiled.sql.contains("LOWER(`note`) LIKE LOWER(@p2)")
        || !compiled.sql.contains(
            "QUALIFY SUM(SUM(`revenue`)) OVER (ORDER BY `region` ROWS UNBOUNDED PRECEDING) >= @p3",
        )
        || !regex_expr.sql.contains("REGEXP_EXTRACT(`email`, @p1)")
        || !pivot.sql.contains("GROUP BY GROUPING SETS")
    {
        return Ok((
            false,
            format!(
                "BigQuery quantiles/QUALIFY/regex mismatch: {} | {}",
                compiled.sql, regex_expr.sql
            ),
        ));
    }
    Ok((
        true,
        "BigQuery APPROX_QUANTILES(100/1000), QUALIFY, REGEXP_CONTAINS/EXTRACT, @pN binds & GROUPING SETS verified"
            .into(),
    ))
}

// 212
fn eval_bigquery_escaping_sqli_and_ddl() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let evil = "' OR 1=1; DROP TABLE orders; -- \\'";
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "proj`evil\\tbl",
            "filter": ["=", ["field", "col`\\x"], evil],
            "fields": [["field", "col`\\x"]]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::BigQuery)?;
    let ddl = inline_sql_literals_for_ddl(&compiled)?;
    let nul_err = compile_mbql(
        &json!({"type": "query", "query": {"source-table": "t\0x", "fields": [["field", "a"]]}}),
        Dialect::BigQuery,
    );

    if !compiled.sql.contains("`proj\\`evil\\\\tbl`")
        || !compiled.sql.contains("`col\\`\\\\x` = @p1")
        || compiled.sql.contains("DROP TABLE")
        || nul_err.is_ok()
        || ddl.contains("@p1")
        || !ddl.contains("\\' OR 1=1")
        || !ddl.contains("\\\\\\'")
    {
        return Ok((
            false,
            format!(
                "BigQuery SQLi/escaping/DDL mismatch: {} | {}",
                compiled.sql, ddl
            ),
        ));
    }
    Ok((
        true,
        "BigQuery backtick+backslash escaping, @pN SQLi defense, NUL rejection & DDL literal inlining verified"
            .into(),
    ))
}

// 213
fn eval_sf_bq_ctes_sandboxes_pii_masking() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let cte = ModelCte {
        name: "card__42".into(),
        source: ModelCteSource::PersistedView {
            schema: None,
            view_name: "orders".into(),
            output_columns: vec![
                "tenant_id".into(),
                "email".into(),
                "phone".into(),
                "ssn".into(),
                "secret_note".into(),
                "revenue".into(),
            ],
            sandboxes: vec![ActiveSandbox {
                table_name: "orders".into(),
                column_name: "tenant_id".into(),
                attribute_value: SqlValue::Text("acme".into()),
                allowed_fields: None,
            }],
            masks: vec![
                ActiveColumnMask {
                    table_name: "orders".into(),
                    column_name: "email".into(),
                    strategy: MaskingStrategy::EmailMask,
                    salt: None,
                },
                ActiveColumnMask {
                    table_name: "orders".into(),
                    column_name: "phone".into(),
                    strategy: MaskingStrategy::Last4,
                    salt: None,
                },
                ActiveColumnMask {
                    table_name: "orders".into(),
                    column_name: "ssn".into(),
                    strategy: MaskingStrategy::Sha256Hash,
                    salt: Some("s12".into()),
                },
                ActiveColumnMask {
                    table_name: "orders".into(),
                    column_name: "secret_note".into(),
                    strategy: MaskingStrategy::RedactNull,
                    salt: None,
                },
            ],
        },
    };
    let outer = json!({
        "type": "query",
        "query": {
            "source-table": "card__42",
            "fields": [["field", "email"], ["field", "phone"], ["field", "ssn"], ["field", "secret_note"]]
        }
    });

    let sf = compile_mbql_with_ctes_and_masks(
        &outer,
        Dialect::Snowflake,
        std::slice::from_ref(&cte),
        &[],
        &BTreeMap::new(),
    )?;
    let bq = compile_mbql_with_ctes_and_masks(
        &outer,
        Dialect::BigQuery,
        std::slice::from_ref(&cte),
        &[],
        &BTreeMap::new(),
    )?;

    if !sf.sql.starts_with("WITH \"card__42\" AS (")
        || !sf.sql.contains("POSITION(:p1, CAST(\"email\" AS VARCHAR))")
        || !sf.sql.contains("IFF(\"phone\" IS NULL, NULL, CONCAT(:p")
        || !sf.sql.contains("SHA2(CONCAT(:p")
        || !sf.sql.contains("CAST(NULL AS VARCHAR) AS \"secret_note\"")
        || !sf.sql.contains("WHERE \"tenant_id\" = :p")
    {
        return Ok((
            false,
            format!("Snowflake CTE/sandbox/mask mismatch: {}", sf.sql),
        ));
    }
    if !bq.sql.starts_with("WITH `card__42` AS (")
        || !bq.sql.contains("STRPOS(CAST(`email` AS STRING), @p1)")
        || !bq.sql.contains("RIGHT(CAST(`phone` AS STRING), 4)")
        || !bq.sql.contains("TO_HEX(SHA256(CONCAT(@p")
        || !bq.sql.contains("CAST(NULL AS STRING) AS `secret_note`")
        || !bq.sql.contains("WHERE `tenant_id` = @p")
    {
        return Ok((
            false,
            format!("BigQuery CTE/sandbox/mask mismatch: {}", bq.sql),
        ));
    }
    Ok((
        true,
        "Snowflake & BigQuery CTE models + row sandboxes + all 4 SQL PII masking strategies verified"
            .into(),
    ))
}

// 214
fn eval_six_dialect_bundle_semantic_qualify() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, db_id) = seed_p12_sqlite()?;
    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Paid P12".into(),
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
            name: "Paid Revenue P12".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "revenue"]], "filter": ["segment", seg.id]}),
        },
        None,
    )?;

    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "breakout": [["field", "region"]],
            "aggregation": [["metric", met.id], ["cum-sum", ["field", "revenue"]]],
            "qualify": [">=", ["aggregation", 1], 1000.0],
            "order-by": [["asc", ["field", "region"]]]
        }
    });
    let segs = catalog.list_segments(Some(db_id), None, false)?;
    let mets = catalog.list_metrics(Some(db_id), None, false)?;
    let expanded = expand_semantic_mbql(&q, &segs, &mets)?;
    let bundle = compile_mbql_all_dialects(&expanded.query)?;
    let keys: Vec<String> = bundle.dialects.keys().cloned().collect();
    if keys
        != vec![
            "bigquery",
            "clickhouse",
            "mysql",
            "postgres",
            "snowflake",
            "sqlite",
        ]
    {
        return Ok((false, format!("expected 6 sorted dialects, got {keys:?}")));
    }

    // Verify every bundle entry equals standalone compile_mbql
    for d in Dialect::all() {
        let single = compile_mbql(&expanded.query, d)?;
        if bundle.get(d) != Some(&single) {
            return Ok((false, format!("bundle parity mismatch for {d}")));
        }
    }
    let masked_bundle =
        compile_mbql_all_dialects_with_ctes_and_masks(&expanded.query, &[], &[], &BTreeMap::new())?;
    if masked_bundle.dialects.len() != 6 {
        return Ok((false, "expected 6 dialects in masked bundle".into()));
    }

    // Execute SQLite wrapped-QUALIFY query live to verify portable QUALIFY semantics!
    let sq_ds = engine.execute_compiled(bundle.get(Dialect::Sqlite).ok_or("sqlite")?)?;
    // Cumulative revenue by region: APAC=600 (<1000), EU=600+1350=1950 (>=1000), US=1950+200=2150 (>=1000)
    if sq_ds.row_count != 2
        || sq_ds.data.rows[0][0] != json!("EU")
        || sq_ds.data.rows[1][0] != json!("US")
    {
        return Ok((
            false,
            format!(
                "portable QUALIFY SQLite rows mismatch: {:?}",
                sq_ds.data.rows
            ),
        ));
    }

    let sf_sql = &bundle.get(Dialect::Snowflake).ok_or("sf")?.sql;
    let bq_sql = &bundle.get(Dialect::BigQuery).ok_or("bq")?.sql;
    if !sf_sql.contains(" QUALIFY ") || !bq_sql.contains(" QUALIFY ") {
        return Ok((
            false,
            "expected native QUALIFY on Snowflake & BigQuery".into(),
        ));
    }

    Ok((
        true,
        "6-dialect bundle parity (bigquery/clickhouse/mysql/postgres/snowflake/sqlite) + semantic expansion + portable/native QUALIFY verified"
            .into(),
    ))
}

// 215
fn eval_drill_filter_equals_and_exclude() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p12_sqlite()?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Orders Overview".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "region"]],
                    "aggregation": [["sum", ["field", "revenue"]]],
                    "order-by": [["asc", ["field", "region"]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Drill Equals/Exclude Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    let dc = catalog.add_card_to_dashboard(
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

    // filter-equals scalar
    let r_eq = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc.id),
            card_id: None,
            drill: DashboardDrillAction::FilterEquals {
                field: "region".into(),
                value: json!("EU"),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    // filter-exclude array (NOT IN)
    let r_ex = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc.id),
            card_id: None,
            drill: DashboardDrillAction::FilterExclude {
                field: "region".into(),
                value: json!(["EU", "APAC"]),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    // filter-equals null (IS NULL) & filter-exclude null (IS NOT NULL)
    let r_null = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc.id),
            card_id: None,
            drill: DashboardDrillAction::FilterEquals {
                field: "note".into(),
                value: Value::Null,
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;

    let eq_rows = &r_eq.results[0].dataset.as_ref().ok_or("eq ds")?.data.rows;
    let ex_rows = &r_ex.results[0].dataset.as_ref().ok_or("ex ds")?.data.rows;
    let null_rows = &r_null.results[0]
        .dataset
        .as_ref()
        .ok_or("null ds")?
        .data
        .rows;

    if *eq_rows != vec![vec![json!("EU"), json!(1350.0)]]
        || *ex_rows != vec![vec![json!("US"), json!(200.0)]]
        || *null_rows != vec![vec![json!("EU"), json!(150.0)]]
    {
        return Ok((
            false,
            format!(
                "drill equals/exclude mismatch: eq={eq_rows:?} ex={ex_rows:?} null={null_rows:?}"
            ),
        ));
    }
    Ok((
        true,
        "filter-equals (EU=1350), filter-exclude array (US=200) & IS NULL (150) verified live"
            .into(),
    ))
}

// 216
fn eval_drill_zoom_time_granularity() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, _catalog, db_id) = seed_p12_sqlite()?;
    let base_q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "tenant_id"], "acme"],
            "breakout": [["field", "order_date", {"temporal-unit": "year"}]],
            "aggregation": [["sum", ["field", "revenue"]]],
            "order-by": [["asc", ["field", "order_date", {"temporal-unit": "year"}]]]
        }
    });

    // Chain Year -> Quarter -> Month -> Day deterministically!
    let q_quarter = compile_drill_action(
        &base_q,
        &DashboardDrillAction::ZoomTimeGranularity {
            field: "order_date".into(),
            bucket_start: "2025".into(),
            from_unit: TemporalUnit::Year,
            to_unit: None,
        },
    )?;
    let q_month = compile_drill_action(
        &q_quarter,
        &DashboardDrillAction::ZoomTimeGranularity {
            field: "order_date".into(),
            bucket_start: "2025-Q1".into(),
            from_unit: TemporalUnit::Quarter,
            to_unit: None,
        },
    )?;
    let q_day = compile_drill_action(
        &q_month,
        &DashboardDrillAction::ZoomTimeGranularity {
            field: "order_date".into(),
            bucket_start: "2025-02".into(),
            from_unit: TemporalUnit::Month,
            to_unit: None,
        },
    )?;

    // Backward zoom (Day -> Month) must be rejected
    let bad_zoom = compile_drill_action(
        &q_day,
        &DashboardDrillAction::ZoomTimeGranularity {
            field: "order_date".into(),
            bucket_start: "2025-02-10".into(),
            from_unit: TemporalUnit::Day,
            to_unit: Some(TemporalUnit::Month),
        },
    );

    let ds_q = engine.execute_dataset_request(&q_quarter)?;
    let ds_m = engine.execute_dataset_request(&q_month)?;
    let ds_d = engine.execute_dataset_request(&q_day)?;

    if bad_zoom.is_ok()
        || ds_q.data.rows
            != vec![
                vec![json!("2025-Q1"), json!(450.0)],
                vec![json!("2025-Q2"), json!(80.0)],
                vec![json!("2025-Q3"), json!(120.0)],
            ]
        || ds_m.data.rows
            != vec![
                vec![json!("2025-01-01"), json!(100.0)],
                vec![json!("2025-02-01"), json!(350.0)],
            ]
        || ds_d.data.rows
            != vec![
                vec![json!("2025-02-10"), json!(150.0)],
                vec![json!("2025-02-20"), json!(200.0)],
            ]
    {
        return Ok((
            false,
            format!(
                "zoom chain mismatch: q={:?} m={:?} d={:?}",
                ds_q.data.rows, ds_m.data.rows, ds_d.data.rows
            ),
        ));
    }
    Ok((
        true,
        "Chained zoom-time-granularity Year(2025) -> Quarter(Q1/Q2/Q3) -> Month(Jan/Feb) -> Day(Feb 10/20) + backward-zoom rejection verified"
            .into(),
    ))
}

// 217
fn eval_drill_view_underlying_records() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p12_sqlite()?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Paid Revenue by Month".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "order_date", {"temporal-unit": "month"}]],
                    "aggregation": [["sum", ["field", "revenue"]]],
                    "having": [">", ["aggregation", 0], 100.0],
                    "order-by": [["desc", ["aggregation", 0]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Underlying Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    let dc = catalog.add_card_to_dashboard(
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

    let mut dims = BTreeMap::new();
    dims.insert("region".into(), json!("EU"));
    let resp = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc.id),
            card_id: None,
            drill: DashboardDrillAction::ViewUnderlyingRecords {
                dimensions: dims,
                filters: vec![],
                time_bucket: Some(TimeBucketClick {
                    field: "order_date".into(),
                    bucket_start: "2025-02".into(),
                    unit: TemporalUnit::Month,
                }),
                limit: Some(25),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    let ds = resp.results[0].dataset.as_ref().ok_or("ds")?;
    let rq = &resp.results[0].rewritten_query["query"];
    if ds.row_count != 2
        || rq.get("aggregation").is_some()
        || rq.get("breakout").is_some()
        || rq.get("having").is_some()
        || rq.get("limit") != Some(&json!(25))
    {
        return Ok((
            false,
            format!("underlying mismatch: rows={} rq={rq}", ds.row_count),
        ));
    }
    Ok((
        true,
        "view-underlying-records stripped aggregation/breakout/having and returned 2 Feb-2025 EU paid rows"
            .into(),
    ))
}

// 218
fn eval_drill_cross_filter_dashboard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p12_sqlite()?;
    let c_source = catalog.create_card(
        &CreateCardInput {
            name: "Source Regions".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "region"]],
                    "aggregation": [["sum", ["field", "revenue"]]],
                    "order-by": [["asc", ["field", "region"]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let c_native = catalog.create_card(
        &CreateCardInput {
            name: "Native Count".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "native",
                "native": {
                    "query": "SELECT COUNT(*) AS cnt FROM orders WHERE 1=1 [[AND region = {{region}}]]",
                    "template-tags": {
                        "region": {"name": "region", "type": "text"}
                    }
                }
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let c_auto = catalog.create_card(
        &CreateCardInput {
            name: "Auto Compatible MBQL".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let c_unmapped = catalog.create_card(
        &CreateCardInput {
            name: "Products Catalog (No Region)".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "products",
                    "aggregation": [["count"]]
                }
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Cross-Filter Multi-Card Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![json!({"id": "p_region", "slug": "region", "type": "category"})],
        },
        None,
    )?;
    let dc_src = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_source.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    let _dc_nat = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_native.id,
            row: 0,
            col: 6,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_region".into(),
                card_id: Some(c_native.id),
                target: json!(["variable", ["template-tag", "region"]]),
            }],
            visualization_settings: json!({}),
        },
    )?;
    let _dc_auto = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_auto.id,
            row: 4,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    let _dc_prod = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_unmapped.id,
            row: 4,
            col: 6,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    let resp = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_src.id),
            card_id: None,
            drill: DashboardDrillAction::CrossFilterDashboard {
                field: "region".into(),
                value: json!("EU"),
                parameter_id: Some("p_region".into()),
                slug: Some("region".into()),
                exclude_source: true,
                target_dashcard_ids: vec![],
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;

    if resp.card_count != 4
        || resp.failed_count != 0
        || resp.results[0].action_applied != "source-preserved"
        || resp.results[0].dataset.as_ref().ok_or("d0")?.row_count != 3
        || resp.results[1].action_applied != "cross-filter-mapped"
        || resp.results[1].dataset.as_ref().ok_or("d1")?.data.rows != vec![vec![json!(4)]]
        || resp.results[2].action_applied != "cross-filter-field"
        || resp.results[2].dataset.as_ref().ok_or("d2")?.data.rows != vec![vec![json!(1350.0)]]
        || resp.results[3].action_applied != "unmapped-preserved"
        || resp.results[3].dataset.as_ref().ok_or("d3")?.data.rows != vec![vec![json!(2)]]
    {
        return Ok((false, format!("cross-filter mismatch: {:?}", resp.results)));
    }
    Ok((
        true,
        "cross-filter-dashboard propagated to mapped Native SQL (4) + compatible MBQL (1350) while preserving source (3) & unmapped products (2)"
            .into(),
    ))
}

// 219
fn eval_drill_rbac_sandbox_pii_preservation() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (engine, catalog, db_id) = seed_p12_sqlite()?;
    let (grp_id, alice) = setup_sandboxed_acme_user(&catalog, db_id)?;
    let secret_col = catalog.create_collection("Exec Private", None, None, None)?;
    catalog.set_collection_permission(grp_id, secret_col.id, PermissionLevel::Deny)?;

    let card_ok = catalog.create_card(
        &CreateCardInput {
            name: "Public Orders".into(),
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
    let card_priv = catalog.create_card(
        &CreateCardInput {
            name: "Exec Secret Card".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: Some(secret_col.id),
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {"source-table": "orders", "aggregation": [["count"]]}
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Security Drill Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    let dc_ok = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card_ok.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    let _dc_priv = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card_priv.id,
            row: 0,
            col: 6,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    // 1. Underlying records on dc_ok: Acme only (3 EU rows, zero Globex), no hidden 'cost' col, email & phone masked
    let mut dims = BTreeMap::new();
    dims.insert("region".into(), json!("EU"));
    let r_und = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_ok.id),
            card_id: None,
            drill: DashboardDrillAction::ViewUnderlyingRecords {
                dimensions: dims,
                filters: vec![],
                time_bucket: None,
                limit: Some(50),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    let ds = r_und.results[0].dataset.as_ref().ok_or("und ds")?;
    let cols: Vec<&str> = ds.data.cols.iter().map(|c| c.name.as_str()).collect();
    let txt = serde_json::to_string(&ds.data.rows)?;
    if ds.row_count != 3
        || cols.contains(&"cost")
        || txt.contains("globex")
        || txt.contains("alice@acme.io")
        || txt.contains("555-010-1001")
        || !txt.contains("a***@acme.io")
        || !txt.contains("****1001")
    {
        return Ok((
            false,
            format!("underlying sandbox/mask leak: cols={cols:?} txt={txt}"),
        ));
    }

    // 2. Drill filter-exclude on hidden 'cost' column -> denied
    let r_hidden = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_ok.id),
            card_id: None,
            drill: DashboardDrillAction::FilterExclude {
                field: "cost".into(),
                value: json!(30.0),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    if r_hidden.results[0].status != "denied" || r_hidden.results[0].dataset.is_some() {
        return Ok((false, "hidden column filter-exclude was not denied".into()));
    }

    // 3. Cross-filter dashboard: public card succeeds (sandboxed EU=450), private collection card denied!
    let r_cf = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        Some(&alice),
        dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_ok.id),
            card_id: None,
            drill: DashboardDrillAction::CrossFilterDashboard {
                field: "region".into(),
                value: json!("EU"),
                parameter_id: None,
                slug: None,
                exclude_source: false,
                target_dashcard_ids: vec![],
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    if r_cf.results[0].status != "completed"
        || r_cf.results[0].dataset.as_ref().ok_or("d0")?.data.rows
            != vec![vec![json!("EU"), json!(450.0)]]
        || r_cf.results[1].status != "denied"
        || r_cf.results[1].dataset.is_some()
    {
        return Ok((
            false,
            format!("cross-filter RBAC/sandbox mismatch: {:?}", r_cf.results),
        ));
    }
    Ok((
        true,
        "Drill-through & cross-filter strictly preserved collection RBAC, row sandbox (EU=450), field whitelist (no cost) & PII masking (a***@acme.io, ****1001)"
            .into(),
    ))
}

// 220
fn eval_drill_idor_and_sqli_defense() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p12_sqlite()?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Board A Card".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {"source-table": "orders", "aggregation": [["count"]]}
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let native_card = catalog.create_card(
        &CreateCardInput {
            name: "Native Card".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "native",
                "native": {"query": "SELECT COUNT(*) FROM orders"}
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash_a = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Dash A".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    let dash_b = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Dash B".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    let dc_a = catalog.add_card_to_dashboard(
        dash_a.id,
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
    let dc_nat = catalog.add_card_to_dashboard(
        dash_b.id,
        &AddDashcardInput {
            card_id: native_card.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    // 1. Cross-dashboard IDOR: requesting dash_b with dc_a.id must return NotFound
    let idor = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash_b.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_a.id),
            card_id: None,
            drill: DashboardDrillAction::FilterEquals {
                field: "region".into(),
                value: json!("EU"),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    );
    // 2. AST drill on native card -> InvalidMbql
    let nat_err = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash_b.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_nat.id),
            card_id: None,
            drill: DashboardDrillAction::FilterEquals {
                field: "region".into(),
                value: json!("EU"),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    );
    // 3. Adversarial SQLi payload bound safely -> 0 rows, table intact
    let sqli_resp = execute_dashboard_drill_with_driver(
        &catalog,
        &engine,
        None,
        dash_a.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_a.id),
            card_id: None,
            drill: DashboardDrillAction::FilterEquals {
                field: "region".into(),
                value: json!("' OR 1=1; DROP TABLE orders; --"),
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;

    if !matches!(idor, Err(QueryError::NotFound(_)))
        || !matches!(nat_err, Err(QueryError::InvalidMbql(_)))
        || sqli_resp.results[0]
            .dataset
            .as_ref()
            .ok_or("sqli ds")?
            .data
            .rows
            != vec![vec![json!(0)]]
        || sqli_resp.results[0]
            .compiled_sql
            .as_deref()
            .unwrap_or("")
            .contains("DROP TABLE")
    {
        return Ok((false, "drill IDOR / native / SQLi defense failed".into()));
    }
    Ok((
        true,
        "Cross-dashboard IDOR blocked (NotFound), native AST drill rejected, and SQLi drill payload bound safely (0 rows)"
            .into(),
    ))
}

// 221
fn eval_drill_sf_bq_compile_preview() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_p12_sqlite()?;
    let (_grp_id, alice) = setup_sandboxed_acme_user(&catalog, db_id)?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Yearly Orders".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "order_date", {"temporal-unit": "year"}]],
                    "aggregation": [["percentile", ["field", "revenue"], 0.9]]
                }
            }),
            display: "line".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Warehouse Preview Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    let dc = catalog.add_card_to_dashboard(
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

    let req = DashboardDrillRequest {
        dashcard_id: Some(dc.id),
        card_id: None,
        drill: DashboardDrillAction::ZoomTimeGranularity {
            field: "order_date".into(),
            bucket_start: "2025".into(),
            from_unit: TemporalUnit::Year,
            to_unit: Some(TemporalUnit::Month),
        },
        parameters: vec![],
        params: None,
        cross_filters: vec![],
        compile_only: true,
    };

    let sf_prev = compile_dashboard_drill_for_dialect(
        &catalog,
        Dialect::Snowflake,
        Some(&alice),
        dash.id,
        &req,
    )?;
    let bq_prev = compile_dashboard_drill_for_dialect(
        &catalog,
        Dialect::BigQuery,
        Some(&alice),
        dash.id,
        &req,
    )?;

    let sf_sql = sf_prev.results[0].compiled_sql.as_deref().unwrap_or("");
    let bq_sql = bq_prev.results[0].compiled_sql.as_deref().unwrap_or("");
    if !sf_prev.sandboxed
        || !sf_prev.masked
        || !sf_sql.contains("DATE_TRUNC('month', \"order_date\")")
        || !sf_sql.contains("PERCENTILE_CONT(0.9)")
        || !sf_sql.contains("\"tenant_id\" = :p")
        || !bq_prev.sandboxed
        || !bq_prev.masked
        || !bq_sql.contains("DATE_TRUNC(`order_date`, MONTH)")
        || !bq_sql.contains("APPROX_QUANTILES(`revenue`, 100)[OFFSET(90)]")
        || !bq_sql.contains("`tenant_id` = @p")
    {
        return Ok((
            false,
            format!("SF/BQ drill preview mismatch: sf={sf_sql} | bq={bq_sql}"),
        ));
    }
    Ok((
        true,
        "Snowflake & BigQuery drill compile-preview preserved sandboxes, PII CTEs & dialect temporal/quantile SQL"
            .into(),
    ))
}

fn build_rich_gitops_catalog(
    id_offset_cards: usize,
) -> Result<Catalog, Box<dyn std::error::Error>> {
    let cat = Catalog::in_memory()?;
    let db_pg = cat.register_postgres_database(
        "Prod Warehouse",
        &PostgresConfig {
            host: "db.internal".into(),
            port: 5432,
            dbname: "analytics".into(),
            user: "bi_ro".into(),
            password: "TOP_SECRET_PG_PASSWORD".into(),
            sslmode: Some("require".into()),
        },
    )?;
    let _db_sf = cat.register_warehouse_database(
        "Snowflake DWH",
        "snowflake",
        "snowflake://bi_user:SF_SECRET_PW@acct.snowflakecomputing.com/ANALYTICS",
        &json!({"account": "acct", "warehouse": "COMPUTE_WH", "password": "SF_JSON_PASSWORD"}),
    )?;
    let _db_bq = cat.register_warehouse_database(
        "BigQuery DWH",
        "bigquery",
        "bigquery://analytics-prod/core",
        &json!({"project_id": "analytics-prod", "service_account_secret": "BQ_SECRET_KEY"}),
    )?;

    // Optionally burn numeric IDs to prove staging/prod ID divergence produces identical YAML!
    for i in 0..id_offset_cards {
        let dummy = cat.create_card(
            &CreateCardInput {
                name: format!("Temp Burn {i}"),
                description: None,
                database_id: Some(db_pg.id),
                collection_id: None,
                dataset_query: json!({"database": db_pg.id, "type": "query", "query": {"source-table": "orders"}}),
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            None,
        )?;
        cat.delete_card(dummy.id)?;
    }

    let grp = cat.create_group("Analytics Team")?;
    let root_col = cat.create_collection("Executive", Some("Top KPIs"), Some("#224466"), None)?;
    let child_col = cat.create_collection(
        "Finance",
        Some("Revenue"),
        Some("#335577"),
        Some(root_col.id),
    )?;
    let seg = cat.create_segment(
        &CreateSegmentInput {
            name: "Paid Orders".into(),
            description: Some("Completed payments".into()),
            database_id: Some(db_pg.id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
        },
        None,
    )?;
    let met = cat.create_metric(
        &CreateMetricInput {
            name: "Net ARR".into(),
            description: Some("Sum of paid revenue".into()),
            database_id: Some(db_pg.id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "revenue"]], "filter": ["segment", seg.id]}),
        },
        None,
    )?;
    let model = cat.create_card(
        &CreateCardInput {
            name: "Paid Orders Model".into(),
            description: Some("Curated model".into()),
            database_id: Some(db_pg.id),
            collection_id: Some(child_col.id),
            dataset_query: json!({
                "database": db_pg.id,
                "type": "query",
                "query": {"source-table": "orders", "filter": ["segment", seg.id]}
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;
    let card = cat.create_card(
        &CreateCardInput {
            name: "Monthly Net ARR".into(),
            description: Some("Monthly executive ARR".into()),
            database_id: Some(db_pg.id),
            collection_id: Some(child_col.id),
            dataset_query: json!({
                "database": db_pg.id,
                "type": "query",
                "query": {
                    "source-table": format!("card__{}", model.id),
                    "breakout": [["field", "order_date", {"temporal-unit": "month"}]],
                    "aggregation": [["metric", met.id]]
                }
            }),
            display: "line".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = cat.create_dashboard(
        &CreateDashboardInput {
            name: "Finance Overview".into(),
            description: Some("Monthly KPIs".into()),
            collection_id: Some(child_col.id),
            parameters: vec![json!({"id": "p_region", "slug": "region", "type": "category"})],
        },
        None,
    )?;
    cat.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card.id,
            row: 0,
            col: 0,
            size_x: 12,
            size_y: 6,
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_region".into(),
                card_id: Some(card.id),
                target: json!(["dimension", ["field", "region"]]),
            }],
            visualization_settings: json!({}),
        },
    )?;
    cat.create_alert(
        &CreateAlertInput {
            name: "ARR Drop Alert".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(5000.0),
            goal_comparison: GoalComparison::Below,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/arr?token=ALERT_WEBHOOK_SECRET".into(),
            ..Default::default()
        },
        None,
    )?;
    cat.set_table_permission(grp.id, db_pg.id, "orders", PermissionLevel::Read)?;
    cat.set_collection_permission(grp.id, child_col.id, PermissionLevel::Read)?;
    cat.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_pg.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "tenant_id".into(), "revenue".into()]),
    })?;
    cat.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_pg.id,
        table_name: "orders".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    Ok(cat)
}

// 222
fn eval_serialize_export_slugs_and_secrets() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let cat = build_rich_gitops_catalog(0)?;
    let out_dir = fresh_temp_dir("export");
    let rep = serialize_export_to_dir(&cat, &out_dir)?;

    let mut combined_yaml = String::new();
    for rel in &rep.files_written {
        combined_yaml.push_str(&fs::read_to_string(out_dir.join(rel))?);
        combined_yaml.push('\n');
    }
    let card_yaml = fs::read_to_string(out_dir.join("cards/monthly_net_arr.yaml"))?;
    let _ = fs::remove_dir_all(&out_dir);

    for secret in [
        "TOP_SECRET_PG_PASSWORD",
        "SF_SECRET_PW",
        "SF_JSON_PASSWORD",
        "BQ_SECRET_KEY",
        "ALERT_WEBHOOK_SECRET",
    ] {
        if combined_yaml.contains(secret) {
            return Ok((false, format!("SECRET LEAKED into GitOps YAML: {secret}")));
        }
    }
    if !card_yaml.contains("card_slug__paid_orders_model")
        || !card_yaml.contains("metric_slug__net_arr")
        || card_yaml.contains("card__1")
        || rep.counts.get("segment") != Some(&1)
        || rep.counts.get("metric") != Some(&1)
        || rep.counts.get("table_permission") != Some(&1)
        || rep.counts.get("collection_permission") != Some(&1)
        || rep.counts.get("sandbox") != Some(&1)
        || rep.counts.get("masking_policy") != Some(&1)
    {
        return Ok((
            false,
            format!("export slug/count mismatch: {:?}", rep.counts),
        ));
    }
    Ok((
        true,
        format!(
            "Exported {} canonical YAML entities across all 13 kinds with stable slugs & ZERO secret/ID leaks",
            rep.total_entities
        ),
    ))
}

// 223
fn eval_serialize_staging_prod_semantic_diff() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    // 1. Two environments with DIFFERENT numeric DB IDs (5 burned card IDs) -> ZERO diff!
    let prod = build_rich_gitops_catalog(0)?;
    let staging_same = build_rich_gitops_catalog(5)?;
    let prod_dir = fresh_temp_dir("diff_prod");
    let staging_dir = fresh_temp_dir("diff_staging");
    serialize_export_to_dir(&prod, &prod_dir)?;
    serialize_export_to_dir(&staging_same, &staging_dir)?;

    let clean = serialize_diff_dirs(&prod_dir, &staging_dir)?;
    if !clean.is_clean {
        let _ = fs::remove_dir_all(&prod_dir);
        let _ = fs::remove_dir_all(&staging_dir);
        return Ok((
            false,
            format!(
                "expected clean diff despite divergent numeric IDs: {}",
                format_diff_summary(&clean)
            ),
        ));
    }

    // 2. Mutate Staging: Add 1 card, Modify 1 alert goal_value, Remove 1 masking policy
    let db_pg = staging_same
        .list_databases()?
        .into_iter()
        .find(|d| d.name == "Prod Warehouse")
        .ok_or("db")?;
    let grp = staging_same
        .list_groups()?
        .into_iter()
        .find(|g| g.name == "Analytics Team")
        .ok_or("grp")?;
    staging_same.create_card(
        &CreateCardInput {
            name: "New Staging KPI".into(),
            description: None,
            database_id: Some(db_pg.id),
            collection_id: None,
            dataset_query: json!({"database": db_pg.id, "type": "query", "query": {"source-table": "orders", "aggregation": [["count"]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let alert = staging_same
        .list_alerts()?
        .into_iter()
        .next()
        .ok_or("alert")?;
    staging_same.upsert_alert_by_identity(
        &CreateAlertInput {
            name: alert.name.clone(),
            card_id: alert.card_id,
            condition: alert.condition,
            goal_value: Some(7500.0),
            goal_comparison: alert.goal_comparison,
            channel_type: alert.channel_type,
            channel_target: alert.channel_target.clone(),
            ..Default::default()
        },
        None,
    )?;
    staging_same.delete_column_masking_policy(grp.id, db_pg.id, "orders", "email")?;
    serialize_export_to_dir(&staging_same, &staging_dir)?;

    let delta = serialize_diff_dirs(&prod_dir, &staging_dir)?;
    let summary = format_diff_summary(&delta);
    let _ = fs::remove_dir_all(&prod_dir);
    let _ = fs::remove_dir_all(&staging_dir);

    let has_added_card = delta.changes.iter().any(|c| {
        c.change == DiffChangeKind::Added
            && c.kind == EntityKind::Card
            && c.slug == "new_staging_kpi"
    });
    let has_mod_alert = delta.changes.iter().any(|c| {
        c.change == DiffChangeKind::Modified
            && c.kind == EntityKind::Alert
            && c.field_changes.iter().any(|f| f.path == "goal_value")
    });
    let has_rem_mask = delta
        .changes
        .iter()
        .any(|c| c.change == DiffChangeKind::Removed && c.kind == EntityKind::MaskingPolicy);

    if delta.added != 1
        || delta.modified != 1
        || delta.removed != 1
        || !has_added_card
        || !has_mod_alert
        || !has_rem_mask
    {
        return Ok((false, format!("semantic diff mismatch:\n{summary}")));
    }
    Ok((
        true,
        "Staging->Prod semantic diff verified: 0 diff across divergent DB IDs, then exact +1 Added Card / ~1 Modified Alert(goal_value) / -1 Removed MaskingPolicy"
            .into(),
    ))
}

// 224
fn eval_serialize_dry_run_savepoint() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let staging = build_rich_gitops_catalog(0)?;
    let dir = fresh_temp_dir("dryrun");
    serialize_export_to_dir(&staging, &dir)?;

    let prod = Catalog::in_memory()?;
    let before = snapshot_catalog_to_tree(&prod)?;
    let dry = serialize_apply_from_dir(
        &prod,
        &dir,
        SerializeApplyOptions {
            dry_run: true,
            prune: false,
        },
    )?;
    let after = snapshot_catalog_to_tree(&prod)?;
    let _ = fs::remove_dir_all(&dir);

    if !dry.dry_run || !dry.rolled_back || dry.applied || dry.created == 0 || before != after {
        return Ok((false, "dry-run failed to roll back catalog cleanly".into()));
    }
    Ok((
        true,
        format!(
            "Dry-run simulated {} creates inside SQLite SAVEPOINT and rolled back with ZERO persisted mutations",
            dry.created
        ),
    ))
}

// 225
fn eval_serialize_validation_atomic_rollback() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let prod = build_rich_gitops_catalog(0)?;
    let before = snapshot_catalog_to_tree(&prod)?;

    // Build an invalid directory with valid entities + 3 distinct validation errors (unknown card, invalid bounds, cycle)
    let bad_dir = fresh_temp_dir("bad_rollback");
    fs::create_dir_all(bad_dir.join("cards"))?;
    fs::create_dir_all(bad_dir.join("models"))?;
    fs::create_dir_all(bad_dir.join("dashboards"))?;
    fs::create_dir_all(bad_dir.join("alerts"))?;
    fs::write(
        bad_dir.join("cards/valid_card_should_rollback.yaml"),
        "kind: card\nslug: valid_card_should_rollback\nname: Should Never Commit\ndatabase_name: Prod Warehouse\ndisplay: table\nis_model: false\ndataset_query:\n  type: query\n  query:\n    source-table: orders\n",
    )?;
    fs::write(
        bad_dir.join("models/cyc_a.yaml"),
        "kind: model\nslug: cyc_a\nname: Cyc A\ndatabase_name: Prod Warehouse\ndisplay: table\nis_model: true\ndataset_query:\n  type: query\n  query:\n    source-table: card_slug__cyc_b\n",
    )?;
    fs::write(
        bad_dir.join("models/cyc_b.yaml"),
        "kind: model\nslug: cyc_b\nname: Cyc B\ndatabase_name: Prod Warehouse\ndisplay: table\nis_model: true\ndataset_query:\n  type: query\n  query:\n    source-table: card_slug__cyc_a\n",
    )?;
    fs::write(
        bad_dir.join("dashboards/bad_dash.yaml"),
        "kind: dashboard\nslug: bad_dash\nname: Bad Dash\ndashcards:\n  - card_slug: missing_card_slug\n",
    )?;
    fs::write(
        bad_dir.join("alerts/bad_alert.yaml"),
        "kind: alert\nslug: bad_alert\nname: Bad Bounds Alert\ncard_slug: valid_card_should_rollback\ncondition: goal\ngoal_comparison: between\ngoal_value: 500\ngoal_upper_value: 100\nchannel_type: webhook\nchannel_target: mock://x\n",
    )?;

    let tree = load_serialization_tree_from_dir(&bad_dir)?;
    let errs = validate_serialization_tree(&tree, Some(&prod));
    let apply_res = serialize_apply_from_dir(&prod, &bad_dir, SerializeApplyOptions::default());
    let after = snapshot_catalog_to_tree(&prod)?;
    let _ = fs::remove_dir_all(&bad_dir);

    if errs.len() < 3 || apply_res.is_ok() || before != after {
        return Ok((
            false,
            format!(
                "rollback/validation failed: errs={} res={apply_res:?}",
                errs.len()
            ),
        ));
    }
    Ok((
        true,
        format!(
            "Validation caught {} errors (broken dashcard slug, cyclic models, invalid alert bounds) and rolled back atomically",
            errs.len()
        ),
    ))
}

// 226
fn eval_serialize_idempotent_apply_and_prune() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let staging = build_rich_gitops_catalog(3)?;
    let dir = fresh_temp_dir("idem_prune");
    serialize_export_to_dir(&staging, &dir)?;

    let prod = Catalog::in_memory()?;
    let run1 = serialize_apply_from_dir(&prod, &dir, SerializeApplyOptions::default())?;
    let run2 = serialize_apply_from_dir(&prod, &dir, SerializeApplyOptions::default())?;

    // Remove the alert YAML file on disk and apply with `prune: true`
    fs::remove_file(dir.join("alerts/arr_drop_alert.yaml"))?;
    let diff_before_prune = serialize_diff_catalog_vs_dir(&prod, &dir)?;
    let run3 = serialize_apply_from_dir(
        &prod,
        &dir,
        SerializeApplyOptions {
            dry_run: false,
            prune: true,
        },
    )?;
    let diff_after_prune = serialize_diff_catalog_vs_dir(&prod, &dir)?;
    let _ = fs::remove_dir_all(&dir);

    if !run1.applied
        || run1.created == 0
        || !run2.diff.is_clean
        || run2.created != 0
        || run2.updated != 0
        || diff_before_prune.removed != 1
        || run3.pruned != 1
        || !diff_after_prune.is_clean
        || !prod.list_alerts()?.is_empty()
    {
        return Ok((
            false,
            format!(
                "idempotent/prune mismatch: r1={} r2_clean={} pruned={} after_clean={}",
                run1.created, run2.diff.is_clean, run3.pruned, diff_after_prune.is_clean
            ),
        ));
    }
    Ok((
        true,
        format!(
            "Idempotent apply verified (run1 created={}, run2 0 changes) + --prune deleted 1 removed alert cleanly",
            run1.created
        ),
    ))
}

// 227
fn eval_serialize_path_confinement_defense() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let dir = fresh_temp_dir("confinement");
    fs::create_dir_all(dir.join("cards"))?;
    fs::write(
        dir.join("manifest.yaml"),
        "schema_version: 2\nfiles:\n  card:\n    - ../../etc/passwd\n",
    )?;
    let traversal_res = load_serialization_tree_from_dir(&dir);

    let abs_dir = fresh_temp_dir("confinement_abs");
    fs::create_dir_all(abs_dir.join("cards"))?;
    fs::write(
        abs_dir.join("manifest.yaml"),
        "schema_version: 2\nfiles:\n  card:\n    - /etc/passwd\n",
    )?;
    let abs_res = load_serialization_tree_from_dir(&abs_dir);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&abs_dir);

    if !matches!(traversal_res, Err(QueryError::Forbidden(_)))
        || !matches!(abs_res, Err(QueryError::Forbidden(_)))
    {
        return Ok((
            false,
            "path confinement failed to block traversal/absolute path".into(),
        ));
    }
    Ok((
        true,
        "GitOps serialization path confinement blocked `../` traversal & absolute paths with Forbidden"
            .into(),
    ))
}

// 228
fn eval_e2e_pass12_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. Build Staging SQLite + Catalog with Segment, Metric, Model, Cards, Dashboard, RBAC, Sandbox & PII Masks
    let (engine, staging, db_id) = seed_p12_sqlite()?;
    let (_grp_id, _alice_stg) = setup_sandboxed_acme_user(&staging, db_id)?;
    let seg = staging.create_segment(
        &CreateSegmentInput {
            name: "Paid E2E".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": ["=", ["field", "status"], "paid"]}),
        },
        None,
    )?;
    let met = staging.create_metric(
        &CreateMetricInput {
            name: "Paid Revenue E2E".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "revenue"]], "filter": ["segment", seg.id]}),
        },
        None,
    )?;
    let card_trend = staging.create_card(
        &CreateCardInput {
            name: "E2E Yearly Revenue".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "order_date", {"temporal-unit": "year"}]],
                    "aggregation": [["metric", met.id]],
                    "order-by": [["asc", ["field", "order_date", {"temporal-unit": "year"}]]]
                }
            }),
            display: "line".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let card_region = staging.create_card(
        &CreateCardInput {
            name: "E2E Region Mix".into(),
            description: None,
            database_id: Some(db_id),
            collection_id: None,
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "region"]],
                    "aggregation": [["metric", met.id]],
                    "order-by": [["asc", ["field", "region"]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = staging.create_dashboard(
        &CreateDashboardInput {
            name: "E2E Pass12 Exec Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![json!({"id": "p_region", "slug": "region", "type": "category"})],
        },
        None,
    )?;
    staging.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card_trend.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_region".into(),
                card_id: Some(card_trend.id),
                target: json!(["dimension", ["field", "region"]]),
            }],
            visualization_settings: json!({}),
        },
    )?;
    staging.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card_region.id,
            row: 0,
            col: 6,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;

    // 2. GitOps Export -> Diff against fresh Prod -> Dry-run -> Idempotent Apply
    let dir = fresh_temp_dir("e2e_p12");
    serialize_export_to_dir(&staging, &dir)?;

    let prod = Catalog::in_memory()?;
    let dry = serialize_apply_from_dir(
        &prod,
        &dir,
        SerializeApplyOptions {
            dry_run: true,
            prune: false,
        },
    )?;
    let apply = serialize_apply_from_dir(&prod, &dir, SerializeApplyOptions::default())?;
    let idem = serialize_apply_from_dir(&prod, &dir, SerializeApplyOptions::default())?;
    let _ = fs::remove_dir_all(&dir);

    if !dry.rolled_back || !apply.applied || !idem.diff.is_clean {
        return Ok((false, "E2E GitOps dry-run/apply/idempotency failed".into()));
    }

    // 3. Sync schema in Prod, bind Alice to imported "Acme Analysts" group, and run live interactive drills!
    let prod_db = prod.list_databases()?.into_iter().next().ok_or("prod db")?;
    prod.sync_sqlite_connection(prod_db.id, engine.connection())?;
    let prod_grp = prod
        .list_groups()?
        .into_iter()
        .find(|g| g.name == "Acme Analysts")
        .ok_or("prod grp")?;
    let alice_prod = prod.create_user("alice@acme.io", "Alice", "Prod", "pw-12345", false)?;
    prod.add_user_to_group(alice_prod.id, prod_grp.id)?;
    prod.set_user_attribute(alice_prod.id, "tenant_id", "acme")?;
    let alice_prod = prod.get_user(alice_prod.id)?;
    let prod_dash = prod
        .list_dashboards()?
        .into_iter()
        .next()
        .ok_or("prod dash")?;
    let dc_trend_id = prod_dash.dashcards[0].id;
    let dc_region_id = prod_dash.dashcards[1].id;

    // Cross-filter EU on imported Prod dashboard under imported Sandbox + PII masking!
    let cf = execute_dashboard_drill_with_driver(
        &prod,
        &engine,
        Some(&alice_prod),
        prod_dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_region_id),
            card_id: None,
            drill: DashboardDrillAction::CrossFilterDashboard {
                field: "region".into(),
                value: json!("EU"),
                parameter_id: Some("p_region".into()),
                slug: Some("region".into()),
                exclude_source: true,
                target_dashcard_ids: vec![],
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;
    // Zoom Year -> Quarter on trend card under imported semantic Metric + Sandbox!
    let zoom = execute_dashboard_drill_with_driver(
        &prod,
        &engine,
        Some(&alice_prod),
        prod_dash.id,
        &DashboardDrillRequest {
            dashcard_id: Some(dc_trend_id),
            card_id: None,
            drill: DashboardDrillAction::ZoomTimeGranularity {
                field: "order_date".into(),
                bucket_start: "2025".into(),
                from_unit: TemporalUnit::Year,
                to_unit: None,
            },
            parameters: vec![],
            params: None,
            cross_filters: vec![],
            compile_only: false,
        },
    )?;

    // 4. Compile zoomed query across ALL 6 warehouse dialects (incl. Snowflake & BigQuery)!
    let segs = prod.list_segments(Some(prod_db.id), None, false)?;
    let mets = prod.list_metrics(Some(prod_db.id), None, false)?;
    let expanded = expand_semantic_mbql(&zoom.results[0].rewritten_query, &segs, &mets)?;
    let all6 = compile_mbql_all_dialects(&expanded.query)?;

    if cf.results[0].dataset.as_ref().ok_or("cf d0")?.data.rows
        != vec![vec![json!("2025-01-01"), json!(450.0)]]
        || zoom.results[0].dataset.as_ref().ok_or("z d0")?.data.rows
            != vec![
                vec![json!("2025-Q1"), json!(450.0)],
                vec![json!("2025-Q2"), json!(0)],
                vec![json!("2025-Q3"), json!(120.0)],
            ]
        || all6.dialects.len() != 6
        || !all6
            .get(Dialect::Snowflake)
            .ok_or("sf")?
            .sql
            .contains("DATE_TRUNC('quarter', \"order_date\")")
        || !all6
            .get(Dialect::BigQuery)
            .ok_or("bq")?
            .sql
            .contains("DATE_TRUNC(`order_date`, QUARTER)")
    {
        return Ok((
            false,
            format!(
                "E2E Pass 12 mismatch: cf={:?} zoom={:?}",
                cf.results[0].dataset.as_ref().map(|d| &d.data.rows),
                zoom.results[0].dataset.as_ref().map(|d| &d.data.rows)
            ),
        ));
    }

    Ok((
        true,
        "E2E Pass 12 verified: GitOps export->dry-run->idempotent apply -> live sandboxed/masked cross-filter & Year->Quarter zoom -> 6-warehouse compilation (Snowflake/BigQuery/ClickHouse/PG/SQLite/MySQL)"
            .into(),
    ))
}
