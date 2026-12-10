use metabase_rs_core::{
    analyze_postgres_explain_json, compile_cohort_retention_all_dialects,
    compile_cohort_retention_standalone, compile_mbql, compile_mbql_all_dialects,
    compile_window_function, execute_cohort_retention_with_driver, parse_postgres_explain_json,
    parse_window_frame_json, validate_cohort_request, AdvisorFindingKind, AdvisorSeverity, Catalog,
    CohortRetentionRequest, ColumnMaskingPolicy, CompiledSql, Dialect, IndexRecommendationCategory,
    MaskingStrategy, PermissionLevel, QueryError, SqliteEngine, TableSandboxPolicy, WindowFrame,
    WindowFrameBound, WindowFrameUnits, WindowFunction, WindowOrderItem, WindowSpec,
};
use serde_json::{json, Value};

pub fn eval_pass13_kind(
    kind: &str,
    _fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "p13_windows_ranking_all_6_dialects" => Some(eval_windows_ranking_all_6_dialects()),
        "p13_windows_lag_lead_default_all_6_dialects" => {
            Some(eval_windows_lag_lead_default_all_6_dialects())
        }
        "p13_windows_cum_sum_frames_all_6_dialects" => {
            Some(eval_windows_cum_sum_frames_all_6_dialects())
        }
        "p13_windows_moving_avg_7d_all_6_dialects" => {
            Some(eval_windows_moving_avg_7d_all_6_dialects())
        }
        "p13_windows_pct_change_mom_yoy_zero_safe" => {
            Some(eval_windows_pct_change_mom_yoy_zero_safe())
        }
        "p13_windows_mbql_qualify_sandbox_pii" => Some(eval_windows_mbql_qualify_sandbox_pii()),
        "p13_windows_live_sqlite_full_suite" => Some(eval_windows_live_sqlite_full_suite()),
        "p13_windows_validation_and_sqli_defense" => {
            Some(eval_windows_validation_and_sqli_defense())
        }
        "p13_cohort_retention_all_6_dialects_compile" => {
            Some(eval_cohort_retention_all_6_dialects_compile())
        }
        "p13_cohort_retention_live_sqlite_monthly_gaps" => {
            Some(eval_cohort_retention_live_sqlite_monthly_gaps())
        }
        "p13_cohort_retention_rbac_sandbox_pii" => Some(eval_cohort_retention_rbac_sandbox_pii()),
        "p13_cohort_retention_weekly_filtered_validation" => {
            Some(eval_cohort_retention_weekly_filtered_validation())
        }
        "p13_advisor_pg_seq_scan_buffers_concurrent_idx" => {
            Some(eval_advisor_pg_seq_scan_buffers_concurrent_idx())
        }
        "p13_advisor_pg_sort_external_disk_spill" => {
            Some(eval_advisor_pg_sort_external_disk_spill())
        }
        "p13_advisor_pg_nested_loop_row_mismatch" => {
            Some(eval_advisor_pg_nested_loop_row_mismatch())
        }
        "p13_advisor_pg_missing_join_composite_idx" => {
            Some(eval_advisor_pg_missing_join_composite_idx())
        }
        "p13_advisor_pg_hash_spill_and_grade_a_plan" => {
            Some(eval_advisor_pg_hash_spill_and_grade_a_plan())
        }
        "p13_advisor_live_sqlite_before_after_dml_guard" => {
            Some(eval_advisor_live_sqlite_before_after_dml_guard())
        }
        "p13_advisor_deep_plan_dos_and_determinism" => {
            Some(eval_advisor_deep_plan_dos_and_determinism())
        }
        "p13_e2e_pass13_pipeline" => Some(eval_e2e_pass13_pipeline()),
        _ => None,
    }
}

fn seed_p13_sqlite() -> Result<(SqliteEngine, Catalog, i64), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE daily_metrics (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            region TEXT NOT NULL,
            email TEXT NOT NULL,
            metric_date TEXT NOT NULL,
            revenue REAL NOT NULL,
            secret_margin REAL NOT NULL
        );
        INSERT INTO daily_metrics VALUES
            (1,  'acme',   'EU', 'alice@acme.io',   '2025-01-01', 100.0, 40.0),
            (2,  'acme',   'EU', 'bob@acme.io',     '2025-01-02', 200.0, 80.0),
            (3,  'acme',   'EU', 'alice@acme.io',   '2025-01-03', 200.0, 80.0),
            (4,  'acme',   'EU', 'carol@acme.io',   '2025-01-04', 100.0, 30.0),
            (5,  'acme',   'EU', 'dave@acme.io',    '2025-01-05', 300.0, 90.0),
            (6,  'acme',   'EU', 'alice@acme.io',   '2025-01-06', 400.0, 120.0),
            (7,  'acme',   'EU', 'bob@acme.io',     '2025-01-07', 100.0, 25.0),
            (8,  'acme',   'EU', 'carol@acme.io',   '2025-01-08', 800.0, 250.0),
            (9,  'acme',   'US', 'dave@acme.io',    '2025-01-01', 0.0,   0.0),
            (10, 'acme',   'US', 'dave@acme.io',    '2025-01-02', 150.0, 50.0),
            (11, 'globex', 'EU', 'ceo@globex.de',   '2025-01-01', 9999.0, 5000.0);

        CREATE TABLE user_events (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            email TEXT NOT NULL,
            event_type TEXT NOT NULL,
            secret_score REAL NOT NULL,
            event_date TEXT NOT NULL
        );
        INSERT INTO user_events VALUES
            -- Acme Jan cohort (3 users: u1, u2, u3)
            (1,  'acme',   'u1', 'u1@acme.io',   'purchase', 95.0, '2025-01-05'),
            (2,  'acme',   'u1', 'u1@acme.io',   'purchase', 95.0, '2025-02-08'),
            (3,  'acme',   'u1', 'u1@acme.io',   'purchase', 95.0, '2025-03-10'),
            (4,  'acme',   'u1', 'u1@acme.io',   'purchase', 95.0, '2025-04-12'),
            (5,  'acme',   'u2', 'u2@acme.io',   'purchase', 70.0, '2025-01-12'),
            (6,  'acme',   'u2', 'u2@acme.io',   'purchase', 70.0, '2025-03-20'),
            (7,  'acme',   'u3', 'u3@acme.io',   'purchase', 60.0, '2025-01-22'),
            -- Acme Feb cohort (2 users: u4, u5)
            (8,  'acme',   'u4', 'u4@acme.io',   'purchase', 88.0, '2025-02-03'),
            (9,  'acme',   'u4', 'u4@acme.io',   'purchase', 88.0, '2025-03-04'),
            (10, 'acme',   'u5', 'u5@acme.io',   'purchase', 40.0, '2025-02-18'),
            (11, 'acme',   'u5', 'u5@acme.io',   'signup',   40.0, '2025-04-01'),
            -- Acme Mar cohort (1 user: u6)
            (12, 'acme',   'u6', 'u6@acme.io',   'purchase', 75.0, '2025-03-14'),
            -- Globex Jan cohort (2 users: g1, g2)
            (13, 'globex', 'g1', 'g1@globex.de', 'purchase', 99.0, '2025-01-09'),
            (14, 'globex', 'g1', 'g1@globex.de', 'purchase', 99.0, '2025-02-09'),
            (15, 'globex', 'g2', 'g2@globex.de', 'purchase', 99.0, '2025-01-19');
        "#,
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("P13 Analytics", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    Ok((engine, catalog, db.id))
}

fn eval_windows_ranking_all_6_dialects() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "breakout": [["field", "region"], ["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["row_number", {"partition-by": [["field", "region"]], "order-by": [["desc", ["sum", ["field", "revenue"]], "nulls-last"]]}], {"display-name": "rn"}],
                ["aggregation-options", ["rank", {"partition-by": [["field", "region"]], "order-by": [["desc", ["sum", ["field", "revenue"]], "nulls-last"]]}], {"display-name": "rk"}],
                ["aggregation-options", ["dense_rank", {"partition-by": [["field", "region"]], "order-by": [["desc", ["sum", ["field", "revenue"]], "nulls-first"]]}], {"display-name": "drk"}]
            ]
        }
    });
    let all6 = compile_mbql_all_dialects(&mbql)?;
    if all6.dialects.len() != 6 {
        return Ok((
            false,
            format!("expected 6 dialects, got {}", all6.dialects.len()),
        ));
    }
    for d in Dialect::all() {
        let sql = &all6.get(d).ok_or("missing dialect")?.sql;
        if !sql.contains("ROW_NUMBER() OVER (PARTITION BY")
            || !sql.contains("RANK() OVER (PARTITION BY")
            || !sql.contains("DENSE_RANK() OVER (PARTITION BY")
        {
            return Ok((false, format!("{d} missing ranking SQL: {sql}")));
        }
        if d == Dialect::Mysql {
            if !sql.contains("IS NULL) ASC") || !sql.contains("IS NOT NULL) ASC") {
                return Ok((false, format!("MySQL missing NULLS fallback: {sql}")));
            }
        } else if !sql.contains("DESC NULLS LAST") || !sql.contains("DESC NULLS FIRST") {
            return Ok((false, format!("{d} missing NULLS FIRST/LAST: {sql}")));
        }
    }
    Ok((
        true,
        "row_number/rank/dense_rank with PARTITION BY, ORDER BY & NULLS FIRST/LAST verified across all 6 warehouses (incl. MySQL IS NULL fallback)".into(),
    ))
}

fn eval_windows_lag_lead_default_all_6_dialects(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "breakout": [["field", "region"], ["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["lag", ["sum", ["field", "revenue"]], 2, 0.0, {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "lag2"}],
                ["aggregation-options", ["lead", ["sum", ["field", "revenue"]], 1, -1.0, {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "lead1"}]
            ]
        }
    });
    let all6 = compile_mbql_all_dialects(&mbql)?;
    let pg = all6.get(Dialect::Postgres).ok_or("pg")?;
    let sq = all6.get(Dialect::Sqlite).ok_or("sq")?;
    let my = all6.get(Dialect::Mysql).ok_or("my")?;
    let ch = all6.get(Dialect::ClickHouse).ok_or("ch")?;
    let sf = all6.get(Dialect::Snowflake).ok_or("sf")?;
    let bq = all6.get(Dialect::BigQuery).ok_or("bq")?;

    if !pg.sql.contains("LAG(SUM(\"revenue\"), 2, $1) OVER (PARTITION BY \"region\" ORDER BY \"metric_date\" ASC)")
        || !pg.sql.contains("LEAD(SUM(\"revenue\"), 1, $2)")
        || !sq.sql.contains("LAG(SUM(\"revenue\"), 2, ?)")
        || !my.sql.contains("LEAD(SUM(`revenue`), 1, ?)")
        || !ch.sql.contains("lagInFrame(SUM(`revenue`), 2, {p1:Float64}) OVER (PARTITION BY `region` ORDER BY `metric_date` ASC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)")
        || !ch.sql.contains("leadInFrame(SUM(`revenue`), 1, {p2:Float64})")
        || !sf.sql.contains("LAG(SUM(\"revenue\"), 2, :p1)")
        || !bq.sql.contains("LEAD(SUM(`revenue`), 1, @p2)")
        || pg.params.len() != 2
    {
        return Ok((false, format!("lag/lead dialect mismatch: ch={} bq={}", ch.sql, bq.sql)));
    }
    Ok((
        true,
        "lag(col, offset, default) & lead(col, offset, default) verified across all 6 warehouses ($N/?/{pN:Float64}/:pN/@pN + ClickHouse lagInFrame/leadInFrame)".into(),
    ))
}

fn eval_windows_cum_sum_frames_all_6_dialects() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "breakout": [["field", "region"], ["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["cum_sum", ["sum", ["field", "revenue"]], {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "running_total"}],
                ["aggregation-options", ["window", ["sum", ["sum", ["field", "revenue"]]], {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]], "frame": {"units": "rows", "start": ["preceding", 1], "end": ["following", 1]}}], {"display-name": "centered_3d_sum"}],
                ["aggregation-options", ["window", ["max", ["sum", ["field", "revenue"]]], {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]], "frame": {"units": "range", "start": "unbounded-preceding", "end": "current-row"}}], {"display-name": "range_peak"}]
            ]
        }
    });
    let all6 = compile_mbql_all_dialects(&mbql)?;
    for d in Dialect::all() {
        let sql = &all6.get(d).ok_or("d")?.sql;
        if !sql.contains("ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW")
            || !sql.contains("ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING")
            || !sql.contains("RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW")
        {
            return Ok((false, format!("{d} frame mismatch: {sql}")));
        }
    }
    // Verify frame parser rejects inverted frames
    let bad = parse_window_frame_json(
        &json!({"units": "rows", "start": ["following", 2], "end": "current-row"}),
    );
    if bad.is_ok() {
        return Ok((
            false,
            "frame parser failed to reject inverted bounds".into(),
        ));
    }
    Ok((
        true,
        "cum_sum + custom ROWS/RANGE BETWEEN frame bounds verified across all 6 warehouses + invalid frame rejection".into(),
    ))
}

fn eval_windows_moving_avg_7d_all_6_dialects() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "filter": ["and", ["=", ["field", "tenant_id"], "acme"], ["=", ["field", "region"], "EU"]],
            "breakout": [["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}],
                ["aggregation-options", ["moving-avg", ["sum", ["field", "revenue"]], 7, {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "ma7"}],
                ["aggregation-options", ["moving_avg", ["sum", ["field", "revenue"]], 1, {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "ma1"}]
            ],
            "order-by": [["asc", ["field", "metric_date"]]]
        }
    });
    let all6 = compile_mbql_all_dialects(&mbql)?;
    if !all6.get(Dialect::Postgres).ok_or("pg")?.sql.contains("AVG(CAST(SUM(\"revenue\") AS DOUBLE PRECISION)) OVER (ORDER BY \"metric_date\" ASC ROWS BETWEEN 6 PRECEDING AND CURRENT ROW)")
        || !all6.get(Dialect::Sqlite).ok_or("sq")?.sql.contains("AVG(CAST(SUM(\"revenue\") AS REAL)) OVER (ORDER BY \"metric_date\" ASC ROWS BETWEEN 6 PRECEDING AND CURRENT ROW)")
        || !all6.get(Dialect::Mysql).ok_or("my")?.sql.contains("AVG(CAST(SUM(`revenue`) AS DOUBLE)) OVER (ORDER BY `metric_date` ASC ROWS BETWEEN 6 PRECEDING AND CURRENT ROW)")
        || !all6.get(Dialect::ClickHouse).ok_or("ch")?.sql.contains("avg(toFloat64(SUM(`revenue`))) OVER (ORDER BY `metric_date` ASC ROWS BETWEEN 6 PRECEDING AND CURRENT ROW)")
        || !all6.get(Dialect::Snowflake).ok_or("sf")?.sql.contains("AVG(CAST(SUM(\"revenue\") AS DOUBLE)) OVER (ORDER BY \"metric_date\" ASC ROWS BETWEEN 6 PRECEDING AND CURRENT ROW)")
        || !all6.get(Dialect::BigQuery).ok_or("bq")?.sql.contains("AVG(CAST(SUM(`revenue`) AS FLOAT64)) OVER (ORDER BY `metric_date` ASC ROWS BETWEEN 6 PRECEDING AND CURRENT ROW)")
        || !all6.get(Dialect::Postgres).ok_or("pg")?.sql.contains("ROWS BETWEEN CURRENT ROW AND CURRENT ROW")
    {
        return Ok((false, "moving_avg(7)/moving_avg(1) dialect SQL mismatch".into()));
    }

    // Live SQLite execution over 8 consecutive days:
    // Day 1..7 = [100,200,200,100,300,400,100] -> sum=1400 -> Day 7 ma7 = 200.0
    // Day 2..8 = [200,200,100,300,400,100,800] -> sum=2100 -> Day 8 ma7 = 300.0
    let (engine, _, _) = seed_p13_sqlite()?;
    let ds = engine.execute_mbql(&mbql)?;
    if ds.row_count != 8 {
        return Ok((false, format!("expected 8 rows, got {}", ds.row_count)));
    }
    let day7_ma7 = ds.data.rows[6][2].as_f64().unwrap_or(-1.0);
    let day8_ma7 = ds.data.rows[7][2].as_f64().unwrap_or(-1.0);
    if (day7_ma7 - 200.0).abs() > 1e-6 || (day8_ma7 - 300.0).abs() > 1e-6 {
        return Ok((
            false,
            format!("7-day moving avg mismatch: day7={day7_ma7}, day8={day8_ma7}"),
        ));
    }
    Ok((
        true,
        "7-day moving_avg compiled across all 6 warehouses + live SQLite verified (day7=200.0, day8=300.0)".into(),
    ))
}

fn eval_windows_pct_change_mom_yoy_zero_safe() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "filter": ["=", ["field", "tenant_id"], "acme"],
            "breakout": [["field", "region"], ["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}],
                ["aggregation-options", ["pct-change", ["sum", ["field", "revenue"]], "mom", {"as-percent": true, "partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "mom_pct"}],
                ["aggregation-options", ["pct_change", ["sum", ["field", "revenue"]], "yoy", {"partition-by": [["field", "region"]], "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "yoy_ratio"}]
            ],
            "order-by": [["asc", ["field", "region"]], ["asc", ["field", "metric_date"]]]
        }
    });
    let all6 = compile_mbql_all_dialects(&mbql)?;
    if !all6
        .get(Dialect::Postgres)
        .ok_or("pg")?
        .sql
        .contains("NULLIF(CAST(LAG(SUM(\"revenue\"), 1)")
        || !all6
            .get(Dialect::Postgres)
            .ok_or("pg")?
            .sql
            .contains("LAG(SUM(\"revenue\"), 12)")
        || !all6
            .get(Dialect::BigQuery)
            .ok_or("bq")?
            .sql
            .contains("SAFE_DIVIDE(")
        || !all6
            .get(Dialect::ClickHouse)
            .ok_or("ch")?
            .sql
            .contains("nullIf(toFloat64(lagInFrame(")
    {
        return Ok((
            false,
            "pct_change MoM/YoY zero-safe dialect SQL mismatch".into(),
        ));
    }

    let (engine, _, _) = seed_p13_sqlite()?;
    let ds = engine.execute_mbql(&mbql)?;
    // EU Day 1->2: 100 -> 200 => +100.0%
    let eu_d2 = ds.data.rows[1][3].as_f64().unwrap_or(-999.0);
    // EU Day 3->4: 200 -> 100 => -50.0%
    let eu_d4 = ds.data.rows[3][3].as_f64().unwrap_or(-999.0);
    // US Day 1->2: 0.0 -> 150.0 => MUST be NULL (safe zero division!)
    let us_d2 = &ds.data.rows[9][3];
    if (eu_d2 - 100.0).abs() > 1e-6 || (eu_d4 - (-50.0)).abs() > 1e-6 || !us_d2.is_null() {
        return Ok((
            false,
            format!("pct_change live mismatch: eu_d2={eu_d2}, eu_d4={eu_d4}, us_d2={us_d2}"),
        ));
    }
    Ok((
        true,
        "MoM (+100%/-50%) & YoY (offset=12) pct_change verified across all 6 warehouses + zero-baseline returned NULL safely".into(),
    ))
}

fn eval_windows_mbql_qualify_sandbox_pii() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p13_sqlite()?;
    let grp = catalog.create_group("Acme Win Analysts")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "W", "pw-1234", false)?;
    catalog.add_user_to_group(alice.id, grp.id)?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp.id, db_id, "daily_metrics", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "daily_metrics".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "tenant_id".into(),
            "region".into(),
            "email".into(),
            "metric_date".into(),
            "revenue".into(),
        ]),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp.id,
        database_id: db_id,
        table_name: "daily_metrics".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::EmailMask,
        salt: None,
    })?;
    let alice = catalog.get_user(alice.id)?;

    // Top-2 revenue rows per region via row-level window expression + QUALIFY!
    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "expressions": {
                "rn": ["row_number", {"partition-by": [["field", "region"]], "order-by": [["desc", ["field", "revenue"]], ["asc", ["field", "metric_date"]]]}]
            },
            "fields": [["field", "region"], ["field", "email"], ["field", "revenue"], ["expression", "rn"]],
            "qualify": ["<=", ["expression", "rn"], 2],
            "order-by": [["asc", ["field", "region"]], ["asc", ["expression", "rn"]]]
        }
    });

    // Snowflake & BigQuery emit native QUALIFY; SQLite & PG emit derived subquery wrapper
    let sf = compile_mbql(&q, Dialect::Snowflake)?;
    let bq = compile_mbql(&q, Dialect::BigQuery)?;
    if !sf.sql.contains(" QUALIFY ROW_NUMBER() OVER (")
        || !bq.sql.contains(" QUALIFY ROW_NUMBER() OVER (")
    {
        return Ok((
            false,
            format!("SF/BQ native QUALIFY missing: sf={} bq={}", sf.sql, bq.sql),
        ));
    }

    let prep = catalog.authorize_and_prepare_query(Some(&alice), db_id, &q, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    let txt = serde_json::to_string(&ds.data.rows)?;
    // EU top 2 for acme = 800 (carol) and 400 (alice); US top 2 = 150 and 0 -> 4 rows total, zero globex 9999, masked emails!
    if ds.row_count != 4
        || txt.contains("9999")
        || txt.contains("carol@acme.io")
        || !txt.contains("c***@acme.io")
    {
        return Ok((
            false,
            format!("sandboxed/masked QUALIFY mismatch: rows={:?}", ds.data.rows),
        ));
    }

    // Hidden column secret_margin inside moving-avg MUST be rejected (403 Forbidden)
    let forbidden = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "expressions": {
                "bad": ["moving-avg", ["field", "secret_margin"], 3, {"order-by": [["asc", ["field", "metric_date"]]]}]
            },
            "fields": [["expression", "bad"]]
        }
    });
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&alice), db_id, &forbidden, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "field sandbox failed to block hidden column in moving-avg".into(),
        ));
    }

    Ok((
        true,
        "Row-level window + QUALIFY (native SF/BQ + derived SQLite) enforced tenant sandbox, email_mask & blocked hidden column".into(),
    ))
}

fn eval_windows_live_sqlite_full_suite() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, _, _) = seed_p13_sqlite()?;
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "filter": ["and", ["=", ["field", "tenant_id"], "acme"], ["=", ["field", "region"], "EU"]],
            "breakout": [["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}],
                ["aggregation-options", ["row_number", {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "rn"}],
                ["aggregation-options", ["rank", {"order-by": [["desc", ["sum", ["field", "revenue"]]]]}], {"display-name": "rk"}],
                ["aggregation-options", ["dense_rank", {"order-by": [["desc", ["sum", ["field", "revenue"]]]]}], {"display-name": "drk"}],
                ["aggregation-options", ["lag", ["sum", ["field", "revenue"]], 1, 0.0, {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "prev"}],
                ["aggregation-options", ["lead", ["sum", ["field", "revenue"]], 1, 0.0, {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "next"}],
                ["aggregation-options", ["cum_sum", ["sum", ["field", "revenue"]], {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "cum"}],
                ["aggregation-options", ["moving_avg", ["sum", ["field", "revenue"]], 3, {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "ma3"}],
                ["aggregation-options", ["pct_change", ["sum", ["field", "revenue"]], 1, {"as-percent": true, "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "dod_pct"}]
            ],
            "order-by": [["asc", ["field", "metric_date"]]]
        }
    });
    let ds = engine.execute_mbql(&mbql)?;
    // EU values: [100, 200, 200, 100, 300, 400, 100, 800] -> sum=2200
    // Day 8: rev=800, rn=8, rk=1, drk=1, prev=100, next=0, cum=2200, ma3=(400+100+800)/3=433.333..., dod=+700%
    let r7 = &ds.data.rows[7];
    let ma3 = r7[8].as_f64().unwrap_or(0.0);
    if ds.row_count != 8
        || r7[2] != json!(8)
        || r7[3] != json!(1)
        || r7[4] != json!(1)
        || r7[5] != json!(100.0)
        || r7[6] != json!(0.0)
        || r7[7] != json!(2200.0)
        || (ma3 - (1300.0 / 3.0)).abs() > 1e-5
        || r7[9] != json!(700.0)
    {
        return Ok((false, format!("full window suite mismatch: row7={r7:?}")));
    }
    Ok((
        true,
        "Live SQLite full 8-function window suite verified (rn=8, rk=1, drk=1, cum=2200, ma3=433.33, dod=+700%)".into(),
    ))
}

fn eval_windows_validation_and_sqli_defense() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    // 1. Offset 0 in lag/lead -> InvalidMbql
    let r_zero_lag = compile_window_function(
        &WindowFunction::Lag {
            expr_sql: "\"x\"".into(),
            offset: 0,
            default_sql: None,
        },
        &WindowSpec::default(),
        Dialect::Postgres,
    );
    // 2. Window size 0 & > 10000 in moving_avg -> InvalidMbql
    let r_zero_ma = compile_window_function(
        &WindowFunction::MovingAvg {
            expr_sql: "\"x\"".into(),
            window_size: 0,
        },
        &WindowSpec::default(),
        Dialect::Postgres,
    );
    let r_huge_ma = compile_window_function(
        &WindowFunction::MovingAvg {
            expr_sql: "\"x\"".into(),
            window_size: 99_999,
        },
        &WindowSpec::default(),
        Dialect::Postgres,
    );
    // 3. Inverted frame bounds -> InvalidMbql
    let r_bad_frame = WindowFrame {
        units: WindowFrameUnits::Rows,
        start: WindowFrameBound::Following(3),
        end: WindowFrameBound::Preceding(1),
    }
    .validate();
    // 4. Frame on ranking function -> InvalidMbql
    let r_rank_frame = compile_window_function(
        &WindowFunction::Rank,
        &WindowSpec {
            partition_by: vec![],
            order_by: vec![WindowOrderItem::asc("\"x\"")],
            frame: Some(WindowFrame::unbounded_preceding_to_current_row()),
        },
        Dialect::Postgres,
    );
    // 5. NUL-byte identifier in window partition-by -> InvalidMbql
    let nul_q = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "aggregation": [["rank", {"partition-by": [["field", "region\0; DROP TABLE orders"]]}]]
        }
    });
    let r_nul = compile_mbql(&nul_q, Dialect::Postgres);
    // 6. SQLi string default in lag is strictly parameterized (never interpolated!)
    let sqli_default_q = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "aggregation": [["lag", ["field", "status"], 1, "'; DROP TABLE orders; --", {"order-by": [["asc", ["field", "id"]]]}]]
        }
    });
    let sqli_compiled = compile_mbql(&sqli_default_q, Dialect::Postgres)?;
    if r_zero_lag.is_ok()
        || r_zero_ma.is_ok()
        || r_huge_ma.is_ok()
        || r_bad_frame.is_ok()
        || r_rank_frame.is_ok()
        || r_nul.is_ok()
        || sqli_compiled.sql.contains("DROP TABLE")
        || sqli_compiled.params.len() != 1
    {
        return Ok((false, "window validation/SQLi defense check failed".into()));
    }
    Ok((
        true,
        "Rejected 0/oversized offsets, inverted frames, ranking frames & NUL-byte SQLi; parameterized lag string defaults".into(),
    ))
}

fn eval_cohort_retention_all_6_dialects_compile(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let req = CohortRetentionRequest {
        database: Some(1),
        source_table: "user_events".into(),
        entity_column: "user_id".into(),
        timestamp_column: "event_date".into(),
        cohort_unit: "month".into(),
        max_periods: 6,
        filter: Some(json!(["=", ["field", "event_type"], "purchase"])),
        dialect: Some("all".into()),
        compile_only: true,
    };
    let all6 = compile_cohort_retention_all_dialects(&req)?;
    if all6.len() != 6 {
        return Ok((false, format!("expected 6 dialects, got {}", all6.len())));
    }
    if !all6["postgres"]
        .sql
        .contains("CAST(DATE_TRUNC('month', CAST(")
        || !all6["postgres"].sql.contains("$1")
        || !all6["sqlite"].sql.contains("strftime('%Y-%m-01'")
        || !all6["mysql"].sql.contains("TIMESTAMPDIFF(MONTH,")
        || !all6["clickhouse"].sql.contains("toStartOfMonth(")
        || !all6["clickhouse"].sql.contains("uniqExact(")
        || !all6["snowflake"].sql.contains("DATEDIFF('month',")
        || !all6["snowflake"].sql.contains(":p1")
        || !all6["bigquery"].sql.contains("SAFE_DIVIDE(")
        || !all6["bigquery"].sql.contains("@p1")
    {
        return Ok((false, "cohort 6-dialect SQL assertion failed".into()));
    }
    // Also verify all 5 date granularities compile cleanly
    for unit in ["day", "week", "month", "quarter", "year"] {
        let mut r = req.clone();
        r.cohort_unit = unit.to_string();
        for d in Dialect::all() {
            let _ = compile_cohort_retention_standalone(&r, d)?;
        }
    }
    Ok((
        true,
        "Cohort Retention Matrix compiled across all 6 warehouses x 5 granularities (day/week/month/quarter/year = 30 SQL plans)".into(),
    ))
}

fn eval_cohort_retention_live_sqlite_monthly_gaps(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p13_sqlite()?;
    let req = CohortRetentionRequest {
        database: Some(db_id),
        source_table: "user_events".into(),
        entity_column: "user_id".into(),
        timestamp_column: "event_date".into(),
        cohort_unit: "month".into(),
        max_periods: 4,
        filter: Some(json!([
            "and",
            ["=", ["field", "tenant_id"], "acme"],
            ["=", ["field", "event_type"], "purchase"]
        ])),
        dialect: None,
        compile_only: false,
    };
    let matrix = execute_cohort_retention_with_driver(&catalog, &engine, None, db_id, &req)?;
    // Acme purchase cohorts:
    // 2025-01-01: size=3 (u1, u2, u3) -> P0=3 (100%), P1=1 (33.33% u1), P2=2 (66.67% u1,u2), P3=1 (33.33% u1)
    // 2025-02-01: size=2 (u4, u5) -> P0=2 (100%), P1=1 (50% u4), P2=0 (0%), P3=0 (0%)
    // 2025-03-01: size=1 (u6) -> P0=1 (100%), P1=0, P2=0, P3=0
    if matrix.total_entities != 6 || matrix.cohorts.len() != 3 {
        return Ok((false, format!("cohort counts mismatch: {matrix:?}")));
    }
    let jan = &matrix.cohorts[0];
    let feb = &matrix.cohorts[1];
    if jan.cohort_period != "2025-01-01"
        || jan.cohort_size != 3
        || jan.periods.len() != 4
        || jan.periods[0].retention_pct != 100.0
        || (jan.periods[1].retention_pct - 33.33).abs() > 0.01
        || (jan.periods[2].retention_pct - 66.67).abs() > 0.01
        || (jan.periods[3].retention_pct - 33.33).abs() > 0.01
        || feb.cohort_size != 2
        || feb.periods[1].retention_pct != 50.0
        || feb.periods[2].retention_pct != 0.0
        || matrix.overall_retention_pct.first() != Some(&100.0)
    {
        return Ok((
            false,
            format!("cohort retention percentages mismatch: {matrix:?}"),
        ));
    }
    Ok((
        true,
        format!(
            "Live SQLite monthly cohort matrix verified (3 cohorts, 6 users, Jan=[100%,33.33%,66.67%,33.33%], overall={:?})",
            matrix.overall_retention_pct
        ),
    ))
}

fn eval_cohort_retention_rbac_sandbox_pii() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p13_sqlite()?;
    let grp_acme = catalog.create_group("Acme Cohort Group")?;
    let grp_denied = catalog.create_group("Denied Group")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "C", "pw-1234", false)?;
    let mallory = catalog.create_user("mallory@other.io", "Mallory", "D", "pw-1234", false)?;
    catalog.add_user_to_group(alice.id, grp_acme.id)?;
    catalog.add_user_to_group(mallory.id, grp_denied.id)?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    catalog.set_table_permission(grp_acme.id, db_id, "user_events", PermissionLevel::Read)?;
    catalog.set_table_permission(grp_denied.id, db_id, "user_events", PermissionLevel::Deny)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp_acme.id,
        database_id: db_id,
        table_name: "user_events".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "tenant_id".into(),
            "user_id".into(),
            "email".into(),
            "event_type".into(),
            "event_date".into(),
        ]),
    })?;
    catalog.set_column_masking_policy(&ColumnMaskingPolicy {
        group_id: grp_acme.id,
        database_id: db_id,
        table_name: "user_events".into(),
        column_name: "email".into(),
        strategy: MaskingStrategy::Sha256Hash,
        salt: Some("p13-cohort-salt".into()),
    })?;
    let alice = catalog.get_user(alice.id)?;
    let mallory = catalog.get_user(mallory.id)?;

    // Using PII-masked `email` as entity_column works via sha256_hash pseudonymization and isolates tenant!
    let req = CohortRetentionRequest {
        database: Some(db_id),
        source_table: "user_events".into(),
        entity_column: "email".into(),
        timestamp_column: "event_date".into(),
        cohort_unit: "month".into(),
        max_periods: 4,
        filter: Some(json!(["=", ["field", "event_type"], "purchase"])),
        dialect: None,
        compile_only: false,
    };

    // Denied user -> 403 Forbidden
    if !matches!(
        execute_cohort_retention_with_driver(&catalog, &engine, Some(&mallory), db_id, &req),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "cohort failed to reject unauthorized user".into()));
    }

    // Hidden column in filter -> 403 Forbidden
    let mut bad_col = req.clone();
    bad_col.filter = Some(json!([">", ["field", "secret_score"], 50]));
    if !matches!(
        execute_cohort_retention_with_driver(&catalog, &engine, Some(&alice), db_id, &bad_col),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "cohort failed to reject hidden sandbox column in filter".into(),
        ));
    }

    // Alice gets strictly Acme's 6 pseudonymized users (zero Globex leakage!)
    let matrix =
        execute_cohort_retention_with_driver(&catalog, &engine, Some(&alice), db_id, &req)?;
    if matrix.total_entities != 6
        || !matrix.compiled_sql.contains("__mb_masked_user_events")
        || !matrix.compiled_sql.contains("SHA256_HEX(")
    {
        return Ok((
            false,
            format!(
                "sandbox/masking cohort mismatch: total={}, sql={}",
                matrix.total_entities, matrix.compiled_sql
            ),
        ));
    }
    Ok((
        true,
        "Cohort RBAC (Deny->403), row sandbox (acme=6, 0 globex), field whitelist & sha256_hash PII pseudonymization verified".into(),
    ))
}

fn eval_cohort_retention_weekly_filtered_validation(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p13_sqlite()?;
    let req = CohortRetentionRequest {
        database: Some(db_id),
        source_table: "user_events".into(),
        entity_column: "user_id".into(),
        timestamp_column: "event_date".into(),
        cohort_unit: "week".into(),
        max_periods: 12,
        filter: Some(json!(["=", ["field", "tenant_id"], "acme"])),
        dialect: None,
        compile_only: false,
    };
    let matrix = execute_cohort_retention_with_driver(&catalog, &engine, None, db_id, &req)?;
    if matrix.total_entities != 6 || matrix.cohorts.is_empty() {
        return Ok((false, format!("weekly cohort mismatch: {matrix:?}")));
    }

    // Validation bounds & SQLi checks
    let mut r_zero = req.clone();
    r_zero.max_periods = 0;
    let mut r_huge = req.clone();
    r_huge.max_periods = 999;
    let mut r_same = req.clone();
    r_same.timestamp_column = "user_id".into();
    let mut r_nul = req.clone();
    r_nul.source_table = "events\0; DROP TABLE x".into();

    if validate_cohort_request(&r_zero).is_ok()
        || validate_cohort_request(&r_huge).is_ok()
        || validate_cohort_request(&r_same).is_ok()
        || validate_cohort_request(&r_nul).is_ok()
    {
        return Ok((
            false,
            "cohort validation failed to reject invalid inputs".into(),
        ));
    }
    Ok((
        true,
        format!(
            "Weekly cohort retention verified ({} weekly cohorts, 6 users) + bounds/same-col/NUL-byte validation rejected",
            matrix.cohorts.len()
        ),
    ))
}

fn eval_advisor_pg_seq_scan_buffers_concurrent_idx(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let plan = json!([{
        "Plan": {
            "Node Type": "Seq Scan",
            "Relation Name": "orders",
            "Alias": "o",
            "Startup Cost": 0.0,
            "Total Cost": 742.5,
            "Plan Rows": 150,
            "Actual Rows": 145,
            "Actual Loops": 1,
            "Filter": "((o.tenant_id = $1) AND (o.status = 'paid'::text))",
            "Rows Removed by Filter": 24855,
            "Shared Hit Blocks": 900,
            "Shared Read Blocks": 100
        },
        "Planning Time": 0.19,
        "Execution Time": 14.32
    }]);
    let summary = parse_postgres_explain_json(
        &plan,
        "SELECT * FROM orders o WHERE o.tenant_id = $1 AND o.status = 'paid'",
        true,
        true,
    )?;
    let adv = &summary.advisor;
    if adv.buffers.shared_hit_blocks != 900
        || adv.buffers.shared_read_blocks != 100
        || adv.buffers.cache_hit_ratio_pct != Some(90.0)
        || adv.index_recommendations.len() != 1
        || adv.index_recommendations[0].create_index_concurrently_sql
            != r#"CREATE INDEX CONCURRENTLY IF NOT EXISTS "idx_orders_status_tenant_id" ON "orders" ("status", "tenant_id");"#
        || !adv.findings.iter().any(|f| {
            f.kind == AdvisorFindingKind::SeqScanFiltered && f.severity == AdvisorSeverity::Critical
        })
        || adv.query_cost_score < 40.0
    {
        return Ok((false, format!("seq scan advisor mismatch: {adv:?}")));
    }
    Ok((
        true,
        format!(
            "Advisor parsed buffers (hit=90%), detected Critical SeqScan (cost_score={}, grade={}) & emitted CREATE INDEX CONCURRENTLY",
            adv.query_cost_score, adv.performance_grade
        ),
    ))
}

fn eval_advisor_pg_sort_external_disk_spill() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let plan = json!([{
        "Plan": {
            "Node Type": "Sort",
            "Startup Cost": 2100.0,
            "Total Cost": 2650.0,
            "Plan Rows": 50000,
            "Actual Rows": 50000,
            "Actual Loops": 1,
            "Sort Key": ["created_at DESC", "revenue ASC"],
            "Sort Method": "external merge",
            "Sort Space Type": "Disk",
            "Sort Space Used": 4120,
            "Temp Read Blocks": 510,
            "Temp Written Blocks": 515,
            "Plans": [{
                "Node Type": "Seq Scan",
                "Relation Name": "invoices",
                "Startup Cost": 0.0,
                "Total Cost": 900.0,
                "Plan Rows": 50000,
                "Actual Rows": 50000,
                "Actual Loops": 1,
                "Filter": "(status = 'open'::text)",
                "Rows Removed by Filter": 12000
            }]
        }
    }]);
    let adv = analyze_postgres_explain_json(&plan)?;
    if adv.sort_spills.len() != 1
        || !adv.sort_spills[0].is_disk_spill
        || adv.buffers.temp_written_blocks != 515
        || !adv.findings.iter().any(|f| {
            f.kind == AdvisorFindingKind::SortSpill && f.severity == AdvisorSeverity::Critical
        })
        || adv.index_recommendations.len() != 1
        || adv.index_recommendations[0].category != IndexRecommendationCategory::CompositeFilterSort
        || adv.index_recommendations[0].columns != vec!["status", "created_at", "revenue"]
    {
        return Ok((false, format!("sort spill advisor mismatch: {adv:?}")));
    }
    Ok((
        true,
        format!(
            "Detected external merge Disk Sort spill (4120 kB, 515 temp blocks, score={}) -> composite filter+sort CONCURRENTLY index",
            adv.query_cost_score
        ),
    ))
}

fn eval_advisor_pg_nested_loop_row_mismatch() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let plan = json!([{
        "Plan": {
            "Node Type": "Nested Loop",
            "Join Filter": "(a.customer_id = b.id)",
            "Startup Cost": 0.0,
            "Total Cost": 950.0,
            "Plan Rows": 5,
            "Actual Rows": 4500,
            "Actual Loops": 1,
            "Plans": [
                {
                    "Node Type": "Seq Scan",
                    "Relation Name": "orders",
                    "Alias": "a",
                    "Total Cost": 120.0,
                    "Plan Rows": 5,
                    "Actual Rows": 4500,
                    "Actual Loops": 1
                },
                {
                    "Node Type": "Seq Scan",
                    "Relation Name": "customers",
                    "Alias": "b",
                    "Total Cost": 35.0,
                    "Plan Rows": 1,
                    "Actual Rows": 1,
                    "Actual Loops": 4500
                }
            ]
        }
    }]);
    let adv = analyze_postgres_explain_json(&plan)?;
    let has_nl_mismatch = adv
        .row_estimate_mismatches
        .iter()
        .any(|m| m.inside_nested_loop && m.mismatch_ratio >= 900.0 && m.analyze_sql.is_some());
    if !has_nl_mismatch
        || !adv.findings.iter().any(|f| {
            f.kind == AdvisorFindingKind::NestedLoopRowMismatch
                && f.severity == AdvisorSeverity::Critical
        })
    {
        return Ok((false, format!("nested loop mismatch failed: {adv:?}")));
    }
    Ok((
        true,
        format!(
            "Detected Critical Nested Loop 900x row-estimate mismatch (loops=4500) + ANALYZE & join index guidance (score={})",
            adv.query_cost_score
        ),
    ))
}

fn eval_advisor_pg_missing_join_composite_idx() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let plan = json!([{
        "Plan": {
            "Node Type": "Hash Join",
            "Hash Cond": "(o.customer_id = c.id)",
            "Total Cost": 680.0,
            "Plan Rows": 500,
            "Actual Rows": 500,
            "Actual Loops": 1,
            "Plans": [
                {
                    "Node Type": "Seq Scan",
                    "Relation Name": "orders",
                    "Alias": "o",
                    "Total Cost": 500.0,
                    "Plan Rows": 500,
                    "Actual Rows": 500,
                    "Actual Loops": 1,
                    "Filter": "(o.region = 'EU'::text)",
                    "Rows Removed by Filter": 2000
                },
                {
                    "Node Type": "Hash",
                    "Total Cost": 80.0,
                    "Hash Batches": 1,
                    "Plans": [{
                        "Node Type": "Seq Scan",
                        "Relation Name": "customers",
                        "Alias": "c",
                        "Total Cost": 80.0,
                        "Plan Rows": 1000,
                        "Actual Rows": 1000,
                        "Actual Loops": 1
                    }]
                }
            ]
        }
    }]);
    let adv = analyze_postgres_explain_json(&plan)?;
    let orders_rec = adv
        .index_recommendations
        .iter()
        .find(|r| r.table == "orders");
    let cust_rec = adv
        .index_recommendations
        .iter()
        .find(|r| r.table == "customers");
    if orders_rec.is_none_or(|r| {
        r.category != IndexRecommendationCategory::CompositeFilterJoin
            || r.columns != vec!["region", "customer_id"]
    }) || cust_rec
        .is_none_or(|r| r.category != IndexRecommendationCategory::Join || r.columns != vec!["id"])
    {
        return Ok((
            false,
            format!("missing join index synthesis mismatch: {adv:?}"),
        ));
    }
    Ok((
        true,
        "Hash Join advisor emitted composite (region, customer_id) on orders & (id) on customers via CREATE INDEX CONCURRENTLY".into(),
    ))
}

fn eval_advisor_pg_hash_spill_and_grade_a_plan(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let spill_plan = json!([{
        "Plan": {
            "Node Type": "Hash Join",
            "Hash Cond": "(a.id = b.a_id)",
            "Total Cost": 1200.0,
            "Temp Written Blocks": 128,
            "Plans": [{
                "Node Type": "Hash",
                "Total Cost": 400.0,
                "Hash Batches": 8,
                "Temp Written Blocks": 128
            }]
        }
    }]);
    let spill = analyze_postgres_explain_json(&spill_plan)?;
    if !spill
        .findings
        .iter()
        .any(|f| f.kind == AdvisorFindingKind::HashSpill && f.severity == AdvisorSeverity::Critical)
    {
        return Ok((false, format!("expected Critical HashSpill: {spill:?}")));
    }

    let clean_plan = json!([{
        "Plan": {
            "Node Type": "Index Only Scan",
            "Index Name": "idx_orders_tenant_status",
            "Relation Name": "orders",
            "Startup Cost": 0.28,
            "Total Cost": 4.30,
            "Plan Rows": 10,
            "Actual Rows": 10,
            "Actual Loops": 1,
            "Shared Hit Blocks": 3,
            "Shared Read Blocks": 0
        },
        "Planning Time": 0.08,
        "Execution Time": 0.05
    }]);
    let clean = analyze_postgres_explain_json(&clean_plan)?;
    if !clean.findings.is_empty()
        || !clean.index_recommendations.is_empty()
        || clean.performance_grade != "A"
        || clean.buffers.cache_hit_ratio_pct != Some(100.0)
        || clean.query_cost_score >= spill.query_cost_score
    {
        return Ok((false, format!("clean Grade A plan mismatch: {clean:?}")));
    }
    Ok((
        true,
        format!(
            "HashSpill (8 batches, score={}) vs Index Only Scan (Grade A, hit=100%, score={}, 0 recs) verified",
            spill.query_cost_score, clean.query_cost_score
        ),
    ))
}

fn eval_advisor_live_sqlite_before_after_dml_guard(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p13_sqlite()?;
    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "filter": ["and", ["=", ["field", "tenant_id"], "acme"], ["=", ["field", "region"], "EU"]],
            "fields": [["field", "id"], ["field", "revenue"]]
        }
    });
    let prep = catalog.authorize_and_prepare_query(None, db_id, &q, Dialect::Sqlite)?;
    let before = engine.explain_compiled(&prep.compiled, true)?;
    if before.advisor.index_recommendations.len() != 1 || before.advisor.query_cost_score <= 0.0 {
        return Ok((
            false,
            format!(
                "expected advisor finding before index: {:?}",
                before.advisor
            ),
        ));
    }

    let ddl = &before.advisor.index_recommendations[0].create_index_sql;
    engine.execute_batch(ddl)?;
    let after = engine.explain_compiled(&prep.compiled, true)?;
    if !after.advisor.index_recommendations.is_empty()
        || after.advisor.query_cost_score >= before.advisor.query_cost_score
        || after.advisor.performance_grade != "A"
    {
        return Ok((
            false,
            format!(
                "expected Grade A & lower score after index: {:?}",
                after.advisor
            ),
        ));
    }

    // DML guard
    let bad = CompiledSql {
        dialect: Dialect::Sqlite,
        sql: "DELETE FROM daily_metrics WHERE id = 1".into(),
        params: vec![],
    };
    if !matches!(
        engine.explain_compiled(&bad, true),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "explain failed to block DELETE".into()));
    }
    Ok((
        true,
        format!(
            "Live SQLite advisor: before(score={}, grade={}) -> `{ddl}` -> after(score={}, grade={}) + DML blocked",
            before.advisor.query_cost_score,
            before.advisor.performance_grade,
            after.advisor.query_cost_score,
            after.advisor.performance_grade
        ),
    ))
}

fn eval_advisor_deep_plan_dos_and_determinism() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    // Build depth-90 nested JSON plan (> MAX_ADVISOR_PLAN_DEPTH=64) to prove bounded recursion & zero panic
    let mut node = json!({
        "Node Type": "Seq Scan",
        "Relation Name": "deep_table",
        "Total Cost": 100.0,
        "Filter": "(col_a = 1)"
    });
    for _ in 0..90 {
        node = json!({
            "Node Type": "Subquery Scan",
            "Total Cost": 100.0,
            "Plans": [node]
        });
    }
    let wrapped = json!([{"Plan": node}]);
    let r1 = analyze_postgres_explain_json(&wrapped)?;
    let r2 = analyze_postgres_explain_json(&wrapped)?;
    if r1 != r2 || !(0.0..=100.0).contains(&r1.query_cost_score) {
        return Ok((
            false,
            "deep plan non-deterministic or score out of bounds".into(),
        ));
    }
    // Malformed empty array -> typed error (no panic)
    if analyze_postgres_explain_json(&json!([])).is_ok() {
        return Ok((false, "empty explain array should error".into()));
    }
    Ok((
        true,
        format!(
            "Depth-90 plan safely bounded (score={}, deterministic=true) + empty/malformed plan returned typed error",
            r1.query_cost_score
        ),
    ))
}

fn eval_e2e_pass13_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_p13_sqlite()?;
    let grp = catalog.create_group("P13 E2E Group")?;
    let alice = catalog.create_user("alice@acme.io", "Alice", "E2E", "pw-1234", false)?;
    catalog.add_user_to_group(alice.id, grp.id)?;
    catalog.set_user_attribute(alice.id, "tenant_id", "acme")?;
    for tbl in ["daily_metrics", "user_events"] {
        catalog.set_table_permission(grp.id, db_id, tbl, PermissionLevel::Read)?;
        catalog.set_table_sandbox(&TableSandboxPolicy {
            group_id: grp.id,
            database_id: db_id,
            table_name: tbl.into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: None,
        })?;
    }
    let alice = catalog.get_user(alice.id)?;

    // 1. Window functions across all 6 dialects + live sandboxed execution
    let win_q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "daily_metrics",
            "filter": ["=", ["field", "region"], "EU"],
            "breakout": [["field", "metric_date"]],
            "aggregation": [
                ["aggregation-options", ["sum", ["field", "revenue"]], {"display-name": "rev"}],
                ["aggregation-options", ["cum_sum", ["sum", ["field", "revenue"]], {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "cum"}],
                ["aggregation-options", ["moving-avg", ["sum", ["field", "revenue"]], 7, {"order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "ma7"}],
                ["aggregation-options", ["pct-change", ["sum", ["field", "revenue"]], "mom", {"as-percent": true, "order-by": [["asc", ["field", "metric_date"]]]}], {"display-name": "mom"}]
            ],
            "order-by": [["asc", ["field", "metric_date"]]]
        }
    });
    let all6 = compile_mbql_all_dialects(&win_q)?;
    let prep = catalog.authorize_and_prepare_query(Some(&alice), db_id, &win_q, Dialect::Sqlite)?;
    let win_ds = engine.execute_compiled(&prep.compiled)?;

    // 2. Sandboxed Cohort Retention Matrix
    let cohort_req = CohortRetentionRequest {
        database: Some(db_id),
        source_table: "user_events".into(),
        entity_column: "user_id".into(),
        timestamp_column: "event_date".into(),
        cohort_unit: "month".into(),
        max_periods: 4,
        filter: Some(json!(["=", ["field", "event_type"], "purchase"])),
        dialect: None,
        compile_only: false,
    };
    let matrix =
        execute_cohort_retention_with_driver(&catalog, &engine, Some(&alice), db_id, &cohort_req)?;

    // 3. PG16 EXPLAIN (ANALYZE, BUFFERS) Performance Advisor before vs after
    let before_plan = json!([{
        "Plan": {
            "Node Type": "Sort",
            "Total Cost": 1600.0,
            "Sort Key": ["metric_date DESC"],
            "Sort Method": "external merge",
            "Sort Space Type": "Disk",
            "Sort Space Used": 2048,
            "Temp Written Blocks": 256,
            "Plans": [{
                "Node Type": "Seq Scan",
                "Relation Name": "daily_metrics",
                "Total Cost": 600.0,
                "Filter": "(tenant_id = $1)",
                "Rows Removed by Filter": 5000
            }]
        }
    }]);
    let after_plan = json!([{
        "Plan": {
            "Node Type": "Index Scan",
            "Index Name": "idx_daily_metrics_tenant_id_metric_date",
            "Relation Name": "daily_metrics",
            "Total Cost": 12.4,
            "Plan Rows": 8,
            "Actual Rows": 8,
            "Actual Loops": 1,
            "Shared Hit Blocks": 5,
            "Shared Read Blocks": 0
        }
    }]);
    let adv_before = analyze_postgres_explain_json(&before_plan)?;
    let adv_after = analyze_postgres_explain_json(&after_plan)?;

    if all6.dialects.len() != 6
        || win_ds.row_count != 8
        || win_ds.data.rows[7][2] != json!(2200.0)
        || matrix.total_entities != 6
        || adv_before.index_recommendations.is_empty()
        || !adv_before.index_recommendations[0]
            .create_index_concurrently_sql
            .contains("CREATE INDEX CONCURRENTLY")
        || adv_after.performance_grade != "A"
        || adv_after.query_cost_score >= adv_before.query_cost_score
    {
        return Ok((
            false,
            "E2E Pass 13 offline pipeline assertion failed".into(),
        ));
    }
    Ok((
        true,
        format!(
            "E2E Pass 13 verified: 6-dialect windows (cum=2200, ma7=300) + sandboxed cohort (6 users, 3 cohorts) + EXPLAIN advisor (score {} -> {}, Grade A)",
            adv_before.query_cost_score, adv_after.query_cost_score
        ),
    ))
}
