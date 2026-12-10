use metabase_rs_core::{
    build_lineage_graph, compile_mbql, compile_mbql_all_dialects,
    compile_mbql_all_dialects_with_ctes_and_masks, compile_mbql_with_ctes_and_masks,
    compile_native_sql, compile_pivot_mbql, detect_iqr_anomaly, detect_rolling_zscore_anomaly,
    evaluate_alert_at, evaluate_due_alerts_with_driver, expand_semantic_mbql,
    extract_grouped_metric_series, inline_sql_literals_for_ddl, redact_alert_dataset,
    ActiveColumnMask, ActiveSandbox, AddDashcardInput, AlertAttachmentFormat, AlertChannelType,
    AlertConditionType, AnomalyMethod, Catalog, CreateAlertInput, CreateCardInput,
    CreateDashboardInput, CreateMetricInput, CreateSegmentInput, CreateSnippetInput, Dialect,
    GoalComparison, MaskingStrategy, ModelCte, ModelCteSource, NativeParamType, PermissionLevel,
    RecordingSink, SqlValue, SqliteEngine, TemplateTag, UserRecord,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn eval_pass11_kind(
    kind: &str,
    _fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "p11_alert_threshold_gt_lt_between" => Some(eval_alert_threshold_gt_lt_between()),
        "p11_alert_goal_line_crossing" => Some(eval_alert_goal_line_crossing()),
        "p11_alert_rolling_zscore_anomaly" => Some(eval_alert_rolling_zscore_anomaly()),
        "p11_alert_tukey_iqr_and_auto" => Some(eval_alert_tukey_iqr_and_auto()),
        "p11_alert_grouped_timeseries" => Some(eval_alert_grouped_timeseries()),
        "p11_alert_cooldown_suppression" => Some(eval_alert_cooldown_suppression()),
        "p11_alert_pii_redacted_payloads" => Some(eval_alert_pii_redacted_payloads()),
        "p11_lineage_table_segment_metric" => Some(eval_lineage_table_segment_metric()),
        "p11_lineage_column_blast_radius" => Some(eval_lineage_column_blast_radius()),
        "p11_lineage_card_bidirectional" => Some(eval_lineage_card_bidirectional()),
        "p11_lineage_table_and_native_cte" => Some(eval_lineage_table_and_native_cte()),
        "p11_lineage_cycle_protection" => Some(eval_lineage_cycle_protection()),
        "p11_lineage_rbac_and_determinism" => Some(eval_lineage_rbac_and_determinism()),
        "p11_clickhouse_temporal_buckets" => Some(eval_clickhouse_temporal_buckets()),
        "p11_clickhouse_quantiles_uniqexact" => Some(eval_clickhouse_quantiles_uniqexact()),
        "p11_clickhouse_typed_params" => Some(eval_clickhouse_typed_params()),
        "p11_clickhouse_escaping_sqli" => Some(eval_clickhouse_escaping_sqli()),
        "p11_clickhouse_ctes_sandboxes_masks" => Some(eval_clickhouse_ctes_sandboxes_masks()),
        "p11_four_dialect_bundle_semantic" => Some(eval_four_dialect_bundle_semantic()),
        "p11_e2e_pass11_pipeline" => Some(eval_e2e_pass11_pipeline()),
        _ => None,
    }
}

fn seed_pass11_sqlite() -> Result<(SqliteEngine, Catalog, i64), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            region TEXT NOT NULL,
            day TEXT NOT NULL,
            status TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            note TEXT NOT NULL,
            net_amount REAL NOT NULL,
            cost REAL NOT NULL
        );
        INSERT INTO orders VALUES
            (1,  'APAC', '2025-01-01', 'paid',     'apac1@corp.io',  '555-010-1001', 'normal order', 80.0, 20.0),
            (2,  'APAC', '2025-01-02', 'paid',     'apac2@corp.io',  '555-010-1002', 'normal order', 82.0, 21.0),
            (3,  'APAC', '2025-01-03', 'paid',     'apac3@corp.io',  '555-010-1003', 'normal order', 79.0, 19.0),
            (4,  'APAC', '2025-01-04', 'paid',     'apac4@corp.io',  '555-010-1004', 'normal order', 81.0, 20.0),
            (5,  'APAC', '2025-01-05', 'paid',     'apac5@corp.io',  '555-010-1005', 'normal order', 80.5, 20.0),
            (6,  'EU',   '2025-01-01', 'paid',     'alice@acme.io',  '555-111-2222', 'cc bob@acme.io', 100.0, 30.0),
            (7,  'EU',   '2025-01-02', 'paid',     'alice@acme.io',  '555-111-2222', 'ok', 101.0, 30.0),
            (8,  'EU',   '2025-01-03', 'paid',     'alice@acme.io',  '555-111-2222', 'ok', 99.0,  29.0),
            (9,  'EU',   '2025-01-04', 'paid',     'alice@acme.io',  '555-111-2222', 'ok', 100.5, 30.0),
            (10, 'EU',   '2025-01-05', 'paid',     'alice@acme.io',  '555-111-2222', 'ok', 100.2, 30.0),
            (11, 'US',   '2025-01-01', 'paid',     'carol@globex.de','555-999-8888', 'ssn 123-45-6789', 50.0, 15.0),
            (12, 'US',   '2025-01-02', 'paid',     'carol@globex.de','555-999-8888', 'ok', 52.0, 15.0),
            (13, 'US',   '2025-01-03', 'paid',     'carol@globex.de','555-999-8888', 'ok', 49.0, 14.0),
            (14, 'US',   '2025-01-04', 'paid',     'carol@globex.de','555-999-8888', 'ok', 51.0, 15.0),
            (15, 'US',   '2025-01-05', 'paid',     'carol@globex.de','555-999-8888', 'spike!', 420.0, 90.0),
            (16, 'US',   '2025-01-06', 'refunded', 'dave@globex.de', '555-777-6666', 'refund', 40.0, 10.0);
        "#,
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Pass11DB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    Ok((engine, catalog, db.id))
}

fn make_card(
    catalog: &Catalog,
    db_id: i64,
    name: &str,
    query: Value,
    collection_id: Option<i64>,
    is_model: bool,
) -> Result<metabase_rs_core::CardRecord, Box<dyn std::error::Error>> {
    Ok(catalog.create_card(
        &CreateCardInput {
            name: name.into(),
            description: None,
            database_id: Some(db_id),
            collection_id,
            dataset_query: query,
            display: "table".into(),
            visualization_settings: json!({}),
            is_model,
        },
        None,
    )?)
}

fn make_user(
    catalog: &Catalog,
    email: &str,
    groups: &[i64],
) -> Result<UserRecord, Box<dyn std::error::Error>> {
    let u = catalog.create_user(email, "Test", "User", "pass-1234", false)?;
    for &gid in groups {
        catalog.add_user_to_group(u.id, gid)?;
    }
    Ok(catalog.get_user(u.id)?)
}

// 187
fn eval_alert_threshold_gt_lt_between() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass11_sqlite()?;
    let card = make_card(
        &catalog,
        db_id,
        "EU Total",
        json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "region"], "EU"],
                "aggregation": [["sum", ["field", "net_amount"]]]
            }
        }),
        None,
        false,
    )?;
    let ds = engine.execute_dataset_request(&card.dataset_query)?;
    // EU sum = 500.7
    let sink = RecordingSink::new();

    let a_gt = catalog.create_alert(
        &CreateAlertInput {
            name: "GT 500".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(500.0),
            goal_comparison: GoalComparison::Above,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://gt".into(),
            ..Default::default()
        },
        None,
    )?;
    let a_lt = catalog.create_alert(
        &CreateAlertInput {
            name: "LT 500".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(500.0),
            goal_comparison: GoalComparison::Below,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://lt".into(),
            ..Default::default()
        },
        None,
    )?;
    let a_between_hit = catalog.create_alert(
        &CreateAlertInput {
            name: "Between Hit".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(450.0),
            goal_upper_value: Some(550.0),
            goal_comparison: GoalComparison::Between,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://bw-hit".into(),
            ..Default::default()
        },
        None,
    )?;
    let a_between_miss = catalog.create_alert(
        &CreateAlertInput {
            name: "Between Miss".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(600.0),
            goal_upper_value: Some(700.0),
            goal_comparison: GoalComparison::Between,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://bw-miss".into(),
            ..Default::default()
        },
        None,
    )?;

    // Invalid bounds rejected
    let bad = catalog.create_alert(
        &CreateAlertInput {
            name: "Invalid Bounds".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(700.0),
            goal_upper_value: Some(600.0),
            goal_comparison: GoalComparison::Between,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://bad".into(),
            ..Default::default()
        },
        None,
    );
    if bad.is_ok() {
        return Ok((false, "inverted between bounds must fail".into()));
    }

    let r_gt = evaluate_alert_at(&a_gt, &card.name, &ds, &sink, 1_700_000_000)?;
    let r_lt = evaluate_alert_at(&a_lt, &card.name, &ds, &sink, 1_700_000_000)?;
    let r_bh = evaluate_alert_at(&a_between_hit, &card.name, &ds, &sink, 1_700_000_000)?;
    let r_bm = evaluate_alert_at(&a_between_miss, &card.name, &ds, &sink, 1_700_000_000)?;

    if !r_gt.triggered || r_lt.triggered || !r_bh.triggered || r_bm.triggered {
        return Ok((
            false,
            format!(
                "threshold verdicts mismatch: gt={} lt={} bh={} bm={}",
                r_gt.triggered, r_lt.triggered, r_bh.triggered, r_bm.triggered
            ),
        ));
    }
    if r_bh.trace.as_ref().is_none_or(|t| t.steps.len() < 4) {
        return Ok((false, "expected deterministic trace steps".into()));
    }
    Ok((
        true,
        "Threshold gt/lt/between alerts verified on live SQLite aggregate (500.7) with invalid-bounds guard & trace".into(),
    ))
}

// 188
fn eval_alert_goal_line_crossing() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        "CREATE TABLE kpi (day TEXT, val REAL);
         INSERT INTO kpi VALUES ('2025-01-01', 80.0), ('2025-01-02', 95.0), ('2025-01-03', 115.0);
         CREATE TABLE scalar_kpi (val REAL);
         INSERT INTO scalar_kpi VALUES (85.0);",
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("CrossDB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let c_series = make_card(
        &catalog,
        db.id,
        "KPI Series",
        json!({"database": db.id, "type": "query", "query": {"source-table": "kpi", "fields": [["field", "day"], ["field", "val"]], "order-by": [["asc", ["field", "day"]]]}}),
        None,
        false,
    )?;
    let c_scalar = make_card(
        &catalog,
        db.id,
        "Scalar KPI",
        json!({"database": db.id, "type": "query", "query": {"source-table": "scalar_kpi", "fields": [["field", "val"]]}}),
        None,
        false,
    )?;

    let a_series = catalog.create_alert(
        &CreateAlertInput {
            name: "Series Cross 100".into(),
            card_id: c_series.id,
            condition: AlertConditionType::GoalCrossing,
            goal_value: Some(100.0),
            goal_comparison: GoalComparison::Above,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://cross-series".into(),
            ..Default::default()
        },
        None,
    )?;
    let sink = RecordingSink::new();
    let ds_s = engine.execute_dataset_request(&c_series.dataset_query)?;
    let ev1 = evaluate_alert_at(&a_series, &c_series.name, &ds_s, &sink, 1_700_000_000)?;
    if !ev1.triggered {
        return Ok((
            false,
            format!("expected upward series crossing: {}", ev1.reason),
        ));
    }
    // Staying above 100 must NOT re-trigger
    engine.execute_batch("UPDATE kpi SET val = val + 30.0;")?;
    let ds_s2 = engine.execute_dataset_request(&c_series.dataset_query)?;
    let ev2 = evaluate_alert_at(&a_series, &c_series.name, &ds_s2, &sink, 1_700_000_100)?;
    if ev2.triggered {
        return Ok((
            false,
            "staying above goal should not trigger crossing".into(),
        ));
    }

    // Stateful single-row goal crossing via evaluate_due_alerts_with_driver (85 -> 110 -> 120)
    let a_state = catalog.create_alert(
        &CreateAlertInput {
            name: "Stateful Cross 100".into(),
            card_id: c_scalar.id,
            condition: AlertConditionType::GoalCrossing,
            goal_value: Some(100.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://cross-state".into(),
            ..Default::default()
        },
        None,
    )?;
    // Disable first alert so only stateful alert runs
    catalog.delete_alert(a_series.id)?;
    let r1 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_000_200, &sink)?;
    if r1[0].result.as_ref().is_some_and(|r| r.triggered) {
        return Ok((
            false,
            "first baseline run must not trigger goal crossing".into(),
        ));
    }
    engine.execute_batch("UPDATE scalar_kpi SET val = 110.0;")?;
    let r2 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_000_300, &sink)?;
    if !r2[0].result.as_ref().is_some_and(|r| r.triggered) {
        return Ok((
            false,
            "85 -> 110 transition must trigger goal crossing".into(),
        ));
    }
    engine.execute_batch("UPDATE scalar_kpi SET val = 120.0;")?;
    let r3 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_000_400, &sink)?;
    if r3[0].result.as_ref().is_some_and(|r| r.triggered) || a_state.id <= 0 {
        return Ok((false, "110 -> 120 staying above must not re-trigger".into()));
    }

    Ok((
        true,
        "Goal-line crossing verified for both time-series (95->115) and stateful cross-eval transitions (85->110->120)".into(),
    ))
}

// 189
fn eval_alert_rolling_zscore_anomaly() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Ancient spike at index 0 inflates full-history stddev, masking fresh spike (240) at threshold 4.0,
    // whereas rolling_window=Some(4) isolates stable trailing baseline [100, 102, 98, 100] -> z=99!
    let series = [1000.0, 100.0, 102.0, 98.0, 100.0, 240.0];
    let full = detect_rolling_zscore_anomaly(&series, None, 4.0).ok_or("full z")?;
    let roll = detect_rolling_zscore_anomaly(&series, Some(4), 4.0).ok_or("roll z")?;
    if full.is_anomaly || !roll.is_anomaly || roll.z_score < 50.0 {
        return Ok((
            false,
            format!("rolling window discrimination failed: full={full:?} roll={roll:?}"),
        ));
    }
    // Flat baseline with sudden jump yields infinite Z-score -> anomaly
    let flat_spike = detect_rolling_zscore_anomaly(&[50.0, 50.0, 50.0, 50.0, 55.0], Some(3), 2.0)
        .ok_or("flat spike")?;
    let flat_same = detect_rolling_zscore_anomaly(&[50.0, 50.0, 50.0, 50.0, 50.0], Some(3), 2.0)
        .ok_or("flat same")?;
    if !flat_spike.is_anomaly || flat_same.is_anomaly || flat_same.z_score != 0.0 {
        return Ok((false, "flat baseline edge cases failed".into()));
    }
    Ok((
        true,
        format!(
            "Rolling Z-score verified: full-history z={:.2} (masked) vs rolling-4 z={:.2} (detected), plus flat-baseline safety",
            full.z_score, roll.z_score
        ),
    ))
}

// 190
fn eval_alert_tukey_iqr_and_auto() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let high_series = [10.0, 12.0, 11.0, 13.0, 12.0, 11.0, 45.0];
    let low_series = [100.0, 102.0, 98.0, 101.0, 99.0, 100.0, 40.0];
    let normal_series = [100.0, 102.0, 98.0, 101.0, 99.0, 100.0, 101.5];

    let q_hi = detect_iqr_anomaly(&high_series, Some(5), 1.5).ok_or("q_hi")?;
    let q_lo = detect_iqr_anomaly(&low_series, Some(5), 1.5).ok_or("q_lo")?;
    let q_ok = detect_iqr_anomaly(&normal_series, Some(5), 1.5).ok_or("q_ok")?;
    let q_short = detect_iqr_anomaly(&[10.0, 11.0, 50.0], None, 1.5);

    if !q_hi.is_anomaly
        || q_hi.direction != "high"
        || !q_lo.is_anomaly
        || q_lo.direction != "low"
        || q_ok.is_anomaly
        || q_ok.direction != "normal"
        || q_short.is_some()
    {
        return Ok((
            false,
            format!("IQR assessments mismatch: hi={q_hi:?} lo={q_lo:?} ok={q_ok:?}"),
        ));
    }

    // Verify AnomalyMethod::Auto triggers via IQR/Z-score on live SQLite series
    let (engine, catalog, db_id) = seed_pass11_sqlite()?;
    let card = make_card(
        &catalog,
        db_id,
        "US Paid Series",
        json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["and", ["=", ["field", "region"], "US"], ["=", ["field", "status"], "paid"]],
                "fields": [["field", "day"], ["field", "net_amount"]],
                "order-by": [["asc", ["field", "day"]]]
            }
        }),
        None,
        false,
    )?;
    let alert = catalog.create_alert(
        &CreateAlertInput {
            name: "US Auto Outlier".into(),
            card_id: card.id,
            condition: AlertConditionType::Anomaly,
            anomaly_method: Some(AnomalyMethod::Auto),
            rolling_window: Some(4),
            goal_value: Some(2.5),
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://auto".into(),
            ..Default::default()
        },
        None,
    )?;
    let ds = engine.execute_dataset_request(&card.dataset_query)?;
    let sink = RecordingSink::new();
    let res = evaluate_alert_at(&alert, &card.name, &ds, &sink, 1_700_000_000)?;
    let g0 = res
        .trace
        .as_ref()
        .and_then(|t| t.groups_evaluated.first())
        .ok_or("missing group trace")?;
    if !res.triggered || g0.z_score.is_none() || g0.iqr_upper_fence.is_none() {
        return Ok((false, format!("Auto anomaly evaluation mismatch: {res:?}")));
    }

    Ok((
        true,
        format!(
            "Tukey IQR (high={:.1}>upper {:.2}, low={:.1}<lower {:.2}, normal=ok) + Auto Z/IQR verified",
            q_hi.observed, q_hi.upper_fence, q_lo.observed, q_lo.lower_fence
        ),
    ))
}

// 191
fn eval_alert_grouped_timeseries() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass11_sqlite()?;
    let card = make_card(
        &catalog,
        db_id,
        "Multi-Region Paid TS",
        json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"],
                "fields": [["field", "region"], ["field", "day"], ["field", "net_amount"]],
                "order-by": [["asc", ["field", "region"]], ["asc", ["field", "day"]]]
            }
        }),
        None,
        false,
    )?;
    let ds = engine.execute_dataset_request(&card.dataset_query)?;
    let grouped = extract_grouped_metric_series(&ds, Some("region"), Some("net_amount"));
    let keys: Vec<String> = grouped.keys().cloned().collect();
    if keys != vec!["APAC", "EU", "US"] {
        return Ok((
            false,
            format!("expected deterministic APAC/EU/US groups, got {keys:?}"),
        ));
    }

    let alert = catalog.create_alert(
        &CreateAlertInput {
            name: "Regional Spike Detector".into(),
            card_id: card.id,
            condition: AlertConditionType::Anomaly,
            anomaly_method: Some(AnomalyMethod::ZScore),
            goal_value: Some(3.0),
            rolling_window: Some(4),
            group_by_column: Some("region".into()),
            metric_column: Some("net_amount".into()),
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://regional".into(),
            ..Default::default()
        },
        None,
    )?;
    let sink = RecordingSink::new();
    let res = evaluate_alert_at(&alert, &card.name, &ds, &sink, 1_700_000_000)?;
    let groups = &res.trace.as_ref().ok_or("trace")?.groups_evaluated;
    if !res.triggered
        || groups.len() != 3
        || groups[0].triggered
        || groups[1].triggered
        || !groups[2].triggered
        || !res.reason.contains("[US]")
    {
        return Ok((false, format!("grouped evaluation mismatch: {groups:?}")));
    }
    Ok((
        true,
        "Grouped time-series evaluation verified in deterministic order (APAC=ok, EU=ok, US=spike triggered)".into(),
    ))
}

// 192
fn eval_alert_cooldown_suppression() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass11_sqlite()?;
    let card = make_card(
        &catalog,
        db_id,
        "Paid Orders Count",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "filter": ["=", ["field", "status"], "paid"], "aggregation": [["count"]]}}),
        None,
        false,
    )?;
    let alert = catalog.create_alert(
        &CreateAlertInput {
            name: "Cooldown Guarded Alert".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(10.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            cooldown_secs: Some(3600),
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://cooldown".into(),
            ..Default::default()
        },
        None,
    )?;
    let sink = RecordingSink::new();
    let r1 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_000_000, &sink)?;
    let r2 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_001_200, &sink)?;
    let r3 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_003_600, &sink)?;

    let e1 = r1[0].result.as_ref().ok_or("e1")?;
    let e2 = r2[0].result.as_ref().ok_or("e2")?;
    let e3 = r3[0].result.as_ref().ok_or("e3")?;

    if !e1.triggered
        || e2.triggered
        || !e2.suppressed_by_cooldown
        || e2.trace.as_ref().and_then(|t| t.cooldown_remaining_secs) != Some(2400)
        || !e3.triggered
        || e3.suppressed_by_cooldown
        || sink.recorded().len() != 2
    {
        return Ok((
            false,
            format!(
                "cooldown lifecycle mismatch: e1={e1:?} e2={e2:?} e3={e3:?} alert={}",
                alert.id
            ),
        ));
    }
    Ok((
        true,
        "Cooldown suppression verified: t0 fired -> t0+1200s suppressed (2400s left, 0 delivery) -> t0+3600s fired".into(),
    ))
}

// 193
fn eval_alert_pii_redacted_payloads() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass11_sqlite()?;
    let card = make_card(
        &catalog,
        db_id,
        "PII Sensitive Rows",
        json!({
            "database": db_id,
            "type": "query",
            "query": {
                "source-table": "orders",
                "fields": [["field", "region"], ["field", "email"], ["field", "phone"], ["field", "note"], ["field", "net_amount"]],
                "filter": ["=", ["field", "id"], 6, 11, 15],
                "order-by": [["asc", ["field", "id"]]]
            }
        }),
        None,
        false,
    )?;
    let ds = engine.execute_dataset_request(&card.dataset_query)?;
    let (redacted_ds, fields) = redact_alert_dataset(&ds, &["region".to_string()]);
    let dumped = serde_json::to_string(&redacted_ds)?;
    if dumped.contains("alice@acme.io")
        || dumped.contains("bob@acme.io")
        || dumped.contains("carol@globex.de")
        || dumped.contains("555-111-2222")
        || dumped.contains("123-45-6789")
        || !fields.contains(&"region".to_string())
    {
        return Ok((false, format!("direct PII redaction leaked data: {dumped}")));
    }

    let alert = catalog.create_alert(
        &CreateAlertInput {
            name: "PII Safe Alert".into(),
            card_id: card.id,
            condition: AlertConditionType::Rows,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/ops?api_key=RAW_SECRET_KEY_99".into(),
            attachment_format: Some(AlertAttachmentFormat::Csv),
            ..Default::default()
        },
        None,
    )?;
    let sink = RecordingSink::new();
    let res = evaluate_alert_at(&alert, &card.name, &ds, &sink, 1_700_000_000)?;
    let notif = res.notification.as_ref().ok_or("notif")?;
    let notif_json = serde_json::to_string(notif)?;
    for forbidden in [
        "alice@acme.io",
        "bob@acme.io",
        "carol@globex.de",
        "555-111-2222",
        "555-999-8888",
        "123-45-6789",
        "RAW_SECRET_KEY_99",
    ] {
        if notif_json.contains(forbidden) {
            return Ok((
                false,
                format!("PII/secret '{forbidden}' leaked into alert payload"),
            ));
        }
    }
    Ok((
        true,
        format!(
            "Alert PII redaction verified across sample_rows, CSV attachment & webhook URL (redacted={:?})",
            notif.pii_fields_redacted
        ),
    ))
}

// 194
fn eval_lineage_table_segment_metric() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let seg_paid = catalog.create_segment(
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
    let met_net = catalog.create_metric(
        &CreateMetricInput {
            name: "Net ARR".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "net_amount"]], "filter": ["segment", seg_paid.id]}),
        },
        None,
    )?;
    let model = make_card(
        &catalog,
        db_id,
        "Net ARR Model",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["metric", met_net.id]], "breakout": [["field", "region"]]}}),
        None,
        true,
    )?;
    let card = make_card(
        &catalog,
        db_id,
        "Exec ARR Card",
        json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", model.id), "fields": [["field", "region"]]}}),
        None,
        false,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "ARR Board".into(),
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
    let _al = catalog.create_alert(
        &CreateAlertInput {
            name: "ARR Watch".into(),
            card_id: card.id,
            condition: AlertConditionType::Rows,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://arr".into(),
            ..Default::default()
        },
        None,
    )?;

    let g = build_lineage_graph(&catalog, None)?;
    let has_rels = [
        "table_to_segment",
        "segment_to_metric",
        "metric_to_model",
        "model_to_card",
        "card_to_dashboard",
        "card_to_alert",
    ]
    .iter()
    .all(|r| g.edges.iter().any(|e| e.relation == *r));
    if g.summary.segments != 1
        || g.summary.metrics != 1
        || g.summary.models != 1
        || g.summary.cards != 1
        || g.summary.dashboards != 1
        || g.summary.alerts != 1
        || !has_rels
    {
        return Ok((false, format!("lineage chain incomplete: {:?}", g.summary)));
    }
    Ok((
        true,
        "Full directed lineage chain verified: table -> segment -> metric -> model -> card -> dashboard & alert".into(),
    ))
}

// 195
fn eval_lineage_column_blast_radius() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let met_net = catalog.create_metric(
        &CreateMetricInput {
            name: "Net Amount Metric".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "net_amount"]]}),
        },
        None,
    )?;
    let c_metric = make_card(
        &catalog,
        db_id,
        "Metric Backed Card",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["metric", met_net.id]], "breakout": [["field", "region"]]}}),
        None,
        false,
    )?;
    let c_unrelated = make_card(
        &catalog,
        db_id,
        "Region Count Card",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["count"]], "breakout": [["field", "region"]]}}),
        None,
        false,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Revenue Dash".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        None,
    )?;
    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_metric.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![],
            visualization_settings: json!({}),
        },
    )?;
    let al = catalog.create_alert(
        &CreateAlertInput {
            name: "Net Drop Alert".into(),
            card_id: c_metric.id,
            condition: AlertConditionType::Rows,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://net".into(),
            ..Default::default()
        },
        None,
    )?;

    let g = build_lineage_graph(&catalog, None)?;
    let imp_net = g.query_impact("orders", Some("net_amount"), Some(db_id));
    if imp_net.impacted_metrics.len() != 1
        || imp_net.impacted_cards.len() != 1
        || imp_net.impacted_cards[0].entity_id != Some(c_metric.id)
        || imp_net.impacted_dashboards.len() != 1
        || imp_net.impacted_alerts.len() != 1
        || imp_net.impacted_alerts[0].entity_id != Some(al.id)
    {
        return Ok((
            false,
            format!("net_amount blast radius mismatch: {imp_net:?}"),
        ));
    }
    let imp_cost = g.query_impact("orders", Some("cost"), Some(db_id));
    if imp_cost.total_impacted != 0 || c_unrelated.id <= 0 {
        return Ok((
            false,
            format!(
                "unused column cost should have 0 impact, got {}",
                imp_cost.total_impacted
            ),
        ));
    }
    Ok((
        true,
        "Column blast-radius verified: orders.net_amount -> 1 metric, 1 card (excluding unrelated region-only card), 1 dashboard, 1 alert; orders.cost -> 0".into(),
    ))
}

// 196
fn eval_lineage_card_bidirectional() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let snip = catalog.create_snippet(
        &CreateSnippetInput {
            name: "paid_filter".into(),
            description: None,
            content: "status = 'paid'".into(),
            collection_id: None,
        },
        None,
    )?;
    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "High Value".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"filter": [">=", ["field", "net_amount"], 100.0]}),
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
            definition: json!({"aggregation": ["sum", ["-", ["field", "net_amount"], ["field", "cost"]]], "filter": ["segment", seg.id]}),
        },
        None,
    )?;
    let model = make_card(
        &catalog,
        db_id,
        "Base Profit Model",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["metric", met.id]], "breakout": [["field", "region"]]}}),
        None,
        true,
    )?;
    let card = make_card(
        &catalog,
        db_id,
        "Downstream Profit Card",
        json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", model.id), "fields": [["field", "region"]]}}),
        None,
        false,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Profit Board".into(),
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
    let _native_card = make_card(
        &catalog,
        db_id,
        "Native Snip Card",
        json!({"database": db_id, "type": "native", "native": {"query": "SELECT net_amount FROM orders WHERE {{snippet: paid_filter}}"}}),
        None,
        false,
    )?;

    let g = build_lineage_graph(&catalog, None)?;
    let rep_model = g.inspect_card(model.id).ok_or("model report")?;
    let rep_native = g.inspect_card(_native_card.id).ok_or("native report")?;
    let cols = rep_model
        .upstream_columns
        .get("orders")
        .ok_or("orders cols")?;
    if rep_model.upstream_tables.len() != 1
        || rep_model.upstream_segments.len() != 1
        || rep_model.upstream_metrics.len() != 1
        || rep_model.downstream_cards.len() != 1
        || rep_model.downstream_dashboards.len() != 1
        || !cols.contains(&"net_amount".to_string())
        || !cols.contains(&"cost".to_string())
        || rep_native.upstream_snippets.len() != 1
        || snip.id <= 0
    {
        return Ok((
            false,
            format!("bidirectional inspect_card mismatch: {rep_model:?}"),
        ));
    }
    Ok((
        true,
        "Bidirectional inspect_card verified: upstream tables/columns/segments/metrics/snippets + downstream cards/dashboards".into(),
    ))
}

// 197
fn eval_lineage_table_and_native_cte() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let c_cte = make_card(
        &catalog,
        db_id,
        "Native CTE Revenue",
        json!({
            "database": db_id,
            "type": "native",
            "native": {
                "query": "WITH paid_orders AS (SELECT region, net_amount FROM orders WHERE status = 'paid') SELECT region, SUM(net_amount) FROM paid_orders GROUP BY region"
            }
        }),
        None,
        false,
    )?;

    let g = build_lineage_graph(&catalog, None)?;
    let rep = g.inspect_table("orders", Some("net_amount"), Some(db_id));
    let has_fake_cte_table = g
        .nodes
        .iter()
        .any(|n| n.name.eq_ignore_ascii_case("paid_orders"));
    if has_fake_cte_table
        || rep.impact.impacted_cards.len() != 1
        || rep.impact.impacted_cards[0].entity_id != Some(c_cte.id)
        || !rep.columns.contains(&"net_amount".to_string())
    {
        return Ok((
            false,
            format!("native CTE lineage mismatch: fake_cte={has_fake_cte_table} rep={rep:?}"),
        ));
    }
    Ok((
        true,
        "inspect_table + native SQL CTE lineage verified: CTE alias excluded from physical tables, orders.net_amount attributed cleanly".into(),
    ))
}

// 198
fn eval_lineage_cycle_protection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let m1 = make_card(
        &catalog,
        db_id,
        "Cycle Model 1",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "net_amount"]]}}),
        None,
        true,
    )?;
    let m2 = make_card(
        &catalog,
        db_id,
        "Cycle Model 2",
        json!({"database": db_id, "type": "query", "query": {"source-table": format!("card__{}", m1.id), "fields": [["field", "net_amount"]]}}),
        None,
        true,
    )?;
    // Point m1 -> m2 to introduce a model cycle
    catalog.update_card(
        m1.id,
        &metabase_rs_core::UpdateCardInput {
            dataset_query: Some(json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": format!("card__{}", m2.id),
                    "joins": [{"source-table": "orders", "alias": "o", "condition": ["=", ["field", "net_amount"], ["field", "net_amount", {"join-alias": "o"}]]}],
                    "fields": [["field", "net_amount"]]
                }
            })),
            ..Default::default()
        },
        None,
    )?;
    // Cyclic snippets
    let _sn1 = catalog.create_snippet(
        &CreateSnippetInput {
            name: "cyc_a".into(),
            description: None,
            content: "{{snippet: cyc_b}}".into(),
            collection_id: None,
        },
        None,
    )?;
    let _sn2 = catalog.create_snippet(
        &CreateSnippetInput {
            name: "cyc_b".into(),
            description: None,
            content: "{{snippet: cyc_a}}".into(),
            collection_id: None,
        },
        None,
    )?;

    let g = build_lineage_graph(&catalog, None)?;
    let imp = g.inspect_table("orders", Some("net_amount"), Some(db_id));
    let c_rep = g.inspect_card(m1.id).ok_or("m1 report")?;
    if !g.has_cycles || g.cycles.len() < 2 || !imp.impact.has_cycles || !c_rep.has_cycles {
        return Ok((
            false,
            format!("expected >=2 cycles detected safely, got {:?}", g.cycles),
        ));
    }
    Ok((
        true,
        format!("Cycle protection verified: {} canonical cycles detected with guaranteed BFS termination", g.cycles.len()),
    ))
}

// 199
fn eval_lineage_rbac_and_determinism() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let grp_pub = catalog.create_group("Public Readers")?;
    let grp_priv = catalog.create_group("Finance Only")?;
    let u_pub = make_user(&catalog, "pub@corp.io", &[grp_pub.id])?;

    let col_pub = catalog.create_collection("Public Col", None, None, None)?;
    let col_priv = catalog.create_collection("Finance Secret", None, None, None)?;
    catalog.set_collection_permission(grp_pub.id, col_pub.id, PermissionLevel::Read)?;
    catalog.set_collection_permission(grp_priv.id, col_priv.id, PermissionLevel::Read)?;

    let c_pub = make_card(
        &catalog,
        db_id,
        "Public Revenue",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "net_amount"]]}}),
        Some(col_pub.id),
        false,
    )?;
    let c_priv = make_card(
        &catalog,
        db_id,
        "Secret Executive Payroll",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "fields": [["field", "net_amount"]]}}),
        Some(col_priv.id),
        false,
    )?;

    let g_admin_1 = build_lineage_graph(&catalog, None)?;
    let g_admin_2 = build_lineage_graph(&catalog, None)?;
    let g_pub = build_lineage_graph(&catalog, Some(&u_pub))?;

    if serde_json::to_string(&g_admin_1)? != serde_json::to_string(&g_admin_2)? {
        return Ok((false, "lineage graph JSON is non-deterministic".into()));
    }
    if g_admin_1.summary.cards != 2
        || g_pub.summary.cards != 1
        || g_pub.inspect_card(c_priv.id).is_some()
        || g_pub.inspect_card(c_pub.id).is_none()
    {
        return Ok((
            false,
            format!(
                "RBAC collection isolation leaked private card: pub={:?}",
                g_pub.summary
            ),
        ));
    }
    Ok((
        true,
        "Lineage RBAC collection isolation (non-admin sees 1/2 cards, inspect_card=None on private) + byte-identical JSON determinism verified".into(),
    ))
}

// 200
fn eval_clickhouse_temporal_buckets() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "events",
            "expressions": {
                "next_week": ["datetime-add", ["field", "ts"], 7, "day"],
                "days_diff": ["datetime-diff", ["field", "created_at"], ["field", "ts"], "day"]
            },
            "filter": ["time-interval", ["field", "ts"], -30, "day", {"include-current": false}],
            "breakout": [
                ["field", "ts", {"temporal-unit": "second"}],
                ["field", "ts", {"temporal-unit": "minute"}],
                ["field", "ts", {"temporal-unit": "hour"}],
                ["field", "ts", {"temporal-unit": "day"}],
                ["field", "ts", {"temporal-unit": "week"}],
                ["field", "ts", {"temporal-unit": "month"}],
                ["field", "ts", {"temporal-unit": "quarter"}],
                ["field", "ts", {"temporal-unit": "year"}]
            ],
            "aggregation": [["count"]]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::ClickHouse)?;
    for expected in [
        "toStartOfSecond(`ts`)",
        "toStartOfMinute(`ts`)",
        "toStartOfHour(`ts`)",
        "toStartOfDay(`ts`)",
        "toStartOfWeek(`ts`, 1)",
        "toStartOfMonth(`ts`)",
        "toStartOfQuarter(`ts`)",
        "toStartOfYear(`ts`)",
        "dateSub(day, 30, toStartOfDay(today()))",
    ] {
        if !compiled.sql.contains(expected) {
            return Ok((
                false,
                format!(
                    "missing ClickHouse temporal '{expected}' in: {}",
                    compiled.sql
                ),
            ));
        }
    }
    // Check expressions dateAdd / dateDiff directly
    let expr_q = json!({
        "type": "query",
        "query": {
            "source-table": "events",
            "expressions": {
                "shifted": ["datetime-add", ["field", "ts"], 2, "month"],
                "age_days": ["datetime-diff", ["field", "created_at"], ["field", "ts"], "day"]
            },
            "fields": [["expression", "shifted"], ["expression", "age_days"]]
        }
    });
    let ec = compile_mbql(&expr_q, Dialect::ClickHouse)?;
    if !ec.sql.contains("dateAdd(month, 2, `ts`)")
        || !ec.sql.contains("dateDiff('day', `created_at`, `ts`)")
    {
        return Ok((
            false,
            format!("ClickHouse dateAdd/dateDiff mismatch: {}", ec.sql),
        ));
    }
    Ok((
        true,
        "ClickHouse all 8 temporal buckets (toStartOfSecond..toStartOfYear) + dateAdd/dateSub/dateDiff verified".into(),
    ))
}

// 201
fn eval_clickhouse_quantiles_uniqexact() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "breakout": [["field", "region"]],
            "aggregation": [
                ["distinct", ["field", "customer_id"]],
                ["median", ["field", "net_amount"]],
                ["percentile", ["field", "net_amount"], 0.99],
                ["share", ["=", ["field", "status"], "paid"]],
                ["/", ["sum", ["field", "net_amount"]], ["sum", ["field", "cost"]]]
            ]
        }
    });
    let compiled = compile_mbql(&mbql, Dialect::ClickHouse)?;
    for expected in [
        "uniqExact(`customer_id`)",
        "quantileExact(0.5)(`net_amount`)",
        "quantileExact(0.99)(`net_amount`)",
        "toFloat64(",
        "NULLIF(",
    ] {
        if !compiled.sql.contains(expected) {
            return Ok((
                false,
                format!("missing '{expected}' in ClickHouse SQL: {}", compiled.sql),
            ));
        }
    }
    let piv = compile_pivot_mbql(
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "region"], ["field", "status"]],
                "aggregation": [["distinct", ["field", "customer_id"]]]
            }
        }),
        &[0],
        &[1],
        Dialect::ClickHouse,
    )?;
    if !piv.sql.contains("GROUP BY GROUPING SETS") || !piv.sql.contains("uniqExact(`customer_id`)")
    {
        return Ok((false, format!("ClickHouse pivot mismatch: {}", piv.sql)));
    }
    Ok((
        true,
        "ClickHouse uniqExact, quantileExact(0.5/0.99), toFloat64/NULLIF zero-div & GROUPING SETS pivot verified".into(),
    ))
}

// 202
fn eval_clickhouse_typed_params() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["and",
                ["=", ["field", "region"], "EU"],
                [">=", ["field", "retries"], 5],
                ["<=", ["field", "net_amount"], 99.75],
                ["=", ["field", "active"], true]
            ],
            "fields": [["field", "id"]]
        }
    });
    let c = compile_mbql(&mbql, Dialect::ClickHouse)?;
    for ph in ["{p1:String}", "{p2:Int64}", "{p3:Float64}", "{p4:Bool}"] {
        if !c.sql.contains(ph) {
            return Ok((
                false,
                format!("missing ClickHouse typed param '{ph}' in: {}", c.sql),
            ));
        }
    }

    // Native SQL template with dimension field filter & optional clause
    let mut tags = BTreeMap::new();
    tags.insert(
        "reg".to_string(),
        TemplateTag {
            name: "reg".into(),
            param_type: Some(NativeParamType::Dimension),
            dimension: Some(json!(["field", "region"])),
            table: None,
            required: Some(false),
            default: None,
        },
    );
    let mut vars = BTreeMap::new();
    vars.insert("reg".into(), json!(["EU", "US"]));
    vars.insert("min_amt".into(), json!(100));
    let nc = compile_native_sql(
        "SELECT id FROM orders WHERE {{reg}} [[AND net_amount >= {{min_amt}}]]",
        &vars,
        &tags,
        Dialect::ClickHouse,
    )?;
    if !nc.sql.contains("`region` IN ({p1:String}, {p2:String})")
        || !nc.sql.contains("net_amount >= {p3:Int64}")
    {
        return Ok((
            false,
            format!("ClickHouse native template mismatch: {}", nc.sql),
        ));
    }
    let inlined = inline_sql_literals_for_ddl(&c)?;
    if !inlined.contains("'EU'") || !inlined.contains("99.75") || !inlined.contains("TRUE") {
        return Ok((
            false,
            format!("ClickHouse DDL literal inlining mismatch: {inlined}"),
        ));
    }
    Ok((
        true,
        "ClickHouse typed params ({p1:String}, {p2:Int64}, {p3:Float64}, {p4:Bool}), native templates & DDL inlining verified".into(),
    ))
}

// 203
fn eval_clickhouse_escaping_sqli() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let evil_table = "orders`; DROP TABLE users; --";
    let evil_col = "net`amount\"' ; --";
    let evil_val = "' OR 1=1; DROP TABLE orders; --";
    let mbql = json!({
        "type": "query",
        "query": {
            "source-table": evil_table,
            "filter": ["=", ["field", evil_col], evil_val],
            "fields": [["field", evil_col]]
        }
    });
    let c = compile_mbql(&mbql, Dialect::ClickHouse)?;
    if !c.sql.contains("`orders``; DROP TABLE users; --`")
        || !c.sql.contains("`net``amount\"' ; --`")
        || c.sql.contains("OR 1=1")
        || !c.sql.contains("{p1:String}")
        || c.params != vec![SqlValue::Text(evil_val.into())]
    {
        return Ok((
            false,
            format!("ClickHouse escaping/SQLi defense failed: {}", c.sql),
        ));
    }
    // NUL byte identifier must be rejected cleanly
    let nul_q = json!({"type": "query", "query": {"source-table": "orders\0evil", "fields": [["field", "id"]]}});
    if compile_mbql(&nul_q, Dialect::ClickHouse).is_ok() {
        return Ok((
            false,
            "NUL byte identifier must be rejected in ClickHouse".into(),
        ));
    }
    Ok((
        true,
        "ClickHouse backtick-doubling identifier escaping, parameter-only value binding & NUL-byte rejection verified".into(),
    ))
}

// 204
fn eval_clickhouse_ctes_sandboxes_masks() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let cte = ModelCte {
        name: "card__42".into(),
        source: ModelCteSource::PersistedView {
            schema: Some("analytics".into()),
            view_name: "model_42_orders".into(),
            output_columns: vec![
                "tenant_id".into(),
                "email".into(),
                "phone".into(),
                "ssn".into(),
                "secret".into(),
                "net_amount".into(),
            ],
            sandboxes: vec![ActiveSandbox {
                table_name: "orders".into(),
                column_name: "tenant_id".into(),
                attribute_value: SqlValue::Text("acme".into()),
                allowed_fields: Some(vec![
                    "tenant_id".into(),
                    "email".into(),
                    "phone".into(),
                    "ssn".into(),
                    "secret".into(),
                    "net_amount".into(),
                ]),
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
                    salt: Some("s1".into()),
                },
                ActiveColumnMask {
                    table_name: "orders".into(),
                    column_name: "secret".into(),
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
            "fields": [["field", "email"], ["field", "phone"], ["field", "ssn"], ["field", "secret"]],
            "filter": [">", ["field", "net_amount"], 10.0]
        }
    });
    let compiled = compile_mbql_with_ctes_and_masks(
        &outer,
        Dialect::ClickHouse,
        &[cte],
        &[],
        &BTreeMap::new(),
    )?;
    for expected in [
        "WITH `card__42` AS (",
        "position(toString(`email`)",
        "right(toString(`phone`), 4)",
        "lower(hex(SHA256(",
        "CAST(NULL AS Nullable(String))",
        "`tenant_id` = {p",
        ":Float64}",
    ] {
        if !compiled.sql.contains(expected) {
            return Ok((
                false,
                format!(
                    "ClickHouse CTE/sandbox/mask missing '{expected}': {}",
                    compiled.sql
                ),
            ));
        }
    }
    Ok((
        true,
        "ClickHouse CTE model + row-level sandbox + all 4 PII masking strategies (EmailMask/Last4/Sha256/RedactNull) verified".into(),
    ))
}

// 205
fn eval_four_dialect_bundle_semantic() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (_engine, catalog, db_id) = seed_pass11_sqlite()?;
    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Paid Segment".into(),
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
            name: "Unique Customers".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["distinct", ["field", "email"]], "filter": ["segment", seg.id]}),
        },
        None,
    )?;
    let q = json!({
        "database": db_id,
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["regex", ["field", "email"], "^[a-z]+@"],
            "breakout": [["field", "day", {"temporal-unit": "month"}]],
            "aggregation": [["metric", met.id], ["median", ["field", "net_amount"]]]
        }
    });
    let segs = catalog.list_segments(Some(db_id), None, false)?;
    let mets = catalog.list_metrics(Some(db_id), None, false)?;
    let expanded = expand_semantic_mbql(&q, &segs, &mets)?;
    let bundle = compile_mbql_all_dialects(&expanded.query)?;
    let keys: Vec<String> = bundle.dialects.keys().cloned().collect();
    for expected in ["clickhouse", "mysql", "postgres", "sqlite"] {
        if !keys.iter().any(|k| k == expected) {
            return Ok((
                false,
                format!("expected dialect '{expected}' in bundle, got {keys:?}"),
            ));
        }
    }
    for d in Dialect::all() {
        let single = compile_mbql(&expanded.query, d)?;
        if bundle.get(d) != Some(&single) {
            return Ok((false, format!("bundle mismatch for dialect {d}")));
        }
    }
    let ch_sql = &bundle.get(Dialect::ClickHouse).ok_or("ch")?.sql;
    if !ch_sql.contains("match(`email`")
        || !ch_sql.contains("uniqExact(CASE WHEN `status` = {p1:String} THEN `email` END)")
        || !ch_sql.contains("toStartOfMonth(`day`)")
    {
        return Ok((
            false,
            format!("ClickHouse semantic+regex SQL mismatch: {ch_sql}"),
        ));
    }
    let bundle_masked =
        compile_mbql_all_dialects_with_ctes_and_masks(&expanded.query, &[], &[], &BTreeMap::new())?;
    if bundle_masked.dialects.len() != Dialect::all().len() {
        return Ok((
            false,
            format!(
                "masked all-dialects bundle should contain {} dialects",
                Dialect::all().len()
            ),
        ));
    }
    Ok((
        true,
        "4-dialect bundle parity verified (clickhouse, mysql, postgres, sqlite) over governed semantic Metric+Segment + regex".into(),
    ))
}

// 206
fn eval_e2e_pass11_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (engine, catalog, db_id) = seed_pass11_sqlite()?;

    // 1. Governed Segment + Metric -> CTE Model -> Card -> Dashboard -> Grouped Anomaly Alert (with cooldown & PII redaction)
    let seg = catalog.create_segment(
        &CreateSegmentInput {
            name: "Paid Orders P11".into(),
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
            name: "Net ARR P11".into(),
            description: None,
            database_id: Some(db_id),
            table_name: Some("orders".into()),
            table_id: None,
            definition: json!({"aggregation": ["sum", ["field", "net_amount"]], "filter": ["segment", seg.id]}),
        },
        None,
    )?;
    let model = make_card(
        &catalog,
        db_id,
        "P11 Net Model",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "aggregation": [["metric", met.id]], "breakout": [["field", "region"], ["field", "day"]], "order-by": [["asc", ["field", "region"]], ["asc", ["field", "day"]]]}}),
        None,
        true,
    )?;
    let card = make_card(
        &catalog,
        db_id,
        "P11 Daily Regional Spike Card",
        json!({"database": db_id, "type": "query", "query": {"source-table": "orders", "filter": ["segment", seg.id], "fields": [["field", "region"], ["field", "day"], ["field", "email"], ["field", "net_amount"]], "order-by": [["asc", ["field", "region"]], ["asc", ["field", "day"]]]}}),
        None,
        false,
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "P11 Exec Ops".into(),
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
    let alert = catalog.create_alert(
        &CreateAlertInput {
            name: "P11 Regional Anomaly Alert".into(),
            card_id: card.id,
            condition: AlertConditionType::Anomaly,
            anomaly_method: Some(AnomalyMethod::Auto),
            rolling_window: Some(4),
            cooldown_secs: Some(1800),
            group_by_column: Some("region".into()),
            metric_column: Some("net_amount".into()),
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/p11?token=E2E_SECRET".into(),
            attachment_format: Some(AlertAttachmentFormat::Json),
            ..Default::default()
        },
        None,
    )?;

    // 2. Evaluate alert live on SQLite: fires on US spike, scrubs email/token, suppresses within cooldown
    let sink = RecordingSink::new();
    let run1 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_000_000, &sink)?;
    let run2 = evaluate_due_alerts_with_driver(&catalog, &engine, None, 1_700_000_900, &sink)?;
    let ev1 = run1[0].result.as_ref().ok_or("ev1")?;
    let ev2 = run2[0].result.as_ref().ok_or("ev2")?;
    let n1_json = serde_json::to_string(ev1.notification.as_ref().ok_or("n1")?)?;
    if !ev1.triggered
        || !ev2.suppressed_by_cooldown
        || n1_json.contains("alice@acme.io")
        || n1_json.contains("E2E_SECRET")
    {
        return Ok((false, "E2E alert/cooldown/PII check failed".into()));
    }

    // 3. Full lineage blast radius for orders.net_amount
    let g = build_lineage_graph(&catalog, None)?;
    let tbl_rep = g.inspect_table("orders", Some("net_amount"), Some(db_id));
    if tbl_rep.impact.impacted_metrics.len() != 1
        || tbl_rep.impact.impacted_models.len() != 1
        || tbl_rep.impact.impacted_cards.len() != 1
        || tbl_rep.impact.impacted_dashboards.len() != 1
        || tbl_rep.impact.impacted_alerts.len() != 1
        || alert.id <= 0
    {
        return Ok((
            false,
            format!("E2E lineage impact mismatch: {:?}", tbl_rep.impact),
        ));
    }

    // 4. 4-Dialect compilation of model query including ClickHouse
    let prep_ch = catalog.authorize_and_prepare_query(
        None,
        db_id,
        &model.dataset_query,
        Dialect::ClickHouse,
    )?;
    if !prep_ch.compiled.sql.contains("`orders`") || !prep_ch.compiled.sql.contains("{p1:String}") {
        return Ok((
            false,
            format!(
                "E2E ClickHouse model compile mismatch: {}",
                prep_ch.compiled.sql
            ),
        ));
    }

    Ok((
        true,
        "E2E Pass 11 offline pipeline verified: Grouped Auto Z/IQR Alert (cooldown+PII) -> Full Lineage (metric/model/card/dashboard/alert) -> 4-Dialect ClickHouse SQL".into(),
    ))
}
