use metabase_rs_core::{
    base64url_encode, build_alert_attachment, confine_catalog_path, dataset_to_csv,
    dataset_to_xlsx, detect_series_anomaly, evaluate_alert_at, evaluate_due_alerts_with_driver,
    execute_dashboard_with_driver, execute_embedded_card_with_driver,
    execute_embedded_dashboard_with_driver, export_catalog_to_yaml_dir,
    import_catalog_from_yaml_dir, normalize_route_label, redact_webhook_url, resolve_embed_params,
    sign_embed_token, validate_webhook_url, value_to_yaml, verify_embed_token,
    verify_embed_token_for_card, verify_embed_token_for_dashboard, verify_embed_token_for_resource,
    yaml_to_value, AddDashcardInput, AlertAttachmentFormat, AlertChannelType, AlertConditionType,
    Catalog, CreateAlertInput, CreateCardInput, CreateDashboardInput, CronSchedule,
    CrossFilterSelection, DatasetColumn, DatasetData, DatasetResponse, EmbedResource,
    EmbedTokenClaims, GoalComparison, HttpWebhookSink, NativeForm, ParameterMapping,
    PermissionLevel, PostgresConfig, QueryError, RecordingSink, SqliteEngine, TableSandboxPolicy,
    WebhookSsrfPolicy,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn eval_pass6_kind(
    kind: &str,
    fixture: &Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "embed_jwt_sign_verify" => Some(eval_embed_jwt_sign_verify(fixture)),
        "embed_jwt_security_attacks" => Some(eval_embed_jwt_security_attacks(fixture)),
        "embed_jwt_resource_and_locked_params" => {
            Some(eval_embed_jwt_resource_and_locked_params(fixture))
        }
        "embed_live_sqlite_dashboard" => Some(eval_embed_live_sqlite_dashboard(fixture)),
        "embed_live_sqlite_card" => Some(eval_embed_live_sqlite_card(fixture)),
        "dashboard_filter_date_range" => Some(eval_dashboard_filter_date_range(fixture)),
        "dashboard_filter_heterogeneous" => Some(eval_dashboard_filter_heterogeneous(fixture)),
        "dashboard_cross_filtering" => Some(eval_dashboard_cross_filtering(fixture)),
        "dashboard_defaults_open_ranges" => Some(eval_dashboard_defaults_open_ranges()),
        "dashboard_execute_rbac_sandbox" => Some(eval_dashboard_execute_rbac_sandbox()),
        "yaml_deterministic_roundtrip" => Some(eval_yaml_deterministic_roundtrip()),
        "yaml_export_secret_redaction" => Some(eval_yaml_export_secret_redaction()),
        "yaml_import_idempotent_remap" => Some(eval_yaml_import_idempotent_remap()),
        "yaml_path_confinement" => Some(eval_yaml_path_confinement()),
        "scheduled_pulse_cron" => Some(eval_scheduled_pulse_cron()),
        "scheduled_pulse_anomaly" => Some(eval_scheduled_pulse_anomaly()),
        "scheduled_pulse_attachments" => Some(eval_scheduled_pulse_attachments()),
        "webhook_ssrf_guard" => Some(eval_webhook_ssrf_guard()),
        "scheduled_pulse_live_webhook" => Some(eval_scheduled_pulse_live_webhook()),
        "e2e_pass6_pipeline" => Some(eval_e2e_pass6_pipeline()),
        _ => None,
    }
}

fn seed_pass6_sqlite() -> Result<SqliteEngine, Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        r#"
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL,
            tier TEXT NOT NULL,
            country TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            user_id INTEGER NOT NULL REFERENCES users(id),
            status TEXT NOT NULL,
            revenue REAL NOT NULL,
            secret_cost REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO users VALUES
            (1, 'acme', '=SUM(A1)', 'enterprise', 'FR'),
            (2, 'acme', 'Bob Labs', 'pro', 'US'),
            (3, 'globex', 'Clara GmbH', 'enterprise', 'DE');
        INSERT INTO orders VALUES
            (101, 'acme', 1, 'paid', 200.0, 50.0, '2025-01-15'),
            (102, 'acme', 1, 'paid', 300.0, 80.0, '2025-02-10'),
            (103, 'acme', 2, 'paid', 150.0, 40.0, '2025-02-20'),
            (104, 'acme', 2, 'refunded', 80.0, 20.0, '2025-03-05'),
            (105, 'globex', 3, 'paid', 600.0, 150.0, '2025-03-10');
        "#,
    )?;
    Ok(engine)
}

struct HeteroDashIds {
    dash_id: i64,
    dc1_id: i64,
    mbql_card_id: i64,
}

fn build_heterogeneous_dashboard(
    catalog: &Catalog,
    db_id: i64,
    admin_id: i64,
) -> Result<HeteroDashIds, Box<dyn std::error::Error>> {
    let c_mbql = catalog.create_card(
        &CreateCardInput {
            name: "MBQL Country Revenue".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "joins": [{
                        "source-table": "users",
                        "alias": "u",
                        "strategy": "inner-join",
                        "condition": ["=", ["field", "user_id"], ["field", "id", {"join-alias": "u"}]]
                    }],
                    "filter": ["=", ["field", "status"], "paid"],
                    "breakout": [["field", "country", {"join-alias": "u"}]],
                    "aggregation": [["sum", ["field", "revenue"]]],
                    "order-by": [["asc", ["field", "country", {"join-alias": "u"}]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin_id),
    )?;

    let c_native_var = catalog.create_card(
        &CreateCardInput {
            name: "Native Tier KPI".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "native",
                "native": {
                    "query": "SELECT COUNT(*) AS cnt, SUM(o.revenue) AS rev FROM orders o JOIN users u ON o.user_id = u.id WHERE o.status = 'paid' AND o.tenant_id = 'acme' [[AND u.tier = {{tier}}]]",
                    "template-tags": {
                        "tier": {"name": "tier", "type": "text"}
                    }
                }
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin_id),
    )?;

    let c_native_ff = catalog.create_card(
        &CreateCardInput {
            name: "Native Field Filter Breakdown".into(),
            description: None,
            collection_id: None,
            database_id: Some(db_id),
            dataset_query: json!({
                "database": db_id,
                "type": "native",
                "native": {
                    "query": "SELECT u.country, SUM(o.revenue) AS rev FROM orders o JOIN users u ON o.user_id = u.id WHERE o.status = 'paid' AND {{order_date}} AND {{region_ff}} GROUP BY u.country ORDER BY u.country",
                    "template-tags": {
                        "order_date": {"name": "order_date", "type": "dimension", "dimension": ["field", "created_at", {"table": "o"}]},
                        "region_ff": {"name": "region_ff", "type": "dimension", "dimension": ["field", "country", {"table": "u"}]}
                    }
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin_id),
    )?;

    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Heterogeneous Filter Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![
                json!({"id": "p_date", "slug": "date_range", "type": "date/range"}),
                json!({"id": "p_region", "slug": "region", "type": "category"}),
                json!({"id": "p_tier", "slug": "customer_tier", "type": "category"}),
            ],
        },
        Some(admin_id),
    )?;

    let dc1 = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_mbql.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![
                ParameterMapping {
                    parameter_id: "p_date".into(),
                    card_id: Some(c_mbql.id),
                    target: json!(["dimension", ["field", "created_at"]]),
                },
                ParameterMapping {
                    parameter_id: "p_region".into(),
                    card_id: Some(c_mbql.id),
                    target: json!(["dimension", ["field", "country", {"join-alias": "u"}]]),
                },
                ParameterMapping {
                    parameter_id: "p_tier".into(),
                    card_id: Some(c_mbql.id),
                    target: json!(["dimension", ["field", "tier", {"join-alias": "u"}]]),
                },
            ],
            visualization_settings: json!({}),
        },
    )?;

    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_native_var.id,
            row: 0,
            col: 6,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_tier".into(),
                card_id: Some(c_native_var.id),
                target: json!(["variable", ["template-tag", "tier"]]),
            }],
            visualization_settings: json!({}),
        },
    )?;

    catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: c_native_ff.id,
            row: 4,
            col: 0,
            size_x: 12,
            size_y: 4,
            parameter_mappings: vec![
                ParameterMapping {
                    parameter_id: "p_date".into(),
                    card_id: Some(c_native_ff.id),
                    target: json!(["dimension", ["template-tag", "order_date"]]),
                },
                ParameterMapping {
                    parameter_id: "p_region".into(),
                    card_id: Some(c_native_ff.id),
                    target: json!(["dimension", ["template-tag", "region_ff"]]),
                },
            ],
            visualization_settings: json!({}),
        },
    )?;

    Ok(HeteroDashIds {
        dash_id: dash.id,
        dc1_id: dc1.id,
        mbql_card_id: c_mbql.id,
    })
}

fn eval_embed_jwt_sign_verify(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let secret = fixture["secret"].as_str().unwrap_or("secret");
    let now = fixture["now_unix"].as_i64().unwrap_or(1_750_000_000);
    let dash_id = fixture["dashboard_id"].as_i64().unwrap_or(7);
    let card_id = fixture["card_id"].as_i64().unwrap_or(19);
    let params: BTreeMap<String, Value> = serde_json::from_value(fixture["params"].clone())?;

    let d_claims = EmbedTokenClaims {
        resource: EmbedResource::Dashboard(dash_id),
        params: params.clone(),
        exp: now + 600,
        iat: Some(now),
        user_id: None,
    };
    let d_jwt = sign_embed_token(&d_claims, secret)?;
    let (got_did, got_d) = verify_embed_token_for_dashboard(&d_jwt, secret, now)?;
    if got_did != dash_id || got_d != d_claims {
        return Ok((false, "dashboard JWT claims roundtrip mismatch".into()));
    }

    let c_claims = EmbedTokenClaims {
        resource: EmbedResource::Card(card_id),
        params,
        exp: now + 600,
        iat: Some(now),
        user_id: Some(2),
    };
    let c_jwt = sign_embed_token(&c_claims, secret)?;
    let (got_cid, got_c) = verify_embed_token_for_card(&c_jwt, secret, now)?;
    if got_cid != card_id || got_c != c_claims {
        return Ok((false, "card JWT claims roundtrip mismatch".into()));
    }
    Ok((
        true,
        format!("HS256 JWT sign+verify OK for dashboard:{dash_id} and card:{card_id}"),
    ))
}

fn eval_embed_jwt_security_attacks(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let secret = fixture["secret"].as_str().unwrap_or("secret");
    let now = fixture["now_unix"].as_i64().unwrap_or(1_750_000_000);
    let claims = EmbedTokenClaims {
        resource: EmbedResource::Dashboard(1),
        params: BTreeMap::from([("tenant_id".to_string(), json!(42))]),
        exp: now + 300,
        iat: Some(now),
        user_id: None,
    };
    let jwt = sign_embed_token(&claims, secret)?;
    let parts: Vec<&str> = jwt.split('.').collect();

    // 1. Expired
    if !matches!(
        verify_embed_token(&jwt, secret, now + 300),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "expired JWT was not rejected".into()));
    }
    // 2. Wrong secret
    if !matches!(
        verify_embed_token(&jwt, "wrong-secret", now),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "wrong-secret JWT was not rejected".into()));
    }
    // 3. alg: none (both empty sig & copied sig)
    let none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    for attack in [
        format!("{none_hdr}.{}.", parts[1]),
        format!("{none_hdr}.{}.{}", parts[1], parts[2]),
        format!(
            "{}.{}.{}",
            base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            parts[1],
            parts[2]
        ),
        format!(
            "{}.{}.{}",
            parts[0],
            base64url_encode(
                br#"{"resource":{"dashboard":1},"params":{"tenant_id":999},"exp":1750000300}"#
            ),
            parts[2]
        ),
        "not.a.valid.jwt.token".to_string(),
        "onlytwo.segments".to_string(),
    ] {
        if !matches!(
            verify_embed_token(&attack, secret, now),
            Err(QueryError::Unauthorized(_))
        ) {
            return Ok((false, format!("adversarial JWT not rejected: {attack}")));
        }
    }
    Ok((
        true,
        "7 adversarial JWT attacks (expired, wrong secret, alg=none, RS256, tamper, malformed) rejected with 401".into(),
    ))
}

fn eval_embed_jwt_resource_and_locked_params(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let secret = fixture["secret"].as_str().unwrap_or("secret");
    let now = fixture["now_unix"].as_i64().unwrap_or(1_750_000_000);
    let locked: BTreeMap<String, Value> = serde_json::from_value(fixture["locked_params"].clone())?;
    let unlocked_qs: BTreeMap<String, String> =
        serde_json::from_value(fixture["unlocked_query_params"].clone())?;

    let claims = EmbedTokenClaims {
        resource: EmbedResource::Dashboard(5),
        params: locked.clone(),
        exp: now + 600,
        iat: Some(now),
        user_id: None,
    };
    let jwt = sign_embed_token(&claims, secret)?;

    if !matches!(
        verify_embed_token_for_card(&jwt, secret, now),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "dashboard JWT accepted by card verifier".into()));
    }
    if !matches!(
        verify_embed_token_for_resource(&jwt, secret, EmbedResource::Dashboard(6), now),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "mismatched dashboard ID accepted".into()));
    }

    // Attempt to override locked tenant_id (exact + uppercase)
    for k in ["tenant_id", "TENANT_ID", "region"] {
        let mut qs = BTreeMap::new();
        qs.insert(k.to_string(), "evil_override".to_string());
        if !matches!(
            resolve_embed_params(&locked, &qs),
            Err(QueryError::Forbidden(_))
        ) {
            return Ok((
                false,
                format!("locked param '{k}' override was not blocked"),
            ));
        }
    }

    let merged = resolve_embed_params(&locked, &unlocked_qs)?;
    if merged.get("tenant_id") != Some(&json!("acme"))
        || merged.get("status") != Some(&json!("paid"))
    {
        return Ok((false, format!("merged embed params mismatch: {merged:?}")));
    }
    Ok((
        true,
        "Resource mismatch & locked param overrides rejected (403); unlocked params merged cleanly"
            .into(),
    ))
}

fn eval_embed_live_sqlite_dashboard(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let secret = fixture["secret"].as_str().unwrap_or("secret");
    let now = fixture["now_unix"].as_i64().unwrap_or(1_750_000_000);
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("EmbedDB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@e.local", "pw")?;

    let grp = catalog.create_group("Embed Tenants")?;
    let u = catalog.create_user("acme@e.local", "A", "E", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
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
            "revenue".into(),
            "created_at".into(),
        ]),
    })?;

    let c_ok = catalog.create_card(
        &CreateCardInput {
            name: "Tenant Revenue".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "breakout": [["field", "tenant_id"]],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "bar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let c_secret = catalog.create_card(
        &CreateCardInput {
            name: "Hidden Cost Card".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {"source-table": "orders", "fields": [["field", "id"], ["field", "secret_cost"]]}
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;

    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Sandboxed Embed Dash".into(),
            description: None,
            collection_id: None,
            parameters: vec![
                json!({"id": "p_tenant", "slug": "tenant_id", "type": "category"}),
                json!({"id": "p_status", "slug": "status", "type": "category"}),
            ],
        },
        Some(admin.id),
    )?;
    for cid in [c_ok.id, c_secret.id] {
        catalog.add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: cid,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![
                    ParameterMapping {
                        parameter_id: "p_tenant".into(),
                        card_id: Some(cid),
                        target: json!(["dimension", ["field", "tenant_id"]]),
                    },
                    ParameterMapping {
                        parameter_id: "p_status".into(),
                        card_id: Some(cid),
                        target: json!(["dimension", ["field", "status"]]),
                    },
                ],
                visualization_settings: json!({}),
            },
        )?;
    }

    let jwt = sign_embed_token(
        &EmbedTokenClaims {
            resource: EmbedResource::Dashboard(dash.id),
            params: BTreeMap::from([("tenant_id".into(), json!("acme"))]),
            exp: now + 600,
            iat: Some(now),
            user_id: Some(u.id),
        },
        secret,
    )?;

    // Unlocked `?status=paid` works; card 0 returns Acme-only 650.0, card 1 denied by field sandbox!
    let qs = BTreeMap::from([("status".to_string(), "paid".to_string())]);
    let res =
        execute_embedded_dashboard_with_driver(&catalog, &engine, &jwt, secret, now, &qs, None)?;
    if !res.sandboxed
        || res.cards[0].dataset.as_ref().map(|d| &d.data.rows)
            != Some(&vec![vec![json!("acme"), json!(650.0)]])
        || res.cards[1].status != "denied"
    {
        return Ok((
            false,
            format!("embedded dashboard sandbox mismatch: {res:?}"),
        ));
    }

    // Attempting to override locked `tenant_id=globex` fails with Forbidden
    let bad_qs = BTreeMap::from([("tenant_id".to_string(), "globex".to_string())]);
    if !matches!(
        execute_embedded_dashboard_with_driver(&catalog, &engine, &jwt, secret, now, &bad_qs, None),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "locked tenant_id override succeeded!".into()));
    }

    Ok((
        true,
        "Embedded dashboard enforced locked tenant_id (acme=650.0), blocked override & denied hidden secret_cost".into(),
    ))
}

fn eval_embed_live_sqlite_card(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let secret = fixture["secret"].as_str().unwrap_or("secret");
    let now = fixture["now_unix"].as_i64().unwrap_or(1_750_000_000);
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("CardDB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let card = catalog.create_card(
        &CreateCardInput {
            name: "Tenant Users".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "users",
                    "fields": [["field", "name"], ["field", "country"]],
                    "order-by": [["asc", ["field", "id"]]]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let jwt = sign_embed_token(
        &EmbedTokenClaims {
            resource: EmbedResource::Card(card.id),
            params: BTreeMap::from([("tenant_id".into(), json!("acme"))]),
            exp: now + 600,
            iat: Some(now),
            user_id: None,
        },
        secret,
    )?;
    let res = execute_embedded_card_with_driver(
        &catalog,
        &engine,
        &jwt,
        secret,
        now,
        &BTreeMap::new(),
        None,
    )?;
    if res.dataset.row_count != 2 {
        return Ok((
            false,
            format!("expected 2 acme users, got {}", res.dataset.row_count),
        ));
    }
    let csv = dataset_to_csv(&res.dataset)?;
    if !csv.contains("'=SUM(A1)") {
        return Ok((false, format!("CSV formula not neutralized: {csv}")));
    }
    let xlsx = dataset_to_xlsx(&res.dataset)?;
    if !xlsx.starts_with(b"PK\x03\x04") {
        return Ok((false, "invalid XLSX magic".into()));
    }
    // Prometheus route normalization strips JWT token
    let norm = normalize_route_label(&format!("/api/embed/card/{jwt}/csv"));
    if norm != "/api/embed/card/:jwt/csv" || norm.contains(&jwt) {
        return Ok((false, format!("JWT route label not redacted: {norm}")));
    }
    Ok((
        true,
        "Embedded card locked to acme (2 rows), formula-safe CSV/XLSX OK, Prometheus route normalized to :jwt".into(),
    ))
}

fn eval_dashboard_filter_date_range(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("DashDB", ":memory:")?;
    let admin = catalog.ensure_admin_user("a@d.local", "pw")?;
    let ids = build_heterogeneous_dashboard(&catalog, db.id, admin.id)?;

    let dr = fixture["date_range"]
        .as_str()
        .unwrap_or("2025-01-01~2025-02-15");
    let pmap = BTreeMap::from([("date_range".to_string(), json!(dr))]);
    let exec = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        ids.dash_id,
        &[],
        Some(&pmap),
        &[],
        false,
    )?;
    let exp_mbql: Vec<Vec<Value>> = serde_json::from_value(fixture["expected_mbql_rows"].clone())?;
    let exp_ff: Vec<Vec<Value>> =
        serde_json::from_value(fixture["expected_native_ff_rows"].clone())?;
    if exec.cards[0].dataset.as_ref().map(|d| &d.data.rows) != Some(&exp_mbql)
        || exec.cards[2].dataset.as_ref().map(|d| &d.data.rows) != Some(&exp_ff)
    {
        return Ok((false, format!("date_range filter mismatch: {exec:?}")));
    }
    Ok((
        true,
        format!("Single date_range '{dr}' filtered both MBQL between & Native Field Filter BETWEEN -> FR=500.0"),
    ))
}

fn eval_dashboard_filter_heterogeneous(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("DashDB", ":memory:")?;
    let admin = catalog.ensure_admin_user("a@d.local", "pw")?;
    let ids = build_heterogeneous_dashboard(&catalog, db.id, admin.id)?;

    let mut pmap = BTreeMap::new();
    pmap.insert("date_range".into(), fixture["date_range"].clone());
    pmap.insert("region".into(), fixture["regions"].clone());
    pmap.insert("customer_tier".into(), fixture["customer_tier"].clone());

    let exec = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        ids.dash_id,
        &[],
        Some(&pmap),
        &[],
        false,
    )?;
    let exp0: Vec<Vec<Value>> = serde_json::from_value(fixture["expected_mbql_rows"].clone())?;
    let exp1: Vec<Vec<Value>> =
        serde_json::from_value(fixture["expected_native_var_rows"].clone())?;
    let exp2: Vec<Vec<Value>> = serde_json::from_value(fixture["expected_native_ff_rows"].clone())?;
    if exec.cards[0].dataset.as_ref().map(|d| &d.data.rows) != Some(&exp0)
        || exec.cards[1].dataset.as_ref().map(|d| &d.data.rows) != Some(&exp1)
        || exec.cards[2].dataset.as_ref().map(|d| &d.data.rows) != Some(&exp2)
    {
        return Ok((false, format!("heterogeneous dashboard mismatch: {exec:?}")));
    }
    Ok((
        true,
        "3 heterogeneous cards (MBQL + Native {{tier}} + Native Field Filters) executed in 1 call"
            .into(),
    ))
}

fn eval_dashboard_cross_filtering(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("DashDB", ":memory:")?;
    let admin = catalog.ensure_admin_user("a@d.local", "pw")?;
    let ids = build_heterogeneous_dashboard(&catalog, db.id, admin.id)?;

    let clicked = fixture["clicked_country"].as_str().unwrap_or("US");
    let exec = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        ids.dash_id,
        &[],
        None,
        &[CrossFilterSelection {
            source_dashcard_id: Some(ids.dc1_id),
            parameter_id: Some("p_region".into()),
            slug: Some("region".into()),
            column: Some("country".into()),
            value: json!(clicked),
            exclude_source: true,
        }],
        false,
    )?;
    let exp_peer: Vec<Vec<Value>> = serde_json::from_value(fixture["expected_peer_rows"].clone())?;
    let exp_src = fixture["expected_source_unfiltered_count"]
        .as_u64()
        .unwrap_or(3) as usize;
    if exec.cards[0].dataset.as_ref().map(|d| d.row_count) != Some(exp_src)
        || exec.cards[2].dataset.as_ref().map(|d| &d.data.rows) != Some(&exp_peer)
    {
        return Ok((
            false,
            format!("cross-filter propagation mismatch: {exec:?}"),
        ));
    }
    Ok((
        true,
        format!("Cross-filter click '{clicked}' filtered peer card to US=150.0 while keeping source card unfiltered (3 rows)"),
    ))
}

fn eval_dashboard_defaults_open_ranges() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("DefDB", ":memory:")?;
    let admin = catalog.ensure_admin_user("a@d.local", "pw")?;

    let card = catalog.create_card(
        &CreateCardInput {
            name: "Paid Total".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "orders",
                    "filter": ["=", ["field", "status"], "paid"],
                    "aggregation": [["sum", ["field", "revenue"]]]
                }
            }),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;

    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Defaults Board".into(),
            description: None,
            collection_id: None,
            parameters: vec![
                json!({"id": "p_date", "slug": "date_range", "type": "date/range", "default": "2025-02-01~"}),
            ],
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
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_date".into(),
                card_id: Some(card.id),
                target: json!(["dimension", ["field", "created_at"]]),
            }],
            visualization_settings: json!({}),
        },
    )?;

    // No params supplied -> default "2025-02-01~" (>= 2025-02-01): 300 + 150 + 600 = 1050.0
    let r_def = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        dash.id,
        &[],
        None,
        &[],
        false,
    )?;
    if r_def.cards[0].dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(1050.0)]]) {
        return Ok((
            false,
            format!("default open-ended start mismatch: {r_def:?}"),
        ));
    }
    // Override with open-ended end "~2025-02-10" (<= 2025-02-10): 200 + 300 = 500.0
    let pmap = BTreeMap::from([("date_range".to_string(), json!("~2025-02-10"))]);
    let r_end = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        dash.id,
        &[],
        Some(&pmap),
        &[],
        false,
    )?;
    if r_end.cards[0].dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(500.0)]]) {
        return Ok((false, format!("open-ended end range mismatch: {r_end:?}")));
    }
    Ok((
        true,
        "Dashboard default '2025-02-01~' (1050.0) and override '~2025-02-10' (500.0) verified"
            .into(),
    ))
}

fn eval_dashboard_execute_rbac_sandbox() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("SecDB", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("a@s.local", "pw")?;
    let grp = catalog.create_group("Sales Acme")?;
    let user = catalog.create_user("u@s.local", "U", "S", "pw", false)?;
    catalog.add_user_to_group(user.id, grp.id)?;
    catalog.set_user_attribute(user.id, "tenant_id", "acme")?;
    let user = catalog.get_user(user.id)?;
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
            "revenue".into(),
            "status".into(),
        ]),
    })?;

    let priv_col = catalog.create_personal_collection(admin.id, "Admin Private", None, None)?;
    let c_pub = catalog.create_card(
        &CreateCardInput {
            name: "Public Orders KPI".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "aggregation": [["sum", ["field", "revenue"]]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let c_priv = catalog.create_card(
        &CreateCardInput {
            name: "Private Admin KPI".into(),
            description: None,
            collection_id: Some(priv_col.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "aggregation": [["count"]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        Some(admin.id),
    )?;
    let dash = catalog.create_dashboard(
        &CreateDashboardInput {
            name: "Mixed RBAC Dash".into(),
            description: None,
            collection_id: None,
            parameters: vec![],
        },
        Some(admin.id),
    )?;
    for cid in [c_pub.id, c_priv.id] {
        catalog.add_card_to_dashboard(
            dash.id,
            &AddDashcardInput {
                card_id: cid,
                row: 0,
                col: 0,
                size_x: 6,
                size_y: 4,
                parameter_mappings: vec![],
                visualization_settings: json!({}),
            },
        )?;
    }
    let exec = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&user),
        dash.id,
        &[],
        None,
        &[],
        false,
    )?;
    // Card 0: Acme only = 200+300+150+80 = 730.0; Card 1: denied (private collection)
    if !exec.sandboxed
        || exec.cards[0].dataset.as_ref().map(|d| &d.data.rows) != Some(&vec![vec![json!(730.0)]])
        || exec.cards[1].status != "denied"
        || exec.failed_count != 1
    {
        return Ok((false, format!("RBAC/sandbox dashboard mismatch: {exec:?}")));
    }
    Ok((
        true,
        "Dashboard execute enforced Acme sandbox (730.0) & denied private-collection card cleanly"
            .into(),
    ))
}

fn eval_yaml_deterministic_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let doc = json!({
        "kind": "card",
        "name": "Revenue: Q1 #Executive",
        "sql": "SELECT 'it''s' AS txt, amount FROM orders WHERE status = 'paid'",
        "count": 42,
        "ratio": 0.75,
        "enabled": true,
        "empty_arr": [],
        "empty_obj": {},
        "null_val": null,
        "dataset_query": {
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["and", ["=", ["field", "status"], "paid"], ["between", ["field", "created_at"], "2025-01-01", "2025-03-31"]],
                "aggregation": [["sum", ["field", "revenue"]]]
            }
        }
    });
    let y1 = value_to_yaml(&doc);
    let y2 = value_to_yaml(&doc);
    if y1 != y2 {
        return Ok((false, "YAML output is non-deterministic!".into()));
    }
    let with_comment = format!("# GitOps managed file\n{y1}");
    let parsed = yaml_to_value(&with_comment)?;
    if parsed != doc {
        return Ok((
            false,
            format!("YAML roundtrip mismatch:\n{y1}\nparsed={parsed}"),
        ));
    }
    Ok((
        true,
        format!(
            "Deterministic YAML roundtrip lossless ({} bytes, sorted keys, comments)",
            y1.len()
        ),
    ))
}

fn eval_yaml_export_secret_redaction() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let cat = Catalog::in_memory()?;
    let pg_cfg = PostgresConfig {
        host: "pg.example.org".into(),
        port: 5432,
        dbname: "warehouse".into(),
        user: "bi_svc".into(),
        password: "ULTRA_SECRET_PG_PASS_XYZ!".into(),
        sslmode: Some("require".into()),
    };
    let pg = cat.register_postgres_database("Warehouse", &pg_cfg)?;
    let card = cat.create_card(
        &CreateCardInput {
            name: "Orders Count".into(),
            description: None,
            collection_id: None,
            database_id: Some(pg.id),
            dataset_query: json!({"database": pg.id, "type": "query", "query": {"source-table": "orders", "aggregation": [["count"]]}}),
            display: "scalar".into(),
            visualization_settings: json!({"jwt_secret": "SHOULD_NEVER_EXPORT_JWT"}),
            is_model: false,
        },
        None,
    )?;
    cat.create_alert(
        &CreateAlertInput {
            name: "Hook Pulse".into(),
            card_id: card.id,
            condition: AlertConditionType::Rows,
            goal_value: None,
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/p?token=SECRET_HOOK_TOKEN_42&api_key=AK_99"
                .into(),
            enabled: true,
            cron_schedule: Some("@hourly".into()),
            attachment_format: Some(AlertAttachmentFormat::Json),
            ..Default::default()
        },
        None,
    )?;

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("mb_p6_redact_{nanos}"));
    let rep = export_catalog_to_yaml_dir(&cat, &dir)?;
    for rel in &rep.files_written {
        let txt = std::fs::read_to_string(dir.join(rel))?;
        for forbidden in [
            "ULTRA_SECRET_PG_PASS_XYZ!",
            "SHOULD_NEVER_EXPORT_JWT",
            "SECRET_HOOK_TOKEN_42",
            "AK_99",
        ] {
            if txt.contains(forbidden) {
                let _ = std::fs::remove_dir_all(&dir);
                return Ok((false, format!("secret '{forbidden}' leaked in {rel}")));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok((
        true,
        format!(
            "Exported {} YAML files with 100% DB password, JWT secret & webhook token redaction",
            rep.files_written.len()
        ),
    ))
}

fn eval_yaml_import_idempotent_remap() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let src = Catalog::in_memory()?;
    let db = src.register_sqlite_database("Analytics", ":memory:")?;
    let grp = src.create_group("Tenant Group")?;
    let c_root = src.create_collection("RootOps", None, None, None)?;
    let c_sub = src.create_collection("SubOps", None, None, Some(c_root.id))?;
    let m1 = src.create_card(
        &CreateCardInput {
            name: "Base Paid Model".into(),
            description: None,
            collection_id: Some(c_root.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders", "filter": ["=", ["field", "status"], "paid"]}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        None,
    )?;
    let card = src.create_card(
        &CreateCardInput {
            name: "Model Revenue Card".into(),
            description: None,
            collection_id: Some(c_sub.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", m1.id), "aggregation": [["sum", ["field", "revenue"]]]}}),
            display: "scalar".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;
    let dash = src.create_dashboard(
        &CreateDashboardInput {
            name: "Ops Dash".into(),
            description: None,
            collection_id: Some(c_sub.id),
            parameters: vec![],
        },
        None,
    )?;
    src.add_card_to_dashboard(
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
    src.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec!["id".into(), "revenue".into()]),
    })?;
    src.create_alert(
        &CreateAlertInput {
            name: "Ops Goal Alert".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(100.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/ops".into(),
            enabled: true,
            cron_schedule: Some("*/30 * * * *".into()),
            attachment_format: Some(AlertAttachmentFormat::Csv),
            ..Default::default()
        },
        None,
    )?;

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("mb_p6_imp_{nanos}"));
    let _ = export_catalog_to_yaml_dir(&src, &dir)?;

    let dst = Catalog::in_memory()?;
    let _ = dst.register_sqlite_database("Preexisting", ":memory:")?;
    let _ = dst.create_collection("Preexisting Col", None, None, None)?;

    let i1 = import_catalog_from_yaml_dir(&dst, &dir)?;
    let i2 = import_catalog_from_yaml_dir(&dst, &dir)?;
    let _ = std::fs::remove_dir_all(&dir);

    let models = dst.list_models()?;
    let cards = dst.list_cards(None)?;
    let rev_card = cards
        .iter()
        .find(|c| c.name == "Model Revenue Card")
        .ok_or("missing remapped card")?;
    let expected_ref = format!("card__{}", models[0].id);

    if rev_card.dataset_query["query"]["source-table"] != json!(expected_ref)
        || i1.models_created != 1
        || i1.cards_created != 1
        || i2.collections_created != 0
        || i2.models_created != 0
        || i2.cards_created != 0
        || i2.dashboards_created != 0
        || i2.alerts_created != 0
        || dst.list_dashboards()?.len() != 1
        || dst.list_dashboards()?[0].dashcards.len() != 1
        || dst.list_alerts()?.len() != 1
    {
        return Ok((
            false,
            format!("import/idempotency mismatch: i1={i1:?}, i2={i2:?}"),
        ));
    }
    Ok((
        true,
        format!("Remapped model ref -> {expected_ref}, dashcards & alerts OK; 2nd import created 0 duplicates"),
    ))
}

fn eval_yaml_path_confinement() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("mb_p6_confine_{nanos}"));
    std::fs::create_dir_all(&root)?;

    for evil in [
        "../outside.yaml",
        "cards/../../etc/passwd",
        "/etc/passwd",
        "cards\\..\\secret.yaml",
        "./cards/a.yaml",
    ] {
        if !matches!(
            confine_catalog_path(&root, evil),
            Err(QueryError::Forbidden(_))
        ) {
            let _ = std::fs::remove_dir_all(&root);
            return Ok((false, format!("path confinement failed to block '{evil}'")));
        }
    }

    // Malicious manifest.yaml referencing `../escape.yaml` must fail import with Forbidden!
    std::fs::write(
        root.join("manifest.yaml"),
        "schema_version: 1\nfiles:\n  cards:\n    - ../escape.yaml\n",
    )?;
    let cat = Catalog::in_memory()?;
    let imp_res = import_catalog_from_yaml_dir(&cat, &root);
    let _ = std::fs::remove_dir_all(&root);
    if !matches!(imp_res, Err(QueryError::Forbidden(_))) {
        return Ok((
            false,
            format!("malicious manifest traversal not blocked: {imp_res:?}"),
        ));
    }
    Ok((
        true,
        "Blocked ../ traversal, absolute paths, backslash escapes & malicious manifest.yaml escape"
            .into(),
    ))
}

fn eval_scheduled_pulse_cron() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let s1 = CronSchedule::parse("*/15 9-17 * * 1-5")?;
    let mon_0915 = 1_736_154_900i64; // 2025-01-06 09:15:00 UTC (Monday)
    let sun_0915 = mon_0915 - 86_400; // Sunday
    if !s1.matches_unix(mon_0915)
        || s1.matches_unix(mon_0915 + 60)
        || s1.matches_unix(sun_0915)
        || !s1.is_due(mon_0915, None)
        || s1.is_due(mon_0915, Some(mon_0915))
        || s1.next_fire_after(mon_0915) != Some(mon_0915 + 900)
    {
        return Ok((false, "cron schedule evaluation mismatch".into()));
    }
    let hourly = CronSchedule::parse("@hourly")?;
    if !hourly.matches_unix(1_736_154_000) || hourly.matches_unix(1_736_154_060) {
        return Ok((false, "@hourly cron mismatch".into()));
    }
    if CronSchedule::parse("99 * * * *").is_ok() || CronSchedule::parse("* * *").is_ok() {
        return Ok((false, "invalid cron expression accepted".into()));
    }
    Ok((
        true,
        "UTC 5-field cron (*/15 9-17 * * 1-5, @hourly), anti-double-fire & next_fire_after verified".into(),
    ))
}

fn eval_scheduled_pulse_anomaly() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let stable = detect_series_anomaly(&[100.0, 101.0, 99.0, 100.5, 99.5, 100.2], 2.0)
        .ok_or("missing stable assessment")?;
    let spike = detect_series_anomaly(&[100.0, 101.0, 99.0, 100.5, 99.5, 240.0], 2.0)
        .ok_or("missing spike assessment")?;
    let flat_jump = detect_series_anomaly(&[50.0, 50.0, 50.0, 75.0], 2.0)
        .ok_or("missing flat jump assessment")?;
    if stable.is_anomaly || !spike.is_anomaly || !flat_jump.is_anomaly {
        return Ok((false, "anomaly detector verdict mismatch".into()));
    }
    Ok((
        true,
        format!(
            "Z-score anomaly detector: stable z={:.2} (quiet), spike z={:.2} (triggered), flat jump (triggered)",
            stable.z_score, spike.z_score
        ),
    ))
}

fn eval_scheduled_pulse_attachments() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ds = DatasetResponse {
        data: DatasetData {
            rows: vec![vec![json!("=HYPERLINK(\"evil\")"), json!(420.5)]],
            cols: vec![
                DatasetColumn {
                    name: "label".into(),
                    display_name: "label".into(),
                    base_type: "type/Text".into(),
                    effective_type: "type/Text".into(),
                    source: "native".into(),
                },
                DatasetColumn {
                    name: "amount".into(),
                    display_name: "amount".into(),
                    base_type: "type/Float".into(),
                    effective_type: "type/Float".into(),
                    source: "native".into(),
                },
            ],
            native_form: NativeForm {
                query: "SELECT label, amount FROM t".into(),
                params: vec![],
            },
        },
        row_count: 1,
        status: "completed".into(),
        running_time: 1,
    };
    let a_json = build_alert_attachment("Daily Sales", &ds, AlertAttachmentFormat::Json)?;
    let a_csv = build_alert_attachment("Daily Sales", &ds, AlertAttachmentFormat::Csv)?;
    let a_xlsx = build_alert_attachment("Daily Sales", &ds, AlertAttachmentFormat::Xlsx)?;
    if a_json.filename != "daily_sales.json"
        || !a_json.content.contains("420.5")
        || a_csv.filename != "daily_sales.csv"
        || !a_csv.content.contains("'=HYPERLINK")
        || a_xlsx.filename != "daily_sales.xlsx"
        || a_xlsx.encoding != "base64"
        || !a_xlsx.content.starts_with("UEsDB")
    {
        return Ok((false, "attachment formatting mismatch".into()));
    }
    Ok((
        true,
        format!(
            "Generated JSON ({} B), formula-safe CSV ({} B) & base64 XLSX ({} B)",
            a_json.byte_len, a_csv.byte_len, a_xlsx.byte_len
        ),
    ))
}

fn eval_webhook_ssrf_guard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let strict = WebhookSsrfPolicy::strict();
    let blocked = [
        "http://127.0.0.1:80/hook",
        "http://localhost/hook",
        "http://[::1]/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/internal",
        "http://172.16.1.1/internal",
        "http://192.168.0.1/router",
        "http://2130706433/dec-loopback",
        "http://0x7f000001/hex-loopback",
        "http://[::ffff:169.254.169.254]/v6-mapped",
        "file:///etc/passwd",
        "http://user:pass@hooks.example.com/hook",
        "http://hooks.example.com/h\r\nHost: evil",
    ];
    for url in blocked {
        if !matches!(
            validate_webhook_url(url, &strict),
            Err(QueryError::Forbidden(_))
        ) {
            return Ok((false, format!("SSRF guard did not block '{url}'")));
        }
    }
    if validate_webhook_url("https://hooks.example.com/pulse", &strict).is_err() {
        return Ok((false, "valid public HTTPS webhook rejected".into()));
    }
    let redacted = redact_webhook_url("https://hooks.example.com/p?ch=bi&token=TOK123&secret=S456");
    if redacted != "https://hooks.example.com/p?ch=bi&token=[REDACTED]&secret=[REDACTED]" {
        return Ok((false, format!("redaction mismatch: {redacted}")));
    }
    Ok((
        true,
        format!(
            "SSRF guard blocked {} attack vectors & redacted webhook URL secrets",
            blocked.len()
        ),
    ))
}

fn eval_scheduled_pulse_live_webhook() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(
        "CREATE TABLE metrics (d TEXT, v REAL);
         INSERT INTO metrics VALUES ('2025-01-01', 100), ('2025-01-02', 102), ('2025-01-03', 98), ('2025-01-04', 280);",
    )?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("PulseDB", ":memory:")?;
    let card = catalog.create_card(
        &CreateCardInput {
            name: "Daily Metric Series".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "metrics", "order-by": [["asc", ["field", "d"]]]}}),
            display: "line".into(),
            visualization_settings: json!({}),
            is_model: false,
        },
        None,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let srv = std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return String::new();
        };
        let mut buf = [0u8; 8192];
        let n = s.read(&mut buf).unwrap_or(0);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });

    catalog.create_alert(
        &CreateAlertInput {
            name: "Cron Spike CSV".into(),
            card_id: card.id,
            condition: AlertConditionType::Anomaly,
            goal_value: Some(2.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: format!("http://127.0.0.1:{port}/hook?token=PULSE_LIVE_SECRET"),
            enabled: true,
            cron_schedule: Some("0 9 * * 1-5".into()),
            attachment_format: Some(AlertAttachmentFormat::Csv),
            ..Default::default()
        },
        None,
    )?;

    let sink = HttpWebhookSink::default();
    let mon_0900 = 1_736_154_000i64;
    let runs = evaluate_due_alerts_with_driver(&catalog, &engine, None, mon_0900, &sink)?;
    let received = srv.join().unwrap_or_default();
    let body = received.split("\r\n\r\n").nth(1).unwrap_or("");
    if runs.len() != 1
        || !runs[0].due
        || !runs[0]
            .result
            .as_ref()
            .is_some_and(|r| r.triggered && r.delivered)
        || body.contains("PULSE_LIVE_SECRET")
        || !body.contains("token=[REDACTED]")
        || !body.contains("cron_spike_csv.csv")
    {
        return Ok((
            false,
            format!("live webhook delivery failed: runs={runs:?}"),
        ));
    }
    Ok((
        true,
        "Cron-due anomaly pulse delivered CSV attachment over HTTP with query token redacted"
            .into(),
    ))
}

fn eval_e2e_pass6_pipeline() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let engine = seed_pass6_sqlite()?;
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("E2EP6", ":memory:")?;
    catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@p6.local", "pw")?;
    let ids = build_heterogeneous_dashboard(&catalog, db.id, admin.id)?;

    // 1. Multi-card dashboard execute
    let pmap = BTreeMap::from([
        ("date_range".to_string(), json!("2025-01-01~2025-02-15")),
        ("region".to_string(), json!(["FR", "US"])),
    ]);
    let dash_res = execute_dashboard_with_driver(
        &catalog,
        &engine,
        Some(&admin),
        ids.dash_id,
        &[],
        Some(&pmap),
        &[],
        false,
    )?;
    if dash_res.card_count != 3 || dash_res.failed_count != 0 {
        return Ok((false, "E2E dashboard execute failed".into()));
    }

    // 2. Signed JWT embed with locked date_range & override rejection
    let secret = "e2e-p6-secret";
    let now = 1_750_000_000i64;
    let jwt = sign_embed_token(
        &EmbedTokenClaims {
            resource: EmbedResource::Dashboard(ids.dash_id),
            params: BTreeMap::from([("date_range".into(), json!("2025-01-01~2025-02-15"))]),
            exp: now + 600,
            iat: Some(now),
            user_id: None,
        },
        secret,
    )?;
    let emb = execute_embedded_dashboard_with_driver(
        &catalog,
        &engine,
        &jwt,
        secret,
        now,
        &BTreeMap::new(),
        None,
    )?;
    if emb.cards[0].dataset.as_ref().map(|d| &d.data.rows)
        != Some(&vec![vec![json!("FR"), json!(500.0)]])
    {
        return Ok((false, "E2E embedded dashboard result mismatch".into()));
    }

    // 3. Scheduled alert + GitOps YAML export -> 2x idempotent import into fresh catalog
    catalog.create_alert(
        &CreateAlertInput {
            name: "E2E Revenue Goal".into(),
            card_id: ids.mbql_card_id,
            condition: AlertConditionType::Goal,
            goal_value: Some(400.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "https://hooks.example.org/e2e?token=E2E_SECRET_NO_LEAK".into(),
            enabled: true,
            cron_schedule: Some("0 8 * * *".into()),
            attachment_format: Some(AlertAttachmentFormat::Xlsx),
            ..Default::default()
        },
        Some(admin.id),
    )?;
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("mb_p6_e2e_{nanos}"));
    let exp = export_catalog_to_yaml_dir(&catalog, &dir)?;
    let fresh = Catalog::in_memory()?;
    let imp1 = import_catalog_from_yaml_dir(&fresh, &dir)?;
    let imp2 = import_catalog_from_yaml_dir(&fresh, &dir)?;
    let _ = std::fs::remove_dir_all(&dir);
    if imp1.dashboards_created != 1 || imp2.dashboards_created != 0 || imp2.alerts_created != 0 {
        return Ok((false, "E2E YAML import idempotency failed".into()));
    }

    // 4. Evaluate imported alert with RecordingSink & XLSX attachment
    let imported_alert = fresh
        .list_alerts()?
        .into_iter()
        .next()
        .ok_or("no imported alert")?;
    let sink = RecordingSink::new();
    let ev = evaluate_alert_at(
        &imported_alert,
        "MBQL Country Revenue",
        emb.cards[0].dataset.as_ref().ok_or("missing ds")?,
        &sink,
        now,
    )?;
    if !ev.triggered
        || !ev.delivered
        || sink.recorded()[0]
            .attachment
            .as_ref()
            .is_none_or(|a| !a.content.starts_with("UEsDB"))
    {
        return Ok((false, "E2E XLSX alert delivery failed".into()));
    }
    Ok((
        true,
        format!(
            "E2E Pass 6 verified: 3-card dash -> HS256 embed -> YAML ({} files) 2x idempotent import -> XLSX pulse",
            exp.files_written.len()
        ),
    ))
}
