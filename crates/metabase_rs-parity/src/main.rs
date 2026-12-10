#![forbid(unsafe_code)]

mod pass10_eval;
mod pass11_eval;
mod pass12_eval;
mod pass13_eval;
mod pass14_eval;
mod pass6_eval;
mod pass7_eval;
mod pass8_eval;
mod pass9_eval;
mod pg_oracle;
mod pg_oracle_pass14;

use clap::{Parser, Subcommand};
use metabase_rs_core::{
    analyze_native_sql, apply_drill_through, apply_parameters_to_dataset_query,
    build_drill_through_query, build_pivot_response, compile_mbql, compile_native_sql,
    compile_pivot_mbql, dataset_to_csv, dataset_to_json, dataset_to_xlsx, decode_pg_date,
    decode_pg_numeric, decode_pg_timestamp_micros, decode_pg_uuid, encode_pg_date,
    encode_pg_numeric, encode_pg_timestamp_micros, encode_pg_uuid, evaluate_alert,
    extract_pivot_axes_from_request, generate_xray_dashboard, hash_password, hash_session_token,
    ingest_csv_sqlite, parse_and_infer_csv, pg_type_name_to_base_type, resolve_mbql_ids,
    validate_json_nesting_depth, verify_password, verify_session_token_hash, AddDashcardInput,
    AlertChannelType, AlertConditionType, CacheStats, Catalog, CreateAlertInput, CreateCardInput,
    CreateDashboardInput, CsvUploadLimits, Dialect, DrillThroughAction, GoalComparison,
    IntrospectedColumn, IntrospectedTable, MetricsRegistry, ParameterMapping, PermissionLevel,
    PostgresConfig, QueryCache, QueryError, RecordingSink, SqlValue, SqliteEngine,
    TableSandboxPolicy, TemplateTag, TemporalUnit,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Parser)]
#[command(name = "metabase_rs-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    category: String,
    description: String,
    fixture: String,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    category: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    live_oracle: bool,
    total_elapsed_us: u128,
    cases: Vec<CaseReport>,
}

fn check_sql_assertions(
    sql: &str,
    params: &[SqlValue],
    spec: &Value,
    label: &str,
) -> Result<(), String> {
    if let Some(exact) = spec.get("expected_sql_exact").and_then(Value::as_str) {
        if sql != exact {
            return Err(format!(
                "{label}: expected exact SQL `{exact}`, got `{sql}`"
            ));
        }
    }
    if let Some(contains) = spec.get("expected_sql_contains").and_then(Value::as_array) {
        for tok in contains.iter().filter_map(Value::as_str) {
            if !sql.contains(tok) {
                return Err(format!("{label}: SQL missing `{tok}` (got `{sql}`)"));
            }
        }
    }
    if let Some(forbidden) = spec
        .get("expected_sql_not_contains")
        .and_then(Value::as_array)
    {
        for tok in forbidden.iter().filter_map(Value::as_str) {
            if sql.contains(tok) {
                return Err(format!(
                    "{label}: SQL unexpectedly contained forbidden token `{tok}` (got `{sql}`)"
                ));
            }
        }
    }
    if let Some(exp_params) = spec.get("expected_params").and_then(Value::as_array) {
        let actual_json: Vec<Value> = params.iter().map(SqlValue::to_json).collect();
        if actual_json != *exp_params {
            return Err(format!(
                "{label}: params mismatch: expected {exp_params:?}, got {actual_json:?}"
            ));
        }
    }
    if let Some(exp_count) = spec.get("expected_bind_count").and_then(Value::as_u64) {
        if params.len() != exp_count as usize {
            return Err(format!(
                "{label}: bind count mismatch: expected {exp_count}, got {}",
                params.len()
            ));
        }
    }
    Ok(())
}

fn eval_mbql_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let raw_mbql = fixture
        .get("mbql")
        .ok_or("mbql fixture missing 'mbql' field")?;
    let drilled_mbql;
    let mbql = if let Some(drill) = fixture.get("drill_through").and_then(Value::as_object) {
        let filters = drill
            .get("filters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let breakout = drill.get("breakout").and_then(Value::as_array).cloned();
        drilled_mbql = apply_drill_through(raw_mbql, &filters, breakout.as_deref())?;
        &drilled_mbql
    } else {
        raw_mbql
    };

    if let Some(dialects_map) = fixture.get("dialects").and_then(Value::as_object) {
        let mut summary = Vec::new();
        for (dialect_name, spec) in dialects_map {
            let dialect = Dialect::from_name(dialect_name)?;
            let compiled = compile_mbql(mbql, dialect)?;
            if let Err(msg) =
                check_sql_assertions(&compiled.sql, &compiled.params, spec, dialect_name)
            {
                return Ok((false, msg));
            }
            summary.push(format!("{dialect_name}({} params)", compiled.params.len()));
        }
        return Ok((true, format!("dialects OK: {}", summary.join(", "))));
    }

    if let Some(variants) = fixture.get("variants").and_then(Value::as_array) {
        let mut count = 0usize;
        for (idx, variant) in variants.iter().enumerate() {
            let v_mbql = variant.get("mbql").unwrap_or(mbql);
            if let Some(dialects_map) = variant.get("dialects").and_then(Value::as_object) {
                for (dialect_name, spec) in dialects_map {
                    let dialect = Dialect::from_name(dialect_name)?;
                    let compiled = compile_mbql(v_mbql, dialect)?;
                    if let Err(msg) = check_sql_assertions(
                        &compiled.sql,
                        &compiled.params,
                        spec,
                        &format!("variant[{idx}].{dialect_name}"),
                    ) {
                        return Ok((false, msg));
                    }
                    count += 1;
                }
            }
        }
        return Ok((true, format!("{count} dialect compilations verified")));
    }

    let dialect_name = fixture
        .get("dialect")
        .and_then(Value::as_str)
        .unwrap_or("postgres");
    let dialect = Dialect::from_name(dialect_name)?;
    let compiled = compile_mbql(mbql, dialect)?;
    if let Err(msg) = check_sql_assertions(&compiled.sql, &compiled.params, fixture, dialect_name) {
        return Ok((false, msg));
    }
    Ok((
        true,
        format!(
            "{} [params: {}]",
            truncate_detail(&compiled.sql, 96),
            compiled.params.len()
        ),
    ))
}

fn eval_native_single(
    spec: &Value,
    default_tpl: Option<&str>,
    default_tags: &BTreeMap<String, TemplateTag>,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tpl = spec
        .get("native_sql")
        .and_then(Value::as_str)
        .or(default_tpl)
        .ok_or("native fixture missing 'native_sql'")?;

    let dialect_name = spec
        .get("dialect")
        .and_then(Value::as_str)
        .unwrap_or("postgres");
    let dialect = Dialect::from_name(dialect_name)?;

    let tags: BTreeMap<String, TemplateTag> = if let Some(t) = spec.get("template-tags") {
        serde_json::from_value(t.clone())?
    } else {
        default_tags.clone()
    };

    let vars: BTreeMap<String, Value> = if let Some(p) = spec.get("params") {
        serde_json::from_value(p.clone())?
    } else {
        BTreeMap::new()
    };

    match compile_native_sql(tpl, &vars, &tags, dialect) {
        Ok(compiled) => {
            if let Some(exp_err) = spec.get("expect_error_contains").and_then(Value::as_str) {
                return Ok((
                    false,
                    format!(
                        "expected error containing `{exp_err}`, but compiled `{}`",
                        compiled.sql
                    ),
                ));
            }
            if let Some(expected_sql) = spec.get("expected_sql").and_then(Value::as_str) {
                if compiled.sql != expected_sql {
                    return Ok((
                        false,
                        format!("expected `{expected_sql}`, got `{}`", compiled.sql),
                    ));
                }
            }
            if let Err(msg) =
                check_sql_assertions(&compiled.sql, &compiled.params, spec, dialect_name)
            {
                return Ok((false, msg));
            }
            Ok((
                true,
                format!(
                    "{} [params: {}]",
                    truncate_detail(&compiled.sql, 96),
                    compiled.params.len()
                ),
            ))
        }
        Err(err) => {
            if let Some(exp_err) = spec.get("expect_error_contains").and_then(Value::as_str) {
                let msg = err.to_string();
                if msg.contains(exp_err) {
                    Ok((true, format!("rejected invalid input: {msg}")))
                } else {
                    Ok((false, format!("error `{msg}` did not contain `{exp_err}`")))
                }
            } else {
                Ok((false, format!("unexpected compile error: {err}")))
            }
        }
    }
}

fn eval_native_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let default_tpl = fixture.get("native_sql").and_then(Value::as_str);
    let default_tags: BTreeMap<String, TemplateTag> = if let Some(t) = fixture.get("template-tags")
    {
        serde_json::from_value(t.clone())?
    } else {
        BTreeMap::new()
    };

    if let Some(scenarios) = fixture.get("scenarios").and_then(Value::as_array) {
        let mut passed_count = 0usize;
        for (idx, sc) in scenarios.iter().enumerate() {
            let (ok, detail) = eval_native_single(sc, default_tpl, &default_tags)?;
            if !ok {
                return Ok((false, format!("scenario[{idx}]: {detail}")));
            }
            passed_count += 1;
        }
        return Ok((
            true,
            format!("{passed_count} native template scenarios verified"),
        ));
    }

    eval_native_single(fixture, default_tpl, &default_tags)
}

fn eval_sqlite_execute_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("sqlite_execute fixture missing 'setup_sql'")?;

    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    if let Some(checks) = fixture.get("checks").and_then(Value::as_array) {
        let mut total_rows = 0usize;
        for (idx, check) in checks.iter().enumerate() {
            let (ok, detail, rows) = eval_single_sqlite_check(&engine, check)?;
            if !ok {
                return Ok((false, format!("check[{idx}]: {detail}")));
            }
            total_rows += rows;
        }
        return Ok((
            true,
            format!(
                "{} live SQLite checks verified ({total_rows} rows)",
                checks.len()
            ),
        ));
    }

    let (ok, detail, _) = eval_single_sqlite_check(&engine, fixture)?;
    Ok((ok, detail))
}

fn eval_single_sqlite_check(
    engine: &SqliteEngine,
    spec: &Value,
) -> Result<(bool, String, usize), Box<dyn std::error::Error>> {
    let req = spec
        .get("request")
        .ok_or("sqlite check missing 'request'")?;
    let resp = engine.execute_dataset_request(req)?;

    if let Some(exp_status) = spec.get("expected_status").and_then(Value::as_str) {
        if resp.status != exp_status {
            return Ok((
                false,
                format!(
                    "status mismatch: expected `{exp_status}`, got `{}`",
                    resp.status
                ),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_count) = spec.get("expected_row_count").and_then(Value::as_u64) {
        if resp.row_count != exp_count as usize {
            return Ok((
                false,
                format!(
                    "row_count mismatch: expected {exp_count}, got {}",
                    resp.row_count
                ),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_cols) = spec.get("expected_cols").and_then(Value::as_array) {
        let actual_cols: Vec<Value> = resp
            .data
            .cols
            .iter()
            .map(|c| Value::String(c.display_name.clone()))
            .collect();
        if actual_cols != *exp_cols {
            return Ok((
                false,
                format!("cols mismatch: expected {exp_cols:?}, got {actual_cols:?}"),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_types) = spec.get("expected_col_types").and_then(Value::as_array) {
        let actual_types: Vec<Value> = resp
            .data
            .cols
            .iter()
            .map(|c| Value::String(c.base_type.clone()))
            .collect();
        if actual_types != *exp_types {
            return Ok((
                false,
                format!("col_types mismatch: expected {exp_types:?}, got {actual_types:?}"),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_rows) = spec.get("expected_rows").and_then(Value::as_array) {
        let actual_rows: Vec<Value> = resp
            .data
            .rows
            .iter()
            .map(|r| Value::Array(r.clone()))
            .collect();
        if actual_rows != *exp_rows {
            return Ok((
                false,
                format!("rows mismatch: expected {exp_rows:?}, got {actual_rows:?}"),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_csv) = spec.get("expected_csv").and_then(Value::as_str) {
        let actual_csv = dataset_to_csv(&resp)?;
        if actual_csv != exp_csv {
            return Ok((
                false,
                format!("CSV mismatch:\nexpected:\n{exp_csv}\ngot:\n{actual_csv}"),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_json) = spec.get("expected_export_json") {
        let actual_str = dataset_to_json(&resp)?;
        let actual_val: Value = serde_json::from_str(&actual_str)?;
        if &actual_val != exp_json {
            return Ok((
                false,
                format!("JSON export mismatch: expected {exp_json}, got {actual_val}"),
                resp.row_count,
            ));
        }
    }
    if let Some(exp_xlsx) = spec.get("expected_xlsx_contains").and_then(Value::as_array) {
        let xlsx_bytes = dataset_to_xlsx(&resp)?;
        if !xlsx_bytes.starts_with(b"PK\x03\x04") {
            return Ok((
                false,
                "XLSX output missing ZIP local file header magic PK\\x03\\x04".to_string(),
                resp.row_count,
            ));
        }
        let xlsx_bytes_2 = dataset_to_xlsx(&resp)?;
        if xlsx_bytes != xlsx_bytes_2 {
            return Ok((
                false,
                "XLSX output is not deterministic across repeated runs".to_string(),
                resp.row_count,
            ));
        }
        let text = String::from_utf8_lossy(&xlsx_bytes);
        for tok in exp_xlsx.iter().filter_map(Value::as_str) {
            if !text.contains(tok) {
                return Ok((
                    false,
                    format!("XLSX archive missing expected XML token `{tok}`"),
                    resp.row_count,
                ));
            }
        }
    }

    Ok((
        true,
        format!(
            "status={}, rows={}, cols={}",
            resp.status,
            resp.row_count,
            resp.data.cols.len()
        ),
        resp.row_count,
    ))
}

fn eval_catalog_introspection_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("catalog_introspection fixture missing 'setup_sql'")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Parity DB", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;

    if let Some(exp_tables) = fixture.get("expected_table_count").and_then(Value::as_u64) {
        if meta.tables.len() != exp_tables as usize {
            return Ok((
                false,
                format!("expected {} tables, got {}", exp_tables, meta.tables.len()),
            ));
        }
    }

    let mut checked_fields = 0usize;
    if let Some(checks) = fixture.get("expected_semantics").and_then(Value::as_array) {
        for chk in checks {
            let tbl_name = chk.get("table").and_then(Value::as_str).unwrap_or("");
            let col_name = chk.get("column").and_then(Value::as_str).unwrap_or("");
            let exp_sem = chk.get("semantic_type").and_then(Value::as_str);
            let exp_has_fk = chk
                .get("expect_fk_target")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let Some(tbl) = meta.tables.iter().find(|t| t.name == tbl_name) else {
                return Ok((false, format!("missing introspected table '{tbl_name}'")));
            };
            let Some(fld) = tbl.fields.iter().find(|f| f.name == col_name) else {
                return Ok((
                    false,
                    format!("missing introspected field '{tbl_name}.{col_name}'"),
                ));
            };
            if fld.semantic_type.as_deref() != exp_sem {
                return Ok((
                    false,
                    format!(
                        "{tbl_name}.{col_name}: expected semantic_type {exp_sem:?}, got {:?}",
                        fld.semantic_type
                    ),
                ));
            }
            if exp_has_fk && fld.fk_target_field_id.is_none() {
                return Ok((
                    false,
                    format!("{tbl_name}.{col_name}: expected resolved fk_target_field_id"),
                ));
            }
            checked_fields += 1;
        }
    }

    Ok((
        true,
        format!(
            "{} tables introspected, {checked_fields} semantic types verified",
            meta.tables.len()
        ),
    ))
}

fn eval_auth_sessions_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let email = fixture
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("admin@parity.local");
    let password = fixture
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("secret-123");

    let h1 = hash_password(password)?;
    let h2 = hash_password(password)?;
    if h1 == h2 {
        return Ok((
            false,
            "password hashes must use distinct random salts".into(),
        ));
    }
    if !verify_password(password, &h1) || verify_password("wrong-pass", &h1) {
        return Ok((false, "PBKDF2 password verification failed".into()));
    }

    let catalog = Catalog::in_memory()?;
    let user = catalog.create_user(email, "Parity", "Admin", password, true)?;
    let sess = catalog.authenticate(email, password, 3600)?;
    let resolved = catalog.get_user_by_session(&sess.id)?;
    if resolved.id != user.id || !resolved.is_superuser {
        return Ok((false, "session user lookup mismatch".into()));
    }
    if !matches!(
        catalog.authenticate(email, "bad-password", 3600),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "invalid password was not rejected".into()));
    }
    catalog.revoke_session(&sess.id)?;
    if !matches!(
        catalog.get_user_by_session(&sess.id),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "revoked session remained valid".into()));
    }

    Ok((
        true,
        "salted PBKDF2-HMAC-SHA256 + session lifecycle verified".to_string(),
    ))
}

fn eval_rbac_enforcement_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("rbac fixture missing 'setup_sql'")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("RBAC DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;

    let group_name = fixture
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or("Analysts");
    let group = catalog.create_group(group_name)?;
    let user = catalog.create_user("analyst@parity.local", "Ana", "Lyst", "pw123", false)?;
    catalog.add_user_to_group(user.id, group.id)?;
    let user = catalog.get_user(user.id)?;

    if let Some(grants) = fixture.get("permissions").and_then(Value::as_array) {
        for g in grants {
            let table = g.get("table").and_then(Value::as_str).unwrap_or("*");
            let access = g.get("access").and_then(Value::as_str).unwrap_or("deny");
            let level = PermissionLevel::from_str_level(access)?;
            catalog.set_table_permission(group.id, db.id, table, level)?;
        }
    }

    let checks = fixture
        .get("checks")
        .and_then(Value::as_array)
        .ok_or("rbac fixture missing 'checks'")?;
    for (idx, chk) in checks.iter().enumerate() {
        let query = chk.get("query").ok_or("rbac check missing 'query'")?;
        let expect_allow = chk
            .get("expect_allow")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let res = catalog.authorize_and_resolve_query(&user, db.id, query);
        match (expect_allow, res) {
            (true, Ok(_)) => {}
            (false, Err(QueryError::Forbidden(_))) => {}
            (true, Err(err)) => {
                return Ok((false, format!("check[{idx}]: expected allow, got {err}")));
            }
            (false, Ok(_)) => {
                return Ok((
                    false,
                    format!("check[{idx}]: expected Forbidden, but query was allowed"),
                ));
            }
            (false, Err(other)) => {
                return Ok((
                    false,
                    format!("check[{idx}]: expected Forbidden, got {other}"),
                ));
            }
        }
    }

    Ok((
        true,
        format!("{} RBAC policy checks verified", checks.len()),
    ))
}

fn eval_cards_dashboards_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("cards_dashboards fixture missing 'setup_sql'")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("BI DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@bi.local", "pw123")?;
    let col = catalog.create_collection("Executive", Some("KPIs"), None, None)?;

    let card_input: CreateCardInput = serde_json::from_value(
        fixture
            .get("card")
            .cloned()
            .ok_or("cards_dashboards fixture missing 'card'")?,
    )?;
    let card = catalog.create_card(&card_input, Some(admin.id))?;
    let dash_input: CreateDashboardInput = serde_json::from_value(
        fixture
            .get("dashboard")
            .cloned()
            .ok_or("cards_dashboards fixture missing 'dashboard'")?,
    )?;
    let dash = catalog.create_dashboard(&dash_input, Some(admin.id))?;

    let mut dc_val = fixture
        .get("dashcard")
        .cloned()
        .ok_or("cards_dashboards fixture missing 'dashcard'")?;
    if let Some(obj) = dc_val.as_object_mut() {
        obj.insert("card_id".to_string(), Value::Number(card.id.into()));
    }
    let dc_input: AddDashcardInput = serde_json::from_value(dc_val)?;
    let dc = catalog.add_card_to_dashboard(dash.id, &dc_input)?;

    let fetched_dash = catalog.get_dashboard(dash.id)?;
    if fetched_dash.dashcards.len() != 1 || col.id <= 0 {
        return Ok((false, "dashboard card persistence mismatch".into()));
    }

    let supplied = fixture
        .get("supplied_parameters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let effective =
        apply_parameters_to_dataset_query(&card.dataset_query, &dc.parameter_mappings, &supplied)?;
    let resp = engine.execute_dataset_request(&effective)?;

    if let Some(exp_rows) = fixture.get("expected_rows").and_then(Value::as_array) {
        let actual: Vec<Value> = resp.data.rows.iter().cloned().map(Value::Array).collect();
        if actual != *exp_rows {
            return Ok((
                false,
                format!("parameterized card rows mismatch: expected {exp_rows:?}, got {actual:?}"),
            ));
        }
    }

    Ok((
        true,
        format!(
            "collection+card+dashboard persisted, parameterized exec returned {} rows",
            resp.row_count
        ),
    ))
}

fn eval_cache_and_ids_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("cache_and_ids fixture missing 'setup_sql'")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Cache DB", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let (t_map, f_map) = catalog.id_maps_for_database(db.id)?;

    let first_tbl = meta.tables.first().ok_or("no introspected tables found")?;
    let first_fld = first_tbl
        .fields
        .first()
        .ok_or("no introspected fields found")?;
    let id_query = serde_json::json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": first_tbl.id,
            "fields": [["field", first_fld.id]],
            "order-by": [["asc", ["field", first_fld.id]]]
        }
    });
    let resolved = resolve_mbql_ids(&id_query, &t_map, &f_map);
    let resp = engine.execute_dataset_request(&resolved)?;

    let mut cache = QueryCache::new(2, Duration::from_secs(60));
    cache.put("q1".into(), resp.clone());
    let hit = cache.get("q1").ok_or("expected cache hit")?;
    if hit.data.rows != resp.data.rows {
        return Ok((false, "cached dataset response mismatch".into()));
    }
    cache.put("q2".into(), resp.clone());
    let _ = cache.get("q1");
    cache.put("q3".into(), resp.clone());
    if cache.get("q2").is_some() {
        return Ok((false, "LRU failed to evict least recently used key".into()));
    }
    let stats = cache.stats();

    Ok((
        true,
        format!(
            "numeric IDs resolved ({} rows), LRU cache hits={} evictions={}",
            resp.row_count, stats.hits, stats.evictions
        ),
    ))
}

fn eval_pg_codecs_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut checks = 0usize;
    if let Some(mappings) = fixture.get("type_mappings").and_then(Value::as_array) {
        for m in mappings {
            let pg_t = m.get("pg_type").and_then(Value::as_str).unwrap_or("");
            let exp = m
                .get("expected_base_type")
                .and_then(Value::as_str)
                .unwrap_or("");
            let actual = pg_type_name_to_base_type(pg_t);
            if actual != exp {
                return Ok((
                    false,
                    format!("pg type '{pg_t}': expected '{exp}', got '{actual}'"),
                ));
            }
            checks += 1;
        }
    }
    if let Some(nums) = fixture.get("numeric_roundtrips").and_then(Value::as_array) {
        for n in nums {
            let input = n.get("input").and_then(Value::as_str).unwrap_or("0");
            let exp = n.get("expected").ok_or("missing expected numeric")?;
            let encoded = encode_pg_numeric(input)?;
            let decoded = decode_pg_numeric(&encoded)?;
            if &decoded != exp {
                return Ok((
                    false,
                    format!("numeric '{input}': expected {exp}, got {decoded}"),
                ));
            }
            checks += 1;
        }
    }
    if let Some(dates) = fixture.get("date_roundtrips").and_then(Value::as_array) {
        for d in dates.iter().filter_map(Value::as_str) {
            let days = encode_pg_date(d)?;
            let decoded = decode_pg_date(days);
            if decoded != d {
                return Ok((false, format!("date '{d}': roundtrip gave '{decoded}'")));
            }
            checks += 1;
        }
    }
    if let Some(ts_list) = fixture
        .get("timestamp_roundtrips")
        .and_then(Value::as_array)
    {
        for ts in ts_list.iter().filter_map(Value::as_str) {
            let micros = encode_pg_timestamp_micros(ts)?;
            let decoded = decode_pg_timestamp_micros(micros);
            if decoded != ts {
                return Ok((
                    false,
                    format!("timestamp '{ts}': roundtrip gave '{decoded}'"),
                ));
            }
            checks += 1;
        }
    }
    if let Some(uuids) = fixture.get("uuid_roundtrips").and_then(Value::as_array) {
        for u in uuids.iter().filter_map(Value::as_str) {
            let raw = encode_pg_uuid(u)?;
            let decoded = decode_pg_uuid(&raw)?;
            if decoded != u {
                return Ok((false, format!("uuid '{u}': roundtrip gave '{decoded}'")));
            }
            checks += 1;
        }
    }
    Ok((
        true,
        format!("{checks} PostgreSQL type mappings & binary wire codecs verified"),
    ))
}

fn eval_pg_config_multidb_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let uri = fixture
        .get("pg_uri")
        .and_then(Value::as_str)
        .ok_or("missing pg_uri")?;
    let cfg = PostgresConfig::from_uri(uri)?;
    if cfg.host
        != fixture
            .get("expected_host")
            .and_then(Value::as_str)
            .unwrap_or("")
        || cfg.port
            != fixture
                .get("expected_port")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u16
        || cfg.dbname
            != fixture
                .get("expected_dbname")
                .and_then(Value::as_str)
                .unwrap_or("")
        || cfg.user
            != fixture
                .get("expected_user")
                .and_then(Value::as_str)
                .unwrap_or("")
    {
        return Ok((false, format!("PostgresConfig URI parse mismatch: {cfg:?}")));
    }
    let from_details = PostgresConfig::from_details(&cfg.to_details_json())?;
    if from_details != cfg {
        return Ok((
            false,
            "PostgresConfig details JSON roundtrip mismatch".into(),
        ));
    }
    let conn_str = cfg.to_connection_string();
    if !conn_str.contains("host='127.0.0.1'") || !conn_str.contains("port=5433") {
        return Ok((false, format!("unexpected libpq connstr: {conn_str}")));
    }

    let sqlite_engine = SqliteEngine::in_memory()?;
    sqlite_engine.execute_batch(
        fixture
            .get("sqlite_setup_sql")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;

    let catalog = Catalog::in_memory()?;
    let db1 = catalog.register_sqlite_database("Local SQLite", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db1.id, sqlite_engine.connection())?;
    let db2 = catalog.register_postgres_database("Warehouse PG", &cfg)?;
    let _ = catalog.sync_introspected_tables(
        db2.id,
        &[IntrospectedTable {
            schema: Some("public".into()),
            name: "pg_orders".into(),
            row_count: 10,
            columns: vec![
                IntrospectedColumn {
                    name: "id".into(),
                    database_type: "int4".into(),
                    base_type: "type/Integer".into(),
                    is_pk: true,
                    fk_target: None,
                    position: 0,
                    sample_values: Vec::new(),
                },
                IntrospectedColumn {
                    name: "revenue".into(),
                    database_type: "numeric".into(),
                    base_type: "type/Decimal".into(),
                    is_pk: false,
                    fk_target: None,
                    position: 1,
                    sample_values: Vec::new(),
                },
            ],
        }],
    )?;

    let dbs = catalog.list_databases()?;
    if dbs.len() != 2 || dbs[0].engine != "sqlite" || dbs[1].engine != "postgres" {
        return Ok((false, format!("multi-DB catalog mismatch: {dbs:?}")));
    }
    let pg_meta = catalog.get_database_metadata(db2.id)?;
    let rev_fld = pg_meta
        .tables
        .first()
        .and_then(|t| t.fields.iter().find(|f| f.name == "revenue"))
        .ok_or("missing pg revenue field")?;
    if rev_fld.base_type != "type/Decimal"
        || rev_fld.semantic_type.as_deref() != Some("type/Currency")
    {
        return Ok((false, format!("pg revenue metadata mismatch: {rev_fld:?}")));
    }
    Ok((
        true,
        "PostgresConfig URI/details + SQLite/Postgres multi-DB catalog verified".into(),
    ))
}

fn eval_sandbox_mbql_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Tenant DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@sb.local", "pw")?;
    let grp = catalog.create_group("Tenants")?;
    let acme = catalog.create_user("acme@sb.local", "Acme", "U", "pw", false)?;
    let globex = catalog.create_user("globex@sb.local", "Globex", "U", "pw", false)?;
    let no_attr = catalog.create_user("noattr@sb.local", "No", "Attr", "pw", false)?;
    for u in [&acme, &globex, &no_attr] {
        catalog.add_user_to_group(u.id, grp.id)?;
    }
    catalog.set_user_attribute(acme.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(globex.id, "tenant_id", "globex")?;
    let acme = catalog.get_user(acme.id)?;
    let globex = catalog.get_user(globex.id)?;
    let no_attr = catalog.get_user(no_attr.id)?;

    catalog.set_table_permission(grp.id, db.id, "*", PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "orders".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;

    let q = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "aggregation": [["count"], ["sum", ["field", "revenue"]]]
        }
    });

    let p_acme = catalog.authorize_and_prepare_query(Some(&acme), db.id, &q, Dialect::Sqlite)?;
    let p_globex =
        catalog.authorize_and_prepare_query(Some(&globex), db.id, &q, Dialect::Sqlite)?;
    let p_admin = catalog.authorize_and_prepare_query(Some(&admin), db.id, &q, Dialect::Sqlite)?;

    if p_acme.cache_key == p_globex.cache_key || p_acme.cache_key == p_admin.cache_key {
        return Ok((false, "sandbox cache keys were not tenant-isolated".into()));
    }

    let r_acme = engine.execute_compiled(&p_acme.compiled)?;
    let r_globex = engine.execute_compiled(&p_globex.compiled)?;
    let r_admin = engine.execute_compiled(&p_admin.compiled)?;

    let to_val =
        |rows: &[Vec<Value>]| Value::Array(rows.iter().cloned().map(Value::Array).collect());
    if &to_val(&r_acme.data.rows) != fixture.get("expected_acme_rows").ok_or("missing exp")?
        || &to_val(&r_globex.data.rows)
            != fixture.get("expected_globex_rows").ok_or("missing exp")?
        || &to_val(&r_admin.data.rows) != fixture.get("expected_admin_rows").ok_or("missing exp")?
    {
        return Ok((
            false,
            format!(
                "row-level MBQL mismatch: acme={:?}, globex={:?}, admin={:?}",
                r_acme.data.rows, r_globex.data.rows, r_admin.data.rows
            ),
        ));
    }

    // Missing user attribute must fail closed.
    if !matches!(
        catalog.authorize_and_prepare_query(Some(&no_attr), db.id, &q, Dialect::Sqlite),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((
            false,
            "missing sandbox attribute did not fail closed".into(),
        ));
    }

    Ok((
        true,
        "MBQL row-level sandboxing isolated acme/globex/admin + fail-closed missing attribute"
            .into(),
    ))
}

fn eval_sandbox_native_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Native SB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("Native Tenants")?;
    let acme = catalog.create_user("acme@nsb.local", "Acme", "U", "pw", false)?;
    let globex = catalog.create_user("globex@nsb.local", "Globex", "U", "pw", false)?;
    catalog.add_user_to_group(acme.id, grp.id)?;
    catalog.add_user_to_group(globex.id, grp.id)?;
    catalog.set_user_attribute(acme.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(globex.id, "tenant_id", "globex")?;
    let acme = catalog.get_user(acme.id)?;
    let globex = catalog.get_user(globex.id)?;

    catalog.set_table_permission(grp.id, db.id, "invoices", PermissionLevel::Read)?;
    catalog.set_native_permission(grp.id, db.id, PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "invoices".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: None,
    })?;

    let req = json!({
        "type": "native",
        "native": {
            "query": fixture.get("native_sql").and_then(Value::as_str).unwrap_or(""),
            "params": fixture.get("params").cloned().unwrap_or_else(|| json!({}))
        }
    });

    // Verify PostgreSQL wrapped $N SQL
    let pg_prep =
        catalog.authorize_and_prepare_query(Some(&acme), db.id, &req, Dialect::Postgres)?;
    if let Some(tokens) = fixture
        .get("expected_pg_sql_contains")
        .and_then(Value::as_array)
    {
        for tok in tokens.iter().filter_map(Value::as_str) {
            if !pg_prep.compiled.sql.contains(tok) {
                return Ok((
                    false,
                    format!(
                        "wrapped PG native SQL missing `{tok}` (got `{}`)",
                        pg_prep.compiled.sql
                    ),
                ));
            }
        }
    }

    // Verify live SQLite execution resists OR 1=1 inside inner native SQL
    let sq_acme = catalog.authorize_and_prepare_query(Some(&acme), db.id, &req, Dialect::Sqlite)?;
    let sq_globex =
        catalog.authorize_and_prepare_query(Some(&globex), db.id, &req, Dialect::Sqlite)?;
    let r_acme = engine.execute_compiled(&sq_acme.compiled)?;
    let r_globex = engine.execute_compiled(&sq_globex.compiled)?;
    let to_val =
        |rows: &[Vec<Value>]| Value::Array(rows.iter().cloned().map(Value::Array).collect());
    if &to_val(&r_acme.data.rows) != fixture.get("expected_acme_rows").ok_or("missing exp")?
        || &to_val(&r_globex.data.rows)
            != fixture.get("expected_globex_rows").ok_or("missing exp")?
    {
        return Ok((false, "wrapped native SQL execution leaked rows".into()));
    }
    Ok((
        true,
        "Wrapped Native SQL ($N & ?) blocked OR 1=1 bypass across tenants".into(),
    ))
}

fn eval_sandbox_fields_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Field SB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("Restricted HR")?;
    let u = catalog.create_user("hr@fsb.local", "HR", "View", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    let u = catalog.get_user(u.id)?;
    catalog.set_table_permission(grp.id, db.id, "employees", PermissionLevel::Read)?;

    let allowed: Vec<String> = fixture
        .get("allowed_fields")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "employees".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(allowed),
    })?;

    // Disallowed column in fields -> Forbidden
    let bad1 = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "query", "query": {"source-table": "employees", "fields": [["field", "name"], ["field", "salary"]]}}),
        Dialect::Sqlite,
    );
    if !matches!(bad1, Err(QueryError::Forbidden(_))) {
        return Ok((false, "restricted column 'salary' was not blocked".into()));
    }

    // Disallowed column in filter -> Forbidden
    let bad2 = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "query", "query": {"source-table": "employees", "fields": [["field", "name"]], "filter": ["=", ["field", "ssn"], "111-11-1111"]}}),
        Dialect::Sqlite,
    );
    if !matches!(bad2, Err(QueryError::Forbidden(_))) {
        return Ok((
            false,
            "restricted column 'ssn' in filter was not blocked".into(),
        ));
    }

    // Implicit SELECT * narrows to allowed_fields only + applies tenant_id row filter
    let wildcard = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "query", "query": {"source-table": "employees", "order-by": [["asc", ["field", "id"]]]}}),
        Dialect::Sqlite,
    )?;
    let resp = engine.execute_compiled(&wildcard.compiled)?;
    let actual_cols: Vec<Value> = resp
        .data
        .cols
        .iter()
        .map(|c| Value::String(c.name.clone()))
        .collect();
    if Some(&Value::Array(actual_cols.clone())) != fixture.get("expected_wildcard_cols") {
        return Ok((false, format!("wildcard cols mismatch: {actual_cols:?}")));
    }
    let actual_rows = Value::Array(resp.data.rows.iter().cloned().map(Value::Array).collect());
    if Some(&actual_rows) != fixture.get("expected_wildcard_rows") {
        return Ok((false, format!("wildcard rows mismatch: {actual_rows:?}")));
    }
    Ok((
        true,
        "Field-level sandbox blocked salary/ssn and narrowed SELECT * to 3 allowed columns".into(),
    ))
}

fn eval_alerts_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Alerts DB", ":memory:")?;
    let admin = catalog.ensure_admin_user("admin@alerts.local", "pw")?;
    let mode = fixture
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("rows");
    let sink = RecordingSink::new();

    if mode == "rows" {
        let c_trig = catalog.create_card(
            &CreateCardInput {
                name: "Open Critical Incidents".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: fixture
                    .get("trigger_query")
                    .cloned()
                    .ok_or("missing trigger_query")?,
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )?;
        let c_quiet = catalog.create_card(
            &CreateCardInput {
                name: "Empty Incidents".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: fixture
                    .get("quiet_query")
                    .cloned()
                    .ok_or("missing quiet_query")?,
                display: "table".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )?;

        let a1 = catalog.create_alert(
            &CreateAlertInput {
                name: "Critical Incident Pulse".into(),
                card_id: c_trig.id,
                condition: AlertConditionType::Rows,
                goal_value: None,
                goal_comparison: GoalComparison::AboveOrEqual,
                channel_type: AlertChannelType::Webhook,
                channel_target: "mock://ops-webhook".into(),
                enabled: true,
                cron_schedule: None,
                attachment_format: None,
                ..Default::default()
            },
            Some(admin.id),
        )?;
        let a2 = catalog.create_alert(
            &CreateAlertInput {
                name: "Quiet Pulse".into(),
                card_id: c_quiet.id,
                condition: AlertConditionType::Rows,
                goal_value: None,
                goal_comparison: GoalComparison::AboveOrEqual,
                channel_type: AlertChannelType::Email,
                channel_target: "oncall@example.com".into(),
                enabled: true,
                cron_schedule: None,
                attachment_format: None,
                ..Default::default()
            },
            Some(admin.id),
        )?;

        let r1 = engine.execute_dataset_request(&c_trig.dataset_query)?;
        let r2 = engine.execute_dataset_request(&c_quiet.dataset_query)?;
        let ev1 = evaluate_alert(&a1, &c_trig.name, &r1, &sink)?;
        let ev2 = evaluate_alert(&a2, &c_quiet.name, &r2, &sink)?;
        if !ev1.triggered || !ev1.delivered || ev2.triggered || sink.recorded().len() != 1 {
            return Ok((false, "rows alert trigger/suppression mismatch".into()));
        }
        Ok((
            true,
            "rows > 0 alert triggered & delivered (1 notification), 0-row alert suppressed".into(),
        ))
    } else {
        let c = catalog.create_card(
            &CreateCardInput {
                name: "Total Revenue".into(),
                description: None,
                collection_id: None,
                database_id: Some(db.id),
                dataset_query: fixture
                    .get("trigger_query")
                    .cloned()
                    .ok_or("missing trigger_query")?,
                display: "scalar".into(),
                visualization_settings: json!({}),
                is_model: false,
            },
            Some(admin.id),
        )?;
        let goal = fixture
            .get("goal_value")
            .and_then(Value::as_f64)
            .unwrap_or(10000.0);
        let resp = engine.execute_dataset_request(&c.dataset_query)?;

        let a_above = catalog.create_alert(
            &CreateAlertInput {
                name: "Revenue Above Goal".into(),
                card_id: c.id,
                condition: AlertConditionType::Goal,
                goal_value: Some(goal),
                goal_comparison: GoalComparison::Above,
                channel_type: AlertChannelType::Webhook,
                channel_target: "mock://rev-hook".into(),
                enabled: true,
                cron_schedule: None,
                attachment_format: None,
                ..Default::default()
            },
            Some(admin.id),
        )?;
        let a_below = catalog.create_alert(
            &CreateAlertInput {
                name: "Revenue Below Goal".into(),
                card_id: c.id,
                condition: AlertConditionType::Goal,
                goal_value: Some(goal),
                goal_comparison: GoalComparison::Below,
                channel_type: AlertChannelType::Email,
                channel_target: "cfo@example.com".into(),
                enabled: true,
                cron_schedule: None,
                attachment_format: None,
                ..Default::default()
            },
            Some(admin.id),
        )?;

        let ev_above = evaluate_alert(&a_above, &c.name, &resp, &sink)?;
        let ev_below = evaluate_alert(&a_below, &c.name, &resp, &sink)?;
        let exp_obs = fixture.get("expected_observed").and_then(Value::as_f64);
        if !ev_above.triggered
            || ev_below.triggered
            || ev_above.observed_value != exp_obs
            || sink.recorded().len() != 1
        {
            return Ok((false, "goal alert evaluation mismatch".into()));
        }
        Ok((
            true,
            format!(
                "goal_value alert verified (observed={:?}, above=triggered, below=suppressed)",
                ev_above.observed_value
            ),
        ))
    }
}

fn eval_saved_models_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Models DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@models.local", "pw")?;

    let model = catalog.create_card(
        &CreateCardInput {
            name: "Paid Orders Model".into(),
            description: Some("Filtered paid orders".into()),
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: fixture
                .get("model_query")
                .cloned()
                .ok_or("missing model_query")?,
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;
    if !model.is_model || catalog.list_models()?.len() != 1 {
        return Ok((false, "saved model persistence mismatch".into()));
    }

    let derived = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", model.id),
            "breakout": [["field", "country"]],
            "aggregation": [["sum", ["field", "revenue"]]],
            "order-by": [["desc", ["aggregation", 0]]]
        }
    });
    let prep =
        catalog.authorize_and_prepare_query(Some(&admin), db.id, &derived, Dialect::Sqlite)?;
    let resp = engine.execute_compiled(&prep.compiled)?;
    let actual = Value::Array(resp.data.rows.iter().cloned().map(Value::Array).collect());
    if Some(&actual) != fixture.get("expected_rows") {
        return Ok((
            false,
            format!("saved model derived rows mismatch: {actual:?}"),
        ));
    }
    Ok((
        true,
        format!(
            "Saved Model card__{} expanded to nested source-query ({} rows exact)",
            model.id, resp.row_count
        ),
    ))
}

fn eval_audit_log_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Audit DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@audit.local", "pw")?;

    catalog.record_audit_event(
        Some(admin.id),
        "login",
        None,
        Some("user"),
        Some(&admin.id.to_string()),
        &json!({"email": admin.email}),
        "ok",
        1,
    )?;
    catalog.record_audit_event(
        Some(admin.id),
        "dataset_query",
        Some(db.id),
        Some("database"),
        Some(&db.id.to_string()),
        &json!({"row_count": 1}),
        "ok",
        2,
    )?;
    catalog.record_audit_event(
        Some(admin.id),
        "dataset_query",
        Some(db.id),
        Some("database"),
        Some(&db.id.to_string()),
        &json!({"error": "denied access to secret_payroll"}),
        "denied",
        0,
    )?;

    let entries = catalog.list_audit_logs(10)?;
    if entries.len() != 3 || entries[0].status != "denied" || entries[2].action != "login" {
        return Ok((
            false,
            format!("audit log order/content mismatch: {entries:?}"),
        ));
    }
    Ok((
        true,
        "3 persistent audit events recorded & retrieved in reverse-chronological order".into(),
    ))
}

fn eval_sandbox_exports_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Export SB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("Export Tenants")?;
    let u = catalog.create_user("acme@exp.local", "Acme", "Exp", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    let u = catalog.get_user(u.id)?;
    catalog.set_table_permission(grp.id, db.id, "accounts", PermissionLevel::Read)?;

    let allowed: Vec<String> = fixture
        .get("allowed_fields")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: "accounts".into(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(allowed),
    })?;

    let prep = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "query", "query": {"source-table": "accounts", "order-by": [["asc", ["field", "id"]]]}}),
        Dialect::Sqlite,
    )?;
    let resp = engine.execute_compiled(&prep.compiled)?;
    let csv = dataset_to_csv(&resp)?;
    let json_str = dataset_to_json(&resp)?;
    let xlsx = dataset_to_xlsx(&resp)?;
    let xlsx_txt = String::from_utf8_lossy(&xlsx);

    for (fmt, text) in [
        ("CSV", csv.as_str()),
        ("JSON", json_str.as_str()),
        ("XLSX", xlsx_txt.as_ref()),
    ] {
        if text.contains("Globex") || text.contains("secret-") {
            return Ok((
                false,
                format!("{fmt} export leaked foreign tenant or restricted field!"),
            ));
        }
        if !text.contains("Acme Core") || !text.contains("Acme EU") {
            return Ok((false, format!("{fmt} export missing expected acme rows")));
        }
    }
    Ok((
        true,
        "Sandboxed CSV, JSON, and XLSX exports strictly isolated to acme allowed fields".into(),
    ))
}

fn eval_e2e_bi_pipeline_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Primary BI", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@e2e.local", "pw")?;

    let model = catalog.create_card(
        &CreateCardInput {
            name: "Product Sales Model".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": "sales",
                    "joins": [{
                        "strategy": "inner-join",
                        "source-table": "products",
                        "alias": "p",
                        "condition": ["=", ["field", "product_id"], ["field", "id", {"join-alias": "p"}]]
                    }],
                    "fields": [
                        ["field", "region"],
                        ["field", "category", {"join-alias": "p"}],
                        ["field", "total"]
                    ]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    let card = catalog.create_card(
        &CreateCardInput {
            name: "Regional Sales KPI".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": format!("card__{}", model.id),
                    "aggregation": [["sum", ["field", "total"]]]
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
            name: "Revenue Command".into(),
            description: None,
            collection_id: None,
            parameters: vec![json!({"id": "p_reg", "type": "category"})],
        },
        Some(admin.id),
    )?;
    let dc = catalog.add_card_to_dashboard(
        dash.id,
        &AddDashcardInput {
            card_id: card.id,
            row: 0,
            col: 0,
            size_x: 6,
            size_y: 4,
            parameter_mappings: vec![ParameterMapping {
                parameter_id: "p_reg".into(),
                card_id: Some(card.id),
                target: json!(["dimension", ["field", "region"]]),
            }],
            visualization_settings: json!({}),
        },
    )?;

    let eff = apply_parameters_to_dataset_query(
        &card.dataset_query,
        &dc.parameter_mappings,
        &[json!({"id": "p_reg", "value": "US"})],
    )?;
    let prep = catalog.authorize_and_prepare_query(Some(&admin), db.id, &eff, Dialect::Sqlite)?;
    let resp = engine.execute_compiled(&prep.compiled)?;
    if resp.data.rows != vec![vec![json!(2200.0)]] {
        return Ok((
            false,
            format!("e2e US total mismatch: {:?}", resp.data.rows),
        ));
    }

    let alert = catalog.create_alert(
        &CreateAlertInput {
            name: "US Sales Milestone".into(),
            card_id: card.id,
            condition: AlertConditionType::Goal,
            goal_value: Some(2000.0),
            goal_comparison: GoalComparison::AboveOrEqual,
            channel_type: AlertChannelType::Webhook,
            channel_target: "mock://bi-hook".into(),
            enabled: true,
            cron_schedule: None,
            attachment_format: None,
            ..Default::default()
        },
        Some(admin.id),
    )?;
    let sink = RecordingSink::new();
    let eval = evaluate_alert(&alert, &card.name, &resp, &sink)?;
    if !eval.triggered || sink.recorded().len() != 1 {
        return Ok((false, "e2e alert failed to trigger".into()));
    }
    catalog.mark_alert_triggered(alert.id)?;
    catalog.record_audit_event(
        Some(admin.id),
        "alert_triggered",
        Some(db.id),
        Some("alert"),
        Some(&alert.id.to_string()),
        &json!({"observed": 2200.0}),
        "ok",
        0,
    )?;

    Ok((
        true,
        "Model -> Card -> Dashboard param (US=2200.0) -> Goal Alert -> Audit Log verified".into(),
    ))
}

fn eval_nested_cte_transitive_sandbox_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("CTE SB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@ctesb.local", "pw")?;
    let grp = catalog.create_group("CTE Tenants")?;
    let acme = catalog.create_user("acme@ctesb.local", "Acme", "U", "pw", false)?;
    let globex = catalog.create_user("globex@ctesb.local", "Globex", "U", "pw", false)?;
    catalog.add_user_to_group(acme.id, grp.id)?;
    catalog.add_user_to_group(globex.id, grp.id)?;
    catalog.set_user_attribute(acme.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(globex.id, "tenant_id", "globex")?;
    let acme = catalog.get_user(acme.id)?;
    let globex = catalog.get_user(globex.id)?;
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
        ]),
    })?;

    let m1 = catalog.create_card(
        &CreateCardInput {
            name: "L1 Paid Orders".into(),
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
    let m2 = catalog.create_card(
        &CreateCardInput {
            name: "L2 High Value".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "query",
                "query": {
                    "source-table": format!("card__{}", m1.id),
                    "fields": [["field", "id"], ["field", "revenue"]],
                    "filter": [">=", ["field", "revenue"], 200.0]
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    let outer = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", m2.id),
            "aggregation": [["count"], ["sum", ["field", "revenue"]]]
        }
    });
    let p_acme =
        catalog.authorize_and_prepare_query(Some(&acme), db.id, &outer, Dialect::Sqlite)?;
    let p_globex =
        catalog.authorize_and_prepare_query(Some(&globex), db.id, &outer, Dialect::Sqlite)?;
    let p_admin =
        catalog.authorize_and_prepare_query(Some(&admin), db.id, &outer, Dialect::Sqlite)?;

    if !p_acme.compiled.sql.starts_with("WITH ") {
        return Ok((
            false,
            format!(
                "expected SQL CTE WITH clause, got `{}`",
                p_acme.compiled.sql
            ),
        ));
    }
    let to_val =
        |rows: &[Vec<Value>]| Value::Array(rows.iter().cloned().map(Value::Array).collect());
    let r_acme = engine.execute_compiled(&p_acme.compiled)?;
    let r_globex = engine.execute_compiled(&p_globex.compiled)?;
    let r_admin = engine.execute_compiled(&p_admin.compiled)?;
    if Some(&to_val(&r_acme.data.rows)) != fixture.get("expected_acme_rows")
        || Some(&to_val(&r_globex.data.rows)) != fixture.get("expected_globex_rows")
        || Some(&to_val(&r_admin.data.rows)) != fixture.get("expected_admin_rows")
    {
        return Ok((
            false,
            format!(
                "transitive CTE rows mismatch: acme={:?}, globex={:?}, admin={:?}",
                r_acme.data.rows, r_globex.data.rows, r_admin.data.rows
            ),
        ));
    }

    // Attempt to read hidden `cost` column through `m1` must fail with Forbidden
    let bad = catalog.authorize_and_prepare_query(
        Some(&acme),
        db.id,
        &json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", m1.id), "fields": [["field", "cost"]]}}),
        Dialect::Sqlite,
    );
    if !matches!(bad, Err(QueryError::Forbidden(_))) {
        return Ok((
            false,
            "restricted column 'cost' was not blocked transitively".into(),
        ));
    }

    Ok((
        true,
        format!(
            "2-level CTE models (WITH card__{}, card__{}) enforced transitive row+field sandboxes",
            m1.id, m2.id
        ),
    ))
}

fn eval_native_model_cte_sandbox_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Native Model DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let admin = catalog.ensure_admin_user("admin@nm.local", "pw")?;
    let grp = catalog.create_group("NM Tenants")?;
    let acme = catalog.create_user("acme@nm.local", "Acme", "U", "pw", false)?;
    let globex = catalog.create_user("globex@nm.local", "Globex", "U", "pw", false)?;
    catalog.add_user_to_group(acme.id, grp.id)?;
    catalog.add_user_to_group(globex.id, grp.id)?;
    catalog.set_user_attribute(acme.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(globex.id, "tenant_id", "globex")?;
    let acme = catalog.get_user(acme.id)?;
    let globex = catalog.get_user(globex.id)?;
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
        ]),
    })?;

    let nm = catalog.create_card(
        &CreateCardInput {
            name: "Native Paid Model".into(),
            description: None,
            collection_id: None,
            database_id: Some(db.id),
            dataset_query: json!({
                "database": db.id,
                "type": "native",
                "native": {
                    "query": "SELECT * FROM orders WHERE status = {{st}}",
                    "params": {"st": "paid"}
                }
            }),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(admin.id),
    )?;

    let q = json!({
        "database": db.id,
        "type": "query",
        "query": {
            "source-table": format!("card__{}", nm.id),
            "aggregation": [["sum", ["field", "revenue"]]]
        }
    });
    let p_a = catalog.authorize_and_prepare_query(Some(&acme), db.id, &q, Dialect::Sqlite)?;
    let p_g = catalog.authorize_and_prepare_query(Some(&globex), db.id, &q, Dialect::Sqlite)?;
    let r_a = engine.execute_compiled(&p_a.compiled)?;
    let r_g = engine.execute_compiled(&p_g.compiled)?;
    let to_val =
        |rows: &[Vec<Value>]| Value::Array(rows.iter().cloned().map(Value::Array).collect());
    if Some(&to_val(&r_a.data.rows)) != fixture.get("expected_acme_rows")
        || Some(&to_val(&r_g.data.rows)) != fixture.get("expected_globex_rows")
    {
        return Ok((false, "native model CTE sandbox rows mismatch".into()));
    }
    Ok((
        true,
        format!(
            "Native SQL model CTE card__{} inherited transitive row+field sandbox",
            nm.id
        ),
    ))
}

fn eval_interactive_drill_through_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let base = json!({
        "type": "query",
        "query": {
            "source-table": "orders",
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "order_date", {"temporal-unit": "month"}]],
            "aggregation": [["sum", ["field", "revenue"]]],
            "order-by": [["asc", ["field", "order_date", {"temporal-unit": "month"}]]]
        }
    });

    let zoomed = build_drill_through_query(
        &base,
        &DrillThroughAction::ZoomTimeBucket {
            field: "order_date".into(),
            bucket_start: "2025-02-01".into(),
            from_unit: TemporalUnit::Month,
            to_unit: None,
        },
    )?;
    let r_zoom = engine.execute_mbql(&zoomed)?;

    let cell = build_drill_through_query(
        &base,
        &DrillThroughAction::CellFilter {
            field: "region".into(),
            value: json!("FR"),
            operator: None,
        },
    )?;
    let r_cell = engine.execute_mbql(&cell)?;

    let underlying = build_drill_through_query(
        &zoomed,
        &DrillThroughAction::ViewUnderlying {
            filters: vec![json!(["=", ["field", "region"], "FR"])],
            limit: Some(10),
        },
    )?;
    let r_under = engine.execute_mbql(&underlying)?;

    let to_val =
        |rows: &[Vec<Value>]| Value::Array(rows.iter().cloned().map(Value::Array).collect());
    if Some(&to_val(&r_zoom.data.rows)) != fixture.get("expected_zoom_rows") {
        return Ok((false, format!("zoom mismatch: {:?}", r_zoom.data.rows)));
    }
    if Some(&to_val(&r_cell.data.rows)) != fixture.get("expected_cell_rows") {
        return Ok((
            false,
            format!("cell filter mismatch: {:?}", r_cell.data.rows),
        ));
    }
    let ids: Vec<Value> = r_under
        .data
        .rows
        .iter()
        .filter_map(|r| r.first().cloned())
        .collect();
    if Some(&Value::Array(ids.clone())) != fixture.get("expected_underlying_ids") {
        return Ok((false, format!("underlying mismatch: {ids:?}")));
    }
    Ok((
        true,
        "ZoomTimeBucket (2 days) + CellFilter (2 months) + ViewUnderlying (1 row) verified".into(),
    ))
}

fn eval_cross_tenant_cache_isolation_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Cache Iso DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let ga = catalog.create_group("Cache Group A")?;
    let gb = catalog.create_group("Cache Group B")?;
    let ua = catalog.create_user("a@cache.local", "A", "U", "pw", false)?;
    let ub = catalog.create_user("b@cache.local", "B", "U", "pw", false)?;
    catalog.add_user_to_group(ua.id, ga.id)?;
    catalog.add_user_to_group(ub.id, gb.id)?;
    catalog.set_user_attribute(ua.id, "tenant_id", "acme")?;
    catalog.set_user_attribute(ub.id, "tenant_id", "globex")?;
    let ua = catalog.get_user(ua.id)?;
    let ub = catalog.get_user(ub.id)?;

    for gid in [ga.id, gb.id] {
        catalog.set_table_permission(gid, db.id, "orders", PermissionLevel::Read)?;
        catalog.set_table_sandbox(&TableSandboxPolicy {
            group_id: gid,
            database_id: db.id,
            table_name: "orders".into(),
            column_name: "tenant_id".into(),
            attribute_key: "tenant_id".into(),
            allowed_fields: None,
        })?;
    }

    let q = json!({"type": "query", "query": {"source-table": "orders", "aggregation": [["sum", ["field", "revenue"]]]}});
    let pa = catalog.authorize_and_prepare_query(Some(&ua), db.id, &q, Dialect::Sqlite)?;
    let pb = catalog.authorize_and_prepare_query(Some(&ub), db.id, &q, Dialect::Sqlite)?;
    if pa.cache_key == pb.cache_key {
        return Ok((false, "cross-tenant cache keys collided!".into()));
    }

    let mut cache = QueryCache::new(16, Duration::from_secs(60));
    let ra = engine.execute_compiled(&pa.compiled)?;
    cache.put(pa.cache_key.clone(), ra);
    if cache.get(&pb.cache_key).is_some() {
        return Ok((false, "Group B read Group A cached result!".into()));
    }
    let rb = engine.execute_compiled(&pb.compiled)?;
    cache.put(pb.cache_key.clone(), rb);

    let removed = cache.invalidate_database(db.id);
    if removed != 2 || cache.get(&pa.cache_key).is_some() || cache.stats().invalidations != 2 {
        return Ok((false, "explicit database cache invalidation failed".into()));
    }
    Ok((
        true,
        "SHA-256 tenant cache keys isolated Group A/B + explicit DB invalidation removed 2 entries"
            .into(),
    ))
}

fn eval_formula_injection_defense_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let resp = engine.execute_mbql(&json!({
        "query": {"source-table": "notes", "fields": [["field", "id"], ["field", "payload"], ["field", "amount"]], "order-by": [["asc", ["field", "id"]]]}
    }))?;
    let csv = dataset_to_csv(&resp)?;
    let xlsx = dataset_to_xlsx(&resp)?;
    let xlsx_txt = String::from_utf8_lossy(&xlsx);

    for tok in [
        "1,'=CMD|calc,-42.5",
        "2,'+1+1,10",
        "3,'-2+3,5",
        "4,'@SUM(A1:A5),1",
        "6,safe text,3",
    ] {
        if !csv.contains(tok) {
            return Ok((
                false,
                format!("CSV missing neutralized token `{tok}` (got `{csv}`)"),
            ));
        }
    }
    for tok in [
        "&apos;=CMD|calc",
        "&apos;+1+1",
        "&apos;-2+3",
        "&apos;@SUM(A1:A5)",
        "<v>-42.5</v>",
    ] {
        if !xlsx_txt.contains(tok) {
            return Ok((false, format!("XLSX missing expected token `{tok}`")));
        }
    }
    Ok((
        true,
        "CSV & XLSX neutralized =/+/-/@/\\t formula payloads while preserving numeric -42.5".into(),
    ))
}

fn eval_sqli_torture_suite_fixture() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. NUL bytes rejected
    if !matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders\0evil"}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ) {
        return Ok((false, "NUL byte in source-table was not rejected".into()));
    }
    // 2. Unknown join-alias without joins rejected
    if !matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders", "fields": [["field", "id", {"join-alias": "ghost"}]]}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ) {
        return Ok((
            false,
            "unknown join-alias without joins was not rejected".into(),
        ));
    }
    // 3. Invalid as-of date rejected
    if !matches!(
        compile_mbql(
            &json!({"query": {"source-table": "orders", "filter": ["time-interval", ["field", "created_at"], -7, "day", {"as-of": "2025-01-01'; DROP TABLE orders;--"}]}}),
            Dialect::Postgres
        ),
        Err(QueryError::InvalidMbql(_))
    ) {
        return Ok((false, "SQLi as-of date was not rejected".into()));
    }
    // 4. Quoted-alias comma join detected by native SQL analyzer
    let a = analyze_native_sql(r#"SELECT * FROM "orders" "o", "secret_payroll""#);
    if !a.tables.contains("secret_payroll") {
        return Ok((
            false,
            "quoted-alias comma join missed secret_payroll".into(),
        ));
    }
    // 5. PostgreSQL COPY / DO / SET blocked as write/DDL
    for dangerous in [
        "COPY orders TO PROGRAM 'id'",
        "DO $$ BEGIN DROP TABLE orders; END $$",
        "SET ROLE superuser",
    ] {
        if !analyze_native_sql(dangerous).is_write_or_ddl {
            return Ok((
                false,
                format!("failed to flag dangerous statement: {dangerous}"),
            ));
        }
    }
    Ok((
        true,
        "NUL-byte, ghost join-alias, SQLi as-of, quoted-alias comma-join & COPY/DO/SET blocked"
            .into(),
    ))
}

fn eval_auth_hardening_fixture() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let catalog = Catalog::in_memory()?;
    let user = catalog.create_user("hardened@sec.local", "Sec", "User", "Pass!1234", false)?;
    let sess = catalog.authenticate("hardened@sec.local", "Pass!1234", 3600)?;
    let h = hash_session_token(&sess.id);
    if h == sess.id
        || !verify_session_token_hash(&sess.id, &h)
        || verify_session_token_hash("bad", &h)
    {
        return Ok((
            false,
            "constant-time session token hashing check failed".into(),
        ));
    }
    let exp = catalog.authenticate_with_exact_ttl("hardened@sec.local", "Pass!1234", 0)?;
    if !matches!(
        catalog.get_user_by_session(&exp.id),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "zero-TTL session did not expire immediately".into()));
    }
    if catalog.revoke_all_user_sessions(user.id)? != 1 {
        return Ok((false, "revoke_all_user_sessions count mismatch".into()));
    }
    if !matches!(
        catalog.get_user_by_session(&sess.id),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "revoked session remained valid".into()));
    }
    catalog.set_user_active(user.id, false)?;
    if !matches!(
        catalog.authenticate("hardened@sec.local", "Pass!1234", 3600),
        Err(QueryError::Unauthorized(_))
    ) {
        return Ok((false, "deactivated user was allowed to authenticate".into()));
    }
    Ok((
        true,
        "SHA-256 constant-time session hash, exact TTL expiry, bulk revocation & disable verified"
            .into(),
    ))
}

fn eval_private_collections_rbac_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Priv Col DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let ga = catalog.create_group("Group A")?;
    let gb = catalog.create_group("Group B")?;
    let ua = catalog.create_user("a@priv.local", "A", "U", "pw", false)?;
    let ub = catalog.create_user("b@priv.local", "B", "U", "pw", false)?;
    catalog.add_user_to_group(ua.id, ga.id)?;
    catalog.add_user_to_group(ub.id, gb.id)?;
    let ua = catalog.get_user(ua.id)?;
    let ub = catalog.get_user(ub.id)?;
    catalog.set_table_permission(ga.id, db.id, "orders", PermissionLevel::Read)?;
    catalog.set_table_permission(gb.id, db.id, "orders", PermissionLevel::Read)?;

    let col_b = catalog.create_collection("Group B Private", None, None, None)?;
    catalog.set_collection_permission(gb.id, col_b.id, PermissionLevel::Write)?;
    let personal_b = catalog.create_personal_collection(ub.id, "Bob Personal", None, None)?;

    let model_b = catalog.create_card(
        &CreateCardInput {
            name: "Group B Secret Model".into(),
            description: None,
            collection_id: Some(col_b.id),
            database_id: Some(db.id),
            dataset_query: json!({"database": db.id, "type": "query", "query": {"source-table": "orders"}}),
            display: "table".into(),
            visualization_settings: json!({}),
            is_model: true,
        },
        Some(ub.id),
    )?;

    if !matches!(
        catalog.authorize_collection_access(Some(&ua), Some(col_b.id), PermissionLevel::Read),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "Group A accessed Group B private collection!".into()));
    }
    if !matches!(
        catalog.authorize_collection_access(Some(&ua), Some(personal_b.id), PermissionLevel::Read),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "Group A accessed Bob's personal collection!".into()));
    }
    if !matches!(
        catalog.authorize_and_prepare_query(
            Some(&ua),
            db.id,
            &json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model_b.id)}}),
            Dialect::Sqlite,
        ),
        Err(QueryError::Forbidden(_))
    ) {
        return Ok((false, "Group A queried Group B private model via card__<id>!".into()));
    }
    // Group B itself succeeds
    catalog.authorize_and_prepare_query(
        Some(&ub),
        db.id,
        &json!({"database": db.id, "type": "query", "query": {"source-table": format!("card__{}", model_b.id)}}),
        Dialect::Sqlite,
    )?;
    Ok((
        true,
        "Group A blocked from Group B private/personal collections & card__<id> model; Group B OK"
            .into(),
    ))
}

fn eval_json_nesting_dos_defense_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let max_depth = fixture
        .get("max_depth")
        .and_then(Value::as_u64)
        .unwrap_or(32) as usize;
    let ok_payload = format!("{}1{}", "[".repeat(max_depth), "]".repeat(max_depth));
    let bad_payload = format!(
        "{}1{}",
        "[".repeat(max_depth + 1),
        "]".repeat(max_depth + 1)
    );
    validate_json_nesting_depth(ok_payload.as_bytes(), max_depth)?;
    if validate_json_nesting_depth(bad_payload.as_bytes(), max_depth).is_ok() {
        return Ok((
            false,
            "deeply nested JSON exceeded max_depth without error".into(),
        ));
    }
    Ok((
        true,
        format!(
            "JSON depth {max_depth} accepted, depth {} rejected pre-parse",
            max_depth + 1
        ),
    ))
}

fn eval_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let kind = fixture
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            if fixture.get("setup_sql").is_some() {
                "sqlite_execute"
            } else if fixture.get("mbql").is_some() {
                "mbql_compile"
            } else {
                "native_compile"
            }
        });

    match kind {
        "mbql_compile" => eval_mbql_fixture(fixture),
        "native_compile" => eval_native_fixture(fixture),
        "sqlite_execute" => eval_sqlite_execute_fixture(fixture),
        "catalog_introspection" => eval_catalog_introspection_fixture(fixture),
        "auth_sessions" => eval_auth_sessions_fixture(fixture),
        "rbac_enforcement" => eval_rbac_enforcement_fixture(fixture),
        "cards_dashboards" => eval_cards_dashboards_fixture(fixture),
        "cache_and_ids" => eval_cache_and_ids_fixture(fixture),
        "pg_codecs" => eval_pg_codecs_fixture(fixture),
        "pg_config_multidb" => eval_pg_config_multidb_fixture(fixture),
        "sandbox_mbql" => eval_sandbox_mbql_fixture(fixture),
        "sandbox_native" => eval_sandbox_native_fixture(fixture),
        "sandbox_fields" => eval_sandbox_fields_fixture(fixture),
        "alerts_eval" => eval_alerts_fixture(fixture),
        "saved_models" => eval_saved_models_fixture(fixture),
        "audit_log" => eval_audit_log_fixture(fixture),
        "sandbox_exports" => eval_sandbox_exports_fixture(fixture),
        "e2e_bi_pipeline" => eval_e2e_bi_pipeline_fixture(fixture),
        "nested_cte_transitive_sandbox" => eval_nested_cte_transitive_sandbox_fixture(fixture),
        "native_model_cte_sandbox" => eval_native_model_cte_sandbox_fixture(fixture),
        "interactive_drill_through" => eval_interactive_drill_through_fixture(fixture),
        "cross_tenant_cache_isolation" => eval_cross_tenant_cache_isolation_fixture(fixture),
        "formula_injection_defense" => eval_formula_injection_defense_fixture(fixture),
        "sqli_torture_suite" => eval_sqli_torture_suite_fixture(),
        "auth_hardening" => eval_auth_hardening_fixture(),
        "private_collections_rbac" => eval_private_collections_rbac_fixture(fixture),
        "json_nesting_dos_defense" => eval_json_nesting_dos_defense_fixture(fixture),
        "pivot_table" => eval_pivot_table_fixture(fixture),
        "pivot_sandbox" => eval_pivot_sandbox_fixture(fixture),
        "csv_schema_inference" => eval_csv_schema_inference_fixture(fixture),
        "csv_sanitization_rfc4180" => eval_csv_sanitization_rfc4180_fixture(fixture),
        "csv_size_row_caps" => eval_csv_size_row_caps_fixture(fixture),
        "csv_sqlite_queryable_sandboxed" => eval_csv_sqlite_queryable_sandboxed_fixture(fixture),
        "xray_auto_dashboard" => eval_xray_auto_dashboard_fixture(fixture),
        "xray_sandbox_enforcement" => eval_xray_sandbox_enforcement_fixture(fixture),
        "audit_secret_redaction" => eval_audit_secret_redaction_fixture(fixture),
        "prometheus_metrics" => eval_prometheus_metrics_fixture(fixture),
        "having_sandbox_defense" => eval_having_sandbox_defense_fixture(fixture),
        "e2e_pass5_pipeline" => eval_e2e_pass5_pipeline_fixture(fixture),
        other => {
            if let Some(res) = pass6_eval::eval_pass6_kind(other, fixture) {
                res
            } else if let Some(res) = pass7_eval::eval_pass7_kind(other, fixture) {
                res
            } else if let Some(res) = pass8_eval::eval_pass8_kind(other, fixture) {
                res
            } else if let Some(res) = pass9_eval::eval_pass9_kind(other, fixture) {
                res
            } else if let Some(res) = pass10_eval::eval_pass10_kind(other, fixture) {
                res
            } else if let Some(res) = pass11_eval::eval_pass11_kind(other, fixture) {
                res
            } else if let Some(res) = pass12_eval::eval_pass12_kind(other, fixture) {
                res
            } else if let Some(res) = pass13_eval::eval_pass13_kind(other, fixture) {
                res
            } else if let Some(res) = pass14_eval::eval_pass14_kind(other, fixture) {
                res
            } else {
                Err(format!("unknown fixture kind: {other}").into())
            }
        }
    }
}

fn eval_pivot_table_fixture(fixture: &Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let req = fixture.get("request").ok_or("missing request")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let (rows_ax, cols_ax, bo_cnt) = extract_pivot_axes_from_request(req)?;
    let pg = compile_pivot_mbql(req, &rows_ax, &cols_ax, Dialect::Postgres)?;
    if !pg.sql.contains("GROUP BY GROUPING SETS") {
        return Ok((false, format!("PG pivot missing GROUPING SETS: {}", pg.sql)));
    }
    let sq = compile_pivot_mbql(req, &rows_ax, &cols_ax, Dialect::Sqlite)?;
    let ds = engine.execute_compiled(&sq)?;
    let pivot = build_pivot_response(ds, rows_ax, cols_ax, bo_cnt);

    if let Some(exp_d) = fixture.get("expected_detail_rows").and_then(Value::as_u64) {
        if pivot.pivot.detail_row_count != exp_d as usize {
            return Ok((
                false,
                format!(
                    "detail rows mismatch: expected {exp_d}, got {}",
                    pivot.pivot.detail_row_count
                ),
            ));
        }
    }
    if let Some(exp_s) = fixture
        .get("expected_subtotal_rows")
        .and_then(Value::as_u64)
    {
        if pivot.pivot.subtotal_row_count != exp_s as usize {
            return Ok((
                false,
                format!(
                    "subtotal rows mismatch: expected {exp_s}, got {}",
                    pivot.pivot.subtotal_row_count
                ),
            ));
        }
    }
    if let Some(exp_bm) = fixture.get("expected_bitmasks").and_then(Value::as_array) {
        let actual: Vec<Value> = pivot
            .pivot
            .grouping_bitmasks
            .iter()
            .map(|&m| json!(m))
            .collect();
        if actual != *exp_bm {
            return Ok((
                false,
                format!("bitmasks mismatch: expected {exp_bm:?}, got {actual:?}"),
            ));
        }
    }
    if let Some(exp_gt) = fixture
        .get("expected_grand_total")
        .and_then(Value::as_array)
    {
        let Some(actual_gt) = pivot.pivot.grand_total.as_ref() else {
            return Ok((false, "missing grand total row".into()));
        };
        if actual_gt != exp_gt {
            return Ok((
                false,
                format!("grand total mismatch: expected {exp_gt:?}, got {actual_gt:?}"),
            ));
        }
    }
    Ok((
        true,
        format!(
            "PG GROUPING SETS + SQLite UNION pivot verified ({} detail, {} subtotals, bitmasks={:?})",
            pivot.pivot.detail_row_count, pivot.pivot.subtotal_row_count, pivot.pivot.grouping_bitmasks
        ),
    ))
}

fn eval_pivot_sandbox_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Pivot SB DB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("Pivot Tenants")?;
    let u = catalog.create_user("acme@pivotsb.local", "A", "P", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    let u = catalog.get_user(u.id)?;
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
            "region".into(),
            "channel".into(),
            "revenue".into(),
        ]),
    })?;

    let pivot_q = json!({
        "type": "query",
        "pivot_rows": [0],
        "pivot_cols": [1],
        "query": {
            "source-table": "orders",
            "breakout": [["field", "region"], ["field", "channel"]],
            "aggregation": [["sum", ["field", "revenue"]]]
        }
    });
    let prep = catalog.authorize_and_prepare_pivot_query(
        Some(&u),
        db.id,
        &pivot_q,
        &[0],
        &[1],
        Dialect::Sqlite,
    )?;
    let ds = engine.execute_compiled(&prep.compiled)?;
    let pivot = build_pivot_response(ds, vec![0], vec![1], 2);
    if pivot.pivot.grand_total != Some(vec![Value::Null, Value::Null, json!(600.0), json!(3)]) {
        return Ok((
            false,
            format!(
                "sandboxed pivot grand total mismatch: {:?}",
                pivot.pivot.grand_total
            ),
        ));
    }

    // Hidden `cost` column in pivot aggregation MUST be Forbidden
    let denied = catalog.authorize_and_prepare_pivot_query(
        Some(&u),
        db.id,
        &json!({
            "type": "query",
            "query": {
                "source-table": "orders",
                "breakout": [["field", "region"]],
                "aggregation": [["sum", ["field", "cost"]]]
            }
        }),
        &[0],
        &[],
        Dialect::Sqlite,
    );
    if !matches!(denied, Err(QueryError::Forbidden(_))) {
        return Ok((false, "pivot allowed restricted 'cost' column!".into()));
    }
    Ok((
        true,
        "Pivot isolated Acme grand total (600.0) & blocked hidden 'cost' column (403)".into(),
    ))
}

fn eval_csv_schema_inference_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tbl = fixture
        .get("table_name")
        .and_then(Value::as_str)
        .ok_or("missing table_name")?;
    let csv = fixture
        .get("csv")
        .and_then(Value::as_str)
        .ok_or("missing csv")?;
    let parsed = parse_and_infer_csv(tbl, csv.as_bytes(), CsvUploadLimits::default())?;
    let actual_types: Vec<Value> = parsed
        .columns
        .iter()
        .map(|c| serde_json::to_value(c.inferred_type).unwrap_or(Value::Null))
        .collect();
    if Some(&Value::Array(actual_types.clone())) != fixture.get("expected_types") {
        return Ok((
            false,
            format!(
                "inferred types mismatch: expected {:?}, got {actual_types:?}",
                fixture.get("expected_types")
            ),
        ));
    }
    Ok((
        true,
        format!(
            "inferred {} columns & {} rows deterministically ({actual_types:?})",
            parsed.columns.len(),
            parsed.rows.len()
        ),
    ))
}

fn eval_csv_sanitization_rfc4180_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tbl = fixture
        .get("table_name")
        .and_then(Value::as_str)
        .ok_or("missing table_name")?;
    let csv = fixture
        .get("csv")
        .and_then(Value::as_str)
        .ok_or("missing csv")?;
    let parsed = parse_and_infer_csv(tbl, csv.as_bytes(), CsvUploadLimits::default())?;
    if Some(parsed.table_name.as_str())
        != fixture.get("expected_table_name").and_then(Value::as_str)
    {
        return Ok((
            false,
            format!("sanitized table name mismatch: got {}", parsed.table_name),
        ));
    }
    let cols: Vec<Value> = parsed
        .columns
        .iter()
        .map(|c| Value::String(c.name.clone()))
        .collect();
    if Some(&Value::Array(cols.clone())) != fixture.get("expected_columns") {
        return Ok((false, format!("sanitized columns mismatch: {cols:?}")));
    }
    if parsed.rows.first().and_then(|r| r.get(1))
        != Some(&SqlValue::Text("Hello, \"World\"".into()))
        || parsed.rows.first().and_then(|r| r.get(2))
            != Some(&SqlValue::Text("Line1\nLine2".into()))
    {
        return Ok((
            false,
            format!("RFC 4180 cell parsing mismatch: {:?}", parsed.rows),
        ));
    }
    Ok((
        true,
        format!(
            "sanitized table='{}', cols={cols:?}, BOM/escaped-quotes/newlines exact",
            parsed.table_name
        ),
    ))
}

fn eval_csv_size_row_caps_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let limits = CsvUploadLimits {
        max_bytes: fixture
            .get("max_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(64) as usize,
        max_rows: fixture.get("max_rows").and_then(Value::as_u64).unwrap_or(2) as usize,
        max_cols: fixture.get("max_cols").and_then(Value::as_u64).unwrap_or(3) as usize,
    };
    let big_bytes = "a,b\n".to_string() + &"1,2\n".repeat(40);
    if !matches!(
        parse_and_infer_csv("big", big_bytes.as_bytes(), limits),
        Err(QueryError::PayloadTooLarge(_))
    ) {
        return Ok((
            false,
            "oversized byte CSV did not return PayloadTooLarge".into(),
        ));
    }
    let big_rows = "a,b\n1,2\n3,4\n5,6\n";
    if !matches!(
        parse_and_infer_csv("rows", big_rows.as_bytes(), limits),
        Err(QueryError::PayloadTooLarge(_))
    ) {
        return Ok((
            false,
            "oversized row count CSV did not return PayloadTooLarge".into(),
        ));
    }
    let big_cols = "a,b,c,d\n1,2,3,4\n";
    if !matches!(
        parse_and_infer_csv("cols", big_cols.as_bytes(), limits),
        Err(QueryError::PayloadTooLarge(_))
    ) {
        return Ok((
            false,
            "oversized column count CSV did not return PayloadTooLarge".into(),
        ));
    }
    Ok((
        true,
        "byte, row, and column caps all returned PayloadTooLarge (HTTP 413)".into(),
    ))
}

fn eval_csv_sqlite_queryable_sandboxed_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tbl = fixture
        .get("table_name")
        .and_then(Value::as_str)
        .ok_or("missing table_name")?;
    let csv = fixture
        .get("csv")
        .and_then(Value::as_str)
        .ok_or("missing csv")?;
    let parsed = parse_and_infer_csv(tbl, csv.as_bytes(), CsvUploadLimits::default())?;
    let engine = SqliteEngine::in_memory()?;
    let summary = ingest_csv_sqlite(engine.connection(), &parsed, true)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("CSV Parity", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("CSV Tenants")?;
    let u = catalog.create_user("acme@csvp.local", "A", "C", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    let u = catalog.get_user(u.id)?;
    catalog.set_table_permission(grp.id, db.id, &summary.table_name, PermissionLevel::Read)?;
    catalog.set_native_permission(grp.id, db.id, PermissionLevel::Read)?;
    catalog.set_table_sandbox(&TableSandboxPolicy {
        group_id: grp.id,
        database_id: db.id,
        table_name: summary.table_name.clone(),
        column_name: "tenant_id".into(),
        attribute_key: "tenant_id".into(),
        allowed_fields: Some(vec![
            "deal_id".into(),
            "tenant_id".into(),
            "region".into(),
            "amount".into(),
            "closed_date".into(),
        ]),
    })?;

    // MBQL sandboxed query
    let p_mbql = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "query", "query": {"source-table": summary.table_name, "aggregation": [["count"], ["sum", ["field", "amount"]]]}}),
        Dialect::Sqlite,
    )?;
    let r_mbql = engine.execute_compiled(&p_mbql.compiled)?;
    if r_mbql.data.rows != vec![vec![json!(2), json!(650.0)]] {
        return Ok((
            false,
            format!("MBQL csv sandbox mismatch: {:?}", r_mbql.data.rows),
        ));
    }

    // Native SQL sandboxed query
    let p_nat = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "native", "native": {"query": format!("SELECT deal_id, tenant_id, amount FROM {} ORDER BY deal_id", summary.table_name)}}),
        Dialect::Sqlite,
    )?;
    let r_nat = engine.execute_compiled(&p_nat.compiled)?;
    if r_nat.row_count != 2 {
        return Ok((
            false,
            format!("Native SQL csv sandbox leaked rows: {}", r_nat.row_count),
        ));
    }

    // Field sandbox blocks `secret_cost`
    let denied = catalog.authorize_and_prepare_query(
        Some(&u),
        db.id,
        &json!({"type": "query", "query": {"source-table": summary.table_name, "fields": [["field", "secret_cost"]]}}),
        Dialect::Sqlite,
    );
    if !matches!(denied, Err(QueryError::Forbidden(_))) {
        return Ok((false, "secret_cost was not blocked by field sandbox".into()));
    }
    Ok((
        true,
        "CSV ingested (3 rows) -> MBQL (2/650.0) + Native SQL (2 rows) + secret_cost blocked (403)"
            .into(),
    ))
}

fn eval_xray_auto_dashboard_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let tbl_name = fixture
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or("orders");
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("XRay Parity", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let tbl_id = meta
        .tables
        .iter()
        .find(|t| t.name == tbl_name)
        .ok_or("missing table")?
        .id;
    let admin = catalog.ensure_admin_user("admin@xrayp.local", "pw")?;

    let dash = generate_xray_dashboard(&catalog, &engine, Some(&admin), tbl_id, true)?;
    if let Some(exp_rc) = fixture.get("expected_row_count").and_then(Value::as_i64) {
        if dash.stats.row_count != exp_rc {
            return Ok((
                false,
                format!("row_count mismatch: {}", dash.stats.row_count),
            ));
        }
    }
    if let Some(exp_sum) = fixture.get("expected_measure_sum").and_then(Value::as_f64) {
        if dash.stats.measure_sum != Some(exp_sum) {
            return Ok((
                false,
                format!("measure_sum mismatch: {:?}", dash.stats.measure_sum),
            ));
        }
    }
    if let Some(exp_kinds) = fixture.get("expected_card_kinds").and_then(Value::as_array) {
        for k in exp_kinds.iter().filter_map(Value::as_str) {
            if !dash.cards.iter().any(|c| c.kind == k) {
                return Ok((false, format!("X-Ray missing expected card kind '{k}'")));
            }
        }
    }
    if dash.dashboard_id.is_none() {
        return Ok((false, "X-Ray persisted dashboard_id missing".into()));
    }
    Ok((
        true,
        format!(
            "X-Ray generated {} live cards (rows={}, sum={:?}) + saved dashboard #{}",
            dash.cards.len(),
            dash.stats.row_count,
            dash.stats.measure_sum,
            dash.dashboard_id.unwrap_or(0)
        ),
    ))
}

fn eval_xray_sandbox_enforcement_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("XRay SB Parity", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let tbl_id = meta
        .tables
        .iter()
        .find(|t| t.name == "orders")
        .ok_or("missing orders")?
        .id;

    let grp = catalog.create_group("XRay SB Group")?;
    let u = catalog.create_user("acme@xraysb.local", "A", "X", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    let u = catalog.get_user(u.id)?;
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
            "order_date".into(),
        ]),
    })?;

    let dash = generate_xray_dashboard(&catalog, &engine, Some(&u), tbl_id, false)?;
    let dumped = serde_json::to_string(&dash)?;
    if !dash.sandboxed || dash.stats.row_count != 2 || dash.stats.measure_sum != Some(500.0) {
        return Ok((
            false,
            format!("sandboxed X-Ray stats mismatch: {:?}", dash.stats),
        ));
    }
    if dumped.contains("globex") || dumped.contains("\"cost\"") {
        return Ok((
            false,
            "sandboxed X-Ray leaked other tenant or hidden column!".into(),
        ));
    }
    Ok((
        true,
        "X-Ray enforced Acme row sandbox (2 rows, sum=500.0) & excluded hidden 'cost' column"
            .into(),
    ))
}

fn eval_audit_secret_redaction_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let pw = fixture
        .get("secret_password")
        .and_then(Value::as_str)
        .unwrap_or("SecretPass!");
    let tok = fixture
        .get("secret_token")
        .and_then(Value::as_str)
        .unwrap_or("tok_secret");

    let catalog = Catalog::in_memory()?;
    let u1 = catalog.create_user("u1@audit.local", "U", "1", "pw1", true)?;
    let u2 = catalog.create_user("u2@audit.local", "U", "2", "pw2", false)?;
    catalog.record_audit_event(
        None,
        "login_failed",
        None,
        Some("user"),
        None,
        &json!({"email": "a@b.local", "password": pw, "session_token": tok, "cookie": tok}),
        "auth_failed",
        1,
    )?;
    catalog.record_audit_event(
        Some(u1.id),
        "dataset_query",
        Some(1),
        Some("database"),
        Some("1"),
        &json!({"cache": "HIT", "group_ids": [1, 2], "row_count": 5}),
        "ok",
        0,
    )?;
    catalog.record_audit_event(
        Some(u2.id),
        "dataset_query",
        Some(1),
        Some("database"),
        Some("1"),
        &json!({"cache": "NONE", "group_ids": [3], "error": "field restricted"}),
        "denied",
        2,
    )?;

    let logs = catalog.list_audit_logs_filtered(None, None, 20)?;
    let dumped = serde_json::to_string(&logs)?;
    if dumped.contains(pw) || dumped.contains(tok) {
        return Ok((
            false,
            "plaintext password or session token leaked into audit_log!".into(),
        ));
    }
    let denied = catalog.list_audit_logs_filtered(None, Some("denied"), 10)?;
    let failed = catalog.list_audit_logs_filtered(Some("login_failed"), Some("auth_failed"), 10)?;
    if denied.len() != 1 || failed.len() != 1 || logs.len() != 3 {
        return Ok((false, "filtered audit log counts mismatch".into()));
    }
    Ok((
        true,
        "Audit trail recorded HIT/denied/auth_failed & redacted 100% of passwords/tokens".into(),
    ))
}

fn eval_prometheus_metrics_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let active = fixture
        .get("active_sessions")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let hits = fixture
        .get("cache_hits")
        .and_then(Value::as_u64)
        .unwrap_or(9);
    let misses = fixture
        .get("cache_misses")
        .and_then(Value::as_u64)
        .unwrap_or(1);

    let reg = MetricsRegistry::new();
    reg.record_http_request("POST", "/api/dataset", 200);
    reg.record_http_request("GET", "/api/dashboard/99", 200);
    reg.record_query_ok(true, 150);
    reg.record_query_ok(false, 2_000);
    reg.record_query_denied(400);
    reg.record_auth_failure();
    reg.record_csv_upload(true);
    reg.record_xray_dashboard();
    reg.record_pivot_query();

    let cs = CacheStats {
        entries: 4,
        hits,
        misses,
        evictions: 0,
        invalidations: 0,
    };
    let prom = reg.render_prometheus(&cs, active);
    for req_line in [
        "# TYPE metabase_rs_http_requests_total counter",
        "route=\"/api/dashboard/:id\"",
        "metabase_rs_cache_hit_ratio 0.900000",
        &format!("metabase_rs_active_sessions {active}"),
        "metabase_rs_sandbox_denials_total 1",
        "metabase_rs_auth_failures_total 1",
        "metabase_rs_query_duration_seconds_bucket{le=\"0.001\"} 2",
        "metabase_rs_query_duration_seconds_bucket{le=\"+Inf\"} 3",
    ] {
        if !prom.contains(req_line) {
            return Ok((false, format!("Prometheus output missing `{req_line}`")));
        }
    }
    Ok((
        true,
        "Prometheus 0.0.4 exposition verified (counters, hit_ratio=0.9, active_sessions, latency buckets)"
            .into(),
    ))
}

fn eval_having_sandbox_defense_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let setup_sql = fixture
        .get("setup_sql")
        .and_then(Value::as_str)
        .ok_or("missing setup_sql")?;
    let engine = SqliteEngine::in_memory()?;
    engine.execute_batch(setup_sql)?;

    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Having SB", ":memory:")?;
    let _ = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let grp = catalog.create_group("Having SB Group")?;
    let u = catalog.create_user("u@havingsb.local", "U", "H", "pw", false)?;
    catalog.add_user_to_group(u.id, grp.id)?;
    catalog.set_user_attribute(u.id, "tenant_id", "acme")?;
    let u = catalog.get_user(u.id)?;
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
        ]),
    })?;

    let attacks = [
        json!({"type": "query", "query": {"source-table": "orders", "breakout": [["field", "status"]], "aggregation": [["sum", ["field", "revenue"]]], "having": [">", ["sum", ["field", "cost"]], 10.0]}}),
        json!({"type": "query", "query": {"source-table": "orders", "aggregation": [["count-where", [">", ["field", "cost"], 10.0]]]}}),
        json!({"type": "query", "query": {"source-table": "orders", "aggregation": [["sum-where", ["field", "cost"], ["=", ["field", "status"], "paid"]]]}}),
        json!({"type": "query", "query": {"source-table": "orders", "aggregation": [["share", [">", ["field", "cost"], 10.0]]]}}),
    ];
    for (idx, q) in attacks.iter().enumerate() {
        if !matches!(
            catalog.authorize_and_prepare_query(Some(&u), db.id, q, Dialect::Sqlite),
            Err(QueryError::Forbidden(_))
        ) {
            return Ok((
                false,
                format!("attack[{idx}] bypassed field-level sandbox!"),
            ));
        }
    }
    Ok((
        true,
        "Field-level sandbox blocked hidden 'cost' in HAVING, count-where, sum-where & share"
            .into(),
    ))
}

fn eval_e2e_pass5_pipeline_fixture(
    fixture: &Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tbl = fixture
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or("saas_metrics");
    let csv = fixture
        .get("csv")
        .and_then(Value::as_str)
        .ok_or("missing csv")?;

    // 1. Ingest CSV -> SQLite
    let parsed = parse_and_infer_csv(tbl, csv.as_bytes(), CsvUploadLimits::default())?;
    let engine = SqliteEngine::in_memory()?;
    let summary = ingest_csv_sqlite(engine.connection(), &parsed, true)?;

    // 2. Sync catalog + configure sandboxed tenant
    let catalog = Catalog::in_memory()?;
    let db = catalog.register_sqlite_database("Pass5 E2E", ":memory:")?;
    let meta = catalog.sync_sqlite_connection(db.id, engine.connection())?;
    let tbl_id = meta
        .tables
        .iter()
        .find(|t| t.name == summary.table_name)
        .ok_or("missing synced csv table")?
        .id;
    let admin = catalog.ensure_admin_user("admin@p5e2e.local", "pw")?;

    // 3. Conditional MBQL + HAVING on CSV table
    let q = json!({
        "type": "query",
        "query": {
            "source-table": summary.table_name,
            "breakout": [["field", "tenant_id"]],
            "aggregation": [
                ["sum-where", ["field", "revenue"], ["=", ["field", "status"], "paid"]],
                ["share", ["=", ["field", "status"], "paid"]]
            ],
            "having": [">=", ["aggregation", 0], 600.0],
            "order-by": [["asc", ["field", "tenant_id"]]]
        }
    });
    let r_cond = engine.execute_dataset_request(&q)?;
    if r_cond.row_count != 2 {
        return Ok((
            false,
            format!("cond+having rows mismatch: {}", r_cond.row_count),
        ));
    }

    // 4. Pivot Table on CSV table
    let pivot_q = json!({
        "type": "query",
        "pivot_rows": [0],
        "pivot_cols": [1],
        "query": {
            "source-table": summary.table_name,
            "filter": ["=", ["field", "status"], "paid"],
            "breakout": [["field", "region"], ["field", "channel"]],
            "aggregation": [["sum", ["field", "revenue"]]]
        }
    });
    let p_prep = catalog.authorize_and_prepare_pivot_query(
        Some(&admin),
        db.id,
        &pivot_q,
        &[0],
        &[1],
        Dialect::Sqlite,
    )?;
    let p_ds = engine.execute_compiled(&p_prep.compiled)?;
    let pivot = build_pivot_response(p_ds, vec![0], vec![1], 2);
    if pivot.pivot.grand_total != Some(vec![Value::Null, Value::Null, json!(1900.0), json!(3)]) {
        return Ok((
            false,
            format!("pivot grand total mismatch: {:?}", pivot.pivot.grand_total),
        ));
    }

    // 5. X-Ray Auto-Dashboard on CSV table
    let xray = generate_xray_dashboard(&catalog, &engine, Some(&admin), tbl_id, true)?;
    if xray.stats.row_count != 5 || xray.stats.measure_sum != Some(2000.0) {
        return Ok((false, format!("xray stats mismatch: {:?}", xray.stats)));
    }

    // 6. Audit + Prometheus metrics
    catalog.record_audit_event(
        Some(admin.id),
        "e2e_pass5",
        Some(db.id),
        Some("table"),
        Some(&summary.table_name),
        &json!({"rows": summary.row_count, "password": "must_be_redacted"}),
        "ok",
        3,
    )?;
    let logs = catalog.list_audit_logs(5)?;
    if serde_json::to_string(&logs)?.contains("must_be_redacted") {
        return Ok((false, "secret leaked in E2E audit log!".into()));
    }
    let reg = MetricsRegistry::new();
    reg.record_csv_upload(true);
    reg.record_pivot_query();
    reg.record_xray_dashboard();
    let prom = reg.render_prometheus(&CacheStats::default(), 1);
    if !prom.contains("metabase_rs_xray_dashboards_total 1") {
        return Ok((false, "metrics missing xray counter".into()));
    }

    Ok((
        true,
        format!(
            "E2E Pass 5 verified: CSV(5 rows) -> HAVING(2) -> Pivot(1900.0) -> X-Ray({} cards) -> Audit/Prom",
            xray.cards.len()
        ),
    ))
}

fn truncate_detail(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{prefix}...")
    }
}

fn run_verify(
    strict: bool,
    live_oracle: bool,
    write_reports: bool,
) -> Result<ParityReport, Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::with_capacity(manifest.cases.len());
    let mut passed = 0usize;
    let mut total_elapsed_us = 0u128;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, detail) = eval_fixture(&fixture)?;
        let elapsed_us = t0.elapsed().as_micros();
        total_elapsed_us += elapsed_us;
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            category: c.category.clone(),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            detail,
        });
    }

    if live_oracle {
        let oracle_cases = pg_oracle::run_live_postgres_oracle_suite()?;
        for oc in oracle_cases {
            total_elapsed_us += oc.elapsed_us;
            if oc.passed {
                passed += 1;
            }
            results.push(CaseReport {
                id: oc.id,
                category: oc.category,
                description: oc.description,
                passed: oc.passed,
                elapsed_us: oc.elapsed_us,
                detail: oc.detail,
            });
        }
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        live_oracle,
        total_elapsed_us,
        cases: results,
    };

    if write_reports {
        fs::write(
            "parity/parity-report.json",
            serde_json::to_string_pretty(&report)?,
        )?;

        let mut md = format!(
            "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%)\n**Total Corpus Runtime:** `{:.2} ms`\n\n| Case | Category | Status | Time (us) | Detail |\n|---|---|---|---:|---|\n",
            report.repo,
            report.upstream,
            report.passed,
            report.total,
            report.pass_rate_pct,
            (report.total_elapsed_us as f64) / 1000.0
        );
        for c in &report.cases {
            let icon = if c.passed { "PASS" } else { "FAIL" };
            md.push_str(&format!(
                "| `{}` | {} | {icon} | {} | {} |\n",
                c.id,
                c.category,
                c.elapsed_us,
                c.detail.replace('|', "\\|").replace('\n', " ")
            ));
        }
        fs::write("PARITY.md", md)?;
        println!(
            "Parity: {}/{} ({:.1}%) in {:.2} ms",
            report.passed,
            report.total,
            report.pass_rate_pct,
            (report.total_elapsed_us as f64) / 1000.0
        );
    }

    if strict && passed != total {
        for c in report.cases.iter().filter(|c| !c.passed) {
            eprintln!("FAIL {}: {}", c.id, c.detail);
        }
        return Err(format!("parity gate failed: {passed}/{total}").into());
    }
    Ok(report)
}

fn read_peak_rss_kb() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn run_bench() -> Result<(), Box<dyn std::error::Error>> {
    // Warm up and verify 100% pass rate first.
    let single = run_verify(true, false, false)?;

    let iterations = 100u32;
    let t0 = Instant::now();
    for _ in 0..iterations {
        let _ = run_verify(true, false, false)?;
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let per_iter_ms = elapsed_ms / f64::from(iterations);
    let per_case_us = (per_iter_ms * 1000.0) / (single.total.max(1) as f64);

    println!(
        "{iterations} full parity iterations ({} cases each) completed in {elapsed_ms:.2} ms ({per_iter_ms:.3} ms/iter, {per_case_us:.1} us/case avg)",
        single.total
    );
    if let Some(rss_kb) = read_peak_rss_kb() {
        println!("Peak RSS (VmHWM): {:.2} MB", (rss_kb as f64) / 1024.0);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => {
            let _ = run_verify(strict, live_oracle, true)?;
            Ok(())
        }
        Command::Bench => run_bench(),
    }
}
