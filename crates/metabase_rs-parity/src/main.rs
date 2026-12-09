#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use metabase_rs_core::{
    apply_drill_through, apply_parameters_to_dataset_query, compile_mbql, compile_native_sql,
    dataset_to_csv, dataset_to_json, dataset_to_xlsx, hash_password, resolve_mbql_ids,
    verify_password, AddDashcardInput, Catalog, CreateCardInput, CreateDashboardInput, Dialect,
    PermissionLevel, QueryCache, QueryError, SqlValue, SqliteEngine, TemplateTag,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
        other => Err(format!("unknown fixture kind: {other}").into()),
    }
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
