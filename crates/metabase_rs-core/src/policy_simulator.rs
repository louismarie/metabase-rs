use crate::catalog::{
    Catalog, PermissionLevel, UserRecord, ADMIN_GROUP_ID, NATIVE_PERMISSION_TARGET,
};
use crate::dialect::Dialect;
use crate::engine::compile_dataset_request;
use crate::error::QueryError;
use crate::masking::{compile_masked_column_expr, ActiveColumnMask, MaskingStrategy};
use crate::mbql::{compile_mbql_with_ctes_and_masks, extract_mbql_tables, resolve_mbql_ids};
use crate::sandbox::{apply_mbql_sandboxes, parse_attribute_sql_value, ActiveSandbox};
use crate::security::analyze_native_sql;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Request payload for `POST /api/permissions/simulate`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PolicySimulationRequest {
    #[serde(default)]
    pub user_id: Option<i64>,
    #[serde(default)]
    pub group_id: Option<i64>,
    /// Optional attribute map used for group simulation or what-if overrides on top of a user's attributes.
    #[serde(default)]
    pub simulated_attributes: BTreeMap<String, String>,
    /// Optional explicit target type (`"table"`, `"native"`, `"card"`, `"dashboard"`, `"collection"`).
    /// Auto-inferred from the populated target field when omitted.
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub database_id: Option<i64>,
    #[serde(default)]
    pub table_name: Option<String>,
    #[serde(default)]
    pub card_id: Option<i64>,
    #[serde(default)]
    pub dashboard_id: Option<i64>,
    #[serde(default)]
    pub collection_id: Option<i64>,
    #[serde(default)]
    pub required_level: Option<PermissionLevel>,
    #[serde(default)]
    pub dialect: Option<Dialect>,
}

/// Summary of the simulated principal (user or permission group).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatedSubjectInfo {
    pub kind: String,
    pub user_id: Option<i64>,
    pub email: Option<String>,
    pub is_superuser: bool,
    pub group_ids: Vec<i64>,
    pub group_names: Vec<String>,
    pub attributes: BTreeMap<String, String>,
}

/// Summary of the simulated target resource.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatedTargetInfo {
    pub kind: String,
    pub database_id: Option<i64>,
    pub table_name: Option<String>,
    pub card_id: Option<i64>,
    pub dashboard_id: Option<i64>,
    pub collection_id: Option<i64>,
    pub underlying_tables: Vec<String>,
}

/// A single row/field sandbox predicate evaluated during simulation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SimulatedSandboxPredicate {
    pub group_id: i64,
    pub table_name: String,
    pub column_name: String,
    pub attribute_key: String,
    pub missing_attribute: bool,
    pub sql_predicate: Option<String>,
    pub bound_value: Option<Value>,
    pub allowed_fields: Option<Vec<String>>,
}

/// A single resolved column PII mask evaluated during simulation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulatedColumnMask {
    pub table_name: String,
    pub column_name: String,
    pub strategy: MaskingStrategy,
    pub sql_expression: String,
}

/// Ordered explainability step in the allow/deny reason chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyReasonStep {
    pub step: usize,
    pub rule: String,
    pub effect: String,
    pub detail: String,
}

/// Per-dashcard simulation breakdown when simulating a Dashboard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DashboardCardSimulation {
    pub card_id: i64,
    pub card_name: String,
    pub allowed: bool,
    pub effective_permission: PermissionLevel,
    pub underlying_tables: Vec<String>,
    pub injected_sandboxes: Vec<SimulatedSandboxPredicate>,
    pub active_masks: Vec<SimulatedColumnMask>,
    pub simulated_sql: Option<String>,
    pub simulated_params: Vec<Value>,
    pub reason_chain: Vec<PolicyReasonStep>,
}

/// Full deterministic result returned by `simulate_policy_access` and `POST /api/permissions/simulate`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicySimulationResult {
    pub allowed: bool,
    pub effective_permission: PermissionLevel,
    pub dialect: Dialect,
    pub subject: SimulatedSubjectInfo,
    pub target: SimulatedTargetInfo,
    pub injected_sandboxes: Vec<SimulatedSandboxPredicate>,
    pub active_masks: Vec<SimulatedColumnMask>,
    pub simulated_sql: Option<String>,
    pub simulated_params: Vec<Value>,
    pub reason_chain: Vec<PolicyReasonStep>,
    #[serde(default)]
    pub card_results: Vec<DashboardCardSimulation>,
}

struct ResolvedSubject {
    info: SimulatedSubjectInfo,
    user_record: UserRecord,
    has_overrides_or_synthetic: bool,
}

fn push_reason(chain: &mut Vec<PolicyReasonStep>, rule: &str, effect: &str, detail: String) {
    let step = chain.len() + 1;
    chain.push(PolicyReasonStep {
        step,
        rule: rule.to_string(),
        effect: effect.to_string(),
        detail,
    });
}

fn resolve_subject(
    catalog: &Catalog,
    req: &PolicySimulationRequest,
) -> Result<ResolvedSubject, QueryError> {
    let all_groups = catalog.list_groups()?;
    let group_name_map: BTreeMap<i64, String> =
        all_groups.into_iter().map(|g| (g.id, g.name)).collect();

    if let Some(uid) = req.user_id {
        let user = catalog.get_user(uid)?;
        let mut attrs = catalog.get_user_attributes(uid)?;
        let has_overrides = !req.simulated_attributes.is_empty();
        for (k, v) in &req.simulated_attributes {
            attrs.insert(k.clone(), v.clone());
        }
        let group_names: Vec<String> = user
            .group_ids
            .iter()
            .map(|gid| {
                group_name_map
                    .get(gid)
                    .cloned()
                    .unwrap_or_else(|| format!("group#{gid}"))
            })
            .collect();
        let info = SimulatedSubjectInfo {
            kind: "user".to_string(),
            user_id: Some(user.id),
            email: Some(user.email.clone()),
            is_superuser: user.is_superuser || user.group_ids.contains(&ADMIN_GROUP_ID),
            group_ids: user.group_ids.clone(),
            group_names,
            attributes: attrs,
        };
        Ok(ResolvedSubject {
            info,
            user_record: user,
            has_overrides_or_synthetic: has_overrides,
        })
    } else if let Some(gid) = req.group_id {
        let group = catalog.get_group(gid)?;
        let is_admin = gid == ADMIN_GROUP_ID;
        let synthetic_user = UserRecord {
            id: -gid,
            email: format!("simulated-group-{}@metabase.local", group.id),
            first_name: "Simulated".to_string(),
            last_name: group.name.clone(),
            common_name: format!("Group: {}", group.name),
            is_superuser: is_admin,
            is_active: true,
            group_ids: vec![gid],
            created_at: 0,
        };
        let info = SimulatedSubjectInfo {
            kind: "group".to_string(),
            user_id: None,
            email: None,
            is_superuser: is_admin,
            group_ids: vec![gid],
            group_names: vec![group.name],
            attributes: req.simulated_attributes.clone(),
        };
        Ok(ResolvedSubject {
            info,
            user_record: synthetic_user,
            has_overrides_or_synthetic: true,
        })
    } else {
        Err(QueryError::InvalidMbql(
            "policy simulation requires either 'user_id' or 'group_id'".into(),
        ))
    }
}

fn infer_target_kind(req: &PolicySimulationRequest) -> Result<String, QueryError> {
    if let Some(explicit) = &req.target_type {
        let lower = explicit.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "table" | "native" | "card" | "dashboard" | "collection"
        ) {
            return Ok(lower);
        }
        return Err(QueryError::InvalidMbql(format!(
            "unsupported simulation target_type '{explicit}' (expected table, native, card, dashboard, or collection)"
        )));
    }
    if req.dashboard_id.is_some() {
        Ok("dashboard".to_string())
    } else if req.card_id.is_some() {
        Ok("card".to_string())
    } else if req.collection_id.is_some() {
        Ok("collection".to_string())
    } else if req.table_name.is_some() {
        Ok("table".to_string())
    } else {
        Err(QueryError::InvalidMbql(
            "policy simulation requires a target (table_name, card_id, dashboard_id, or collection_id)".into(),
        ))
    }
}

fn resolve_dialect_for_db(
    catalog: &Catalog,
    database_id: Option<i64>,
    explicit: Option<Dialect>,
) -> Dialect {
    if let Some(d) = explicit {
        return d;
    }
    if let Some(db_id) = database_id {
        if let Ok(db) = catalog.get_database(db_id) {
            if let Ok(d) = Dialect::from_name(&db.engine) {
                return d;
            }
        }
    }
    Dialect::Postgres
}

fn evaluate_table_permission_with_trace(
    catalog: &Catalog,
    subject: &ResolvedSubject,
    database_id: i64,
    table_name: &str,
    chain: &mut Vec<PolicyReasonStep>,
) -> Result<PermissionLevel, QueryError> {
    if subject.info.is_superuser {
        push_reason(
            chain,
            "superuser_bypass",
            "allow",
            format!("subject is superuser/Administrators -> Write access on '{table_name}'"),
        );
        return Ok(PermissionLevel::Write);
    }
    if subject.info.group_ids.is_empty() {
        push_reason(
            chain,
            "no_groups_default_deny",
            "deny",
            format!("subject belongs to no permission groups -> Deny on '{table_name}'"),
        );
        return Ok(PermissionLevel::Deny);
    }

    let norm_table = table_name.trim().to_ascii_lowercase();
    let mut exact_rules: Vec<(i64, PermissionLevel)> = Vec::new();
    let mut wildcard_rules: Vec<(i64, PermissionLevel)> = Vec::new();

    for &gid in &subject.info.group_ids {
        if let Some(level) = catalog.get_explicit_table_permission(gid, database_id, &norm_table)? {
            exact_rules.push((gid, level));
        }
        if norm_table != NATIVE_PERMISSION_TARGET {
            if let Some(level) = catalog.get_explicit_table_permission(gid, database_id, "*")? {
                wildcard_rules.push((gid, level));
            }
        }
    }

    if !exact_rules.is_empty() {
        if let Some((gid, _)) = exact_rules
            .iter()
            .find(|(_, lvl)| *lvl == PermissionLevel::Deny)
        {
            push_reason(
                chain,
                "table_exact_deny",
                "deny",
                format!(
                    "group {gid} has explicit Deny on db={database_id} table='{norm_table}' (Deny takes precedence)"
                ),
            );
            return Ok(PermissionLevel::Deny);
        }
        if let Some((gid, _)) = exact_rules
            .iter()
            .find(|(_, lvl)| *lvl == PermissionLevel::Write)
        {
            push_reason(
                chain,
                "table_exact_grant",
                "allow",
                format!("group {gid} grants Write on db={database_id} table='{norm_table}'"),
            );
            return Ok(PermissionLevel::Write);
        }
        let gid = exact_rules.first().map(|(g, _)| *g).unwrap_or(0);
        push_reason(
            chain,
            "table_exact_grant",
            "allow",
            format!("group {gid} grants Read on db={database_id} table='{norm_table}'"),
        );
        return Ok(PermissionLevel::Read);
    }

    if !wildcard_rules.is_empty() {
        if let Some((gid, _)) = wildcard_rules
            .iter()
            .find(|(_, lvl)| *lvl == PermissionLevel::Deny)
        {
            push_reason(
                chain,
                "table_wildcard_deny",
                "deny",
                format!(
                    "group {gid} has explicit wildcard '*' Deny on db={database_id} (applies to '{norm_table}')"
                ),
            );
            return Ok(PermissionLevel::Deny);
        }
        if let Some((gid, _)) = wildcard_rules
            .iter()
            .find(|(_, lvl)| *lvl == PermissionLevel::Write)
        {
            push_reason(
                chain,
                "table_wildcard_grant",
                "allow",
                format!("group {gid} grants wildcard '*' Write on db={database_id} (applies to '{norm_table}')"),
            );
            return Ok(PermissionLevel::Write);
        }
        let gid = wildcard_rules.first().map(|(g, _)| *g).unwrap_or(0);
        push_reason(
            chain,
            "table_wildcard_grant",
            "allow",
            format!("group {gid} grants wildcard '*' Read on db={database_id} (applies to '{norm_table}')"),
        );
        return Ok(PermissionLevel::Read);
    }

    push_reason(
        chain,
        "table_default_deny",
        "deny",
        format!(
            "no exact or wildcard grant found for groups {:?} on db={database_id} table='{norm_table}' -> default Deny",
            subject.info.group_ids
        ),
    );
    Ok(PermissionLevel::Deny)
}

fn evaluate_collection_with_trace(
    catalog: &Catalog,
    subject: &ResolvedSubject,
    collection_id: i64,
    required: PermissionLevel,
    chain: &mut Vec<PolicyReasonStep>,
) -> Result<(bool, PermissionLevel), QueryError> {
    if subject.info.is_superuser {
        push_reason(
            chain,
            "superuser_bypass",
            "allow",
            format!(
                "subject is superuser/Administrators -> Write access on collection {collection_id}"
            ),
        );
        return Ok((true, PermissionLevel::Write));
    }

    // Walk ancestry chain for personal collection ownership.
    let mut cur_id = Some(collection_id);
    let mut visited = BTreeSet::new();
    let mut depth = 0usize;
    while let Some(cid) = cur_id {
        if depth >= 32 || !visited.insert(cid) {
            break;
        }
        depth += 1;
        let col = catalog.get_collection(cid)?;
        if let Some(owner_id) = col.owner_id {
            if subject.info.user_id == Some(owner_id) {
                push_reason(
                    chain,
                    "collection_personal_owner",
                    "allow",
                    format!(
                        "user {} owns personal collection {cid} ('{}') -> Write",
                        owner_id, col.name
                    ),
                );
                return Ok((PermissionLevel::Write >= required, PermissionLevel::Write));
            } else {
                push_reason(
                    chain,
                    "collection_personal_isolation",
                    "deny",
                    format!(
                        "collection {cid} ('{}') is a private personal collection owned by user {owner_id} -> Deny",
                        col.name
                    ),
                );
                return Ok((false, PermissionLevel::Deny));
            }
        }
        cur_id = col.parent_id;
    }

    let level = catalog.effective_collection_permission(&subject.user_record, collection_id)?;
    let ok = level >= required;
    push_reason(
        chain,
        "collection_group_hierarchy",
        if ok { "allow" } else { "deny" },
        format!(
            "effective collection {collection_id} permission for groups {:?} = '{}' (required '{}')",
            subject.info.group_ids,
            level.as_str(),
            required.as_str()
        ),
    );
    Ok((ok, level))
}

struct EvaluatedPolicies {
    active_sbs: Vec<ActiveSandbox>,
    sim_sbs: Vec<SimulatedSandboxPredicate>,
    active_masks: Vec<ActiveColumnMask>,
    sim_masks: Vec<SimulatedColumnMask>,
    missing_attr: bool,
}

fn evaluate_sandboxes_and_masks(
    catalog: &Catalog,
    subject: &ResolvedSubject,
    database_id: i64,
    tables: &BTreeSet<String>,
    dialect: Dialect,
    chain: &mut Vec<PolicyReasonStep>,
) -> Result<EvaluatedPolicies, QueryError> {
    if subject.info.is_superuser {
        push_reason(
            chain,
            "admin_sandbox_and_mask_bypass",
            "info",
            "administrators bypass row/field sandboxes and column PII masking".to_string(),
        );
        return Ok(EvaluatedPolicies {
            active_sbs: Vec::new(),
            sim_sbs: Vec::new(),
            active_masks: Vec::new(),
            sim_masks: Vec::new(),
            missing_attr: false,
        });
    }

    let policies =
        catalog.matching_sandbox_policies(&subject.info.group_ids, database_id, tables)?;
    let mut active_sbs = Vec::new();
    let mut sim_sbs = Vec::new();
    let mut missing_attr = false;
    let mut bind_idx = 0usize;

    for pol in policies {
        if let Some(raw_val) = subject.info.attributes.get(&pol.attribute_key) {
            let sql_val = parse_attribute_sql_value(raw_val);
            bind_idx += 1;
            let ph = dialect.typed_placeholder(bind_idx, &sql_val);
            let pred_sql = format!(
                "{}.{} = {ph}",
                dialect.quote_ident(&pol.table_name),
                dialect.quote_ident(&pol.column_name)
            );
            let bound_json = sql_val.to_json();
            push_reason(
                chain,
                "row_sandbox_injected",
                "restrict",
                format!(
                    "group {} injects row sandbox {pred_sql} (attr '{}' = {})",
                    pol.group_id, pol.attribute_key, bound_json
                ),
            );
            if let Some(fields) = &pol.allowed_fields {
                push_reason(
                    chain,
                    "field_sandbox_enforced",
                    "restrict",
                    format!(
                        "group {} restricts '{}' visible columns to {:?}",
                        pol.group_id, pol.table_name, fields
                    ),
                );
            }
            active_sbs.push(ActiveSandbox {
                table_name: pol.table_name.clone(),
                column_name: pol.column_name.clone(),
                attribute_value: sql_val,
                allowed_fields: pol.allowed_fields.clone(),
            });
            sim_sbs.push(SimulatedSandboxPredicate {
                group_id: pol.group_id,
                table_name: pol.table_name,
                column_name: pol.column_name,
                attribute_key: pol.attribute_key,
                missing_attribute: false,
                sql_predicate: Some(pred_sql),
                bound_value: Some(bound_json),
                allowed_fields: pol.allowed_fields,
            });
        } else {
            missing_attr = true;
            push_reason(
                chain,
                "row_sandbox_missing_attribute",
                "deny",
                format!(
                    "sandbox on '{}.{}' (group {}) requires user attribute '{}' which is missing -> fail-closed Deny",
                    pol.table_name, pol.column_name, pol.group_id, pol.attribute_key
                ),
            );
            sim_sbs.push(SimulatedSandboxPredicate {
                group_id: pol.group_id,
                table_name: pol.table_name,
                column_name: pol.column_name,
                attribute_key: pol.attribute_key,
                missing_attribute: true,
                sql_predicate: None,
                bound_value: None,
                allowed_fields: pol.allowed_fields,
            });
        }
    }

    let active_masks =
        catalog.active_masks_for_groups(&subject.info.group_ids, database_id, tables)?;
    let mut sim_masks = Vec::with_capacity(active_masks.len());
    for m in &active_masks {
        let mut dummy_params = Vec::new();
        let qcol = dialect.quote_ident(&m.column_name);
        let expr = compile_masked_column_expr(
            &qcol,
            m.strategy,
            m.salt.as_deref(),
            dialect,
            &mut dummy_params,
            0,
        );
        push_reason(
            chain,
            "pii_mask_applied",
            "restrict",
            format!(
                "strictest PII mask '{}' applied on '{}.{}' -> {}",
                m.strategy.as_str(),
                m.table_name,
                m.column_name,
                expr
            ),
        );
        sim_masks.push(SimulatedColumnMask {
            table_name: m.table_name.clone(),
            column_name: m.column_name.clone(),
            strategy: m.strategy,
            sql_expression: expr,
        });
    }

    Ok(EvaluatedPolicies {
        active_sbs,
        sim_sbs,
        active_masks,
        sim_masks,
        missing_attr,
    })
}

fn collect_ordered_cols_for_db(
    catalog: &Catalog,
    database_id: i64,
) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    if let Ok(meta) = catalog.get_database_metadata(database_id) {
        for tbl in meta.tables {
            let cols: Vec<String> = tbl.fields.into_iter().map(|f| f.name).collect();
            map.insert(tbl.name.to_ascii_lowercase(), cols);
        }
    }
    map
}

fn simulate_card_inner(
    catalog: &Catalog,
    subject: &ResolvedSubject,
    card_id: i64,
    required: PermissionLevel,
    explicit_dialect: Option<Dialect>,
) -> Result<DashboardCardSimulation, QueryError> {
    let card = catalog.get_card(card_id)?;
    let database_id = card.database_id;
    let dialect = resolve_dialect_for_db(catalog, Some(database_id), explicit_dialect);
    let mut chain = Vec::new();
    let mut allowed = true;
    let mut effective_perm = PermissionLevel::Write;

    if let Some(cid) = card.collection_id {
        let (col_ok, col_perm) =
            evaluate_collection_with_trace(catalog, subject, cid, required, &mut chain)?;
        if !col_ok {
            allowed = false;
            effective_perm = PermissionLevel::Deny;
        } else if col_perm < effective_perm {
            effective_perm = col_perm;
        }
    } else {
        push_reason(
            chain.as_mut(),
            "collection_root",
            "info",
            format!(
                "card {card_id} ('{}') resides in root collection",
                card.name
            ),
        );
    }

    // Collect underlying physical tables for this card (resolving IDs & transitive card__<id> references).
    let (table_ids, field_ids) = catalog.id_maps_for_database(database_id)?;
    let resolved_q = resolve_mbql_ids(&card.dataset_query, &table_ids, &field_ids);
    let is_native = resolved_q.as_object().is_some_and(|o| {
        o.get("type").and_then(Value::as_str) == Some("native")
            || o.contains_key("native")
            || o.contains_key("native_sql")
    });

    let mut physical_tables = BTreeSet::new();
    if is_native {
        let native_perm = evaluate_table_permission_with_trace(
            catalog,
            subject,
            database_id,
            NATIVE_PERMISSION_TARGET,
            &mut chain,
        )?;
        if native_perm == PermissionLevel::Deny {
            allowed = false;
            effective_perm = PermissionLevel::Deny;
        } else if native_perm < effective_perm {
            effective_perm = native_perm;
        }
        if let Ok(compiled) = compile_dataset_request(&resolved_q, dialect) {
            let analysis = analyze_native_sql(&compiled.sql);
            physical_tables.extend(analysis.tables);
        }
    } else {
        let mut queue: Vec<Value> = vec![resolved_q.clone()];
        let mut seen_cards: BTreeSet<i64> = BTreeSet::from([card_id]);
        while let Some(qval) = queue.pop() {
            for t in extract_mbql_tables(&qval) {
                if let Some(rest) = t.strip_prefix("card__") {
                    if let Ok(ref_id) = rest.parse::<i64>() {
                        if seen_cards.insert(ref_id) {
                            if let Ok(ref_card) = catalog.get_card(ref_id) {
                                push_reason(
                                    &mut chain,
                                    "card_model_transitive_check",
                                    "info",
                                    format!(
                                        "card {card_id} references Saved Model card__{ref_id} ('{}')",
                                        ref_card.name
                                    ),
                                );
                                if let Some(rcid) = ref_card.collection_id {
                                    let (ok, _) = evaluate_collection_with_trace(
                                        catalog,
                                        subject,
                                        rcid,
                                        PermissionLevel::Read,
                                        &mut chain,
                                    )?;
                                    if !ok {
                                        allowed = false;
                                        effective_perm = PermissionLevel::Deny;
                                    }
                                }
                                let r_resolved = resolve_mbql_ids(
                                    &ref_card.dataset_query,
                                    &table_ids,
                                    &field_ids,
                                );
                                if r_resolved.as_object().is_some_and(|o| {
                                    o.get("type").and_then(Value::as_str) == Some("native")
                                        || o.contains_key("native")
                                        || o.contains_key("native_sql")
                                }) {
                                    if let Ok(c) = compile_dataset_request(&r_resolved, dialect) {
                                        let a = analyze_native_sql(&c.sql);
                                        physical_tables.extend(a.tables);
                                    }
                                } else {
                                    queue.push(r_resolved);
                                }
                            }
                        }
                    }
                } else {
                    physical_tables.insert(t);
                }
            }
        }
    }

    for tbl in &physical_tables {
        let tbl_perm =
            evaluate_table_permission_with_trace(catalog, subject, database_id, tbl, &mut chain)?;
        if tbl_perm < required {
            allowed = false;
            effective_perm = PermissionLevel::Deny;
        } else if tbl_perm < effective_perm {
            effective_perm = tbl_perm;
        }
    }

    let EvaluatedPolicies {
        active_sbs,
        sim_sbs,
        active_masks,
        sim_masks,
        missing_attr,
    } = evaluate_sandboxes_and_masks(
        catalog,
        subject,
        database_id,
        &physical_tables,
        dialect,
        &mut chain,
    )?;
    if missing_attr {
        allowed = false;
        effective_perm = PermissionLevel::Deny;
    }

    // Attempt full SQL preparation to catch field-level sandbox violations & emit exact simulated SQL!
    let mut simulated_sql = None;
    let mut simulated_params = Vec::new();
    if allowed {
        if !subject.has_overrides_or_synthetic {
            match catalog.authorize_and_prepare_query(
                Some(&subject.user_record),
                database_id,
                &card.dataset_query,
                dialect,
            ) {
                Ok(prep) => {
                    simulated_sql = Some(prep.compiled.sql);
                    simulated_params = prep.compiled.params.iter().map(|p| p.to_json()).collect();
                }
                Err(QueryError::Forbidden(msg)) => {
                    allowed = false;
                    effective_perm = PermissionLevel::Deny;
                    push_reason(&mut chain, "field_sandbox_or_policy_violation", "deny", msg);
                }
                Err(other) => {
                    push_reason(
                        &mut chain,
                        "sql_preview_note",
                        "info",
                        format!("could not compile SQL preview: {other}"),
                    );
                }
            }
        } else if !is_native {
            let expanded =
                catalog.expand_semantics_for_database(database_id, &resolved_q, &BTreeMap::new());
            let base_q = expanded
                .map(|e| resolve_mbql_ids(&e.query, &table_ids, &field_ids))
                .unwrap_or_else(|_| resolved_q.clone());
            match apply_mbql_sandboxes(&base_q, &active_sbs) {
                Ok(sandboxed) => {
                    let ordered_cols = collect_ordered_cols_for_db(catalog, database_id);
                    if let Ok(compiled) = compile_mbql_with_ctes_and_masks(
                        &sandboxed,
                        dialect,
                        &[],
                        &active_masks,
                        &ordered_cols,
                    ) {
                        simulated_sql = Some(compiled.sql);
                        simulated_params = compiled.params.iter().map(|p| p.to_json()).collect();
                    }
                }
                Err(QueryError::Forbidden(msg)) => {
                    allowed = false;
                    effective_perm = PermissionLevel::Deny;
                    push_reason(&mut chain, "field_sandbox_violation", "deny", msg);
                }
                Err(_) => {}
            }
        }
    }

    Ok(DashboardCardSimulation {
        card_id,
        card_name: card.name,
        allowed,
        effective_permission: if allowed {
            effective_perm
        } else {
            PermissionLevel::Deny
        },
        underlying_tables: physical_tables.into_iter().collect(),
        injected_sandboxes: sim_sbs,
        active_masks: sim_masks,
        simulated_sql,
        simulated_params,
        reason_chain: chain,
    })
}

/// Simulate any `(user_or_group, table_or_native_or_card_or_dashboard_or_collection)` access check
/// without mutating catalog state, returning exact effective permissions, injected SQL sandbox
/// predicates, active PII masks, compiled SQL preview, and deterministic allow/deny reason chain.
pub fn simulate_policy_access(
    catalog: &Catalog,
    req: &PolicySimulationRequest,
) -> Result<PolicySimulationResult, QueryError> {
    let subject = resolve_subject(catalog, req)?;
    let target_kind = infer_target_kind(req)?;
    let required = req.required_level.unwrap_or(PermissionLevel::Read);

    match target_kind.as_str() {
        "table" | "native" => {
            let db_id = req.database_id.ok_or_else(|| {
                QueryError::InvalidMbql(
                    "database_id is required when simulating table or native permissions".into(),
                )
            })?;
            let _ = catalog.get_database(db_id)?;
            let dialect = resolve_dialect_for_db(catalog, Some(db_id), req.dialect);
            let tbl = if target_kind == "native" {
                req.table_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(NATIVE_PERMISSION_TARGET)
                    .to_string()
            } else {
                req.table_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        QueryError::InvalidMbql(
                            "table_name is required when simulating table access".into(),
                        )
                    })?
                    .to_string()
            };

            let mut chain = Vec::new();
            let mut perm = if target_kind == "native" {
                let native_p = evaluate_table_permission_with_trace(
                    catalog,
                    &subject,
                    db_id,
                    NATIVE_PERMISSION_TARGET,
                    &mut chain,
                )?;
                if tbl != NATIVE_PERMISSION_TARGET {
                    let tbl_p = evaluate_table_permission_with_trace(
                        catalog, &subject, db_id, &tbl, &mut chain,
                    )?;
                    native_p.min(tbl_p)
                } else {
                    native_p
                }
            } else {
                evaluate_table_permission_with_trace(catalog, &subject, db_id, &tbl, &mut chain)?
            };

            let mut allowed = perm >= required;
            let mut tables = BTreeSet::new();
            if tbl != NATIVE_PERMISSION_TARGET {
                tables.insert(tbl.clone());
            }

            let EvaluatedPolicies {
                active_sbs,
                sim_sbs,
                active_masks,
                sim_masks,
                missing_attr,
            } = evaluate_sandboxes_and_masks(
                catalog, &subject, db_id, &tables, dialect, &mut chain,
            )?;
            if missing_attr {
                allowed = false;
                perm = PermissionLevel::Deny;
            }

            let (simulated_sql, simulated_params) = if allowed && tbl != NATIVE_PERMISSION_TARGET {
                let sample_mbql = json!({
                    "database": db_id,
                    "type": "query",
                    "query": { "source-table": tbl }
                });
                let ordered_cols = collect_ordered_cols_for_db(catalog, db_id);
                if let Ok(sandboxed) = apply_mbql_sandboxes(&sample_mbql, &active_sbs) {
                    if let Ok(compiled) = compile_mbql_with_ctes_and_masks(
                        &sandboxed,
                        dialect,
                        &[],
                        &active_masks,
                        &ordered_cols,
                    ) {
                        let params = compiled.params.iter().map(|p| p.to_json()).collect();
                        (Some(compiled.sql), params)
                    } else {
                        (None, Vec::new())
                    }
                } else {
                    (None, Vec::new())
                }
            } else {
                (None, Vec::new())
            };

            Ok(PolicySimulationResult {
                allowed,
                effective_permission: perm,
                dialect,
                subject: subject.info,
                target: SimulatedTargetInfo {
                    kind: target_kind,
                    database_id: Some(db_id),
                    table_name: Some(tbl),
                    card_id: None,
                    dashboard_id: None,
                    collection_id: None,
                    underlying_tables: tables.into_iter().collect(),
                },
                injected_sandboxes: sim_sbs,
                active_masks: sim_masks,
                simulated_sql,
                simulated_params,
                reason_chain: chain,
                card_results: Vec::new(),
            })
        }
        "collection" => {
            let cid = req.collection_id.ok_or_else(|| {
                QueryError::InvalidMbql(
                    "collection_id is required when simulating collection access".into(),
                )
            })?;
            let dialect = resolve_dialect_for_db(catalog, req.database_id, req.dialect);
            let mut chain = Vec::new();
            let (allowed, perm) =
                evaluate_collection_with_trace(catalog, &subject, cid, required, &mut chain)?;
            Ok(PolicySimulationResult {
                allowed,
                effective_permission: perm,
                dialect,
                subject: subject.info,
                target: SimulatedTargetInfo {
                    kind: "collection".to_string(),
                    database_id: None,
                    table_name: None,
                    card_id: None,
                    dashboard_id: None,
                    collection_id: Some(cid),
                    underlying_tables: Vec::new(),
                },
                injected_sandboxes: Vec::new(),
                active_masks: Vec::new(),
                simulated_sql: None,
                simulated_params: Vec::new(),
                reason_chain: chain,
                card_results: Vec::new(),
            })
        }
        "card" => {
            let cid = req.card_id.ok_or_else(|| {
                QueryError::InvalidMbql("card_id is required when simulating card access".into())
            })?;
            let card = catalog.get_card(cid)?;
            let dialect = resolve_dialect_for_db(catalog, Some(card.database_id), req.dialect);
            let sim = simulate_card_inner(catalog, &subject, cid, required, req.dialect)?;
            Ok(PolicySimulationResult {
                allowed: sim.allowed,
                effective_permission: sim.effective_permission,
                dialect,
                subject: subject.info,
                target: SimulatedTargetInfo {
                    kind: "card".to_string(),
                    database_id: Some(card.database_id),
                    table_name: None,
                    card_id: Some(cid),
                    dashboard_id: None,
                    collection_id: card.collection_id,
                    underlying_tables: sim.underlying_tables,
                },
                injected_sandboxes: sim.injected_sandboxes,
                active_masks: sim.active_masks,
                simulated_sql: sim.simulated_sql,
                simulated_params: sim.simulated_params,
                reason_chain: sim.reason_chain,
                card_results: Vec::new(),
            })
        }
        "dashboard" => {
            let did = req.dashboard_id.ok_or_else(|| {
                QueryError::InvalidMbql(
                    "dashboard_id is required when simulating dashboard access".into(),
                )
            })?;
            let dash = catalog.get_dashboard(did)?;
            let mut chain = Vec::new();
            let mut allowed = true;
            let mut effective_perm = PermissionLevel::Write;

            if let Some(cid) = dash.collection_id {
                let (col_ok, col_perm) =
                    evaluate_collection_with_trace(catalog, &subject, cid, required, &mut chain)?;
                if !col_ok {
                    allowed = false;
                    effective_perm = PermissionLevel::Deny;
                } else if col_perm < effective_perm {
                    effective_perm = col_perm;
                }
            } else {
                push_reason(
                    &mut chain,
                    "collection_root",
                    "info",
                    format!(
                        "dashboard {did} ('{}') resides in root collection",
                        dash.name
                    ),
                );
            }

            let mut card_results = Vec::with_capacity(dash.dashcards.len());
            let mut all_tables = BTreeSet::new();
            let mut all_sandboxes = Vec::new();
            let mut seen_sbs = BTreeSet::new();
            let mut all_masks = Vec::new();
            let mut seen_masks = BTreeSet::new();
            let mut first_db_id: Option<i64> = None;

            for dc in &dash.dashcards {
                if first_db_id.is_none() {
                    if let Ok(c) = catalog.get_card(dc.card_id) {
                        first_db_id = Some(c.database_id);
                    }
                }
                let csim = simulate_card_inner(
                    catalog,
                    &subject,
                    dc.card_id,
                    PermissionLevel::Read,
                    req.dialect,
                )?;
                if !csim.allowed {
                    allowed = false;
                    effective_perm = PermissionLevel::Deny;
                    push_reason(
                        &mut chain,
                        "dashboard_dashcard_check",
                        "deny",
                        format!("dashcard {} ('{}') denied", csim.card_id, csim.card_name),
                    );
                } else {
                    if csim.effective_permission < effective_perm {
                        effective_perm = csim.effective_permission;
                    }
                    push_reason(
                        &mut chain,
                        "dashboard_dashcard_check",
                        "allow",
                        format!(
                            "dashcard {} ('{}') allowed ({} sandboxes, {} PII masks)",
                            csim.card_id,
                            csim.card_name,
                            csim.injected_sandboxes.len(),
                            csim.active_masks.len()
                        ),
                    );
                }
                for t in &csim.underlying_tables {
                    all_tables.insert(t.clone());
                }
                for sb in &csim.injected_sandboxes {
                    let key = format!(
                        "{}:{}:{}:{}",
                        sb.group_id, sb.table_name, sb.column_name, sb.attribute_key
                    );
                    if seen_sbs.insert(key) {
                        all_sandboxes.push(sb.clone());
                    }
                }
                for mk in &csim.active_masks {
                    let key = format!(
                        "{}:{}:{}",
                        mk.table_name,
                        mk.column_name,
                        mk.strategy.as_str()
                    );
                    if seen_masks.insert(key) {
                        all_masks.push(mk.clone());
                    }
                }
                card_results.push(csim);
            }

            let dialect = resolve_dialect_for_db(catalog, first_db_id, req.dialect);
            Ok(PolicySimulationResult {
                allowed,
                effective_permission: if allowed {
                    effective_perm
                } else {
                    PermissionLevel::Deny
                },
                dialect,
                subject: subject.info,
                target: SimulatedTargetInfo {
                    kind: "dashboard".to_string(),
                    database_id: first_db_id,
                    table_name: None,
                    card_id: None,
                    dashboard_id: Some(did),
                    collection_id: dash.collection_id,
                    underlying_tables: all_tables.into_iter().collect(),
                },
                injected_sandboxes: all_sandboxes,
                active_masks: all_masks,
                simulated_sql: None,
                simulated_params: Vec::new(),
                reason_chain: chain,
                card_results,
            })
        }
        other => Err(QueryError::InvalidMbql(format!(
            "unsupported simulation target '{other}'"
        ))),
    }
}
