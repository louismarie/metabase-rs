use crate::catalog::{Catalog, PermissionLevel, UserRecord};
use crate::error::QueryError;
use crate::mbql::{extract_mbql_tables, resolve_mbql_ids};
use crate::security::{analyze_native_sql, extract_sql_identifiers};
use crate::snippets::{expand_sql_snippets_map, extract_snippet_references};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineageNodeKind {
    Table,
    Snippet,
    Model,
    Card,
    Dashboard,
    Alert,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LineageNode {
    pub id: String,
    pub kind: LineageNodeKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection_id: Option<i64>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineageEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub selects_all_columns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineageSummary {
    pub tables: usize,
    pub snippets: usize,
    pub models: usize,
    pub cards: usize,
    pub dashboards: usize,
    pub alerts: usize,
    pub edges: usize,
    pub cycle_count: usize,
}

/// Complete deterministic directed Data Lineage Graph (`table -> snippet/model -> card -> dashboard/alert`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LineageGraph {
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<LineageEdge>,
    pub has_cycles: bool,
    pub cycles: Vec<Vec<String>>,
    pub summary: LineageSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImpactedAsset {
    pub id: String,
    pub kind: LineageNodeKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<i64>,
    pub hop_distance: usize,
    pub dependency_path: Vec<String>,
}

/// Instant downstream impact analysis answering: "what breaks if `table(.column)` changes?"
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImpactReport {
    pub target_table: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_column: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_id: Option<i64>,
    pub matched_source_nodes: Vec<String>,
    pub impacted_snippets: Vec<ImpactedAsset>,
    pub impacted_models: Vec<ImpactedAsset>,
    pub impacted_cards: Vec<ImpactedAsset>,
    pub impacted_dashboards: Vec<ImpactedAsset>,
    pub impacted_alerts: Vec<ImpactedAsset>,
    pub total_impacted: usize,
    pub has_cycles: bool,
    pub cycles: Vec<Vec<String>>,
}

impl LineageGraph {
    /// Compute all downstream assets impacted if `table` (or a specific `column` on `table`)
    /// is renamed, removed, or has its type changed.
    pub fn query_impact(
        &self,
        table: &str,
        column: Option<&str>,
        database_id: Option<i64>,
    ) -> ImpactReport {
        let target_table_lower = table.trim().to_ascii_lowercase();
        let target_col_lower = column
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());

        let node_map: BTreeMap<&str, &LineageNode> =
            self.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        let mut outgoing: BTreeMap<&str, Vec<&LineageEdge>> = BTreeMap::new();
        for edge in &self.edges {
            outgoing.entry(edge.from.as_str()).or_default().push(edge);
        }

        let matched_source_nodes: Vec<String> = self
            .nodes
            .iter()
            .filter(|n| {
                n.kind == LineageNodeKind::Table
                    && n.name.eq_ignore_ascii_case(&target_table_lower)
                    && database_id.is_none_or(|db_id| n.database_id == Some(db_id))
            })
            .map(|n| n.id.clone())
            .collect();

        // BFS from matched table nodes: hop 1 filters by column if requested; hop >= 2 is transitive.
        let mut visited: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
        let mut queue: VecDeque<(String, usize, Vec<String>)> = VecDeque::new();

        for src in &matched_source_nodes {
            if let Some(edges) = outgoing.get(src.as_str()) {
                for edge in edges {
                    let col_match = match &target_col_lower {
                        None => true,
                        Some(col) => {
                            edge.selects_all_columns
                                || edge.columns.iter().any(|c| c.eq_ignore_ascii_case(col))
                        }
                    };
                    if col_match && !visited.contains_key(&edge.to) {
                        let path = vec![src.clone(), edge.to.clone()];
                        visited.insert(edge.to.clone(), (1, path.clone()));
                        queue.push_back((edge.to.clone(), 1, path));
                    }
                }
            }
        }

        while let Some((cur, dist, path)) = queue.pop_front() {
            if let Some(edges) = outgoing.get(cur.as_str()) {
                for edge in edges {
                    if !visited.contains_key(&edge.to) {
                        let mut next_path = path.clone();
                        next_path.push(edge.to.clone());
                        visited.insert(edge.to.clone(), (dist + 1, next_path.clone()));
                        queue.push_back((edge.to.clone(), dist + 1, next_path));
                    }
                }
            }
        }

        let mut impacted_snippets = Vec::new();
        let mut impacted_models = Vec::new();
        let mut impacted_cards = Vec::new();
        let mut impacted_dashboards = Vec::new();
        let mut impacted_alerts = Vec::new();

        for (nid, (hop_distance, dependency_path)) in visited {
            let Some(node) = node_map.get(nid.as_str()) else {
                continue;
            };
            let asset = ImpactedAsset {
                id: node.id.clone(),
                kind: node.kind,
                name: node.name.clone(),
                entity_id: node.entity_id,
                hop_distance,
                dependency_path,
            };
            match node.kind {
                LineageNodeKind::Snippet => impacted_snippets.push(asset),
                LineageNodeKind::Model => impacted_models.push(asset),
                LineageNodeKind::Card => impacted_cards.push(asset),
                LineageNodeKind::Dashboard => impacted_dashboards.push(asset),
                LineageNodeKind::Alert => impacted_alerts.push(asset),
                LineageNodeKind::Table => {}
            }
        }

        let sort_assets = |v: &mut Vec<ImpactedAsset>| {
            v.sort_by(|a, b| {
                a.hop_distance
                    .cmp(&b.hop_distance)
                    .then_with(|| a.id.cmp(&b.id))
            });
        };
        sort_assets(&mut impacted_snippets);
        sort_assets(&mut impacted_models);
        sort_assets(&mut impacted_cards);
        sort_assets(&mut impacted_dashboards);
        sort_assets(&mut impacted_alerts);

        let total_impacted = impacted_snippets.len()
            + impacted_models.len()
            + impacted_cards.len()
            + impacted_dashboards.len()
            + impacted_alerts.len();

        ImpactReport {
            target_table: target_table_lower,
            target_column: target_col_lower,
            database_id,
            matched_source_nodes,
            impacted_snippets,
            impacted_models,
            impacted_cards,
            impacted_dashboards,
            impacted_alerts,
            total_impacted,
            has_cycles: self.has_cycles,
            cycles: self.cycles.clone(),
        }
    }

    /// Return all direct and transitive upstream node IDs that `node_id` depends on.
    pub fn upstream_of(&self, node_id: &str) -> Vec<String> {
        let mut incoming: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &self.edges {
            incoming
                .entry(edge.to.as_str())
                .or_default()
                .push(edge.from.as_str());
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(node_id);
        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = incoming.get(cur) {
                for &p in parents {
                    if visited.insert(p.to_string()) {
                        queue.push_back(p);
                    }
                }
            }
        }
        visited.into_iter().collect()
    }

    /// Return all direct and transitive downstream node IDs depending on `node_id`.
    pub fn downstream_of(&self, node_id: &str) -> Vec<String> {
        let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &self.edges {
            outgoing
                .entry(edge.from.as_str())
                .or_default()
                .push(edge.to.as_str());
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(node_id);
        while let Some(cur) = queue.pop_front() {
            if let Some(children) = outgoing.get(cur) {
                for &c in children {
                    if visited.insert(c.to_string()) {
                        queue.push_back(c);
                    }
                }
            }
        }
        visited.into_iter().collect()
    }
}

/// Build the full deterministic directed Data Lineage Graph from the catalog, enforcing
/// collection-level RBAC filtering for non-admin users.
pub fn build_lineage_graph(
    catalog: &Catalog,
    user: Option<&UserRecord>,
) -> Result<LineageGraph, QueryError> {
    let mut nodes_map: BTreeMap<String, LineageNode> = BTreeMap::new();
    let mut edges_map: BTreeMap<(String, String, String), (BTreeSet<String>, bool)> =
        BTreeMap::new();

    // 1. Register databases, tables, ID maps, and known table columns.
    let databases = catalog.list_databases()?;
    let mut id_maps_by_db: BTreeMap<i64, crate::catalog::IdNameMaps> = BTreeMap::new();
    let mut table_cols_by_db: BTreeMap<i64, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();

    for db in &databases {
        let meta = catalog.get_database_metadata(db.id)?;
        let mut t_id_map = BTreeMap::new();
        let mut f_id_map = BTreeMap::new();
        let mut t_cols = BTreeMap::new();
        for tbl in meta.tables {
            t_id_map.insert(tbl.id, tbl.name.clone());
            let mut col_names = BTreeSet::new();
            let mut col_list = Vec::with_capacity(tbl.fields.len());
            for f in &tbl.fields {
                f_id_map.insert(f.id, f.name.clone());
                col_names.insert(f.name.to_ascii_lowercase());
                col_list.push(f.name.clone());
            }
            let tbl_lower = tbl.name.to_ascii_lowercase();
            let node_id = format!("table:{}:{tbl_lower}", db.id);
            nodes_map.insert(
                node_id.clone(),
                LineageNode {
                    id: node_id,
                    kind: LineageNodeKind::Table,
                    name: tbl.name.clone(),
                    database_id: Some(db.id),
                    entity_id: Some(tbl.id),
                    collection_id: None,
                    metadata: json!({
                        "schema": tbl.schema,
                        "row_count": tbl.row_count,
                        "columns": col_list,
                    }),
                },
            );
            t_cols.insert(tbl_lower, col_names);
        }
        id_maps_by_db.insert(db.id, (t_id_map, f_id_map));
        table_cols_by_db.insert(db.id, t_cols);
    }

    // 2. Register visible SQL Snippets and snippet -> snippet dependencies.
    let all_snippets = catalog.list_snippets(true)?;
    let mut snippet_by_lower_name: BTreeMap<String, crate::snippets::SqlSnippetRecord> =
        BTreeMap::new();
    let mut snippet_content_map: BTreeMap<String, String> = BTreeMap::new();
    let mut visible_snippets = Vec::new();
    for snip in all_snippets {
        if catalog
            .authorize_collection_access(user, snip.collection_id, PermissionLevel::Read)
            .is_err()
        {
            continue;
        }
        let nid = format!("snippet:{}", snip.id);
        nodes_map.insert(
            nid.clone(),
            LineageNode {
                id: nid,
                kind: LineageNodeKind::Snippet,
                name: snip.name.clone(),
                database_id: None,
                entity_id: Some(snip.id),
                collection_id: snip.collection_id,
                metadata: json!({ "archived": snip.archived }),
            },
        );
        snippet_content_map.insert(snip.name.clone(), snip.content.clone());
        snippet_by_lower_name.insert(snip.name.to_ascii_lowercase(), snip.clone());
        visible_snippets.push(snip);
    }
    for snip in &visible_snippets {
        let to_id = format!("snippet:{}", snip.id);
        for ref_name in extract_snippet_references(&snip.content) {
            if let Some(target) = snippet_by_lower_name.get(&ref_name.to_ascii_lowercase()) {
                let from_id = format!("snippet:{}", target.id);
                edges_map
                    .entry((from_id, to_id.clone(), "snippet_to_snippet".to_string()))
                    .or_insert_with(|| (BTreeSet::new(), false));
            }
        }
    }

    // 3. Register visible Cards & Models.
    let all_cards = catalog.list_cards(None)?;
    let mut visible_cards = Vec::new();
    let mut card_node_id_by_id: BTreeMap<i64, (String, bool)> = BTreeMap::new();

    for card in all_cards {
        if catalog
            .authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
            .is_err()
        {
            continue;
        }
        let is_persisted = catalog.get_persisted_model(card.id).is_ok();
        let (kind, nid) = if card.is_model {
            (LineageNodeKind::Model, format!("model:{}", card.id))
        } else {
            (LineageNodeKind::Card, format!("card:{}", card.id))
        };
        nodes_map.insert(
            nid.clone(),
            LineageNode {
                id: nid.clone(),
                kind,
                name: card.name.clone(),
                database_id: Some(card.database_id),
                entity_id: Some(card.id),
                collection_id: card.collection_id,
                metadata: json!({
                    "display": card.display,
                    "is_model": card.is_model,
                    "persisted": is_persisted,
                }),
            },
        );
        card_node_id_by_id.insert(card.id, (nid, card.is_model));
        visible_cards.push(card);
    }

    // 4. Compute table/model/snippet -> model/card edges with column-level attribution.
    for card in &visible_cards {
        let Some((to_id, to_is_model)) = card_node_id_by_id.get(&card.id).cloned() else {
            continue;
        };
        let (t_map, f_map) = id_maps_by_db
            .get(&card.database_id)
            .cloned()
            .unwrap_or_default();
        let resolved = resolve_mbql_ids(&card.dataset_query, &t_map, &f_map);
        let Some(obj) = resolved.as_object() else {
            continue;
        };

        let is_native = obj.get("type").and_then(Value::as_str) == Some("native")
            || obj.contains_key("native")
            || obj.contains_key("native_sql");

        if is_native {
            let raw_sql = obj
                .get("native")
                .and_then(|n| n.get("query"))
                .and_then(Value::as_str)
                .or_else(|| obj.get("native_sql").and_then(Value::as_str))
                .unwrap_or("");

            // Record snippet -> card/model edges.
            for ref_name in extract_snippet_references(raw_sql) {
                if let Some(snip) = snippet_by_lower_name.get(&ref_name.to_ascii_lowercase()) {
                    let from_id = format!("snippet:{}", snip.id);
                    let rel = if to_is_model {
                        "snippet_to_model"
                    } else {
                        "snippet_to_card"
                    };
                    edges_map
                        .entry((from_id, to_id.clone(), rel.to_string()))
                        .or_insert_with(|| (BTreeSet::new(), false));
                }
            }

            // Expand snippets best-effort (if cyclic, still analyze raw_sql so lineage doesn't fail).
            let effective_sql = expand_sql_snippets_map(raw_sql, &snippet_content_map)
                .unwrap_or_else(|_| raw_sql.to_string());
            let analysis = analyze_native_sql(&effective_sql);
            let idents = extract_sql_identifiers(&effective_sql);
            let has_select_star = native_sql_has_wildcard_select(&effective_sql);

            for tbl in analysis.tables {
                let tbl_lower = tbl.to_ascii_lowercase();
                let from_id = format!("table:{}:{tbl_lower}", card.database_id);
                nodes_map
                    .entry(from_id.clone())
                    .or_insert_with(|| LineageNode {
                        id: from_id.clone(),
                        kind: LineageNodeKind::Table,
                        name: tbl.clone(),
                        database_id: Some(card.database_id),
                        entity_id: None,
                        collection_id: None,
                        metadata: json!({}),
                    });
                let known_cols = table_cols_by_db
                    .get(&card.database_id)
                    .and_then(|m| m.get(&tbl_lower));
                let matched_cols: BTreeSet<String> = if let Some(kcols) = known_cols {
                    idents
                        .iter()
                        .filter(|id| kcols.contains(*id))
                        .cloned()
                        .collect()
                } else {
                    idents
                        .iter()
                        .filter(|id| *id != &tbl_lower && !is_common_sql_keyword(id))
                        .cloned()
                        .collect()
                };
                let rel = if to_is_model {
                    "table_to_model"
                } else {
                    "table_to_card"
                };
                let entry = edges_map
                    .entry((from_id, to_id.clone(), rel.to_string()))
                    .or_insert_with(|| (BTreeSet::new(), false));
                entry.0.extend(matched_cols);
                if has_select_star {
                    entry.1 = true;
                }
            }
        } else {
            let referenced_tables = extract_mbql_tables(&resolved);
            let mbql_fields = extract_mbql_field_names(&resolved);
            let selects_all = mbql_query_selects_all(&resolved);

            for tbl in referenced_tables {
                if let Some(id_str) = tbl.strip_prefix("card__") {
                    if let Ok(ref_card_id) = id_str.parse::<i64>() {
                        if let Some((from_id, from_is_model)) =
                            card_node_id_by_id.get(&ref_card_id).cloned()
                        {
                            let rel = match (from_is_model, to_is_model) {
                                (true, true) => "model_to_model",
                                (true, false) => "model_to_card",
                                (false, true) => "card_to_model",
                                (false, false) => "card_to_card",
                            };
                            let entry = edges_map
                                .entry((from_id, to_id.clone(), rel.to_string()))
                                .or_insert_with(|| (BTreeSet::new(), false));
                            entry.0.extend(mbql_fields.iter().cloned());
                            if selects_all {
                                entry.1 = true;
                            }
                        }
                        continue;
                    }
                }

                let tbl_lower = tbl.to_ascii_lowercase();
                let from_id = format!("table:{}:{tbl_lower}", card.database_id);
                nodes_map
                    .entry(from_id.clone())
                    .or_insert_with(|| LineageNode {
                        id: from_id.clone(),
                        kind: LineageNodeKind::Table,
                        name: tbl.clone(),
                        database_id: Some(card.database_id),
                        entity_id: None,
                        collection_id: None,
                        metadata: json!({}),
                    });
                let known_cols = table_cols_by_db
                    .get(&card.database_id)
                    .and_then(|m| m.get(&tbl_lower));
                let matched_cols: BTreeSet<String> = if let Some(kcols) = known_cols {
                    mbql_fields
                        .iter()
                        .filter(|f| kcols.contains(*f))
                        .cloned()
                        .collect()
                } else {
                    mbql_fields.clone()
                };
                let rel = if to_is_model {
                    "table_to_model"
                } else {
                    "table_to_card"
                };
                let entry = edges_map
                    .entry((from_id, to_id.clone(), rel.to_string()))
                    .or_insert_with(|| (BTreeSet::new(), false));
                entry.0.extend(matched_cols);
                if selects_all {
                    entry.1 = true;
                }
            }
        }
    }

    // 5. Register visible Dashboards and card/model -> dashboard edges.
    let dashboards = catalog.list_dashboards()?;
    for dash in dashboards {
        if catalog
            .authorize_collection_access(user, dash.collection_id, PermissionLevel::Read)
            .is_err()
        {
            continue;
        }
        let dash_nid = format!("dashboard:{}", dash.id);
        nodes_map.insert(
            dash_nid.clone(),
            LineageNode {
                id: dash_nid.clone(),
                kind: LineageNodeKind::Dashboard,
                name: dash.name.clone(),
                database_id: None,
                entity_id: Some(dash.id),
                collection_id: dash.collection_id,
                metadata: json!({ "dashcard_count": dash.dashcards.len() }),
            },
        );
        for dc in &dash.dashcards {
            if let Some((card_nid, _)) = card_node_id_by_id.get(&dc.card_id) {
                edges_map
                    .entry((
                        card_nid.clone(),
                        dash_nid.clone(),
                        "card_to_dashboard".to_string(),
                    ))
                    .or_insert_with(|| (BTreeSet::new(), false));
            }
        }
    }

    // 6. Register Alerts whose target card is visible and card/model -> alert edges.
    let alerts = catalog.list_alerts()?;
    for alert in alerts {
        let Some((card_nid, _)) = card_node_id_by_id.get(&alert.card_id) else {
            continue;
        };
        let alert_nid = format!("alert:{}", alert.id);
        nodes_map.insert(
            alert_nid.clone(),
            LineageNode {
                id: alert_nid.clone(),
                kind: LineageNodeKind::Alert,
                name: alert.name.clone(),
                database_id: None,
                entity_id: Some(alert.id),
                collection_id: None,
                metadata: json!({
                    "condition": alert.condition,
                    "enabled": alert.enabled,
                }),
            },
        );
        edges_map
            .entry((card_nid.clone(), alert_nid, "card_to_alert".to_string()))
            .or_insert_with(|| (BTreeSet::new(), false));
    }

    let nodes: Vec<LineageNode> = nodes_map.into_values().collect();
    let edges: Vec<LineageEdge> = edges_map
        .into_iter()
        .map(
            |((from, to, relation), (cols, selects_all_columns))| LineageEdge {
                from,
                to,
                relation,
                columns: cols.into_iter().collect(),
                selects_all_columns,
            },
        )
        .collect();

    let cycles = detect_cycles(&nodes, &edges);
    let has_cycles = !cycles.is_empty();

    let mut summary = LineageSummary {
        tables: 0,
        snippets: 0,
        models: 0,
        cards: 0,
        dashboards: 0,
        alerts: 0,
        edges: edges.len(),
        cycle_count: cycles.len(),
    };
    for n in &nodes {
        match n.kind {
            LineageNodeKind::Table => summary.tables += 1,
            LineageNodeKind::Snippet => summary.snippets += 1,
            LineageNodeKind::Model => summary.models += 1,
            LineageNodeKind::Card => summary.cards += 1,
            LineageNodeKind::Dashboard => summary.dashboards += 1,
            LineageNodeKind::Alert => summary.alerts += 1,
        }
    }

    Ok(LineageGraph {
        nodes,
        edges,
        has_cycles,
        cycles,
        summary,
    })
}

fn detect_cycles(nodes: &[LineageNode], edges: &[LineageEdge]) -> Vec<Vec<String>> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in edges {
        adj.entry(edge.from.as_str())
            .or_default()
            .push(edge.to.as_str());
    }
    for list in adj.values_mut() {
        list.sort();
        list.dedup();
    }

    // 0 = unvisited, 1 = visiting (on stack), 2 = visited
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut cycles_set: BTreeSet<Vec<String>> = BTreeSet::new();

    for node in nodes {
        let start = node.id.as_str();
        if state.get(start).copied().unwrap_or(0) == 0 {
            dfs_cycles(start, &adj, &mut state, &mut stack, &mut cycles_set);
        }
    }

    cycles_set.into_iter().collect()
}

fn dfs_cycles<'a>(
    u: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    cycles: &mut BTreeSet<Vec<String>>,
) {
    state.insert(u, 1);
    stack.push(u);

    if let Some(neighbors) = adj.get(u) {
        for &v in neighbors {
            match state.get(v).copied().unwrap_or(0) {
                0 => dfs_cycles(v, adj, state, stack, cycles),
                1 => {
                    if let Some(pos) = stack.iter().position(|&x| x == v) {
                        let raw_cycle: Vec<String> = stack
                            .get(pos..)
                            .unwrap_or(&[])
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect();
                        if !raw_cycle.is_empty() {
                            cycles.insert(canonicalize_cycle(raw_cycle));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(u, 2);
}

fn canonicalize_cycle(cycle: Vec<String>) -> Vec<String> {
    if cycle.is_empty() {
        return cycle;
    }
    let mut min_idx = 0usize;
    for (idx, item) in cycle.iter().enumerate() {
        if cycle.get(min_idx).is_some_and(|m| item < m) {
            min_idx = idx;
        }
    }
    let mut rotated = Vec::with_capacity(cycle.len() + 1);
    if let Some(tail) = cycle.get(min_idx..) {
        rotated.extend(tail.iter().cloned());
    }
    if let Some(head) = cycle.get(..min_idx) {
        rotated.extend(head.iter().cloned());
    }
    if let Some(first) = rotated.first().cloned() {
        rotated.push(first);
    }
    rotated
}

fn extract_mbql_field_names(node: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    collect_mbql_fields(node, &mut out, 0);
    out
}

fn collect_mbql_fields(node: &Value, out: &mut BTreeSet<String>, depth: usize) {
    if depth >= 32 {
        return;
    }
    match node {
        Value::Array(arr) => {
            if arr.first().and_then(Value::as_str) == Some("field") {
                if let Some(name) = arr.get(1).and_then(Value::as_str) {
                    let lower = name.trim().to_ascii_lowercase();
                    if !lower.is_empty() {
                        out.insert(lower);
                    }
                }
            }
            for item in arr {
                collect_mbql_fields(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_mbql_fields(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn mbql_query_selects_all(resolved: &Value) -> bool {
    let target = resolved
        .get("query")
        .and_then(Value::as_object)
        .or_else(|| resolved.as_object());
    let Some(obj) = target else {
        return false;
    };
    if obj.contains_key("stages") {
        return false;
    }
    let has_fields = obj
        .get("fields")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_agg = obj
        .get("aggregation")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_breakout = obj
        .get("breakout")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    !has_fields && !has_agg && !has_breakout
}

fn native_sql_has_wildcard_select(sql: &str) -> bool {
    let upper = sql.to_ascii_uppercase();
    upper.contains("SELECT *") || upper.contains("SELECT DISTINCT *") || upper.contains(".*")
}

fn is_common_sql_keyword(word: &str) -> bool {
    matches!(
        word.to_ascii_uppercase().as_str(),
        "SELECT"
            | "FROM"
            | "WHERE"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "RIGHT"
            | "FULL"
            | "OUTER"
            | "ON"
            | "AND"
            | "OR"
            | "NOT"
            | "AS"
            | "GROUP"
            | "BY"
            | "ORDER"
            | "HAVING"
            | "LIMIT"
            | "OFFSET"
            | "ASC"
            | "DESC"
            | "SUM"
            | "COUNT"
            | "AVG"
            | "MIN"
            | "MAX"
            | "DISTINCT"
            | "CASE"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "IN"
            | "IS"
            | "NULL"
            | "TRUE"
            | "FALSE"
            | "WITH"
            | "UNION"
            | "ALL"
            | "BETWEEN"
            | "LIKE"
            | "ILIKE"
            | "CAST"
            | "COALESCE"
    )
}
