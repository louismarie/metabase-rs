use crate::catalog::{Catalog, PermissionLevel, ADMIN_GROUP_ID};
use crate::error::QueryError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Metabase-compatible hierarchical Collection Permission Graph (`GET`/`PUT /api/permissions/graph`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionPermissionGraph {
    pub revision: i64,
    /// Effective resolved access (`"none"`, `"read"`, `"write"`) per `group_id -> collection_id`,
    /// taking into account parent collection inheritance and explicit child overrides.
    pub groups: BTreeMap<String, BTreeMap<String, String>>,
    /// Explicitly configured rules per `group_id -> collection_id`.
    #[serde(default)]
    pub explicit_groups: BTreeMap<String, BTreeMap<String, String>>,
}

/// Request payload for atomically updating the Collection Permission Graph with optimistic
/// revision locking (`409 Conflict` on stale revision).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatePermissionGraphInput {
    pub revision: i64,
    pub groups: BTreeMap<String, BTreeMap<String, String>>,
}

pub fn level_to_graph_str(level: PermissionLevel) -> &'static str {
    match level {
        PermissionLevel::Deny => "none",
        PermissionLevel::Read => "read",
        PermissionLevel::Write => "write",
    }
}

pub fn parse_graph_level(raw: &str) -> Result<PermissionLevel, QueryError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" | "deny" | "block" => Ok(PermissionLevel::Deny),
        "read" => Ok(PermissionLevel::Read),
        "write" => Ok(PermissionLevel::Write),
        other => Err(QueryError::InvalidMbql(format!(
            "invalid collection permission graph level '{other}': expected 'none', 'read', or 'write'"
        ))),
    }
}

/// Read the full deterministic Collection Permission Graph (`revision`, effective `groups`
/// matrix, and `explicit_groups`) from the catalog.
pub fn get_collection_permission_graph(
    catalog: &Catalog,
) -> Result<CollectionPermissionGraph, QueryError> {
    let revision = catalog.permission_graph_revision()?;
    let all_groups = catalog.list_groups()?;
    let all_collections = catalog.list_collections()?;
    let explicit_rules = catalog.list_all_collection_permissions()?;

    let mut explicit_groups: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (gid, cid, level) in &explicit_rules {
        explicit_groups
            .entry(gid.to_string())
            .or_default()
            .insert(cid.to_string(), level_to_graph_str(*level).to_string());
    }

    let mut groups: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for g in &all_groups {
        let mut col_map: BTreeMap<String, String> = BTreeMap::new();
        for c in &all_collections {
            // Personal collections are owned privately by their user and excluded from the group graph.
            if c.owner_id.is_some() {
                continue;
            }
            let eff = if g.id == ADMIN_GROUP_ID {
                PermissionLevel::Write
            } else {
                catalog.effective_group_collection_permission(g.id, c.id)?
            };
            col_map.insert(c.id.to_string(), level_to_graph_str(eff).to_string());
        }
        groups.insert(g.id.to_string(), col_map);
    }

    Ok(CollectionPermissionGraph {
        revision,
        groups,
        explicit_groups,
    })
}

/// Validate and atomically apply a Collection Permission Graph update with optimistic revision
/// concurrency control (`QueryError::Conflict` if `input.revision != current_revision`).
pub fn update_collection_permission_graph(
    catalog: &Catalog,
    input: &UpdatePermissionGraphInput,
) -> Result<CollectionPermissionGraph, QueryError> {
    let valid_group_ids: std::collections::BTreeSet<i64> =
        catalog.list_groups()?.into_iter().map(|g| g.id).collect();
    let collections_by_id: BTreeMap<i64, crate::catalog::CollectionRecord> = catalog
        .list_collections()?
        .into_iter()
        .map(|c| (c.id, c))
        .collect();

    let mut parsed_entries: Vec<(i64, i64, PermissionLevel)> = Vec::new();
    for (gid_str, col_map) in &input.groups {
        let gid = gid_str.trim().parse::<i64>().map_err(|_| {
            QueryError::InvalidMbql(format!("invalid group id '{gid_str}' in permission graph"))
        })?;
        if !valid_group_ids.contains(&gid) {
            return Err(QueryError::NotFound(format!(
                "permission group {gid} not found"
            )));
        }
        for (cid_str, level_str) in col_map {
            let cid = cid_str.trim().parse::<i64>().map_err(|_| {
                QueryError::InvalidMbql(format!(
                    "invalid collection id '{cid_str}' in permission graph"
                ))
            })?;
            let Some(col) = collections_by_id.get(&cid) else {
                return Err(QueryError::NotFound(format!("collection {cid} not found")));
            };
            if col.owner_id.is_some() {
                return Err(QueryError::Forbidden(format!(
                    "cannot modify group permissions on personal collection {cid}"
                )));
            }
            let level = parse_graph_level(level_str)?;
            if gid == ADMIN_GROUP_ID && level != PermissionLevel::Write {
                return Err(QueryError::InvalidMbql(
                    "cannot revoke Administrators write permission in permission graph".into(),
                ));
            }
            parsed_entries.push((gid, cid, level));
        }
    }

    catalog.apply_collection_permission_graph(input.revision, &parsed_entries)?;
    get_collection_permission_graph(catalog)
}
