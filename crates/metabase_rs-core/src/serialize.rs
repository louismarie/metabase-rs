use crate::alerts::{
    redact_webhook_url, AlertAttachmentFormat, AlertChannelType, AlertConditionType, AnomalyMethod,
    CreateAlertInput, GoalComparison,
};
use crate::catalog::{
    AddDashcardInput, CardRecord, Catalog, CreateCardInput, CreateDashboardInput, ParameterMapping,
    PermissionLevel,
};
use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::masking::{ColumnMaskingPolicy, MaskingStrategy};
use crate::metrics_layer::{
    validate_and_normalize_metric_definition, validate_and_normalize_segment_definition,
    CreateMetricInput, CreateSegmentInput,
};
use crate::postgres_driver::PostgresConfig;
use crate::sandbox::TableSandboxPolicy;
use crate::yaml_catalog::{
    confine_catalog_path, scrub_uri_password, strip_secrets_for_yaml, value_to_yaml, yaml_to_value,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Schema version for canonical GitOps serialization trees produced by `serialize.rs`.
pub const GITOPS_SCHEMA_VERSION: u64 = 2;

/// Canonical entity kinds in topological dependency order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Database,
    Group,
    Collection,
    Segment,
    Metric,
    Model,
    Card,
    Dashboard,
    Alert,
    TablePermission,
    CollectionPermission,
    Sandbox,
    MaskingPolicy,
}

impl EntityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Group => "group",
            Self::Collection => "collection",
            Self::Segment => "segment",
            Self::Metric => "metric",
            Self::Model => "model",
            Self::Card => "card",
            Self::Dashboard => "dashboard",
            Self::Alert => "alert",
            Self::TablePermission => "table_permission",
            Self::CollectionPermission => "collection_permission",
            Self::Sandbox => "sandbox",
            Self::MaskingPolicy => "masking_policy",
        }
    }

    pub fn dir_prefix(self) -> &'static str {
        match self {
            Self::Database => "databases",
            Self::Group => "groups",
            Self::Collection => "collections",
            Self::Segment => "segments",
            Self::Metric => "metrics",
            Self::Model => "models",
            Self::Card => "cards",
            Self::Dashboard => "dashboards",
            Self::Alert => "alerts",
            Self::TablePermission => "permissions/tables",
            Self::CollectionPermission => "permissions/collections",
            Self::Sandbox => "permissions/sandboxes",
            Self::MaskingPolicy => "permissions/masking",
        }
    }

    pub fn all_ordered() -> [Self; 13] {
        [
            Self::Database,
            Self::Group,
            Self::Collection,
            Self::Segment,
            Self::Metric,
            Self::Model,
            Self::Card,
            Self::Dashboard,
            Self::Alert,
            Self::TablePermission,
            Self::CollectionPermission,
            Self::Sandbox,
            Self::MaskingPolicy,
        ]
    }
}

/// Stable cross-environment entity key (zero volatile numeric DB IDs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SerializationEntityKey {
    pub kind: EntityKind,
    pub slug: String,
}

/// Single canonical entity inside a `SerializationTree`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SerializedEntity {
    pub kind: EntityKind,
    pub slug: String,
    pub rel_path: String,
    pub document: Value,
}

/// Canonical, deterministic, secret-free GitOps YAML tree representing an environment's metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SerializationTree {
    pub schema_version: u64,
    pub entities: BTreeMap<SerializationEntityKey, SerializedEntity>,
}

impl SerializationTree {
    pub fn count_kind(&self, kind: EntityKind) -> usize {
        self.entities.keys().filter(|k| k.kind == kind).count()
    }

    pub fn counts_map(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for kind in EntityKind::all_ordered() {
            counts.insert(kind.as_str().to_string(), self.count_kind(kind));
        }
        counts
    }
}

/// Semantic change classification between two environments or snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum DiffChangeKind {
    Added,
    Modified,
    Removed,
}

/// Fine-grained field-level delta for a `Modified` entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDiff {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Semantic diff entry for one entity (`Added` / `Modified` / `Removed`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityDiff {
    pub kind: EntityKind,
    pub slug: String,
    pub rel_path: String,
    pub change: DiffChangeKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_changes: Vec<FieldDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Complete semantic diff report between two GitOps environments (`staging -> prod` or `catalog -> dir`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SerializationDiffReport {
    pub source_label: String,
    pub target_label: String,
    pub is_clean: bool,
    pub added: usize,
    pub modified: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub changes: Vec<EntityDiff>,
}

/// Report returned by `serialize_export_to_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializeExportReport {
    pub output_dir: String,
    pub schema_version: u64,
    pub total_entities: usize,
    pub counts: BTreeMap<String, usize>,
    pub files_written: Vec<String>,
}

/// Options controlling GitOps `serialize import` / `serialize apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SerializeApplyOptions {
    /// Execute full validation & transactional SQLite apply inside a `SAVEPOINT` and roll back
    /// unconditionally so zero side effects persist.
    pub dry_run: bool,
    /// When true, delete catalog entities that were `Removed` in the desired YAML tree.
    pub prune: bool,
}

/// Structured validation error raised before or during GitOps apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializationValidationError {
    pub rel_path: String,
    pub message: String,
}

/// Report returned by `serialize_apply_from_dir`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SerializeApplyReport {
    pub input_dir: String,
    pub dry_run: bool,
    pub applied: bool,
    pub rolled_back: bool,
    pub created: usize,
    pub updated: usize,
    pub pruned: usize,
    pub unchanged: usize,
    pub diff: SerializationDiffReport,
    pub id_maps: BTreeMap<String, BTreeMap<String, i64>>,
}

// -----------------------------------------------------------------------------
// Slug Normalization & Reference Rewriting (Zero Numeric DB IDs in YAML!)
// -----------------------------------------------------------------------------

pub fn stable_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_' || ch == '.' || ch == '/')
            && !out.ends_with('_')
        {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "entity".to_string()
    } else {
        trimmed.to_string()
    }
}

fn assign_unique_slug(base: &str, used: &mut BTreeSet<String>) -> String {
    let clean = stable_slug(base);
    if used.insert(clean.clone()) {
        return clean;
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{clean}_{n}");
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = Map::with_capacity(map.len());
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_json(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn rewrite_refs_to_slugs(
    val: &Value,
    card_id_to_slug: &BTreeMap<i64, String>,
    seg_id_to_slug: &BTreeMap<i64, String>,
    met_id_to_slug: &BTreeMap<i64, String>,
    strip_database_id: bool,
) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if strip_database_id && k == "database" && v.is_i64() {
                    // Omit volatile numeric DB ID; top-level `database_name` restores it on import.
                    continue;
                }
                if k == "source-table" {
                    if let Some(s) = v.as_str() {
                        if let Some(id_str) = s.strip_prefix("card__") {
                            if let Ok(cid) = id_str.parse::<i64>() {
                                if let Some(slug) = card_id_to_slug.get(&cid) {
                                    out.insert(
                                        k.clone(),
                                        Value::String(format!("card_slug__{slug}")),
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                }
                out.insert(
                    k.clone(),
                    rewrite_refs_to_slugs(
                        v,
                        card_id_to_slug,
                        seg_id_to_slug,
                        met_id_to_slug,
                        false,
                    ),
                );
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            if let Some(tag) = arr.first().and_then(Value::as_str) {
                if tag == "segment" && arr.len() == 2 {
                    if let Some(id) = arr.get(1).and_then(Value::as_i64) {
                        if let Some(slug) = seg_id_to_slug.get(&id) {
                            return json!(["segment", format!("segment_slug__{slug}")]);
                        }
                    }
                } else if tag == "metric" && arr.len() == 2 {
                    if let Some(id) = arr.get(1).and_then(Value::as_i64) {
                        if let Some(slug) = met_id_to_slug.get(&id) {
                            return json!(["metric", format!("metric_slug__{slug}")]);
                        }
                    }
                }
            }
            Value::Array(
                arr.iter()
                    .map(|item| {
                        rewrite_refs_to_slugs(
                            item,
                            card_id_to_slug,
                            seg_id_to_slug,
                            met_id_to_slug,
                            false,
                        )
                    })
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

fn rewrite_slugs_to_ids(
    val: &Value,
    card_slug_to_id: &BTreeMap<String, i64>,
    seg_slug_to_id: &BTreeMap<String, i64>,
    met_slug_to_id: &BTreeMap<String, i64>,
    inject_db_id: Option<i64>,
) -> Result<Value, QueryError> {
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            if let Some(db_id) = inject_db_id {
                out.insert("database".to_string(), json!(db_id));
            }
            for (k, v) in map {
                if k == "database" && inject_db_id.is_some() {
                    continue;
                }
                if k == "source-table" {
                    if let Some(s) = v.as_str() {
                        if let Some(slug) = s.strip_prefix("card_slug__") {
                            let cid = card_slug_to_id.get(slug).copied().ok_or_else(|| {
                                QueryError::Serialization(format!(
                                    "unresolved card/model slug reference 'card_slug__{slug}'"
                                ))
                            })?;
                            out.insert(k.clone(), Value::String(format!("card__{cid}")));
                            continue;
                        }
                    }
                }
                out.insert(
                    k.clone(),
                    rewrite_slugs_to_ids(v, card_slug_to_id, seg_slug_to_id, met_slug_to_id, None)?,
                );
            }
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            if let Some(tag) = arr.first().and_then(Value::as_str) {
                if tag == "segment" && arr.len() == 2 {
                    if let Some(s) = arr.get(1).and_then(Value::as_str) {
                        if let Some(slug) = s.strip_prefix("segment_slug__") {
                            let sid = seg_slug_to_id.get(slug).copied().ok_or_else(|| {
                                QueryError::Serialization(format!(
                                    "unresolved segment slug reference 'segment_slug__{slug}'"
                                ))
                            })?;
                            return Ok(json!(["segment", sid]));
                        }
                    }
                } else if tag == "metric" && arr.len() == 2 {
                    if let Some(s) = arr.get(1).and_then(Value::as_str) {
                        if let Some(slug) = s.strip_prefix("metric_slug__") {
                            let mid = met_slug_to_id.get(slug).copied().ok_or_else(|| {
                                QueryError::Serialization(format!(
                                    "unresolved metric slug reference 'metric_slug__{slug}'"
                                ))
                            })?;
                            return Ok(json!(["metric", mid]));
                        }
                    }
                }
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(rewrite_slugs_to_ids(
                    item,
                    card_slug_to_id,
                    seg_slug_to_id,
                    met_slug_to_id,
                    None,
                )?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

#[derive(Default)]
struct SlugDeps {
    cards: BTreeSet<String>,
    segments: BTreeSet<String>,
    metrics: BTreeSet<String>,
}

fn collect_slug_deps(val: &Value, deps: &mut SlugDeps) {
    match val {
        Value::Object(map) => {
            if let Some(s) = map.get("source-table").and_then(Value::as_str) {
                if let Some(slug) = s.strip_prefix("card_slug__") {
                    deps.cards.insert(slug.to_string());
                }
            }
            for v in map.values() {
                collect_slug_deps(v, deps);
            }
        }
        Value::Array(arr) => {
            if let Some(tag) = arr.first().and_then(Value::as_str) {
                if tag == "segment" && arr.len() == 2 {
                    if let Some(s) = arr.get(1).and_then(Value::as_str) {
                        if let Some(slug) = s.strip_prefix("segment_slug__") {
                            deps.segments.insert(slug.to_string());
                        }
                    }
                } else if tag == "metric" && arr.len() == 2 {
                    if let Some(s) = arr.get(1).and_then(Value::as_str) {
                        if let Some(slug) = s.strip_prefix("metric_slug__") {
                            deps.metrics.insert(slug.to_string());
                        }
                    }
                }
            }
            for item in arr {
                collect_slug_deps(item, deps);
            }
        }
        _ => {}
    }
}

// -----------------------------------------------------------------------------
// Snapshot Catalog -> Canonical SerializationTree (In-Memory & Disk Export)
// -----------------------------------------------------------------------------

/// Build a canonical, deterministic, secret-free `SerializationTree` directly from `catalog`
/// using stable entity slugs (zero volatile numeric DB IDs).
pub fn snapshot_catalog_to_tree(catalog: &Catalog) -> Result<SerializationTree, QueryError> {
    let mut databases = catalog.list_databases()?;
    databases.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut groups = catalog.list_groups()?;
    groups.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut collections = catalog.list_collections()?;
    collections.retain(|c| c.owner_id.is_none());
    collections.sort_by(|a, b| a.slug.cmp(&b.slug));

    let db_id_to_name: BTreeMap<i64, String> =
        databases.iter().map(|d| (d.id, d.name.clone())).collect();
    let group_id_to_name: BTreeMap<i64, String> =
        groups.iter().map(|g| (g.id, g.name.clone())).collect();
    let col_id_to_slug: BTreeMap<i64, String> =
        collections.iter().map(|c| (c.id, c.slug.clone())).collect();

    let mut segments = catalog.list_segments(None, None, false)?;
    segments.sort_by(|a, b| {
        let da = db_id_to_name
            .get(&a.database_id)
            .map(String::as_str)
            .unwrap_or("");
        let db = db_id_to_name
            .get(&b.database_id)
            .map(String::as_str)
            .unwrap_or("");
        da.cmp(db)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut metrics = catalog.list_metrics(None, None, false)?;
    metrics.sort_by(|a, b| {
        let da = db_id_to_name
            .get(&a.database_id)
            .map(String::as_str)
            .unwrap_or("");
        let db = db_id_to_name
            .get(&b.database_id)
            .map(String::as_str)
            .unwrap_or("");
        da.cmp(db)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });

    let all_cards = catalog.list_cards(None)?;
    let mut models: Vec<&CardRecord> = all_cards.iter().filter(|c| c.is_model).collect();
    let mut cards: Vec<&CardRecord> = all_cards.iter().filter(|c| !c.is_model).collect();
    let card_sort_key = |c: &&CardRecord| {
        let col = c
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid))
            .map(String::as_str)
            .unwrap_or("");
        let db = db_id_to_name
            .get(&c.database_id)
            .map(String::as_str)
            .unwrap_or("");
        (
            col.to_string(),
            c.name.to_ascii_lowercase(),
            c.name.clone(),
            db.to_string(),
        )
    };
    models.sort_by_key(card_sort_key);
    cards.sort_by_key(card_sort_key);

    let mut dashboards = catalog.list_dashboards()?;
    dashboards.sort_by(|a, b| {
        let ca = a
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid))
            .map(String::as_str)
            .unwrap_or("");
        let cb = b
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid))
            .map(String::as_str)
            .unwrap_or("");
        ca.cmp(cb)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut alerts = catalog.list_alerts()?;
    let table_perms = catalog.list_all_table_permissions()?;
    let col_perms = catalog.list_all_collection_permissions()?;
    let sandboxes = catalog.list_table_sandboxes(None)?;
    let masking_policies = catalog.list_column_masking_policies(None)?;

    // Assign deterministic stable slugs across all ID-bearing entities.
    let mut used_db_slugs = BTreeSet::new();
    let mut db_id_to_slug = BTreeMap::new();
    for db in &databases {
        let slug = assign_unique_slug(&db.name, &mut used_db_slugs);
        db_id_to_slug.insert(db.id, slug);
    }

    let mut used_seg_slugs = BTreeSet::new();
    let mut seg_id_to_slug = BTreeMap::new();
    for seg in &segments {
        let slug = assign_unique_slug(&seg.name, &mut used_seg_slugs);
        seg_id_to_slug.insert(seg.id, slug);
    }

    let mut used_met_slugs = BTreeSet::new();
    let mut met_id_to_slug = BTreeMap::new();
    for met in &metrics {
        let slug = assign_unique_slug(&met.name, &mut used_met_slugs);
        met_id_to_slug.insert(met.id, slug);
    }

    let mut used_card_slugs = BTreeSet::new();
    let mut card_id_to_slug = BTreeMap::new();
    for m in &models {
        let slug = assign_unique_slug(&m.name, &mut used_card_slugs);
        card_id_to_slug.insert(m.id, slug);
    }
    for c in &cards {
        let slug = assign_unique_slug(&c.name, &mut used_card_slugs);
        card_id_to_slug.insert(c.id, slug);
    }

    alerts.sort_by(|a, b| {
        let ca = card_id_to_slug
            .get(&a.card_id)
            .map(String::as_str)
            .unwrap_or("");
        let cb = card_id_to_slug
            .get(&b.card_id)
            .map(String::as_str)
            .unwrap_or("");
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| ca.cmp(cb))
    });

    let mut tree = SerializationTree {
        schema_version: GITOPS_SCHEMA_VERSION,
        entities: BTreeMap::new(),
    };

    let mut insert_entity = |kind: EntityKind, slug: String, raw_doc: Value| {
        let clean = canonicalize_json(&strip_secrets_for_yaml(&raw_doc));
        let rel_path = format!("{}/{slug}.yaml", kind.dir_prefix());
        let key = SerializationEntityKey {
            kind,
            slug: slug.clone(),
        };
        tree.entities.insert(
            key,
            SerializedEntity {
                kind,
                slug,
                rel_path,
                document: clean,
            },
        );
    };

    // 1. Databases
    for db in &databases {
        let slug = db_id_to_slug
            .get(&db.id)
            .cloned()
            .unwrap_or_else(|| stable_slug(&db.name));
        insert_entity(
            EntityKind::Database,
            slug.clone(),
            json!({
                "kind": "database",
                "slug": slug,
                "name": db.name,
                "engine": db.engine,
                "path": scrub_uri_password(&db.path),
                "details": strip_secrets_for_yaml(&db.details),
            }),
        );
    }

    // 2. Permission groups
    let mut used_group_slugs = BTreeSet::new();
    for g in &groups {
        let slug = assign_unique_slug(&g.name, &mut used_group_slugs);
        insert_entity(
            EntityKind::Group,
            slug.clone(),
            json!({
                "kind": "group",
                "slug": slug,
                "name": g.name,
            }),
        );
    }

    // 3. Collections
    for col in &collections {
        let slug = stable_slug(&col.slug);
        let parent_slug = col
            .parent_id
            .and_then(|pid| col_id_to_slug.get(&pid).cloned());
        insert_entity(
            EntityKind::Collection,
            slug,
            json!({
                "kind": "collection",
                "slug": col.slug,
                "name": col.name,
                "description": col.description,
                "color": col.color,
                "parent_slug": parent_slug,
            }),
        );
    }

    // 4. Semantic Segments
    for seg in &segments {
        let slug = seg_id_to_slug
            .get(&seg.id)
            .cloned()
            .unwrap_or_else(|| stable_slug(&seg.name));
        let db_name = db_id_to_name
            .get(&seg.database_id)
            .cloned()
            .unwrap_or_default();
        let def = rewrite_refs_to_slugs(
            &seg.definition,
            &card_id_to_slug,
            &seg_id_to_slug,
            &met_id_to_slug,
            false,
        );
        insert_entity(
            EntityKind::Segment,
            slug.clone(),
            json!({
                "kind": "segment",
                "slug": slug,
                "name": seg.name,
                "description": seg.description,
                "database_name": db_name,
                "table_name": seg.table_name,
                "definition": def,
            }),
        );
    }

    // 5. Semantic Metrics
    for met in &metrics {
        let slug = met_id_to_slug
            .get(&met.id)
            .cloned()
            .unwrap_or_else(|| stable_slug(&met.name));
        let db_name = db_id_to_name
            .get(&met.database_id)
            .cloned()
            .unwrap_or_default();
        let def = rewrite_refs_to_slugs(
            &met.definition,
            &card_id_to_slug,
            &seg_id_to_slug,
            &met_id_to_slug,
            false,
        );
        insert_entity(
            EntityKind::Metric,
            slug.clone(),
            json!({
                "kind": "metric",
                "slug": slug,
                "name": met.name,
                "description": met.description,
                "database_name": db_name,
                "table_name": met.table_name,
                "definition": def,
            }),
        );
    }

    // 6. Models & 7. Cards
    for (kind, list) in [(EntityKind::Model, &models), (EntityKind::Card, &cards)] {
        for c in list {
            let slug = card_id_to_slug
                .get(&c.id)
                .cloned()
                .unwrap_or_else(|| stable_slug(&c.name));
            let db_name = db_id_to_name
                .get(&c.database_id)
                .cloned()
                .unwrap_or_default();
            let col_slug = c
                .collection_id
                .and_then(|cid| col_id_to_slug.get(&cid).cloned());
            let rewritten_query = rewrite_refs_to_slugs(
                &c.dataset_query,
                &card_id_to_slug,
                &seg_id_to_slug,
                &met_id_to_slug,
                true,
            );
            insert_entity(
                kind,
                slug.clone(),
                json!({
                    "kind": kind.as_str(),
                    "slug": slug,
                    "name": c.name,
                    "description": c.description,
                    "database_name": db_name,
                    "collection_slug": col_slug,
                    "display": c.display,
                    "is_model": c.is_model,
                    "dataset_query": rewritten_query,
                    "visualization_settings": c.visualization_settings,
                }),
            );
        }
    }

    // 8. Dashboards
    let mut used_dash_slugs = BTreeSet::new();
    for d in &dashboards {
        let slug = assign_unique_slug(&d.name, &mut used_dash_slugs);
        let col_slug = d
            .collection_id
            .and_then(|cid| col_id_to_slug.get(&cid).cloned());
        let mut sorted_dcs = d.dashcards.clone();
        sorted_dcs.sort_by(|a, b| {
            let sa = card_id_to_slug
                .get(&a.card_id)
                .map(String::as_str)
                .unwrap_or("");
            let sb = card_id_to_slug
                .get(&b.card_id)
                .map(String::as_str)
                .unwrap_or("");
            a.row
                .cmp(&b.row)
                .then_with(|| a.col.cmp(&b.col))
                .then_with(|| sa.cmp(sb))
        });
        let dashcards_yaml: Vec<Value> = sorted_dcs
            .iter()
            .map(|dc| {
                let c_slug = card_id_to_slug
                    .get(&dc.card_id)
                    .cloned()
                    .unwrap_or_default();
                let mut mappings = dc.parameter_mappings.clone();
                mappings.sort_by(|a, b| a.parameter_id.cmp(&b.parameter_id));
                let mappings_yaml: Vec<Value> = mappings
                    .iter()
                    .map(|pm| {
                        json!({
                            "parameter_id": pm.parameter_id,
                            "card_slug": pm.card_id.and_then(|cid| card_id_to_slug.get(&cid).cloned()),
                            "target": pm.target,
                        })
                    })
                    .collect();
                json!({
                    "card_slug": c_slug,
                    "row": dc.row,
                    "col": dc.col,
                    "size_x": dc.size_x,
                    "size_y": dc.size_y,
                    "parameter_mappings": mappings_yaml,
                    "visualization_settings": dc.visualization_settings,
                })
            })
            .collect();
        insert_entity(
            EntityKind::Dashboard,
            slug.clone(),
            json!({
                "kind": "dashboard",
                "slug": slug,
                "name": d.name,
                "description": d.description,
                "collection_slug": col_slug,
                "parameters": d.parameters,
                "dashcards": dashcards_yaml,
            }),
        );
    }

    // 9. Alerts
    let mut used_alert_slugs = BTreeSet::new();
    for a in &alerts {
        let slug = assign_unique_slug(&a.name, &mut used_alert_slugs);
        let card_slug = card_id_to_slug.get(&a.card_id).cloned().unwrap_or_default();
        let mut doc = Map::new();
        doc.insert("kind".into(), json!("alert"));
        doc.insert("slug".into(), json!(slug));
        doc.insert("name".into(), json!(a.name));
        doc.insert("card_slug".into(), json!(card_slug));
        doc.insert("condition".into(), json!(a.condition.as_str()));
        doc.insert("goal_value".into(), json!(a.goal_value));
        if let Some(hi) = a.goal_upper_value {
            doc.insert("goal_upper_value".into(), json!(hi));
        }
        doc.insert("goal_comparison".into(), json!(a.goal_comparison.as_str()));
        if let Some(m) = a.anomaly_method {
            doc.insert("anomaly_method".into(), json!(m.as_str()));
        }
        if let Some(w) = a.rolling_window {
            doc.insert("rolling_window".into(), json!(w));
        }
        if let Some(cd) = a.cooldown_secs {
            doc.insert("cooldown_secs".into(), json!(cd));
        }
        if let Some(ref g) = a.group_by_column {
            doc.insert("group_by_column".into(), json!(g));
        }
        if let Some(ref mc) = a.metric_column {
            doc.insert("metric_column".into(), json!(mc));
        }
        if !a.pii_columns.is_empty() {
            doc.insert("pii_columns".into(), json!(a.pii_columns));
        }
        doc.insert("channel_type".into(), json!(a.channel_type.as_str()));
        doc.insert(
            "channel_target".into(),
            json!(redact_webhook_url(&a.channel_target)),
        );
        doc.insert("enabled".into(), json!(a.enabled));
        doc.insert("cron_schedule".into(), json!(a.cron_schedule));
        doc.insert(
            "attachment_format".into(),
            json!(a.attachment_format.map(|f| f.as_str())),
        );
        insert_entity(EntityKind::Alert, slug, Value::Object(doc));
    }

    // 10. Table Permissions
    for tp in &table_perms {
        let Some(group_name) = group_id_to_name.get(&tp.group_id) else {
            continue;
        };
        let Some(db_name) = db_id_to_name.get(&tp.database_id) else {
            continue;
        };
        let tbl_slug = if tp.table_name == "*" {
            "all_tables".to_string()
        } else {
            stable_slug(&tp.table_name)
        };
        let slug = format!(
            "{}__{}__{}",
            stable_slug(group_name),
            stable_slug(db_name),
            tbl_slug
        );
        insert_entity(
            EntityKind::TablePermission,
            slug.clone(),
            json!({
                "kind": "table_permission",
                "slug": slug,
                "group_name": group_name,
                "database_name": db_name,
                "table_name": tp.table_name,
                "access": tp.access.as_str(),
            }),
        );
    }

    // 11. Collection Permissions
    for (group_id, collection_id, access) in &col_perms {
        let Some(group_name) = group_id_to_name.get(group_id) else {
            continue;
        };
        let Some(col_slug) = col_id_to_slug.get(collection_id) else {
            continue;
        };
        let slug = format!("{}__{}", stable_slug(group_name), stable_slug(col_slug));
        insert_entity(
            EntityKind::CollectionPermission,
            slug.clone(),
            json!({
                "kind": "collection_permission",
                "slug": slug,
                "group_name": group_name,
                "collection_slug": col_slug,
                "access": access.as_str(),
            }),
        );
    }

    // 12. Row/Field Sandboxes
    for sb in &sandboxes {
        let Some(group_name) = group_id_to_name.get(&sb.group_id) else {
            continue;
        };
        let Some(db_name) = db_id_to_name.get(&sb.database_id) else {
            continue;
        };
        let slug = format!(
            "{}__{}__{}",
            stable_slug(group_name),
            stable_slug(db_name),
            stable_slug(&sb.table_name)
        );
        insert_entity(
            EntityKind::Sandbox,
            slug.clone(),
            json!({
                "kind": "sandbox",
                "slug": slug,
                "group_name": group_name,
                "database_name": db_name,
                "table_name": sb.table_name,
                "column_name": sb.column_name,
                "attribute_key": sb.attribute_key,
                "allowed_fields": sb.allowed_fields,
            }),
        );
    }

    // 13. Column PII Masking Policies
    for mp in &masking_policies {
        let Some(group_name) = group_id_to_name.get(&mp.group_id) else {
            continue;
        };
        let Some(db_name) = db_id_to_name.get(&mp.database_id) else {
            continue;
        };
        let slug = format!(
            "{}__{}__{}__{}",
            stable_slug(group_name),
            stable_slug(db_name),
            stable_slug(&mp.table_name),
            stable_slug(&mp.column_name)
        );
        insert_entity(
            EntityKind::MaskingPolicy,
            slug.clone(),
            json!({
                "kind": "masking_policy",
                "slug": slug,
                "group_name": group_name,
                "database_name": db_name,
                "table_name": mp.table_name,
                "column_name": mp.column_name,
                "strategy": mp.strategy.as_str(),
                "salt": mp.salt,
            }),
        );
    }

    Ok(tree)
}

/// Write a `SerializationTree` into `out_dir` as canonical deterministic YAML files with strict
/// path confinement and a sorted `manifest.yaml`. Removes stale `.yaml` files in managed subdirs.
pub fn write_serialization_tree_to_dir(
    tree: &SerializationTree,
    out_dir: &Path,
) -> Result<SerializeExportReport, QueryError> {
    fs::create_dir_all(out_dir)
        .map_err(|e| QueryError::Io(format!("failed to create export dir: {e}")))?;

    let desired_paths: BTreeSet<&str> = tree
        .entities
        .values()
        .map(|e| e.rel_path.as_str())
        .collect();

    // Remove stale `.yaml`/`.yml` files in managed subdirectories so re-exports accurately reflect deletions.
    for kind in EntityKind::all_ordered() {
        let prefix = kind.dir_prefix();
        let subdir = confine_catalog_path(out_dir, prefix)?;
        if subdir.is_dir() {
            let entries = fs::read_dir(&subdir)
                .map_err(|e| QueryError::Io(format!("failed to scan '{prefix}': {e}")))?;
            for entry in entries {
                let entry = entry.map_err(|e| QueryError::Io(e.to_string()))?;
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname.ends_with(".yaml") || fname.ends_with(".yml") {
                    let rel = format!("{prefix}/{fname}");
                    if !desired_paths.contains(rel.as_str()) {
                        let stale_full = confine_catalog_path(out_dir, &rel)?;
                        let _ = fs::remove_file(stale_full);
                    }
                }
            }
        }
    }

    let mut files_written: Vec<String> = Vec::with_capacity(tree.entities.len() + 1);
    let mut manifest_files: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for entity in tree.entities.values() {
        let safe_doc = strip_secrets_for_yaml(&entity.document);
        let full_path = confine_catalog_path(out_dir, &entity.rel_path)?;
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| QueryError::Io(format!("failed to create export subdir: {e}")))?;
        }
        let yaml_str = value_to_yaml(&safe_doc);
        fs::write(&full_path, yaml_str).map_err(|e| {
            QueryError::Io(format!("failed to write YAML '{}': {e}", entity.rel_path))
        })?;
        manifest_files
            .entry(entity.kind.as_str().to_string())
            .or_default()
            .push(entity.rel_path.clone());
        files_written.push(entity.rel_path.clone());
    }

    let counts = tree.counts_map();
    let manifest_doc = json!({
        "schema_version": tree.schema_version,
        "format": "metabase-rs-gitops-v2",
        "counts": counts,
        "files": manifest_files,
    });
    let manifest_path = confine_catalog_path(out_dir, "manifest.yaml")?;
    fs::write(&manifest_path, value_to_yaml(&manifest_doc))
        .map_err(|e| QueryError::Io(format!("failed to write manifest.yaml: {e}")))?;
    files_written.push("manifest.yaml".to_string());
    files_written.sort();

    Ok(SerializeExportReport {
        output_dir: out_dir.to_string_lossy().into_owned(),
        schema_version: tree.schema_version,
        total_entities: tree.entities.len(),
        counts,
        files_written,
    })
}

/// Export all collections, models, metrics, segments, cards, dashboards, alerts, and permission
/// rules from `catalog` into a canonical deterministic GitOps YAML directory tree.
pub fn serialize_export_to_dir(
    catalog: &Catalog,
    out_dir: &Path,
) -> Result<SerializeExportReport, QueryError> {
    let tree = snapshot_catalog_to_tree(catalog)?;
    write_serialization_tree_to_dir(&tree, out_dir)
}

// -----------------------------------------------------------------------------
// Load Canonical SerializationTree from Disk (Strictly Path-Confined)
// -----------------------------------------------------------------------------

fn collect_yaml_rel_paths_for_kind(
    root: &Path,
    manifest: Option<&Value>,
    kind: EntityKind,
) -> Result<Vec<String>, QueryError> {
    // Always validate any manifest-listed paths for strict path confinement (defending against `../` injection).
    if let Some(m) = manifest {
        if let Some(arr) = m
            .get("files")
            .and_then(|f| f.get(kind.as_str()))
            .and_then(Value::as_array)
        {
            for item in arr {
                let rel = item.as_str().ok_or_else(|| {
                    QueryError::Serialization(format!(
                        "manifest.yaml '{}' entry must be a string path",
                        kind.as_str()
                    ))
                })?;
                let _ = confine_catalog_path(root, rel)?;
            }
        }
    }

    let prefix = kind.dir_prefix();
    let subdir = confine_catalog_path(root, prefix)?;
    if !subdir.is_dir() {
        return Ok(Vec::new());
    }
    let mut rels = Vec::new();
    let entries = fs::read_dir(&subdir)
        .map_err(|e| QueryError::Io(format!("failed to read '{prefix}': {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| QueryError::Io(e.to_string()))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.ends_with(".yaml") || fname.ends_with(".yml") {
            let rel = format!("{prefix}/{fname}");
            let _ = confine_catalog_path(root, &rel)?;
            rels.push(rel);
        }
    }
    rels.sort();
    Ok(rels)
}

/// Load a `SerializationTree` from a GitOps YAML directory on disk with strict path confinement
/// (blocking `..` traversal, absolute paths, and symlink escapes).
pub fn load_serialization_tree_from_dir(in_dir: &Path) -> Result<SerializationTree, QueryError> {
    if !in_dir.is_dir() {
        return Err(QueryError::NotFound(format!(
            "serialization directory not found: {}",
            in_dir.display()
        )));
    }

    let manifest_path = confine_catalog_path(in_dir, "manifest.yaml")?;
    let manifest_val = if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| QueryError::Io(format!("failed to read manifest.yaml: {e}")))?;
        Some(yaml_to_value(&raw)?)
    } else {
        None
    };

    let schema_version = manifest_val
        .as_ref()
        .and_then(|m| m.get("schema_version"))
        .and_then(Value::as_u64)
        .unwrap_or(GITOPS_SCHEMA_VERSION);

    let mut tree = SerializationTree {
        schema_version,
        entities: BTreeMap::new(),
    };

    for kind in EntityKind::all_ordered() {
        for rel in collect_yaml_rel_paths_for_kind(in_dir, manifest_val.as_ref(), kind)? {
            let full = confine_catalog_path(in_dir, &rel)?;
            let raw = fs::read_to_string(&full)
                .map_err(|e| QueryError::Io(format!("failed to read '{rel}': {e}")))?;
            let doc = yaml_to_value(&raw)?;
            let Some(obj) = doc.as_object() else {
                return Err(QueryError::Serialization(format!(
                    "'{rel}' must contain a YAML mapping object"
                )));
            };
            if let Some(doc_kind) = obj.get("kind").and_then(Value::as_str) {
                if doc_kind != kind.as_str() {
                    return Err(QueryError::Serialization(format!(
                        "'{rel}' declares kind '{doc_kind}', expected '{}'",
                        kind.as_str()
                    )));
                }
            }
            let slug = obj
                .get("slug")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    Path::new(&rel)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(stable_slug)
                        .unwrap_or_else(|| "entity".to_string())
                });

            let key = SerializationEntityKey {
                kind,
                slug: slug.clone(),
            };
            if tree.entities.contains_key(&key) {
                return Err(QueryError::Serialization(format!(
                    "duplicate {} slug '{slug}' in '{rel}'",
                    kind.as_str()
                )));
            }
            tree.entities.insert(
                key,
                SerializedEntity {
                    kind,
                    slug,
                    rel_path: rel,
                    document: canonicalize_json(&doc),
                },
            );
        }
    }

    Ok(tree)
}

// -----------------------------------------------------------------------------
// Semantic Diff Engine (Added / Modified / Removed + Field-Level Deltas)
// -----------------------------------------------------------------------------

fn compute_field_diffs(prefix: &str, before: &Value, after: &Value, out: &mut Vec<FieldDiff>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(b_map), Value::Object(a_map)) => {
            let mut all_keys: BTreeSet<&String> = BTreeSet::new();
            all_keys.extend(b_map.keys());
            all_keys.extend(a_map.keys());
            for k in all_keys {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match (b_map.get(k), a_map.get(k)) {
                    (Some(bv), Some(av)) => compute_field_diffs(&path, bv, av, out),
                    (None, Some(av)) => out.push(FieldDiff {
                        path,
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => out.push(FieldDiff {
                        path,
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => out.push(FieldDiff {
            path: if prefix.is_empty() {
                "$".to_string()
            } else {
                prefix.to_string()
            },
            before: Some(before.clone()),
            after: Some(after.clone()),
        }),
    }
}

/// Compute deterministic semantic `Added` / `Modified` / `Removed` diffs between two canonical
/// `SerializationTree` snapshots (e.g. `current` -> `desired`, or `prod` -> `staging`).
pub fn diff_serialization_trees(
    current: &SerializationTree,
    desired: &SerializationTree,
    source_label: &str,
    target_label: &str,
) -> SerializationDiffReport {
    let mut all_keys: BTreeSet<&SerializationEntityKey> = BTreeSet::new();
    all_keys.extend(current.entities.keys());
    all_keys.extend(desired.entities.keys());

    let mut changes = Vec::new();
    let mut added = 0usize;
    let mut modified = 0usize;
    let mut removed = 0usize;
    let mut unchanged = 0usize;

    for key in all_keys {
        match (current.entities.get(key), desired.entities.get(key)) {
            (None, Some(after)) => {
                added += 1;
                changes.push(EntityDiff {
                    kind: key.kind,
                    slug: key.slug.clone(),
                    rel_path: after.rel_path.clone(),
                    change: DiffChangeKind::Added,
                    field_changes: Vec::new(),
                    before: None,
                    after: Some(after.document.clone()),
                });
            }
            (Some(before), None) => {
                removed += 1;
                changes.push(EntityDiff {
                    kind: key.kind,
                    slug: key.slug.clone(),
                    rel_path: before.rel_path.clone(),
                    change: DiffChangeKind::Removed,
                    field_changes: Vec::new(),
                    before: Some(before.document.clone()),
                    after: None,
                });
            }
            (Some(before), Some(after)) => {
                if before.document == after.document {
                    unchanged += 1;
                } else {
                    modified += 1;
                    let mut field_changes = Vec::new();
                    compute_field_diffs("", &before.document, &after.document, &mut field_changes);
                    changes.push(EntityDiff {
                        kind: key.kind,
                        slug: key.slug.clone(),
                        rel_path: after.rel_path.clone(),
                        change: DiffChangeKind::Modified,
                        field_changes,
                        before: Some(before.document.clone()),
                        after: Some(after.document.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    SerializationDiffReport {
        source_label: source_label.to_string(),
        target_label: target_label.to_string(),
        is_clean: changes.is_empty(),
        added,
        modified,
        removed,
        unchanged,
        changes,
    }
}

/// Diff two GitOps YAML directories on disk (`from_dir` -> `to_dir`).
pub fn serialize_diff_dirs(
    from_dir: &Path,
    to_dir: &Path,
) -> Result<SerializationDiffReport, QueryError> {
    let from_tree = load_serialization_tree_from_dir(from_dir)?;
    let to_tree = load_serialization_tree_from_dir(to_dir)?;
    Ok(diff_serialization_trees(
        &from_tree,
        &to_tree,
        &from_dir.to_string_lossy(),
        &to_dir.to_string_lossy(),
    ))
}

/// Diff a live `Catalog` against a desired GitOps YAML directory on disk.
pub fn serialize_diff_catalog_vs_dir(
    catalog: &Catalog,
    desired_dir: &Path,
) -> Result<SerializationDiffReport, QueryError> {
    let current = snapshot_catalog_to_tree(catalog)?;
    let desired = load_serialization_tree_from_dir(desired_dir)?;
    Ok(diff_serialization_trees(
        &current,
        &desired,
        "catalog",
        &desired_dir.to_string_lossy(),
    ))
}

/// Format a deterministic human-readable summary of a `SerializationDiffReport`.
pub fn format_diff_summary(report: &SerializationDiffReport) -> String {
    let mut out = format!(
        "GitOps Diff ({} -> {}): +{} added, ~{} modified, -{} removed, {} unchanged\n",
        report.source_label,
        report.target_label,
        report.added,
        report.modified,
        report.removed,
        report.unchanged
    );
    for c in &report.changes {
        let sym = match c.change {
            DiffChangeKind::Added => "+",
            DiffChangeKind::Modified => "~",
            DiffChangeKind::Removed => "-",
        };
        out.push_str(&format!(
            "  {sym} [{}] {} ({})\n",
            c.kind.as_str(),
            c.slug,
            c.rel_path
        ));
        for fd in &c.field_changes {
            out.push_str(&format!("      field `{}` changed\n", fd.path));
        }
    }
    out
}

// -----------------------------------------------------------------------------
// Pre-Flight Validation (Referential Integrity, Cycles, Schema & Bounds)
// -----------------------------------------------------------------------------

fn detect_cycle(adj: &BTreeMap<String, BTreeSet<String>>) -> Option<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        White,
        Gray,
        Black,
    }
    fn dfs(
        node: &str,
        adj: &BTreeMap<String, BTreeSet<String>>,
        colors: &mut BTreeMap<String, Color>,
    ) -> Option<String> {
        colors.insert(node.to_string(), Color::Gray);
        if let Some(neighbors) = adj.get(node) {
            for next in neighbors {
                match colors.get(next).copied().unwrap_or(Color::White) {
                    Color::Gray => return Some(format!("{node} -> {next}")),
                    Color::White => {
                        if let Some(cyc) = dfs(next, adj, colors) {
                            return Some(cyc);
                        }
                    }
                    Color::Black => {}
                }
            }
        }
        colors.insert(node.to_string(), Color::Black);
        None
    }
    let mut colors = BTreeMap::new();
    for node in adj.keys() {
        if colors.get(node).copied().unwrap_or(Color::White) == Color::White {
            if let Some(cyc) = dfs(node, adj, &mut colors) {
                return Some(cyc);
            }
        }
    }
    None
}

/// Validate every entity in `tree` (schema, bounds, definitions, referential integrity, and
/// cycle freedom) against the combined incoming + optional existing catalog state.
pub fn validate_serialization_tree(
    tree: &SerializationTree,
    existing_catalog: Option<&Catalog>,
) -> Vec<SerializationValidationError> {
    let mut errors = Vec::new();

    let mut known_dbs: BTreeSet<String> = BTreeSet::new();
    let mut known_groups: BTreeSet<String> = BTreeSet::new();
    let mut known_cols: BTreeSet<String> = BTreeSet::new();
    let mut known_segs: BTreeSet<String> = BTreeSet::new();
    let mut known_mets: BTreeSet<String> = BTreeSet::new();
    let mut known_cards: BTreeSet<String> = BTreeSet::new();

    if let Some(cat) = existing_catalog {
        if let Ok(existing_tree) = snapshot_catalog_to_tree(cat) {
            for ent in existing_tree.entities.values() {
                match ent.kind {
                    EntityKind::Database => {
                        if let Some(n) = ent.document.get("name").and_then(Value::as_str) {
                            known_dbs.insert(n.to_string());
                        }
                    }
                    EntityKind::Group => {
                        if let Some(n) = ent.document.get("name").and_then(Value::as_str) {
                            known_groups.insert(n.to_string());
                        }
                    }
                    EntityKind::Collection => {
                        if let Some(s) = ent.document.get("slug").and_then(Value::as_str) {
                            known_cols.insert(s.to_string());
                        }
                    }
                    EntityKind::Segment => {
                        known_segs.insert(ent.slug.clone());
                    }
                    EntityKind::Metric => {
                        known_mets.insert(ent.slug.clone());
                    }
                    EntityKind::Model | EntityKind::Card => {
                        known_cards.insert(ent.slug.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    // Collect all incoming entity names/slugs first.
    for ent in tree.entities.values() {
        match ent.kind {
            EntityKind::Database => {
                if let Some(n) = ent
                    .document
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    known_dbs.insert(n.to_string());
                } else {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "database missing non-empty 'name'".into(),
                    });
                }
                if let Some(eng) = ent.document.get("engine").and_then(Value::as_str) {
                    if let Err(err) = Dialect::from_name(eng) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("invalid database engine '{eng}': {err}"),
                        });
                    }
                } else {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "database missing 'engine'".into(),
                    });
                }
            }
            EntityKind::Group => {
                if let Some(n) = ent
                    .document
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    known_groups.insert(n.to_string());
                } else {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "group missing non-empty 'name'".into(),
                    });
                }
            }
            EntityKind::Collection => {
                let col_slug = ent
                    .document
                    .get("slug")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if col_slug.is_empty() {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "collection missing non-empty 'slug'".into(),
                    });
                } else {
                    known_cols.insert(col_slug.to_string());
                }
                if ent
                    .document
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "collection missing non-empty 'name'".into(),
                    });
                }
            }
            EntityKind::Segment => {
                known_segs.insert(ent.slug.clone());
            }
            EntityKind::Metric => {
                known_mets.insert(ent.slug.clone());
            }
            EntityKind::Model | EntityKind::Card => {
                known_cards.insert(ent.slug.clone());
            }
            _ => {}
        }
    }

    // Validate references, definitions, cycles, and constraints.
    let mut col_parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut model_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for ent in tree.entities.values() {
        let doc = &ent.document;
        match ent.kind {
            EntityKind::Collection => {
                if let Some(ps) = doc.get("parent_slug").and_then(Value::as_str) {
                    if !known_cols.contains(ps) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("collection references unknown parent_slug '{ps}'"),
                        });
                    }
                    let cs = doc
                        .get("slug")
                        .and_then(Value::as_str)
                        .unwrap_or(&ent.slug)
                        .to_string();
                    col_parents.entry(cs).or_default().insert(ps.to_string());
                }
            }
            EntityKind::Segment => {
                let db_name = doc
                    .get("database_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !known_dbs.contains(db_name) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("segment references unknown database_name '{db_name}'"),
                    });
                }
                if doc
                    .get("table_name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "segment missing non-empty 'table_name'".into(),
                    });
                }
                match doc.get("definition") {
                    Some(def) => {
                        if let Err(err) = validate_and_normalize_segment_definition(def) {
                            errors.push(SerializationValidationError {
                                rel_path: ent.rel_path.clone(),
                                message: format!("invalid segment definition: {err}"),
                            });
                        }
                    }
                    None => errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "segment missing 'definition'".into(),
                    }),
                }
            }
            EntityKind::Metric => {
                let db_name = doc
                    .get("database_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !known_dbs.contains(db_name) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("metric references unknown database_name '{db_name}'"),
                    });
                }
                if doc
                    .get("table_name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "metric missing non-empty 'table_name'".into(),
                    });
                }
                match doc.get("definition") {
                    Some(def) => {
                        if let Err(err) = validate_and_normalize_metric_definition(def) {
                            errors.push(SerializationValidationError {
                                rel_path: ent.rel_path.clone(),
                                message: format!("invalid metric definition: {err}"),
                            });
                        }
                        let mut deps = SlugDeps::default();
                        collect_slug_deps(def, &mut deps);
                        for s in &deps.segments {
                            if !known_segs.contains(s) {
                                errors.push(SerializationValidationError {
                                    rel_path: ent.rel_path.clone(),
                                    message: format!(
                                        "metric references unknown segment_slug '{s}'"
                                    ),
                                });
                            }
                        }
                        for m in &deps.metrics {
                            if !known_mets.contains(m) {
                                errors.push(SerializationValidationError {
                                    rel_path: ent.rel_path.clone(),
                                    message: format!("metric references unknown metric_slug '{m}'"),
                                });
                            }
                        }
                    }
                    None => errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "metric missing 'definition'".into(),
                    }),
                }
            }
            EntityKind::Model | EntityKind::Card => {
                if doc
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("{} missing non-empty 'name'", ent.kind.as_str()),
                    });
                }
                let db_name = doc
                    .get("database_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !known_dbs.contains(db_name) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!(
                            "{} references unknown database_name '{db_name}'",
                            ent.kind.as_str()
                        ),
                    });
                }
                if let Some(cs) = doc.get("collection_slug").and_then(Value::as_str) {
                    if !known_cols.contains(cs) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!(
                                "{} references unknown collection_slug '{cs}'",
                                ent.kind.as_str()
                            ),
                        });
                    }
                }
                match doc.get("dataset_query") {
                    Some(dq) if dq.is_object() => {
                        let mut deps = SlugDeps::default();
                        collect_slug_deps(dq, &mut deps);
                        for c in &deps.cards {
                            if !known_cards.contains(c) {
                                errors.push(SerializationValidationError {
                                    rel_path: ent.rel_path.clone(),
                                    message: format!(
                                        "{} references unknown card_slug '{c}'",
                                        ent.kind.as_str()
                                    ),
                                });
                            }
                        }
                        for s in &deps.segments {
                            if !known_segs.contains(s) {
                                errors.push(SerializationValidationError {
                                    rel_path: ent.rel_path.clone(),
                                    message: format!(
                                        "{} references unknown segment_slug '{s}'",
                                        ent.kind.as_str()
                                    ),
                                });
                            }
                        }
                        for m in &deps.metrics {
                            if !known_mets.contains(m) {
                                errors.push(SerializationValidationError {
                                    rel_path: ent.rel_path.clone(),
                                    message: format!(
                                        "{} references unknown metric_slug '{m}'",
                                        ent.kind.as_str()
                                    ),
                                });
                            }
                        }
                        if !deps.cards.is_empty() {
                            model_deps.insert(ent.slug.clone(), deps.cards);
                        }
                    }
                    _ => errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("{} missing object 'dataset_query'", ent.kind.as_str()),
                    }),
                }
            }
            EntityKind::Dashboard => {
                if doc
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: "dashboard missing non-empty 'name'".into(),
                    });
                }
                if let Some(cs) = doc.get("collection_slug").and_then(Value::as_str) {
                    if !known_cols.contains(cs) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("dashboard references unknown collection_slug '{cs}'"),
                        });
                    }
                }
                if let Some(dcs) = doc.get("dashcards").and_then(Value::as_array) {
                    for (idx, dc) in dcs.iter().enumerate() {
                        let cslug = dc.get("card_slug").and_then(Value::as_str).unwrap_or("");
                        if !known_cards.contains(cslug) {
                            errors.push(SerializationValidationError {
                                rel_path: ent.rel_path.clone(),
                                message: format!(
                                    "dashboard dashcards[{idx}] references unknown card_slug '{cslug}'"
                                ),
                            });
                        }
                    }
                }
            }
            EntityKind::Alert => {
                let cslug = doc.get("card_slug").and_then(Value::as_str).unwrap_or("");
                if !known_cards.contains(cslug) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("alert references unknown card_slug '{cslug}'"),
                    });
                }
                if let Some(cond) = doc.get("condition").and_then(Value::as_str) {
                    if let Err(err) = AlertConditionType::from_str_kind(cond) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("invalid alert condition '{cond}': {err}"),
                        });
                    }
                }
                if let Some(cmp) = doc.get("goal_comparison").and_then(Value::as_str) {
                    match GoalComparison::from_str_cmp(cmp) {
                        Ok(GoalComparison::Between) => {
                            let lo = doc.get("goal_value").and_then(Value::as_f64);
                            let hi = doc.get("goal_upper_value").and_then(Value::as_f64);
                            if let (Some(l), Some(h)) = (lo, hi) {
                                if l > h {
                                    errors.push(SerializationValidationError {
                                        rel_path: ent.rel_path.clone(),
                                        message: format!(
                                            "alert between bounds invalid: goal_value ({l}) > goal_upper_value ({h})"
                                        ),
                                    });
                                }
                            } else {
                                errors.push(SerializationValidationError {
                                    rel_path: ent.rel_path.clone(),
                                    message: "alert 'between' requires both goal_value and goal_upper_value".into(),
                                });
                            }
                        }
                        Ok(_) => {}
                        Err(err) => errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("invalid alert goal_comparison '{cmp}': {err}"),
                        }),
                    }
                }
                if let Some(am) = doc.get("anomaly_method").and_then(Value::as_str) {
                    if let Err(err) = AnomalyMethod::from_str_method(am) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("invalid anomaly_method '{am}': {err}"),
                        });
                    }
                }
                if let Some(ct) = doc.get("channel_type").and_then(Value::as_str) {
                    if let Err(err) = AlertChannelType::from_str_channel(ct) {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("invalid channel_type '{ct}': {err}"),
                        });
                    }
                }
            }
            EntityKind::TablePermission => {
                let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
                let d = doc
                    .get("database_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let a = doc.get("access").and_then(Value::as_str).unwrap_or("");
                if !known_groups.contains(g) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("table_permission references unknown group '{g}'"),
                    });
                }
                if !known_dbs.contains(d) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("table_permission references unknown database '{d}'"),
                    });
                }
                if let Err(err) = PermissionLevel::from_str_level(a) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("invalid table_permission access '{a}': {err}"),
                    });
                }
            }
            EntityKind::CollectionPermission => {
                let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
                let c = doc
                    .get("collection_slug")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let a = doc.get("access").and_then(Value::as_str).unwrap_or("");
                if !known_groups.contains(g) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("collection_permission references unknown group '{g}'"),
                    });
                }
                if !known_cols.contains(c) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!(
                            "collection_permission references unknown collection_slug '{c}'"
                        ),
                    });
                }
                if let Err(err) = PermissionLevel::from_str_level(a) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("invalid collection_permission access '{a}': {err}"),
                    });
                }
            }
            EntityKind::Sandbox => {
                let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
                let d = doc
                    .get("database_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !known_groups.contains(g) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("sandbox references unknown group '{g}'"),
                    });
                }
                if !known_dbs.contains(d) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("sandbox references unknown database '{d}'"),
                    });
                }
                for req_field in ["table_name", "column_name", "attribute_key"] {
                    if doc
                        .get(req_field)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("sandbox missing non-empty '{req_field}'"),
                        });
                    }
                }
            }
            EntityKind::MaskingPolicy => {
                let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
                let d = doc
                    .get("database_name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = doc.get("strategy").and_then(Value::as_str).unwrap_or("");
                if !known_groups.contains(g) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("masking_policy references unknown group '{g}'"),
                    });
                }
                if !known_dbs.contains(d) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("masking_policy references unknown database '{d}'"),
                    });
                }
                if let Err(err) = MaskingStrategy::from_str_strategy(s) {
                    errors.push(SerializationValidationError {
                        rel_path: ent.rel_path.clone(),
                        message: format!("invalid masking_policy strategy '{s}': {err}"),
                    });
                }
                for req_field in ["table_name", "column_name"] {
                    if doc
                        .get(req_field)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        errors.push(SerializationValidationError {
                            rel_path: ent.rel_path.clone(),
                            message: format!("masking_policy missing non-empty '{req_field}'"),
                        });
                    }
                }
            }
            EntityKind::Database | EntityKind::Group => {}
        }
    }

    if let Some(cyc) = detect_cycle(&col_parents) {
        errors.push(SerializationValidationError {
            rel_path: "collections".into(),
            message: format!("cyclic collection parent hierarchy detected: {cyc}"),
        });
    }
    if let Some(cyc) = detect_cycle(&model_deps) {
        errors.push(SerializationValidationError {
            rel_path: "models".into(),
            message: format!("cyclic model/card dependency detected: {cyc}"),
        });
    }

    errors
}

// -----------------------------------------------------------------------------
// Transactional Idempotent Apply & Dry-Run with Atomic SAVEPOINT Rollback
// -----------------------------------------------------------------------------

/// Apply a canonical GitOps YAML directory tree to `catalog` inside a SQLite `SAVEPOINT`.
///
/// - Performs full pre-flight validation (path confinement, schema, bounds, referential integrity,
///   and cycle detection) BEFORE mutating any rows.
/// - On ANY validation or execution error, automatically rolls back the entire `SAVEPOINT` so
///   zero partial state is ever committed.
/// - When `options.dry_run` is true, runs the complete apply inside the `SAVEPOINT` to verify
///   every DB constraint, then unconditionally rolls back and returns the exact plan/diff report.
/// - 100% idempotent: applying the same tree twice yields 0 changes on the second pass.
pub fn serialize_apply_from_dir(
    catalog: &Catalog,
    in_dir: &Path,
    options: SerializeApplyOptions,
) -> Result<SerializeApplyReport, QueryError> {
    let incoming = load_serialization_tree_from_dir(in_dir)?;
    let current = snapshot_catalog_to_tree(catalog)?;

    let validation_errors = validate_serialization_tree(&incoming, Some(catalog));
    if !validation_errors.is_empty() {
        let joined: Vec<String> = validation_errors
            .iter()
            .map(|e| format!("{}: {}", e.rel_path, e.message))
            .collect();
        return Err(QueryError::Serialization(format!(
            "GitOps validation failed ({} error(s); transaction rolled back): {}",
            validation_errors.len(),
            joined.join("; ")
        )));
    }

    let diff = diff_serialization_trees(&current, &incoming, "catalog", &in_dir.to_string_lossy());

    let (created, updated, pruned, id_maps) =
        catalog.with_savepoint("metabase_gitops_apply", options.dry_run, || {
            apply_tree_inner(catalog, &incoming, &diff, options.prune)
        })?;

    Ok(SerializeApplyReport {
        input_dir: in_dir.to_string_lossy().into_owned(),
        dry_run: options.dry_run,
        applied: !options.dry_run,
        rolled_back: options.dry_run,
        created,
        updated,
        pruned,
        unchanged: diff.unchanged,
        diff,
        id_maps,
    })
}

type ApplyInnerOutcome = (usize, usize, usize, BTreeMap<String, BTreeMap<String, i64>>);

fn entities_of_kind(tree: &SerializationTree, kind: EntityKind) -> Vec<&SerializedEntity> {
    tree.entities.values().filter(|e| e.kind == kind).collect()
}

fn apply_tree_inner(
    catalog: &Catalog,
    tree: &SerializationTree,
    diff: &SerializationDiffReport,
    prune: bool,
) -> Result<ApplyInnerOutcome, QueryError> {
    let mut created = 0usize;
    let mut updated = 0usize;
    let mut pruned = 0usize;
    let modified_keys: BTreeSet<(EntityKind, String)> = diff
        .changes
        .iter()
        .filter(|c| c.change == DiffChangeKind::Modified)
        .map(|c| (c.kind, c.slug.clone()))
        .collect();
    let added_keys: BTreeSet<(EntityKind, String)> = diff
        .changes
        .iter()
        .filter(|c| c.change == DiffChangeKind::Added)
        .map(|c| (c.kind, c.slug.clone()))
        .collect();

    let mut db_name_to_id: BTreeMap<String, i64> = catalog
        .list_databases()?
        .into_iter()
        .map(|d| (d.name, d.id))
        .collect();
    let mut group_name_to_id: BTreeMap<String, i64> = catalog
        .list_groups()?
        .into_iter()
        .map(|g| (g.name, g.id))
        .collect();
    let mut col_slug_to_id: BTreeMap<String, i64> = catalog
        .list_collections()?
        .into_iter()
        .filter(|c| c.owner_id.is_none())
        .map(|c| (c.slug, c.id))
        .collect();
    let mut seg_slug_to_id: BTreeMap<String, i64> = BTreeMap::new();
    let mut met_slug_to_id: BTreeMap<String, i64> = BTreeMap::new();
    let mut card_slug_to_id: BTreeMap<String, i64> = BTreeMap::new();
    let mut dash_slug_to_id: BTreeMap<String, i64> = BTreeMap::new();

    // Pre-populate existing slug->ID mappings so partial updates resolve cleanly.
    if let Ok(existing_segs) = catalog.list_segments(None, None, false) {
        let mut used = BTreeSet::new();
        for s in existing_segs {
            seg_slug_to_id.insert(assign_unique_slug(&s.name, &mut used), s.id);
        }
    }
    if let Ok(existing_mets) = catalog.list_metrics(None, None, false) {
        let mut used = BTreeSet::new();
        for m in existing_mets {
            met_slug_to_id.insert(assign_unique_slug(&m.name, &mut used), m.id);
        }
    }
    if let Ok(existing_cards) = catalog.list_cards(None) {
        let mut used = BTreeSet::new();
        for c in existing_cards {
            card_slug_to_id.insert(assign_unique_slug(&c.name, &mut used), c.id);
        }
    }

    // 1. Databases
    for ent in entities_of_kind(tree, EntityKind::Database) {
        let doc = &ent.document;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("").trim();
        let engine = doc
            .get("engine")
            .and_then(Value::as_str)
            .unwrap_or("sqlite")
            .trim()
            .to_ascii_lowercase();
        let existed = db_name_to_id.contains_key(name);
        let details = doc.get("details").cloned().unwrap_or_else(|| json!({}));
        let path = doc
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(":memory:");

        let rec = match engine.as_str() {
            "postgres" | "postgresql" | "pg" => {
                let cfg = PostgresConfig {
                    host: details
                        .get("host")
                        .and_then(Value::as_str)
                        .unwrap_or("127.0.0.1")
                        .to_string(),
                    port: details
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(5432),
                    dbname: details
                        .get("dbname")
                        .and_then(Value::as_str)
                        .unwrap_or("postgres")
                        .to_string(),
                    user: details
                        .get("user")
                        .and_then(Value::as_str)
                        .unwrap_or("postgres")
                        .to_string(),
                    password: String::new(),
                    sslmode: details
                        .get("sslmode")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                };
                catalog.register_postgres_database(name, &cfg)?
            }
            "sqlite" | "sqlite3" => catalog.register_sqlite_database(name, path)?,
            other => catalog.register_warehouse_database(name, other, path, &details)?,
        };
        db_name_to_id.insert(rec.name.clone(), rec.id);
        if !existed {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::Database, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 2. Permission groups
    for ent in entities_of_kind(tree, EntityKind::Group) {
        let name = ent
            .document
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let (grp, was_created) = catalog.ensure_group(name)?;
        group_name_to_id.insert(grp.name.clone(), grp.id);
        if was_created {
            created += 1;
        }
    }

    // 3. Collections (topological parent-first order)
    let mut pending_cols: Vec<&SerializedEntity> = entities_of_kind(tree, EntityKind::Collection);
    for _pass in 0..=pending_cols.len() {
        if pending_cols.is_empty() {
            break;
        }
        let mut remaining = Vec::new();
        let mut progressed = false;
        for ent in pending_cols {
            let doc = &ent.document;
            let parent_slug = doc.get("parent_slug").and_then(Value::as_str);
            if let Some(ps) = parent_slug {
                if !col_slug_to_id.contains_key(ps) {
                    remaining.push(ent);
                    continue;
                }
            }
            let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
            let slug = doc.get("slug").and_then(Value::as_str).unwrap_or(&ent.slug);
            let desc = doc.get("description").and_then(Value::as_str);
            let color = doc.get("color").and_then(Value::as_str);
            let parent_id = parent_slug.and_then(|ps| col_slug_to_id.get(ps).copied());
            let (rec, was_created) =
                catalog.upsert_collection_by_slug(name, slug, desc, color, parent_id)?;
            col_slug_to_id.insert(rec.slug.clone(), rec.id);
            if was_created {
                created += 1;
            } else if modified_keys.contains(&(EntityKind::Collection, ent.slug.clone())) {
                updated += 1;
            }
            progressed = true;
        }
        pending_cols = remaining;
        if !progressed && !pending_cols.is_empty() {
            return Err(QueryError::Serialization(
                "failed to topologically resolve collection parent_slug hierarchy".into(),
            ));
        }
    }

    // 4. Semantic Segments
    for ent in entities_of_kind(tree, EntityKind::Segment) {
        let doc = &ent.document;
        let db_name = doc
            .get("database_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let db_id = db_name_to_id.get(db_name).copied().ok_or_else(|| {
            QueryError::Serialization(format!("unknown database '{db_name}' for segment"))
        })?;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
        let desc = doc
            .get("description")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let tbl = doc
            .get("table_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let def = doc.get("definition").cloned().unwrap_or_else(|| json!({}));
        let (rec, was_created) = catalog.upsert_segment_by_identity(
            &CreateSegmentInput {
                name: name.to_string(),
                description: desc,
                database_id: Some(db_id),
                table_name: Some(tbl),
                table_id: None,
                definition: def,
            },
            None,
        )?;
        seg_slug_to_id.insert(ent.slug.clone(), rec.id);
        if was_created {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::Segment, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 5. Semantic Metrics (topological order for metric -> metric and metric -> segment references)
    let mut pending_metrics: Vec<&SerializedEntity> = entities_of_kind(tree, EntityKind::Metric);
    for _pass in 0..=pending_metrics.len() {
        if pending_metrics.is_empty() {
            break;
        }
        let mut remaining = Vec::new();
        let mut progressed = false;
        for ent in pending_metrics {
            let doc = &ent.document;
            let raw_def = doc.get("definition").cloned().unwrap_or_else(|| json!({}));
            let mut deps = SlugDeps::default();
            collect_slug_deps(&raw_def, &mut deps);
            if deps.metrics.iter().any(|m| !met_slug_to_id.contains_key(m)) {
                remaining.push(ent);
                continue;
            }
            let db_name = doc
                .get("database_name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let db_id = db_name_to_id.get(db_name).copied().ok_or_else(|| {
                QueryError::Serialization(format!("unknown database '{db_name}' for metric"))
            })?;
            let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
            let desc = doc
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let tbl = doc
                .get("table_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let resolved_def = rewrite_slugs_to_ids(
                &raw_def,
                &card_slug_to_id,
                &seg_slug_to_id,
                &met_slug_to_id,
                None,
            )?;
            let (rec, was_created) = catalog.upsert_metric_by_identity(
                &CreateMetricInput {
                    name: name.to_string(),
                    description: desc,
                    database_id: Some(db_id),
                    table_name: Some(tbl),
                    table_id: None,
                    definition: resolved_def,
                },
                None,
            )?;
            met_slug_to_id.insert(ent.slug.clone(), rec.id);
            if was_created {
                created += 1;
            } else if modified_keys.contains(&(EntityKind::Metric, ent.slug.clone())) {
                updated += 1;
            }
            progressed = true;
        }
        pending_metrics = remaining;
        if !progressed && !pending_metrics.is_empty() {
            return Err(QueryError::Serialization(
                "unresolved or cyclic metric dependencies during apply".into(),
            ));
        }
    }

    // 6. Models (topological order for model -> model CTE dependencies)
    let mut pending_models: Vec<&SerializedEntity> = entities_of_kind(tree, EntityKind::Model);
    for _pass in 0..=pending_models.len() {
        if pending_models.is_empty() {
            break;
        }
        let mut remaining = Vec::new();
        let mut progressed = false;
        for ent in pending_models {
            let raw_dq = ent
                .document
                .get("dataset_query")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let mut deps = SlugDeps::default();
            collect_slug_deps(&raw_dq, &mut deps);
            if deps.cards.iter().any(|c| !card_slug_to_id.contains_key(c)) {
                remaining.push(ent);
                continue;
            }
            let (rec, was_created) = upsert_serialized_card(
                catalog,
                ent,
                true,
                &db_name_to_id,
                &col_slug_to_id,
                &card_slug_to_id,
                &seg_slug_to_id,
                &met_slug_to_id,
            )?;
            card_slug_to_id.insert(ent.slug.clone(), rec.id);
            if was_created {
                created += 1;
            } else if modified_keys.contains(&(EntityKind::Model, ent.slug.clone())) {
                updated += 1;
            }
            progressed = true;
        }
        pending_models = remaining;
        if !progressed && !pending_models.is_empty() {
            return Err(QueryError::Serialization(
                "unresolved or cyclic model dependencies during apply".into(),
            ));
        }
    }

    // 7. Cards
    for ent in entities_of_kind(tree, EntityKind::Card) {
        let (rec, was_created) = upsert_serialized_card(
            catalog,
            ent,
            false,
            &db_name_to_id,
            &col_slug_to_id,
            &card_slug_to_id,
            &seg_slug_to_id,
            &met_slug_to_id,
        )?;
        card_slug_to_id.insert(ent.slug.clone(), rec.id);
        if was_created {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::Card, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 8. Dashboards
    for ent in entities_of_kind(tree, EntityKind::Dashboard) {
        let doc = &ent.document;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
        let desc = doc
            .get("description")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let col_id = doc
            .get("collection_slug")
            .and_then(Value::as_str)
            .and_then(|s| col_slug_to_id.get(s).copied());
        let parameters = doc
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let (dash, was_created) = catalog.upsert_dashboard_by_identity(
            &CreateDashboardInput {
                name: name.to_string(),
                description: desc,
                collection_id: col_id,
                parameters,
            },
            None,
        )?;
        dash_slug_to_id.insert(ent.slug.clone(), dash.id);
        let mut dc_inputs = Vec::new();
        if let Some(dcs) = doc.get("dashcards").and_then(Value::as_array) {
            for dc in dcs {
                let cslug = dc.get("card_slug").and_then(Value::as_str).unwrap_or("");
                let cid = card_slug_to_id.get(cslug).copied().ok_or_else(|| {
                    QueryError::Serialization(format!(
                        "dashboard '{}' references unknown card_slug '{cslug}'",
                        ent.slug
                    ))
                })?;
                let mappings: Vec<ParameterMapping> = dc
                    .get("parameter_mappings")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|pm| {
                                let pid = pm.get("parameter_id").and_then(Value::as_str)?;
                                let target = pm.get("target").cloned()?;
                                let mapped_cid = pm
                                    .get("card_slug")
                                    .and_then(Value::as_str)
                                    .and_then(|s| card_slug_to_id.get(s).copied());
                                Some(ParameterMapping {
                                    parameter_id: pid.to_string(),
                                    card_id: mapped_cid,
                                    target,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                dc_inputs.push(AddDashcardInput {
                    card_id: cid,
                    row: dc.get("row").and_then(Value::as_i64).unwrap_or(0),
                    col: dc.get("col").and_then(Value::as_i64).unwrap_or(0),
                    size_x: dc.get("size_x").and_then(Value::as_i64).unwrap_or(6),
                    size_y: dc.get("size_y").and_then(Value::as_i64).unwrap_or(4),
                    parameter_mappings: mappings,
                    visualization_settings: dc
                        .get("visualization_settings")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                });
            }
        }
        catalog.replace_dashboard_cards(dash.id, &dc_inputs)?;
        if was_created {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::Dashboard, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 9. Alerts
    for ent in entities_of_kind(tree, EntityKind::Alert) {
        let doc = &ent.document;
        let cslug = doc.get("card_slug").and_then(Value::as_str).unwrap_or("");
        let cid = card_slug_to_id.get(cslug).copied().ok_or_else(|| {
            QueryError::Serialization(format!(
                "alert '{}' references unknown card_slug '{cslug}'",
                ent.slug
            ))
        })?;
        let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
        let condition = AlertConditionType::from_str_kind(
            doc.get("condition")
                .and_then(Value::as_str)
                .unwrap_or("rows"),
        )?;
        let goal_comparison = GoalComparison::from_str_cmp(
            doc.get("goal_comparison")
                .and_then(Value::as_str)
                .unwrap_or("above_or_equal"),
        )?;
        let anomaly_method = match doc.get("anomaly_method").and_then(Value::as_str) {
            Some(raw) => Some(AnomalyMethod::from_str_method(raw)?),
            None => None,
        };
        let channel_type = AlertChannelType::from_str_channel(
            doc.get("channel_type")
                .and_then(Value::as_str)
                .unwrap_or("webhook"),
        )?;
        let attachment_format = match doc.get("attachment_format").and_then(Value::as_str) {
            Some(raw) => Some(AlertAttachmentFormat::from_str_format(raw)?),
            None => None,
        };
        let pii_columns = doc
            .get("pii_columns")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let (_, was_created) = catalog.upsert_alert_by_identity(
            &CreateAlertInput {
                name: name.to_string(),
                card_id: cid,
                condition,
                goal_value: doc.get("goal_value").and_then(Value::as_f64),
                goal_upper_value: doc.get("goal_upper_value").and_then(Value::as_f64),
                goal_comparison,
                anomaly_method,
                rolling_window: doc
                    .get("rolling_window")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok()),
                cooldown_secs: doc.get("cooldown_secs").and_then(Value::as_i64),
                group_by_column: doc
                    .get("group_by_column")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                metric_column: doc
                    .get("metric_column")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                pii_columns,
                channel_type,
                channel_target: doc
                    .get("channel_target")
                    .and_then(Value::as_str)
                    .unwrap_or("mock://webhook")
                    .to_string(),
                enabled: doc.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                cron_schedule: doc
                    .get("cron_schedule")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                attachment_format,
            },
            None,
        )?;
        if was_created {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::Alert, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 10. Table Permissions
    for ent in entities_of_kind(tree, EntityKind::TablePermission) {
        let doc = &ent.document;
        let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
        let d = doc
            .get("database_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tbl = doc.get("table_name").and_then(Value::as_str).unwrap_or("*");
        let access = PermissionLevel::from_str_level(
            doc.get("access").and_then(Value::as_str).unwrap_or("deny"),
        )?;
        let gid = group_name_to_id.get(g).copied().ok_or_else(|| {
            QueryError::Serialization(format!("table_permission unknown group '{g}'"))
        })?;
        let did = db_name_to_id.get(d).copied().ok_or_else(|| {
            QueryError::Serialization(format!("table_permission unknown database '{d}'"))
        })?;
        catalog.set_table_permission(gid, did, tbl, access)?;
        if added_keys.contains(&(EntityKind::TablePermission, ent.slug.clone())) {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::TablePermission, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 11. Collection Permissions
    for ent in entities_of_kind(tree, EntityKind::CollectionPermission) {
        let doc = &ent.document;
        let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
        let cs = doc
            .get("collection_slug")
            .and_then(Value::as_str)
            .unwrap_or("");
        let access = PermissionLevel::from_str_level(
            doc.get("access").and_then(Value::as_str).unwrap_or("deny"),
        )?;
        let gid = group_name_to_id.get(g).copied().ok_or_else(|| {
            QueryError::Serialization(format!("collection_permission unknown group '{g}'"))
        })?;
        let cid = col_slug_to_id.get(cs).copied().ok_or_else(|| {
            QueryError::Serialization(format!("collection_permission unknown collection '{cs}'"))
        })?;
        catalog.set_collection_permission(gid, cid, access)?;
        if added_keys.contains(&(EntityKind::CollectionPermission, ent.slug.clone())) {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::CollectionPermission, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 12. Sandboxes
    for ent in entities_of_kind(tree, EntityKind::Sandbox) {
        let doc = &ent.document;
        let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
        let d = doc
            .get("database_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let gid = group_name_to_id
            .get(g)
            .copied()
            .ok_or_else(|| QueryError::Serialization(format!("sandbox unknown group '{g}'")))?;
        let did = db_name_to_id
            .get(d)
            .copied()
            .ok_or_else(|| QueryError::Serialization(format!("sandbox unknown database '{d}'")))?;
        let allowed_fields = doc
            .get("allowed_fields")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            });
        catalog.set_table_sandbox(&TableSandboxPolicy {
            group_id: gid,
            database_id: did,
            table_name: doc
                .get("table_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            column_name: doc
                .get("column_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            attribute_key: doc
                .get("attribute_key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            allowed_fields,
        })?;
        if added_keys.contains(&(EntityKind::Sandbox, ent.slug.clone())) {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::Sandbox, ent.slug.clone())) {
            updated += 1;
        }
    }

    // 13. Column PII Masking Policies
    for ent in entities_of_kind(tree, EntityKind::MaskingPolicy) {
        let doc = &ent.document;
        let g = doc.get("group_name").and_then(Value::as_str).unwrap_or("");
        let d = doc
            .get("database_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let gid = group_name_to_id.get(g).copied().ok_or_else(|| {
            QueryError::Serialization(format!("masking_policy unknown group '{g}'"))
        })?;
        let did = db_name_to_id.get(d).copied().ok_or_else(|| {
            QueryError::Serialization(format!("masking_policy unknown database '{d}'"))
        })?;
        let strategy = MaskingStrategy::from_str_strategy(
            doc.get("strategy").and_then(Value::as_str).unwrap_or(""),
        )?;
        catalog.set_column_masking_policy(&ColumnMaskingPolicy {
            group_id: gid,
            database_id: did,
            table_name: doc
                .get("table_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            column_name: doc
                .get("column_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            strategy,
            salt: doc
                .get("salt")
                .and_then(Value::as_str)
                .map(ToString::to_string),
        })?;
        if added_keys.contains(&(EntityKind::MaskingPolicy, ent.slug.clone())) {
            created += 1;
        } else if modified_keys.contains(&(EntityKind::MaskingPolicy, ent.slug.clone())) {
            updated += 1;
        }
    }

    // Optional Prune pass (reverse dependency order for Removed entities).
    if prune {
        let mut removed: Vec<&EntityDiff> = diff
            .changes
            .iter()
            .filter(|c| c.change == DiffChangeKind::Removed)
            .collect();
        removed.sort_by(|a, b| b.kind.cmp(&a.kind).then_with(|| a.slug.cmp(&b.slug)));

        for rem in removed {
            let Some(before) = &rem.before else {
                continue;
            };
            match rem.kind {
                EntityKind::MaskingPolicy => {
                    if let (Some(g), Some(d), Some(t), Some(c)) = (
                        before.get("group_name").and_then(Value::as_str),
                        before.get("database_name").and_then(Value::as_str),
                        before.get("table_name").and_then(Value::as_str),
                        before.get("column_name").and_then(Value::as_str),
                    ) {
                        if let (Some(&gid), Some(&did)) =
                            (group_name_to_id.get(g), db_name_to_id.get(d))
                        {
                            if catalog.delete_column_masking_policy(gid, did, t, c)? {
                                pruned += 1;
                            }
                        }
                    }
                }
                EntityKind::Sandbox => {
                    if let (Some(g), Some(d), Some(t)) = (
                        before.get("group_name").and_then(Value::as_str),
                        before.get("database_name").and_then(Value::as_str),
                        before.get("table_name").and_then(Value::as_str),
                    ) {
                        if let (Some(&gid), Some(&did)) =
                            (group_name_to_id.get(g), db_name_to_id.get(d))
                        {
                            if catalog.delete_table_sandbox(gid, did, t)? {
                                pruned += 1;
                            }
                        }
                    }
                }
                EntityKind::CollectionPermission => {
                    if let (Some(g), Some(cs)) = (
                        before.get("group_name").and_then(Value::as_str),
                        before.get("collection_slug").and_then(Value::as_str),
                    ) {
                        if let (Some(&gid), Some(&cid)) =
                            (group_name_to_id.get(g), col_slug_to_id.get(cs))
                        {
                            if catalog.delete_collection_permission(gid, cid)? {
                                pruned += 1;
                            }
                        }
                    }
                }
                EntityKind::TablePermission => {
                    if let (Some(g), Some(d), Some(t)) = (
                        before.get("group_name").and_then(Value::as_str),
                        before.get("database_name").and_then(Value::as_str),
                        before.get("table_name").and_then(Value::as_str),
                    ) {
                        if let (Some(&gid), Some(&did)) =
                            (group_name_to_id.get(g), db_name_to_id.get(d))
                        {
                            if catalog.delete_table_permission(gid, did, t)? {
                                pruned += 1;
                            }
                        }
                    }
                }
                EntityKind::Alert => {
                    if let Some(name) = before.get("name").and_then(Value::as_str) {
                        if let Some(a) = catalog.list_alerts()?.into_iter().find(|a| a.name == name)
                        {
                            catalog.delete_alert(a.id)?;
                            pruned += 1;
                        }
                    }
                }
                EntityKind::Dashboard => {
                    if let Some(name) = before.get("name").and_then(Value::as_str) {
                        if let Some(d) = catalog
                            .list_dashboards()?
                            .into_iter()
                            .find(|d| d.name == name)
                        {
                            catalog.delete_dashboard(d.id)?;
                            pruned += 1;
                        }
                    }
                }
                EntityKind::Card | EntityKind::Model => {
                    if let Some(name) = before.get("name").and_then(Value::as_str) {
                        let expect_model = rem.kind == EntityKind::Model;
                        if let Some(c) = catalog
                            .list_cards(None)?
                            .into_iter()
                            .find(|c| c.name == name && c.is_model == expect_model)
                        {
                            catalog.delete_card(c.id)?;
                            pruned += 1;
                        }
                    }
                }
                EntityKind::Metric => {
                    if let (Some(d), Some(name)) = (
                        before.get("database_name").and_then(Value::as_str),
                        before.get("name").and_then(Value::as_str),
                    ) {
                        if let Some(&did) = db_name_to_id.get(d) {
                            if let Ok(m) = catalog.get_metric_by_name(did, name) {
                                catalog.delete_metric(m.id)?;
                                pruned += 1;
                            }
                        }
                    }
                }
                EntityKind::Segment => {
                    if let (Some(d), Some(name)) = (
                        before.get("database_name").and_then(Value::as_str),
                        before.get("name").and_then(Value::as_str),
                    ) {
                        if let Some(&did) = db_name_to_id.get(d) {
                            if let Ok(s) = catalog.get_segment_by_name(did, name) {
                                catalog.delete_segment(s.id)?;
                                pruned += 1;
                            }
                        }
                    }
                }
                EntityKind::Collection => {
                    if let Some(cs) = before.get("slug").and_then(Value::as_str) {
                        if let Some(&cid) = col_slug_to_id.get(cs) {
                            catalog.delete_collection(cid)?;
                            pruned += 1;
                        }
                    }
                }
                EntityKind::Database | EntityKind::Group => {}
            }
        }
    }

    let mut id_maps = BTreeMap::new();
    id_maps.insert("databases".to_string(), db_name_to_id);
    id_maps.insert("collections".to_string(), col_slug_to_id);
    id_maps.insert("segments".to_string(), seg_slug_to_id);
    id_maps.insert("metrics".to_string(), met_slug_to_id);
    id_maps.insert("cards".to_string(), card_slug_to_id);
    id_maps.insert("dashboards".to_string(), dash_slug_to_id);

    Ok((created, updated, pruned, id_maps))
}

#[allow(clippy::too_many_arguments)]
fn upsert_serialized_card(
    catalog: &Catalog,
    ent: &SerializedEntity,
    is_model: bool,
    db_name_to_id: &BTreeMap<String, i64>,
    col_slug_to_id: &BTreeMap<String, i64>,
    card_slug_to_id: &BTreeMap<String, i64>,
    seg_slug_to_id: &BTreeMap<String, i64>,
    met_slug_to_id: &BTreeMap<String, i64>,
) -> Result<(CardRecord, bool), QueryError> {
    let doc = &ent.document;
    let name = doc.get("name").and_then(Value::as_str).unwrap_or("");
    let desc = doc
        .get("description")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let db_name = doc
        .get("database_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let db_id = db_name_to_id.get(db_name).copied().ok_or_else(|| {
        QueryError::Serialization(format!(
            "unknown database_name '{db_name}' for {} '{}'",
            ent.kind.as_str(),
            ent.slug
        ))
    })?;
    let col_id = doc
        .get("collection_slug")
        .and_then(Value::as_str)
        .and_then(|s| col_slug_to_id.get(s).copied());
    let display = doc
        .get("display")
        .and_then(Value::as_str)
        .unwrap_or("table")
        .to_string();
    let viz = doc
        .get("visualization_settings")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let raw_query = doc
        .get("dataset_query")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let resolved_query = rewrite_slugs_to_ids(
        &raw_query,
        card_slug_to_id,
        seg_slug_to_id,
        met_slug_to_id,
        Some(db_id),
    )?;
    catalog.upsert_card_by_identity(
        &CreateCardInput {
            name: name.to_string(),
            description: desc,
            database_id: Some(db_id),
            collection_id: col_id,
            dataset_query: resolved_query,
            display,
            visualization_settings: viz,
            is_model,
        },
        None,
    )
}
