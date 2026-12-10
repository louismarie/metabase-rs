use crate::catalog::{Catalog, FieldMetadata, PermissionLevel, TableMetadata, UserRecord};
use crate::dialect::Dialect;
use crate::engine::{IntrospectedTable, QueryDriver};
use crate::error::QueryError;
use crate::lineage::{build_lineage_graph, ImpactReport, ImpactedAsset, LineageNodeKind};
use crate::masking::{compile_masked_column_expr, ActiveColumnMask};
use crate::model_persistence::{format_unix_iso8601, DEFAULT_PERSIST_SCHEMA};
use crate::sandbox::ActiveSandbox;
use crate::security::{hex_encode, sha256};
use crate::types::{CompiledSql, SqlValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

// =============================================================================
// Live Schema Snapshot Types (PostgreSQL information_schema / SQLite PRAGMA)
// =============================================================================

/// Live column metadata read directly from `information_schema.columns` (PostgreSQL) or
/// `PRAGMA table_info(...)` (SQLite).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveColumnSchema {
    pub name: String,
    pub database_type: String,
    pub data_type: String,
    pub base_type: String,
    pub is_nullable: bool,
    pub position: i64,
}

/// Live table metadata snapshot read directly from the target database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveTableSchema {
    pub schema: Option<String>,
    pub name: String,
    pub columns: Vec<LiveColumnSchema>,
}

/// Convert a driver's `IntrospectedTable` list into a `LiveTableSchema` snapshot.
pub fn live_schema_from_introspected(tables: &[IntrospectedTable]) -> Vec<LiveTableSchema> {
    let mut out = Vec::with_capacity(tables.len());
    for t in tables {
        let mut cols = Vec::with_capacity(t.columns.len());
        for c in &t.columns {
            cols.push(LiveColumnSchema {
                name: c.name.clone(),
                database_type: c.database_type.clone(),
                data_type: c.database_type.clone(),
                base_type: c.base_type.clone(),
                is_nullable: !c.is_pk,
                position: c.position,
            });
        }
        cols.sort_by_key(|c| (c.position, c.name.to_ascii_lowercase()));
        out.push(LiveTableSchema {
            schema: t.schema.clone(),
            name: t.name.clone(),
            columns: cols,
        });
    }
    out.sort_by(|a, b| {
        a.schema
            .as_deref()
            .unwrap_or("")
            .cmp(b.schema.as_deref().unwrap_or(""))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });
    out
}

// =============================================================================
// Schema-Drift Detection & Lineage Blast-Radius Analysis
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    TableDropped,
    TableAdded,
    ColumnDropped,
    ColumnRenamed,
    ColumnTypeChanged,
    ColumnAdded,
}

impl DriftKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TableDropped => "table_dropped",
            Self::TableAdded => "table_added",
            Self::ColumnDropped => "column_dropped",
            Self::ColumnRenamed => "column_renamed",
            Self::ColumnTypeChanged => "column_type_changed",
            Self::ColumnAdded => "column_added",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriftSeverity {
    Info,
    Warning,
    Breaking,
}

impl DriftSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Breaking => "breaking",
        }
    }
}

/// Options controlling `POST /api/database/{id}/drift`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaDriftOptions {
    #[serde(default)]
    pub table_filter: Option<Vec<String>>,
    /// When `false` (default), internal model persistence schemas (`metabase_cache`) and staging
    /// tables (`__mb_cache_model_*`, `__mb_stage_*`) are excluded from drift noise.
    #[serde(default)]
    pub include_cache_schema: bool,
    /// When `true` (default), pairs dropped + added columns at the same ordinal position / type
    /// into `column_renamed` findings.
    #[serde(default = "default_true")]
    pub detect_renames: bool,
}

impl Default for SchemaDriftOptions {
    fn default() -> Self {
        Self {
            table_filter: None,
            include_cache_schema: false,
            detect_renames: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Single detected schema change paired with its downstream lineage impact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftChange {
    pub kind: DriftKind,
    pub severity: DriftSeverity,
    pub schema_name: Option<String>,
    pub table_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renamed_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rename_confidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_database_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_database_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_base_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_base_type: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<ImpactReport>,
}

/// Aggregated broken downstream asset cross-referenced from the lineage graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokenAsset {
    pub id: String,
    pub kind: LineageNodeKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<i64>,
    pub severity: DriftSeverity,
    pub causes: Vec<String>,
}

/// Deduplicated, deterministically sorted downstream blast radius across all schema drift events.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokenAssetsSummary {
    pub segments: Vec<BrokenAsset>,
    pub metrics: Vec<BrokenAsset>,
    pub snippets: Vec<BrokenAsset>,
    pub models: Vec<BrokenAsset>,
    pub cards: Vec<BrokenAsset>,
    pub dashboards: Vec<BrokenAsset>,
    pub alerts: Vec<BrokenAsset>,
    pub total_broken: usize,
}

/// Complete schema-drift detection report returned by `POST /api/database/{id}/drift`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaDriftReport {
    pub database_id: i64,
    pub database_name: String,
    pub engine: String,
    pub has_drift: bool,
    pub has_breaking_drift: bool,
    pub breaking_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub dropped_tables: usize,
    pub added_tables: usize,
    pub dropped_columns: usize,
    pub renamed_columns: usize,
    pub type_changed_columns: usize,
    pub added_columns: usize,
    pub checked_tables: usize,
    pub checked_columns: usize,
    pub live_schema_fingerprint: String,
    pub checked_at_unix: i64,
    pub checked_at_iso: String,
    pub changes: Vec<DriftChange>,
    pub broken_assets: BrokenAssetsSummary,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn is_internal_cache_table(schema: Option<&str>, table_name: &str) -> bool {
    if schema.is_some_and(|s| s.eq_ignore_ascii_case(DEFAULT_PERSIST_SCHEMA)) {
        return true;
    }
    let lower = table_name.to_ascii_lowercase();
    lower.starts_with("__mb_cache_model_") || lower.starts_with("__mb_stage_")
}

/// Normalize database type aliases across PostgreSQL `udt_name` / `data_type` and SQLite decltypes
/// so identical physical types never produce false-positive drift alerts.
pub fn normalize_db_type_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower.split('(').next().unwrap_or(&lower).trim();
    match stripped {
        "int4" | "integer" | "int" | "serial" | "serial4" => "int4".to_string(),
        "int8" | "bigint" | "bigserial" | "serial8" => "int8".to_string(),
        "int2" | "smallint" | "smallserial" | "serial2" => "int2".to_string(),
        "float4" | "real" => "float4".to_string(),
        "float8" | "double precision" | "double" => "float8".to_string(),
        "numeric" | "decimal" => "numeric".to_string(),
        "bool" | "boolean" => "bool".to_string(),
        "varchar" | "character varying" => "varchar".to_string(),
        "bpchar" | "character" | "char" => "bpchar".to_string(),
        "text" => "text".to_string(),
        "timestamp" | "timestamp without time zone" => "timestamp".to_string(),
        "timestamptz" | "timestamp with time zone" => "timestamptz".to_string(),
        "date" => "date".to_string(),
        "time" | "time without time zone" => "time".to_string(),
        "timetz" | "time with time zone" => "timetz".to_string(),
        "uuid" => "uuid".to_string(),
        "json" => "json".to_string(),
        "jsonb" => "jsonb".to_string(),
        "bytea" | "blob" => "bytea".to_string(),
        other => other.to_string(),
    }
}

/// Compute a deterministic SHA-256 fingerprint of a live database schema snapshot.
pub fn compute_live_schema_fingerprint(tables: &[LiveTableSchema]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(tables.len());
    for t in tables {
        let mut col_parts: Vec<String> = t
            .columns
            .iter()
            .map(|c| {
                format!(
                    "{}:{}:{}:{}",
                    c.name.to_ascii_lowercase(),
                    normalize_db_type_name(&c.database_type),
                    c.base_type,
                    c.position
                )
            })
            .collect();
        col_parts.sort();
        parts.push(format!(
            "{}.{}[{}]",
            t.schema.as_deref().unwrap_or("").to_ascii_lowercase(),
            t.name.to_ascii_lowercase(),
            col_parts.join(",")
        ));
    }
    parts.sort();
    hex_encode(&sha256(parts.join("|").as_bytes()))
}

/// Detect schema drift by comparing live database metadata via `driver.fetch_live_schema_snapshot`
/// against the recorded catalog metadata, cross-referencing the lineage graph for full downstream
/// breaking-change blast radius.
pub fn detect_schema_drift_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    db_id: i64,
    user: Option<&UserRecord>,
    options: &SchemaDriftOptions,
) -> Result<SchemaDriftReport, QueryError> {
    let live_tables = driver.fetch_live_schema_snapshot(options.include_cache_schema)?;
    detect_schema_drift_from_snapshot(catalog, db_id, &live_tables, user, options)
}

/// Pure-Rust deterministic schema-drift comparison against a provided live schema snapshot.
pub fn detect_schema_drift_from_snapshot(
    catalog: &Catalog,
    db_id: i64,
    live_tables: &[LiveTableSchema],
    user: Option<&UserRecord>,
    options: &SchemaDriftOptions,
) -> Result<SchemaDriftReport, QueryError> {
    let db = catalog.get_database(db_id)?;
    let recorded = catalog.get_database_metadata(db_id)?;
    let lineage = build_lineage_graph(catalog, user)?;

    let filter_set: Option<BTreeSet<String>> = options.table_filter.as_ref().map(|v| {
        v.iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    });

    // Filter internal cache/staging tables unless explicitly included.
    let filtered_live: Vec<&LiveTableSchema> = live_tables
        .iter()
        .filter(|t| {
            (options.include_cache_schema || !is_internal_cache_table(t.schema.as_deref(), &t.name))
                && filter_set
                    .as_ref()
                    .is_none_or(|fs| fs.contains(&t.name.to_ascii_lowercase()))
        })
        .collect();

    let filtered_recorded: Vec<&TableMetadata> = recorded
        .tables
        .iter()
        .filter(|t| {
            (options.include_cache_schema || !is_internal_cache_table(t.schema.as_deref(), &t.name))
                && filter_set
                    .as_ref()
                    .is_none_or(|fs| fs.contains(&t.name.to_ascii_lowercase()))
        })
        .collect();

    // Index live tables by lowercase table name (preferring exact schema match if multiple).
    let mut live_by_schema_name: BTreeMap<(String, String), &LiveTableSchema> = BTreeMap::new();
    let mut live_by_name: BTreeMap<String, &LiveTableSchema> = BTreeMap::new();
    for lt in &filtered_live {
        let s_low = lt.schema.as_deref().unwrap_or("").to_ascii_lowercase();
        let n_low = lt.name.to_ascii_lowercase();
        live_by_schema_name.insert((s_low, n_low.clone()), lt);
        live_by_name.entry(n_low).or_insert(lt);
    }

    let mut matched_live_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut changes: Vec<DriftChange> = Vec::new();
    let mut checked_columns: usize = 0;

    for rec_tbl in &filtered_recorded {
        let rec_schema_low = rec_tbl.schema.as_deref().unwrap_or("").to_ascii_lowercase();
        let rec_name_low = rec_tbl.name.to_ascii_lowercase();

        let matched_live = live_by_schema_name
            .get(&(rec_schema_low.clone(), rec_name_low.clone()))
            .copied()
            .or_else(|| live_by_name.get(&rec_name_low).copied());

        let Some(live_tbl) = matched_live else {
            let impact = lineage.query_impact(&rec_tbl.name, None, Some(db_id));
            changes.push(DriftChange {
                kind: DriftKind::TableDropped,
                severity: DriftSeverity::Breaking,
                schema_name: rec_tbl.schema.clone(),
                table_name: rec_tbl.name.clone(),
                column_name: None,
                renamed_to: None,
                rename_confidence: None,
                old_database_type: None,
                new_database_type: None,
                old_base_type: None,
                new_base_type: None,
                message: format!(
                    "table '{}' exists in catalog but was dropped from live database",
                    rec_tbl.name
                ),
                impact: Some(impact),
            });
            continue;
        };

        matched_live_keys.insert((
            live_tbl
                .schema
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            live_tbl.name.to_ascii_lowercase(),
        ));

        let mut rec_cols: BTreeMap<String, &FieldMetadata> = BTreeMap::new();
        for f in &rec_tbl.fields {
            rec_cols.insert(f.name.to_ascii_lowercase(), f);
        }
        let mut live_cols: BTreeMap<String, &LiveColumnSchema> = BTreeMap::new();
        for c in &live_tbl.columns {
            live_cols.insert(c.name.to_ascii_lowercase(), c);
        }

        checked_columns = checked_columns.saturating_add(rec_cols.len().max(live_cols.len()));

        let mut missing_cols: Vec<&FieldMetadata> = Vec::new();
        let mut added_cols: Vec<&LiveColumnSchema> = Vec::new();

        for (col_low, rec_col) in &rec_cols {
            if let Some(live_col) = live_cols.get(col_low) {
                let old_norm_db = normalize_db_type_name(&rec_col.database_type);
                let new_norm_db = normalize_db_type_name(&live_col.database_type);
                let base_changed = rec_col.base_type != live_col.base_type;
                let db_type_changed = old_norm_db != new_norm_db;

                if base_changed || db_type_changed {
                    let severity = if base_changed {
                        DriftSeverity::Breaking
                    } else {
                        DriftSeverity::Warning
                    };
                    let impact =
                        lineage.query_impact(&rec_tbl.name, Some(&rec_col.name), Some(db_id));
                    changes.push(DriftChange {
                        kind: DriftKind::ColumnTypeChanged,
                        severity,
                        schema_name: live_tbl.schema.clone().or_else(|| rec_tbl.schema.clone()),
                        table_name: rec_tbl.name.clone(),
                        column_name: Some(rec_col.name.clone()),
                        renamed_to: None,
                        rename_confidence: None,
                        old_database_type: Some(rec_col.database_type.clone()),
                        new_database_type: Some(live_col.database_type.clone()),
                        old_base_type: Some(rec_col.base_type.clone()),
                        new_base_type: Some(live_col.base_type.clone()),
                        message: format!(
                            "column '{}.{}' changed type from {} ({}) to {} ({})",
                            rec_tbl.name,
                            rec_col.name,
                            rec_col.database_type,
                            rec_col.base_type,
                            live_col.database_type,
                            live_col.base_type
                        ),
                        impact: Some(impact),
                    });
                }
            } else {
                missing_cols.push(*rec_col);
            }
        }

        for (col_low, live_col) in &live_cols {
            if !rec_cols.contains_key(col_low) {
                added_cols.push(*live_col);
            }
        }

        missing_cols.sort_by_key(|c| (c.position, c.name.to_ascii_lowercase()));
        added_cols.sort_by_key(|c| (c.position, c.name.to_ascii_lowercase()));

        // Pair dropped + added columns into rename candidates when enabled.
        let mut paired_missing: BTreeSet<String> = BTreeSet::new();
        let mut paired_added: BTreeSet<String> = BTreeSet::new();

        if options.detect_renames && !missing_cols.is_empty() && !added_cols.is_empty() {
            // Pass 1 (High confidence): exact same ordinal position AND same Metabase base_type
            // (PostgreSQL `ALTER TABLE ... RENAME COLUMN` preserves ordinal_position and type).
            for mc in &missing_cols {
                let mc_low = mc.name.to_ascii_lowercase();
                if paired_missing.contains(&mc_low) {
                    continue;
                }
                if let Some(ac) = added_cols.iter().find(|ac| {
                    !paired_added.contains(&ac.name.to_ascii_lowercase())
                        && ac.position == mc.position
                        && ac.base_type == mc.base_type
                }) {
                    paired_missing.insert(mc_low);
                    paired_added.insert(ac.name.to_ascii_lowercase());
                    let impact = lineage.query_impact(&rec_tbl.name, Some(&mc.name), Some(db_id));
                    changes.push(DriftChange {
                        kind: DriftKind::ColumnRenamed,
                        severity: DriftSeverity::Breaking,
                        schema_name: live_tbl.schema.clone().or_else(|| rec_tbl.schema.clone()),
                        table_name: rec_tbl.name.clone(),
                        column_name: Some(mc.name.clone()),
                        renamed_to: Some(ac.name.clone()),
                        rename_confidence: Some("high".to_string()),
                        old_database_type: Some(mc.database_type.clone()),
                        new_database_type: Some(ac.database_type.clone()),
                        old_base_type: Some(mc.base_type.clone()),
                        new_base_type: Some(ac.base_type.clone()),
                        message: format!(
                            "column '{}.{}' appears renamed to '{}' (same position {} and type {})",
                            rec_tbl.name, mc.name, ac.name, mc.position, ac.base_type
                        ),
                        impact: Some(impact),
                    });
                }
            }

            // Pass 2 (Medium confidence): unambiguous 1-to-1 remaining pair with identical base_type.
            let rem_missing: Vec<&FieldMetadata> = missing_cols
                .iter()
                .copied()
                .filter(|mc| !paired_missing.contains(&mc.name.to_ascii_lowercase()))
                .collect();
            let rem_added: Vec<&LiveColumnSchema> = added_cols
                .iter()
                .copied()
                .filter(|ac| !paired_added.contains(&ac.name.to_ascii_lowercase()))
                .collect();
            if rem_missing.len() == 1 && rem_added.len() == 1 {
                if let (Some(mc), Some(ac)) = (rem_missing.first(), rem_added.first()) {
                    if mc.base_type == ac.base_type
                        && normalize_db_type_name(&mc.database_type)
                            == normalize_db_type_name(&ac.database_type)
                    {
                        paired_missing.insert(mc.name.to_ascii_lowercase());
                        paired_added.insert(ac.name.to_ascii_lowercase());
                        let impact =
                            lineage.query_impact(&rec_tbl.name, Some(&mc.name), Some(db_id));
                        changes.push(DriftChange {
                            kind: DriftKind::ColumnRenamed,
                            severity: DriftSeverity::Breaking,
                            schema_name: live_tbl.schema.clone().or_else(|| rec_tbl.schema.clone()),
                            table_name: rec_tbl.name.clone(),
                            column_name: Some(mc.name.clone()),
                            renamed_to: Some(ac.name.clone()),
                            rename_confidence: Some("medium".to_string()),
                            old_database_type: Some(mc.database_type.clone()),
                            new_database_type: Some(ac.database_type.clone()),
                            old_base_type: Some(mc.base_type.clone()),
                            new_base_type: Some(ac.base_type.clone()),
                            message: format!(
                                "column '{}.{}' appears renamed to '{}' (unique 1-to-1 type match {})",
                                rec_tbl.name, mc.name, ac.name, ac.database_type
                            ),
                            impact: Some(impact),
                        });
                    }
                }
            }
        }

        // Remaining dropped columns.
        for mc in &missing_cols {
            if paired_missing.contains(&mc.name.to_ascii_lowercase()) {
                continue;
            }
            let impact = lineage.query_impact(&rec_tbl.name, Some(&mc.name), Some(db_id));
            changes.push(DriftChange {
                kind: DriftKind::ColumnDropped,
                severity: DriftSeverity::Breaking,
                schema_name: live_tbl.schema.clone().or_else(|| rec_tbl.schema.clone()),
                table_name: rec_tbl.name.clone(),
                column_name: Some(mc.name.clone()),
                renamed_to: None,
                rename_confidence: None,
                old_database_type: Some(mc.database_type.clone()),
                new_database_type: None,
                old_base_type: Some(mc.base_type.clone()),
                new_base_type: None,
                message: format!(
                    "column '{}.{}' ({}) was dropped from live database",
                    rec_tbl.name, mc.name, mc.database_type
                ),
                impact: Some(impact),
            });
        }

        // Remaining added columns.
        for ac in &added_cols {
            if paired_added.contains(&ac.name.to_ascii_lowercase()) {
                continue;
            }
            changes.push(DriftChange {
                kind: DriftKind::ColumnAdded,
                severity: DriftSeverity::Info,
                schema_name: live_tbl.schema.clone().or_else(|| rec_tbl.schema.clone()),
                table_name: rec_tbl.name.clone(),
                column_name: Some(ac.name.clone()),
                renamed_to: None,
                rename_confidence: None,
                old_database_type: None,
                new_database_type: Some(ac.database_type.clone()),
                old_base_type: None,
                new_base_type: Some(ac.base_type.clone()),
                message: format!(
                    "new column '{}.{}' ({}) found in live database (not yet synced)",
                    rec_tbl.name, ac.name, ac.database_type
                ),
                impact: None,
            });
        }
    }

    // Newly added tables present in live DB but absent from catalog.
    for lt in &filtered_live {
        let key = (
            lt.schema.as_deref().unwrap_or("").to_ascii_lowercase(),
            lt.name.to_ascii_lowercase(),
        );
        if matched_live_keys.contains(&key) {
            continue;
        }
        changes.push(DriftChange {
            kind: DriftKind::TableAdded,
            severity: DriftSeverity::Info,
            schema_name: lt.schema.clone(),
            table_name: lt.name.clone(),
            column_name: None,
            renamed_to: None,
            rename_confidence: None,
            old_database_type: None,
            new_database_type: None,
            old_base_type: None,
            new_base_type: None,
            message: format!(
                "new table '{}' ({} columns) found in live database (not yet synced)",
                lt.name,
                lt.columns.len()
            ),
            impact: None,
        });
    }

    // Deterministically sort changes: Breaking -> Warning -> Info, then table, column, kind.
    changes.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                a.table_name
                    .to_ascii_lowercase()
                    .cmp(&b.table_name.to_ascii_lowercase())
            })
            .then_with(|| a.column_name.cmp(&b.column_name))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    // Aggregate deduplicated broken assets across all breaking/warning drift changes.
    let broken_assets = aggregate_broken_assets(&changes);

    let mut breaking_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
    let mut dropped_tables = 0usize;
    let mut added_tables = 0usize;
    let mut dropped_columns = 0usize;
    let mut renamed_columns = 0usize;
    let mut type_changed_columns = 0usize;
    let mut added_columns = 0usize;

    for ch in &changes {
        match ch.severity {
            DriftSeverity::Breaking => breaking_count += 1,
            DriftSeverity::Warning => warning_count += 1,
            DriftSeverity::Info => info_count += 1,
        }
        match ch.kind {
            DriftKind::TableDropped => dropped_tables += 1,
            DriftKind::TableAdded => added_tables += 1,
            DriftKind::ColumnDropped => dropped_columns += 1,
            DriftKind::ColumnRenamed => renamed_columns += 1,
            DriftKind::ColumnTypeChanged => type_changed_columns += 1,
            DriftKind::ColumnAdded => added_columns += 1,
        }
    }

    let checked_tables = filtered_recorded.len().max(filtered_live.len());
    let live_owned: Vec<LiveTableSchema> = filtered_live.into_iter().cloned().collect();
    let live_schema_fingerprint = compute_live_schema_fingerprint(&live_owned);
    let checked_at_unix = now_unix_secs();
    let checked_at_iso = format_unix_iso8601(checked_at_unix);

    Ok(SchemaDriftReport {
        database_id: db.id,
        database_name: db.name,
        engine: db.engine,
        has_drift: !changes.is_empty(),
        has_breaking_drift: breaking_count > 0,
        breaking_count,
        warning_count,
        info_count,
        dropped_tables,
        added_tables,
        dropped_columns,
        renamed_columns,
        type_changed_columns,
        added_columns,
        checked_tables,
        checked_columns,
        live_schema_fingerprint,
        checked_at_unix,
        checked_at_iso,
        changes,
        broken_assets,
    })
}

struct BrokenAssetAcc {
    kind: LineageNodeKind,
    name: String,
    entity_id: Option<i64>,
    severity: DriftSeverity,
    causes: BTreeSet<String>,
}

fn aggregate_broken_assets(changes: &[DriftChange]) -> BrokenAssetsSummary {
    let mut by_id: BTreeMap<String, BrokenAssetAcc> = BTreeMap::new();

    for ch in changes {
        let Some(impact) = &ch.impact else {
            continue;
        };
        let cause = match &ch.column_name {
            Some(col) => format!("{}.{}: {}", ch.table_name, col, ch.kind.as_str()),
            None => format!("{}: {}", ch.table_name, ch.kind.as_str()),
        };

        let all_lists: [&[ImpactedAsset]; 7] = [
            &impact.impacted_segments,
            &impact.impacted_metrics,
            &impact.impacted_snippets,
            &impact.impacted_models,
            &impact.impacted_cards,
            &impact.impacted_dashboards,
            &impact.impacted_alerts,
        ];
        for list in all_lists {
            for asset in list {
                let entry = by_id
                    .entry(asset.id.clone())
                    .or_insert_with(|| BrokenAssetAcc {
                        kind: asset.kind,
                        name: asset.name.clone(),
                        entity_id: asset.entity_id,
                        severity: ch.severity,
                        causes: BTreeSet::new(),
                    });
                if ch.severity > entry.severity {
                    entry.severity = ch.severity;
                }
                entry.causes.insert(cause.clone());
            }
        }
    }

    let mut summary = BrokenAssetsSummary::default();
    for (id, acc) in by_id {
        let kind = acc.kind;
        let broken = BrokenAsset {
            id,
            kind,
            name: acc.name,
            entity_id: acc.entity_id,
            severity: acc.severity,
            causes: acc.causes.into_iter().collect(),
        };
        match kind {
            LineageNodeKind::Segment => summary.segments.push(broken),
            LineageNodeKind::Metric => summary.metrics.push(broken),
            LineageNodeKind::Snippet => summary.snippets.push(broken),
            LineageNodeKind::Model => summary.models.push(broken),
            LineageNodeKind::Card => summary.cards.push(broken),
            LineageNodeKind::Dashboard => summary.dashboards.push(broken),
            LineageNodeKind::Alert => summary.alerts.push(broken),
            LineageNodeKind::Table => {}
        }
    }
    summary.total_broken = summary.segments.len()
        + summary.metrics.len()
        + summary.snippets.len()
        + summary.models.len()
        + summary.cards.len()
        + summary.dashboards.len()
        + summary.alerts.len();
    summary
}

// =============================================================================
// Automated Live Column Data-Quality Profiler & Assertion Rules Engine
// =============================================================================

/// Declarative data-quality assertion rule evaluated live against a database table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum DataQualityAssertion {
    /// Assert that `column` has zero NULL values (or null % <= `max_null_pct`).
    NotNull {
        #[serde(default)]
        name: Option<String>,
        column: String,
        #[serde(default)]
        max_null_pct: Option<f64>,
    },
    /// Assert that `columns` (single column or composite key) have zero duplicate keys.
    Unique {
        #[serde(default)]
        name: Option<String>,
        columns: Vec<String>,
    },
    /// Assert that every non-null value in `column` belongs to the allowed `values` set.
    AcceptedValues {
        #[serde(default)]
        name: Option<String>,
        column: String,
        values: Vec<String>,
        #[serde(default)]
        allow_null: bool,
    },
    /// Assert that total table row count lies within `[min, max]` (inclusive).
    RowCountBetween {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        min: Option<i64>,
        #[serde(default)]
        max: Option<i64>,
    },
    /// Assert that the latest timestamp in `column` (or table's auto-detected freshness column)
    /// lags by at most `max_lag_secs` seconds behind `reference_now_unix`.
    FreshnessMaxLagSecs {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        column: Option<String>,
        max_lag_secs: i64,
    },
}

/// Request payload for `POST /api/table/{id}/profile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TableProfileRequest {
    /// Optional subset of column names to profile (defaults to all authorized columns).
    #[serde(default)]
    pub columns: Option<Vec<String>>,
    /// Optional explicit timestamp/date column for freshness lag calculation.
    #[serde(default)]
    pub freshness_column: Option<String>,
    /// Optional deterministic reference Unix timestamp (seconds) for freshness lag calculation.
    #[serde(default)]
    pub reference_now_unix: Option<i64>,
    /// Optional explicit primary/business key columns for duplicate-key detection.
    #[serde(default)]
    pub key_columns: Option<Vec<String>>,
    /// Include top-N most frequent values per column (default `true`).
    #[serde(default = "default_true")]
    pub include_top_values: bool,
    /// Declarative quality assertions to evaluate live against the table.
    #[serde(default)]
    pub assertions: Vec<DataQualityAssertion>,
}

impl Default for TableProfileRequest {
    fn default() -> Self {
        Self {
            columns: None,
            freshness_column: None,
            reference_now_unix: None,
            key_columns: None,
            include_top_values: true,
            assertions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopValueCount {
    pub value: String,
    pub count: i64,
}

/// Live data-quality metrics for a single table column.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ColumnQualityProfile {
    pub column_name: String,
    pub database_type: String,
    pub base_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_type: Option<String>,
    pub total_rows: i64,
    pub non_null_count: i64,
    pub null_count: i64,
    pub null_pct: f64,
    pub distinct_count: i64,
    pub cardinality_ratio: f64,
    pub is_unique: bool,
    pub duplicate_value_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blank_string_count: Option<i64>,
    pub masked: bool,
    #[serde(default)]
    pub top_values: Vec<TopValueCount>,
}

/// Freshness lag profile computed from the table's latest timestamp/date value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FreshnessProfile {
    pub column_name: String,
    pub latest_timestamp: Option<String>,
    pub latest_unix: Option<i64>,
    pub reference_unix: i64,
    pub reference_iso: String,
    pub lag_secs: Option<i64>,
}

/// Live duplicate-key detection report for primary or business key columns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DuplicateKeyReport {
    pub key_columns: Vec<String>,
    pub total_rows: i64,
    pub distinct_keys: i64,
    pub duplicate_key_groups: i64,
    pub duplicate_excess_rows: i64,
    pub has_duplicates: bool,
    pub sample_duplicate_keys: Vec<Vec<Value>>,
}

/// Pass/fail result of evaluating a single `DataQualityAssertion`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AssertionEvaluationResult {
    pub name: String,
    pub rule: String,
    pub passed: bool,
    pub observed: Value,
    pub message: String,
}

/// Complete live table & column data-quality profile returned by `POST /api/table/{id}/profile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TableQualityProfile {
    pub database_id: i64,
    pub table_id: i64,
    pub schema_name: Option<String>,
    pub table_name: String,
    pub dialect: String,
    pub row_count: i64,
    pub column_count: usize,
    pub profiled_at_unix: i64,
    pub profiled_at_iso: String,
    pub sandboxed: bool,
    pub columns: Vec<ColumnQualityProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freshness: Option<FreshnessProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_keys: Option<DuplicateKeyReport>,
    pub assertions: Vec<AssertionEvaluationResult>,
    pub assertions_passed: usize,
    pub assertions_failed: usize,
    pub all_assertions_passed: bool,
    pub quality_score: f64,
    pub quality_grade: String,
}

/// Parse an ISO-8601 date (`YYYY-MM-DD`) or UTC timestamp (`YYYY-MM-DD[T ]HH:MM:SS[.fff][Z]`) into
/// Unix epoch seconds in pure Rust (Howard Hinnant's civil calendar algorithm, zero panics).
pub fn parse_iso_to_unix_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_end_matches('Z').trim_end_matches('z');
    if trimmed.len() < 10 {
        return None;
    }
    let year: i64 = trimmed.get(0..4)?.parse().ok()?;
    if trimmed.as_bytes().get(4) != Some(&b'-') || trimmed.as_bytes().get(7) != Some(&b'-') {
        return None;
    }
    let month: u32 = trimmed.get(5..7)?.parse().ok()?;
    let day: u32 = trimmed.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let mut hour: i64 = 0;
    let mut minute: i64 = 0;
    let mut second: i64 = 0;

    if trimmed.len() >= 19 {
        let sep = trimmed.as_bytes().get(10).copied()?;
        if matches!(sep, b'T' | b't' | b' ')
            && trimmed.as_bytes().get(13) == Some(&b':')
            && trimmed.as_bytes().get(16) == Some(&b':')
        {
            hour = trimmed.get(11..13)?.parse().ok()?;
            minute = trimmed.get(14..16)?.parse().ok()?;
            second = trimmed.get(17..19)?.parse().ok()?;
            if !(0..=23).contains(&hour)
                || !(0..=59).contains(&minute)
                || !(0..=60).contains(&second)
            {
                return None;
            }
        }
    }

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

fn validate_column_ident(col: &str) -> Result<String, QueryError> {
    if col.contains('\0') {
        return Err(QueryError::InvalidMbql(
            "column name cannot contain NUL byte".into(),
        ));
    }
    let trimmed = col.trim();
    if trimmed.is_empty() {
        return Err(QueryError::InvalidMbql(
            "column name cannot be empty".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        0.0
    } else {
        (val * 100.0).round() / 100.0
    }
}

fn round4(val: f64) -> f64 {
    if !val.is_finite() {
        0.0
    } else {
        (val * 10_000.0).round() / 10_000.0
    }
}

fn json_to_i64(v: &Value) -> i64 {
    if let Some(i) = v.as_i64() {
        i
    } else if let Some(u) = v.as_u64() {
        i64::try_from(u).unwrap_or(i64::MAX)
    } else if let Some(f) = v.as_f64() {
        f.round() as i64
    } else if let Some(s) = v.as_str() {
        s.trim().parse::<i64>().unwrap_or(0)
    } else {
        0
    }
}

fn json_to_f64_opt(v: &Value) -> Option<f64> {
    if v.is_null() {
        return None;
    }
    if let Some(f) = v.as_f64() {
        return f.is_finite().then_some(f);
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<f64>().ok().filter(|f| f.is_finite());
    }
    None
}

fn build_sandbox_where(
    sandboxes: &[ActiveSandbox],
    dialect: Dialect,
    param_offset: usize,
) -> (String, Vec<SqlValue>) {
    if sandboxes.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut clauses = Vec::with_capacity(sandboxes.len());
    let mut params = Vec::with_capacity(sandboxes.len());
    for sb in sandboxes {
        let qcol = dialect.quote_ident(&sb.column_name);
        let ph = dialect.typed_placeholder(param_offset + params.len() + 1, &sb.attribute_value);
        clauses.push(format!("{qcol} = {ph}"));
        params.push(sb.attribute_value.clone());
    }
    (clauses.join(" AND "), params)
}

fn qualified_table_sql(table: &TableMetadata, dialect: Dialect) -> String {
    match dialect {
        Dialect::Postgres => {
            if let Some(schema) = table.schema.as_deref().filter(|s| !s.trim().is_empty()) {
                format!(
                    "{}.{}",
                    dialect.quote_ident(schema),
                    dialect.quote_ident(&table.name)
                )
            } else {
                dialect.quote_ident(&table.name)
            }
        }
        _ => dialect.quote_ident(&table.name),
    }
}

fn build_col_expr(
    col_name: &str,
    mask: Option<&ActiveColumnMask>,
    dialect: Dialect,
    params: &mut Vec<SqlValue>,
    param_offset: usize,
) -> String {
    let qcol = dialect.quote_ident(col_name);
    if let Some(m) = mask {
        compile_masked_column_expr(
            &qcol,
            m.strategy,
            m.salt.as_deref(),
            dialect,
            params,
            param_offset,
        )
    } else {
        qcol
    }
}

fn is_numeric_base_type(base_type: &str) -> bool {
    matches!(base_type, "type/Integer" | "type/Float" | "type/Decimal")
}

fn is_temporal_base_type(base_type: &str) -> bool {
    matches!(base_type, "type/Date" | "type/DateTime")
}

/// Compute a live column-by-column data-quality profile, freshness lag, duplicate-key check,
/// and declarative assertion evaluation on PostgreSQL 16 or SQLite while strictly enforcing
/// table RBAC, row-level sandboxes, field-level whitelists, and PII masking.
pub fn profile_table_with_driver(
    catalog: &Catalog,
    driver: &dyn QueryDriver,
    user: Option<&UserRecord>,
    table_id: i64,
    request: &TableProfileRequest,
) -> Result<TableQualityProfile, QueryError> {
    let table = catalog.get_table_metadata(table_id)?;
    let dialect = driver.dialect();

    // 1. Enforce table RBAC, row-level sandboxes, field-level whitelists, and column PII masks.
    let (sandboxes, masks) = if let Some(u) = user {
        if !u.is_superuser {
            let perm = catalog.effective_table_permission(u, table.db_id, &table.name)?;
            if perm < PermissionLevel::Read {
                return Err(QueryError::Forbidden(format!(
                    "user '{}' denied read access to table '{}'",
                    u.email, table.name
                )));
            }
            let tbl_set = BTreeSet::from([table.name.clone()]);
            let sbs = catalog.active_sandboxes_for_user(u, table.db_id, &tbl_set)?;
            let mks = catalog.active_masks_for_user(u, table.db_id, &tbl_set)?;
            (sbs, mks)
        } else {
            (Vec::new(), Vec::new())
        }
    } else {
        (Vec::new(), Vec::new())
    };

    // Intersect allowed_fields across any active sandboxes for this table.
    let mut allowed_fields: Option<BTreeSet<String>> = None;
    for sb in &sandboxes {
        if let Some(af) = &sb.allowed_fields {
            let set: BTreeSet<String> = af
                .iter()
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect();
            allowed_fields = Some(match allowed_fields {
                Some(prev) => prev.intersection(&set).cloned().collect(),
                None => set,
            });
        }
    }

    let field_map: BTreeMap<String, &FieldMetadata> = table
        .fields
        .iter()
        .map(|f| (f.name.to_ascii_lowercase(), f))
        .collect();

    let mask_map: BTreeMap<String, &ActiveColumnMask> = masks
        .iter()
        .map(|m| (m.column_name.to_ascii_lowercase(), m))
        .collect();

    let check_field_accessible = |col_raw: &str| -> Result<&FieldMetadata, QueryError> {
        let clean = validate_column_ident(col_raw)?;
        let low = clean.to_ascii_lowercase();
        if let Some(ref allowed) = allowed_fields {
            if !allowed.contains(&low) {
                return Err(QueryError::Forbidden(format!(
                    "field '{}.{}' is not allowed by active field-level sandbox",
                    table.name, clean
                )));
            }
        }
        field_map.get(&low).copied().ok_or_else(|| {
            QueryError::InvalidMbql(format!(
                "column '{}' does not exist on table '{}'",
                clean, table.name
            ))
        })
    };

    // Resolve columns to profile.
    let target_fields: Vec<&FieldMetadata> = match &request.columns {
        Some(requested) if !requested.is_empty() => {
            let mut out = Vec::with_capacity(requested.len());
            let mut seen = BTreeSet::new();
            for c in requested {
                let fm = check_field_accessible(c)?;
                if seen.insert(fm.name.to_ascii_lowercase()) {
                    out.push(fm);
                }
            }
            out
        }
        _ => table
            .fields
            .iter()
            .filter(|f| {
                allowed_fields
                    .as_ref()
                    .is_none_or(|af| af.contains(&f.name.to_ascii_lowercase()))
            })
            .collect(),
    };

    let tbl_sql = qualified_table_sql(&table, dialect);
    let (sb_where, sb_params) = build_sandbox_where(&sandboxes, dialect, 0);
    let where_clause = if sb_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {sb_where}")
    };

    // 2. Table row count.
    let count_sql = format!("SELECT COUNT(*) AS \"row_count\" FROM {tbl_sql}{where_clause}");
    let count_ds = driver.execute_compiled(&CompiledSql {
        dialect,
        sql: count_sql,
        params: sb_params.clone(),
    })?;
    let row_count = count_ds
        .data
        .rows
        .first()
        .and_then(|r| r.first())
        .map(json_to_i64)
        .unwrap_or(0);

    // 3. Profile each selected column live.
    let mut col_profiles: Vec<ColumnQualityProfile> = Vec::with_capacity(target_fields.len());
    let mut profile_by_col: BTreeMap<String, ColumnQualityProfile> = BTreeMap::new();

    for field in &target_fields {
        let prof = profile_single_column(
            driver,
            dialect,
            &tbl_sql,
            field,
            mask_map.get(&field.name.to_ascii_lowercase()).copied(),
            &sandboxes,
            request.include_top_values,
        )?;
        profile_by_col.insert(field.name.to_ascii_lowercase(), prof.clone());
        col_profiles.push(prof);
    }

    // 4. Freshness lag profile.
    let now_unix = now_unix_secs();
    let reference_unix = request.reference_now_unix.unwrap_or(now_unix);
    let freshness_field: Option<&FieldMetadata> = if let Some(ref fc) = request.freshness_column {
        if !fc.trim().is_empty() {
            Some(check_field_accessible(fc)?)
        } else {
            None
        }
    } else {
        // Auto-detect first accessible CreationTimestamp / DateTime / Date column.
        target_fields
            .iter()
            .copied()
            .find(|f| f.semantic_type.as_deref() == Some("type/CreationTimestamp"))
            .or_else(|| {
                target_fields
                    .iter()
                    .copied()
                    .find(|f| is_temporal_base_type(&f.base_type))
            })
    };

    let freshness = if let Some(ff) = freshness_field {
        Some(compute_freshness_profile(
            driver,
            dialect,
            &tbl_sql,
            ff,
            mask_map.get(&ff.name.to_ascii_lowercase()).copied(),
            &sandboxes,
            reference_unix,
        )?)
    } else {
        None
    };

    // 5. Duplicate-key detection.
    let key_fields: Vec<&FieldMetadata> = if let Some(ref ks) = request.key_columns {
        if !ks.is_empty() {
            let mut out = Vec::with_capacity(ks.len());
            for k in ks {
                out.push(check_field_accessible(k)?);
            }
            out
        } else {
            Vec::new()
        }
    } else {
        let pks: Vec<&FieldMetadata> = target_fields
            .iter()
            .copied()
            .filter(|f| f.semantic_type.as_deref() == Some("type/PK"))
            .collect();
        if !pks.is_empty() {
            pks
        } else {
            target_fields
                .iter()
                .copied()
                .filter(|f| f.name.eq_ignore_ascii_case("id"))
                .collect()
        }
    };

    let duplicate_keys = if !key_fields.is_empty() {
        Some(detect_duplicate_keys(
            driver,
            dialect,
            &tbl_sql,
            &key_fields,
            &mask_map,
            &sandboxes,
            row_count,
        )?)
    } else {
        None
    };

    // 6. Evaluate declarative data-quality assertions.
    let mut assertion_results: Vec<AssertionEvaluationResult> =
        Vec::with_capacity(request.assertions.len());
    for assertion in &request.assertions {
        let res = evaluate_assertion(
            driver,
            dialect,
            &tbl_sql,
            &table,
            row_count,
            &check_field_accessible,
            &mut profile_by_col,
            &mask_map,
            &sandboxes,
            freshness.as_ref(),
            reference_unix,
            assertion,
        )?;
        assertion_results.push(res);
    }

    let assertions_passed = assertion_results.iter().filter(|a| a.passed).count();
    let assertions_failed = assertion_results.len().saturating_sub(assertions_passed);
    let all_assertions_passed = assertions_failed == 0;

    let (quality_score, quality_grade) = compute_quality_score(
        &col_profiles,
        duplicate_keys.as_ref(),
        assertions_passed,
        assertions_failed,
    );

    Ok(TableQualityProfile {
        database_id: table.db_id,
        table_id: table.id,
        schema_name: table.schema,
        table_name: table.name,
        dialect: dialect.to_string(),
        row_count,
        column_count: col_profiles.len(),
        profiled_at_unix: now_unix,
        profiled_at_iso: format_unix_iso8601(now_unix),
        sandboxed: !sandboxes.is_empty(),
        columns: col_profiles,
        freshness,
        duplicate_keys,
        assertions: assertion_results,
        assertions_passed,
        assertions_failed,
        all_assertions_passed,
        quality_score,
        quality_grade,
    })
}

fn profile_single_column(
    driver: &dyn QueryDriver,
    dialect: Dialect,
    tbl_sql: &str,
    field: &FieldMetadata,
    mask: Option<&ActiveColumnMask>,
    sandboxes: &[ActiveSandbox],
    include_top_values: bool,
) -> Result<ColumnQualityProfile, QueryError> {
    let mut params: Vec<SqlValue> = Vec::new();
    let is_numeric = is_numeric_base_type(&field.base_type) && mask.is_none();
    let is_temporal = is_temporal_base_type(&field.base_type) && mask.is_none();
    let is_text = field.base_type == "type/Text" || mask.is_some();

    let col_expr_1 = build_col_expr(&field.name, mask, dialect, &mut params, 0);
    let col_expr_2 = build_col_expr(&field.name, mask, dialect, &mut params, 0);
    let col_expr_3 = build_col_expr(&field.name, mask, dialect, &mut params, 0);
    let col_expr_4 = build_col_expr(&field.name, mask, dialect, &mut params, 0);

    let extra_select = if is_numeric {
        let col_expr_5 = build_col_expr(&field.name, mask, dialect, &mut params, 0);
        let float_ty = match dialect {
            Dialect::Postgres => "DOUBLE PRECISION",
            Dialect::Sqlite => "REAL",
            _ => "DOUBLE",
        };
        format!(", AVG(CAST({col_expr_5} AS {float_ty})) AS \"avg_val\", NULL AS \"blank_cnt\"")
    } else if is_text {
        let col_expr_5 = build_col_expr(&field.name, mask, dialect, &mut params, 0);
        let col_expr_6 = build_col_expr(&field.name, mask, dialect, &mut params, 0);
        format!(
            ", NULL AS \"avg_val\", COALESCE(SUM(CASE WHEN {col_expr_5} IS NOT NULL AND TRIM(CAST({col_expr_6} AS TEXT)) = '' THEN 1 ELSE 0 END), 0) AS \"blank_cnt\""
        )
    } else {
        ", NULL AS \"avg_val\", NULL AS \"blank_cnt\"".to_string()
    };

    let (min_expr, max_expr, dist_expr) = if is_numeric || is_temporal {
        (
            format!("MIN({col_expr_3})"),
            format!("MAX({col_expr_4})"),
            format!("COUNT(DISTINCT {col_expr_2})"),
        )
    } else {
        (
            format!("MIN(CAST({col_expr_3} AS TEXT))"),
            format!("MAX(CAST({col_expr_4} AS TEXT))"),
            format!("COUNT(DISTINCT CAST({col_expr_2} AS TEXT))"),
        )
    };

    let (sb_where, sb_params) = build_sandbox_where(sandboxes, dialect, params.len());
    params.extend(sb_params);
    let where_clause = if sb_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {sb_where}")
    };

    let stats_sql = format!(
        "SELECT COUNT(*) AS \"total_rows\", COUNT({col_expr_1}) AS \"non_null\", \
         {dist_expr} AS \"distinct_cnt\", {min_expr} AS \"min_val\", {max_expr} AS \"max_val\"\
         {extra_select} FROM {tbl_sql}{where_clause}"
    );
    let ds = driver.execute_compiled(&CompiledSql {
        dialect,
        sql: stats_sql,
        params,
    })?;

    let row = ds.data.rows.first();
    let total_rows = row.and_then(|r| r.first()).map(json_to_i64).unwrap_or(0);
    let non_null_count = row.and_then(|r| r.get(1)).map(json_to_i64).unwrap_or(0);
    let distinct_count = row.and_then(|r| r.get(2)).map(json_to_i64).unwrap_or(0);
    let min_value = row.and_then(|r| r.get(3)).filter(|v| !v.is_null()).cloned();
    let max_value = row.and_then(|r| r.get(4)).filter(|v| !v.is_null()).cloned();
    let mean_value = row
        .and_then(|r| r.get(5))
        .and_then(json_to_f64_opt)
        .map(round4);
    let blank_string_count = if is_text {
        row.and_then(|r| r.get(6))
            .filter(|v| !v.is_null())
            .map(json_to_i64)
    } else {
        None
    };

    let null_count = total_rows.saturating_sub(non_null_count).max(0);
    let null_pct = if total_rows > 0 {
        round2((null_count as f64) * 100.0 / (total_rows as f64))
    } else {
        0.0
    };
    let cardinality_ratio = if non_null_count > 0 {
        round4((distinct_count as f64) / (non_null_count as f64))
    } else {
        0.0
    };
    let is_unique = non_null_count > 0 && distinct_count == non_null_count && null_count == 0;
    let duplicate_value_count = non_null_count.saturating_sub(distinct_count).max(0);

    // Top 5 most frequent non-null values (deterministic count DESC, value ASC).
    let mut top_values = Vec::new();
    if include_top_values && non_null_count > 0 {
        let mut tv_params: Vec<SqlValue> = Vec::new();
        let tv_sel = build_col_expr(&field.name, mask, dialect, &mut tv_params, 0);
        let (tv_sb_where, tv_sb_params) = build_sandbox_where(sandboxes, dialect, tv_params.len());
        tv_params.extend(tv_sb_params);
        let tv_not_null = build_col_expr(&field.name, mask, dialect, &mut tv_params, 0);

        let where_parts = if tv_sb_where.is_empty() {
            format!("{tv_not_null} IS NOT NULL")
        } else {
            format!("{tv_sb_where} AND {tv_not_null} IS NOT NULL")
        };

        let tv_sql = format!(
            "SELECT CAST({tv_sel} AS TEXT) AS \"val\", COUNT(*) AS \"cnt\" \
             FROM {tbl_sql} WHERE {where_parts} \
             GROUP BY 1 \
             ORDER BY COUNT(*) DESC, 1 ASC LIMIT 5"
        );
        if let Ok(tv_ds) = driver.execute_compiled(&CompiledSql {
            dialect,
            sql: tv_sql,
            params: tv_params,
        }) {
            for r in tv_ds.data.rows {
                if let (Some(v), Some(c)) = (r.first(), r.get(1)) {
                    if let Some(s) = v.as_str() {
                        top_values.push(TopValueCount {
                            value: s.to_string(),
                            count: json_to_i64(c),
                        });
                    }
                }
            }
        }
    }

    Ok(ColumnQualityProfile {
        column_name: field.name.clone(),
        database_type: field.database_type.clone(),
        base_type: field.base_type.clone(),
        semantic_type: field.semantic_type.clone(),
        total_rows,
        non_null_count,
        null_count,
        null_pct,
        distinct_count,
        cardinality_ratio,
        is_unique,
        duplicate_value_count,
        min_value,
        max_value,
        mean_value,
        blank_string_count,
        masked: mask.is_some(),
        top_values,
    })
}

fn compute_freshness_profile(
    driver: &dyn QueryDriver,
    dialect: Dialect,
    tbl_sql: &str,
    field: &FieldMetadata,
    mask: Option<&ActiveColumnMask>,
    sandboxes: &[ActiveSandbox],
    reference_unix: i64,
) -> Result<FreshnessProfile, QueryError> {
    let mut params: Vec<SqlValue> = Vec::new();
    let col_expr = build_col_expr(&field.name, mask, dialect, &mut params, 0);
    let (sb_where, sb_params) = build_sandbox_where(sandboxes, dialect, params.len());
    params.extend(sb_params);
    let where_clause = if sb_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {sb_where}")
    };

    let sql = format!(
        "SELECT MAX(CAST({col_expr} AS TEXT)) AS \"latest_ts\" FROM {tbl_sql}{where_clause}"
    );
    let ds = driver.execute_compiled(&CompiledSql {
        dialect,
        sql,
        params,
    })?;
    let latest_timestamp = ds
        .data
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let latest_unix = latest_timestamp.as_deref().and_then(parse_iso_to_unix_secs);
    let lag_secs = latest_unix.map(|lu| reference_unix.saturating_sub(lu).max(0));

    Ok(FreshnessProfile {
        column_name: field.name.clone(),
        latest_timestamp,
        latest_unix,
        reference_unix,
        reference_iso: format_unix_iso8601(reference_unix),
        lag_secs,
    })
}

fn detect_duplicate_keys(
    driver: &dyn QueryDriver,
    dialect: Dialect,
    tbl_sql: &str,
    key_fields: &[&FieldMetadata],
    mask_map: &BTreeMap<String, &ActiveColumnMask>,
    sandboxes: &[ActiveSandbox],
    total_rows: i64,
) -> Result<DuplicateKeyReport, QueryError> {
    let key_names: Vec<String> = key_fields.iter().map(|f| f.name.clone()).collect();

    // 1. Distinct key combinations count.
    let mut d_params: Vec<SqlValue> = Vec::new();
    let mut d_sel_parts = Vec::with_capacity(key_fields.len());
    for (idx, f) in key_fields.iter().enumerate() {
        let expr = build_col_expr(
            &f.name,
            mask_map.get(&f.name.to_ascii_lowercase()).copied(),
            dialect,
            &mut d_params,
            0,
        );
        d_sel_parts.push(format!("{expr} AS \"_k{idx}\""));
    }
    let (d_sb_where, d_sb_params) = build_sandbox_where(sandboxes, dialect, d_params.len());
    d_params.extend(d_sb_params);
    let mut d_grp_parts = Vec::with_capacity(key_fields.len());
    for f in key_fields {
        let expr = build_col_expr(
            &f.name,
            mask_map.get(&f.name.to_ascii_lowercase()).copied(),
            dialect,
            &mut d_params,
            0,
        );
        d_grp_parts.push(expr);
    }
    let d_where_clause = if d_sb_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {d_sb_where}")
    };
    let distinct_sql = format!(
        "SELECT COUNT(*) AS \"distinct_keys\" FROM (SELECT {} FROM {tbl_sql}{d_where_clause} GROUP BY {}) AS \"_mb_dk\"",
        d_sel_parts.join(", "),
        d_grp_parts.join(", ")
    );
    let distinct_ds = driver.execute_compiled(&CompiledSql {
        dialect,
        sql: distinct_sql,
        params: d_params,
    })?;
    let distinct_keys = distinct_ds
        .data
        .rows
        .first()
        .and_then(|r| r.first())
        .map(json_to_i64)
        .unwrap_or(0);

    // 2. Duplicate groups count & excess rows.
    let mut s_params: Vec<SqlValue> = Vec::new();
    let mut s_sel_parts = Vec::with_capacity(key_fields.len());
    for (idx, f) in key_fields.iter().enumerate() {
        let expr = build_col_expr(
            &f.name,
            mask_map.get(&f.name.to_ascii_lowercase()).copied(),
            dialect,
            &mut s_params,
            0,
        );
        s_sel_parts.push(format!("{expr} AS \"_k{idx}\""));
    }
    let (s_sb_where, s_sb_params) = build_sandbox_where(sandboxes, dialect, s_params.len());
    s_params.extend(s_sb_params);
    let mut s_grp_parts = Vec::with_capacity(key_fields.len());
    for f in key_fields {
        let expr = build_col_expr(
            &f.name,
            mask_map.get(&f.name.to_ascii_lowercase()).copied(),
            dialect,
            &mut s_params,
            0,
        );
        s_grp_parts.push(expr);
    }
    let s_where_clause = if s_sb_where.is_empty() {
        String::new()
    } else {
        format!(" WHERE {s_sb_where}")
    };
    let dup_summary_sql = format!(
        "SELECT COUNT(*) AS \"dup_groups\", COALESCE(SUM(\"_dup_cnt\" - 1), 0) AS \"dup_excess\" \
         FROM (SELECT {}, COUNT(*) AS \"_dup_cnt\" FROM {tbl_sql}{s_where_clause} GROUP BY {} HAVING COUNT(*) > 1) AS \"_mb_dups\"",
        s_sel_parts.join(", "),
        s_grp_parts.join(", ")
    );
    let dup_summary_ds = driver.execute_compiled(&CompiledSql {
        dialect,
        sql: dup_summary_sql,
        params: s_params,
    })?;
    let duplicate_key_groups = dup_summary_ds
        .data
        .rows
        .first()
        .and_then(|r| r.first())
        .map(json_to_i64)
        .unwrap_or(0);
    let duplicate_excess_rows = dup_summary_ds
        .data
        .rows
        .first()
        .and_then(|r| r.get(1))
        .map(json_to_i64)
        .unwrap_or(0);

    // 3. Up to 10 deterministic sample duplicate keys.
    let mut sample_duplicate_keys = Vec::new();
    if duplicate_key_groups > 0 {
        let mut samp_params: Vec<SqlValue> = Vec::new();
        let mut samp_sel_parts = Vec::with_capacity(key_fields.len());
        let mut ord_parts = Vec::with_capacity(key_fields.len() + 1);
        ord_parts.push("COUNT(*) DESC".to_string());
        for (idx, f) in key_fields.iter().enumerate() {
            let expr = build_col_expr(
                &f.name,
                mask_map.get(&f.name.to_ascii_lowercase()).copied(),
                dialect,
                &mut samp_params,
                0,
            );
            samp_sel_parts.push(format!("{expr} AS \"_k{idx}\""));
            ord_parts.push(format!("{} ASC", idx + 1));
        }
        let (samp_sb_where, samp_sb_params) =
            build_sandbox_where(sandboxes, dialect, samp_params.len());
        samp_params.extend(samp_sb_params);
        let mut samp_grp_parts = Vec::with_capacity(key_fields.len());
        for f in key_fields {
            let expr = build_col_expr(
                &f.name,
                mask_map.get(&f.name.to_ascii_lowercase()).copied(),
                dialect,
                &mut samp_params,
                0,
            );
            samp_grp_parts.push(expr);
        }
        let samp_where_clause = if samp_sb_where.is_empty() {
            String::new()
        } else {
            format!(" WHERE {samp_sb_where}")
        };
        let sample_sql = format!(
            "SELECT {}, COUNT(*) AS \"_dup_cnt\" FROM {tbl_sql}{samp_where_clause} \
             GROUP BY {} HAVING COUNT(*) > 1 ORDER BY {} LIMIT 10",
            samp_sel_parts.join(", "),
            samp_grp_parts.join(", "),
            ord_parts.join(", ")
        );
        let samp_ds = driver.execute_compiled(&CompiledSql {
            dialect,
            sql: sample_sql,
            params: samp_params,
        })?;
        for r in samp_ds.data.rows {
            // Strip trailing `_dup_cnt` column so sample contains just the key tuple.
            let key_tuple: Vec<Value> = r.into_iter().take(key_fields.len()).collect();
            sample_duplicate_keys.push(key_tuple);
        }
    }

    Ok(DuplicateKeyReport {
        key_columns: key_names,
        total_rows,
        distinct_keys,
        duplicate_key_groups,
        duplicate_excess_rows,
        has_duplicates: duplicate_key_groups > 0,
        sample_duplicate_keys,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_assertion<'a, F>(
    driver: &dyn QueryDriver,
    dialect: Dialect,
    tbl_sql: &str,
    table: &TableMetadata,
    row_count: i64,
    check_field_accessible: &F,
    profile_by_col: &mut BTreeMap<String, ColumnQualityProfile>,
    mask_map: &BTreeMap<String, &ActiveColumnMask>,
    sandboxes: &[ActiveSandbox],
    table_freshness: Option<&FreshnessProfile>,
    reference_unix: i64,
    assertion: &DataQualityAssertion,
) -> Result<AssertionEvaluationResult, QueryError>
where
    F: Fn(&str) -> Result<&'a FieldMetadata, QueryError>,
{
    match assertion {
        DataQualityAssertion::NotNull {
            name,
            column,
            max_null_pct,
        } => {
            let fm = check_field_accessible(column)?;
            let max_pct = max_null_pct.unwrap_or(0.0);
            if !max_pct.is_finite() || !(0.0..=100.0).contains(&max_pct) {
                return Err(QueryError::InvalidMbql(
                    "not_null max_null_pct must be between 0.0 and 100.0".into(),
                ));
            }
            let key = fm.name.to_ascii_lowercase();
            let prof = if let Some(existing) = profile_by_col.get(&key) {
                existing.clone()
            } else {
                let fresh = profile_single_column(
                    driver,
                    dialect,
                    tbl_sql,
                    fm,
                    mask_map.get(&key).copied(),
                    sandboxes,
                    false,
                )?;
                profile_by_col.insert(key, fresh.clone());
                fresh
            };
            let passed = if max_pct == 0.0 {
                prof.null_count == 0
            } else {
                prof.null_pct <= max_pct
            };
            let label = name
                .clone()
                .unwrap_or_else(|| format!("not_null({}.{})", table.name, fm.name));
            let message = if passed {
                format!(
                    "PASS: {}.{} has {} nulls ({:.2}%, limit <= {:.2}%)",
                    table.name, fm.name, prof.null_count, prof.null_pct, max_pct
                )
            } else {
                format!(
                    "FAIL: {}.{} has {} nulls ({:.2}%, exceeds limit {:.2}%)",
                    table.name, fm.name, prof.null_count, prof.null_pct, max_pct
                )
            };
            Ok(AssertionEvaluationResult {
                name: label,
                rule: "not_null".to_string(),
                passed,
                observed: json!({
                    "column": fm.name,
                    "null_count": prof.null_count,
                    "null_pct": prof.null_pct,
                    "max_null_pct": max_pct,
                }),
                message,
            })
        }

        DataQualityAssertion::Unique { name, columns } => {
            if columns.is_empty() {
                return Err(QueryError::InvalidMbql(
                    "unique assertion requires at least one column".into(),
                ));
            }
            let mut key_fms = Vec::with_capacity(columns.len());
            for c in columns {
                key_fms.push(check_field_accessible(c)?);
            }
            let dup = detect_duplicate_keys(
                driver, dialect, tbl_sql, &key_fms, mask_map, sandboxes, row_count,
            )?;
            let passed = !dup.has_duplicates;
            let cols_joined = dup.key_columns.join(", ");
            let label = name
                .clone()
                .unwrap_or_else(|| format!("unique({}({cols_joined}))", table.name));
            let message = if passed {
                format!(
                    "PASS: ({cols_joined}) is unique across {} rows ({} distinct keys)",
                    dup.total_rows, dup.distinct_keys
                )
            } else {
                format!(
                    "FAIL: ({cols_joined}) has {} duplicate key groups ({} excess rows)",
                    dup.duplicate_key_groups, dup.duplicate_excess_rows
                )
            };
            Ok(AssertionEvaluationResult {
                name: label,
                rule: "unique".to_string(),
                passed,
                observed: json!({
                    "columns": dup.key_columns,
                    "distinct_keys": dup.distinct_keys,
                    "duplicate_key_groups": dup.duplicate_key_groups,
                    "duplicate_excess_rows": dup.duplicate_excess_rows,
                    "sample_duplicate_keys": dup.sample_duplicate_keys,
                }),
                message,
            })
        }

        DataQualityAssertion::AcceptedValues {
            name,
            column,
            values,
            allow_null,
        } => {
            let fm = check_field_accessible(column)?;
            let allowed_set: BTreeSet<String> = values.iter().cloned().collect();
            let key = fm.name.to_ascii_lowercase();
            let mask = mask_map.get(&key).copied();

            // Query all distinct non-null values in column (ordered deterministically).
            let mut v_params: Vec<SqlValue> = Vec::new();
            let sel_expr = build_col_expr(&fm.name, mask, dialect, &mut v_params, 0);
            let (sb_where, sb_params) = build_sandbox_where(sandboxes, dialect, v_params.len());
            v_params.extend(sb_params);
            let nn_expr = build_col_expr(&fm.name, mask, dialect, &mut v_params, 0);
            let where_cond = if sb_where.is_empty() {
                format!("{nn_expr} IS NOT NULL")
            } else {
                format!("{sb_where} AND {nn_expr} IS NOT NULL")
            };
            let distinct_sql = format!(
                "SELECT DISTINCT CAST({sel_expr} AS TEXT) AS \"val\" FROM {tbl_sql} WHERE {where_cond} ORDER BY 1 ASC"
            );
            let distinct_ds = driver.execute_compiled(&CompiledSql {
                dialect,
                sql: distinct_sql,
                params: v_params,
            })?;

            let mut unexpected_values: Vec<String> = Vec::new();
            for r in distinct_ds.data.rows {
                if let Some(val_str) = r.first().and_then(Value::as_str) {
                    if !allowed_set.contains(val_str) {
                        unexpected_values.push(val_str.to_string());
                    }
                }
            }

            let null_count = if let Some(prof) = profile_by_col.get(&key) {
                prof.null_count
            } else {
                let fresh =
                    profile_single_column(driver, dialect, tbl_sql, fm, mask, sandboxes, false)?;
                let nc = fresh.null_count;
                profile_by_col.insert(key, fresh);
                nc
            };

            let null_ok = *allow_null || null_count == 0;
            let passed = unexpected_values.is_empty() && null_ok;
            let label = name
                .clone()
                .unwrap_or_else(|| format!("accepted_values({}.{})", table.name, fm.name));
            let message = if passed {
                format!(
                    "PASS: all values in {}.{} belong to accepted set ({} allowed)",
                    table.name,
                    fm.name,
                    allowed_set.len()
                )
            } else if !unexpected_values.is_empty() {
                format!(
                    "FAIL: {}.{} contains {} unexpected value(s): {:?}",
                    table.name,
                    fm.name,
                    unexpected_values.len(),
                    unexpected_values
                )
            } else {
                format!(
                    "FAIL: {}.{} contains {} NULL value(s) while allow_null=false",
                    table.name, fm.name, null_count
                )
            };
            Ok(AssertionEvaluationResult {
                name: label,
                rule: "accepted_values".to_string(),
                passed,
                observed: json!({
                    "column": fm.name,
                    "accepted_values": allowed_set.into_iter().collect::<Vec<_>>(),
                    "unexpected_values": unexpected_values,
                    "null_count": null_count,
                    "allow_null": allow_null,
                }),
                message,
            })
        }

        DataQualityAssertion::RowCountBetween { name, min, max } => {
            if let (Some(lo), Some(hi)) = (min, max) {
                if lo > hi {
                    return Err(QueryError::InvalidMbql(format!(
                        "row_count_between invalid bounds: min ({lo}) > max ({hi})"
                    )));
                }
            }
            let min_ok = min.is_none_or(|lo| row_count >= lo);
            let max_ok = max.is_none_or(|hi| row_count <= hi);
            let passed = min_ok && max_ok;
            let label = name
                .clone()
                .unwrap_or_else(|| format!("row_count_between({})", table.name));
            let message = if passed {
                format!(
                    "PASS: {} row_count={} is within [{:?}, {:?}]",
                    table.name, row_count, min, max
                )
            } else {
                format!(
                    "FAIL: {} row_count={} is outside [{:?}, {:?}]",
                    table.name, row_count, min, max
                )
            };
            Ok(AssertionEvaluationResult {
                name: label,
                rule: "row_count_between".to_string(),
                passed,
                observed: json!({
                    "row_count": row_count,
                    "min": min,
                    "max": max,
                }),
                message,
            })
        }

        DataQualityAssertion::FreshnessMaxLagSecs {
            name,
            column,
            max_lag_secs,
        } => {
            if *max_lag_secs < 0 {
                return Err(QueryError::InvalidMbql(
                    "freshness_max_lag_secs max_lag_secs must be >= 0".into(),
                ));
            }
            let fp = if let Some(col_name) = column.as_deref().filter(|s| !s.trim().is_empty()) {
                let fm = check_field_accessible(col_name)?;
                Some(compute_freshness_profile(
                    driver,
                    dialect,
                    tbl_sql,
                    fm,
                    mask_map.get(&fm.name.to_ascii_lowercase()).copied(),
                    sandboxes,
                    reference_unix,
                )?)
            } else {
                table_freshness.cloned()
            };
            let lag = fp.as_ref().and_then(|f| f.lag_secs);
            let passed = lag.is_some_and(|l| l <= *max_lag_secs);
            let col_label = fp
                .as_ref()
                .map(|f| f.column_name.as_str())
                .unwrap_or("<none>");
            let label = name
                .clone()
                .unwrap_or_else(|| format!("freshness({}.{})", table.name, col_label));
            let message = match lag {
                Some(l) if passed => format!(
                    "PASS: {}.{} freshness lag is {}s (limit <= {}s)",
                    table.name, col_label, l, max_lag_secs
                ),
                Some(l) => format!(
                    "FAIL: {}.{} freshness lag is {}s (exceeds limit {}s)",
                    table.name, col_label, l, max_lag_secs
                ),
                None => format!(
                    "FAIL: unable to compute freshness lag for {}.{}",
                    table.name, col_label
                ),
            };
            Ok(AssertionEvaluationResult {
                name: label,
                rule: "freshness_max_lag_secs".to_string(),
                passed,
                observed: json!({
                    "column": col_label,
                    "lag_secs": lag,
                    "max_lag_secs": max_lag_secs,
                    "latest_timestamp": fp.and_then(|f| f.latest_timestamp),
                }),
                message,
            })
        }
    }
}

fn compute_quality_score(
    columns: &[ColumnQualityProfile],
    dup_keys: Option<&DuplicateKeyReport>,
    assertions_passed: usize,
    assertions_failed: usize,
) -> (f64, String) {
    let mut score = 100.0f64;

    if !columns.is_empty() {
        let avg_null_pct: f64 =
            columns.iter().map(|c| c.null_pct).sum::<f64>() / (columns.len() as f64);
        score -= (avg_null_pct * 0.25).min(25.0);
    }

    if let Some(dk) = dup_keys {
        if dk.total_rows > 0 && dk.duplicate_excess_rows > 0 {
            let dup_pct = (dk.duplicate_excess_rows as f64) * 100.0 / (dk.total_rows as f64);
            score -= (10.0 + dup_pct * 0.5).min(30.0);
        }
    }

    let total_assertions = assertions_passed + assertions_failed;
    if total_assertions > 0 && assertions_failed > 0 {
        let fail_ratio = (assertions_failed as f64) / (total_assertions as f64);
        score -= (fail_ratio * 45.0).max(12.0);
    }

    let clamped = round2(score.clamp(0.0, 100.0));
    let grade = if clamped >= 90.0 {
        "A"
    } else if clamped >= 75.0 {
        "B"
    } else if clamped >= 60.0 {
        "C"
    } else if clamped >= 40.0 {
        "D"
    } else {
        "F"
    };
    (clamped, grade.to_string())
}
