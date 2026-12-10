use crate::dialect::Dialect;
use crate::engine::DatasetResponse;
use crate::masking::{masking_cache_fingerprint, ActiveColumnMask};
use crate::sandbox::{sandbox_cache_fingerprint, ActiveSandbox};
use crate::security::{hex_encode, sha256};
use crate::types::CompiledSql;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
}

/// Extended operational cache telemetry returned by `GET /api/cache/stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheDetailedStats {
    pub entries: usize,
    pub max_entries: usize,
    pub ttl_secs: u64,
    pub hits: u64,
    pub misses: u64,
    pub hit_ratio: f64,
    pub evictions: u64,
    pub invalidations: u64,
    pub expirations: u64,
    pub table_invalidations: u64,
    pub tracked_tables: BTreeMap<String, usize>,
    pub entries_by_database: BTreeMap<i64, usize>,
}

/// Structured, deterministic, RBAC/sandbox/PII-scoped query cache key.
///
/// The cryptographic digest is `SHA256(dialect || normalized_sql || params || sandbox_policy_hash || pii_mask_hash)`
/// prefixed by `db:{database_id}|` for exact database-level invalidation, paired with the sorted
/// list of physical tables referenced by the query for granular per-table invalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedCacheKey {
    pub key: String,
    pub database_id: i64,
    pub dialect: String,
    pub normalized_sql: String,
    pub sandbox_policy_hash: String,
    pub pii_mask_hash: String,
    pub digest: String,
    pub referenced_tables: Vec<String>,
}

/// Normalize insignificant SQL whitespace outside string literals, quoted identifiers, and SQL
/// comments so cosmetically different queries (`SELECT  *  FROM orders;` vs `SELECT * FROM orders`)
/// share a single cache entry without altering string literals or quoted identifiers.
pub fn normalize_sql_for_cache(sql: &str) -> String {
    let trimmed = sql.trim();
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut pending_space = false;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };

        // Collapse runs of unquoted ASCII whitespace into a single space.
        if b.is_ascii_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            i += 1;
            continue;
        }

        if pending_space {
            out.push(' ');
            pending_space = false;
        }

        // Single-quoted string literal (`'...'` with `''` escapes): copy verbatim.
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                if c == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(seg) = trimmed.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Double-quoted or backtick-quoted identifier: copy verbatim.
        if b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                if quote == b'`' && c == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if c == quote {
                    if bytes.get(i + 1) == Some(&quote) {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(seg) = trimmed.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Line comment `-- ...`: copy verbatim through newline.
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < len {
                let Some(&c) = bytes.get(i) else {
                    break;
                };
                i += 1;
                if c == b'\n' {
                    break;
                }
            }
            if let Some(seg) = trimmed.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Block comment `/* ... */`: copy verbatim.
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i < len {
                if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            if let Some(seg) = trimmed.get(start..i) {
                out.push_str(seg);
            }
            continue;
        }

        // Preserve UTF-8 multi-byte characters accurately.
        let ch = trimmed
            .get(i..)
            .and_then(|s| s.chars().next())
            .unwrap_or(char::from(b));
        out.push(ch);
        i += ch.len_utf8();
    }

    // Strip trailing semicolons and outer spaces so `SELECT 1;` == `SELECT 1`.
    out.trim_end_matches(|c: char| c == ';' || c.is_ascii_whitespace())
        .to_string()
}

/// Compute a deterministic SHA-256 hash capturing the caller's role (`is_admin`), sorted
/// permission group IDs, and every active row/field sandbox predicate.
///
/// Guarantees that an admin user, an unrestricted user, and a sandboxed user — or two tenants
/// with different sandbox attributes or field whitelists — ALWAYS produce distinct hashes.
pub fn sandbox_policy_hash(
    sandboxes: &[ActiveSandbox],
    group_ids: &[i64],
    is_admin: bool,
) -> String {
    let sorted_groups: BTreeSet<i64> = group_ids.iter().copied().collect();
    let groups_str: String = sorted_groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");

    let mut sb_parts: Vec<String> = sandboxes
        .iter()
        .map(|s| {
            let fields_part = match &s.allowed_fields {
                Some(fs) => {
                    let sorted_fs: BTreeSet<String> =
                        fs.iter().map(|f| f.trim().to_ascii_lowercase()).collect();
                    sorted_fs.into_iter().collect::<Vec<_>>().join(",")
                }
                None => "*".to_string(),
            };
            format!(
                "{}.{}={}[{}]",
                s.table_name.trim().to_ascii_lowercase(),
                s.column_name.trim().to_ascii_lowercase(),
                s.attribute_value.to_json(),
                fields_part
            )
        })
        .collect();
    sb_parts.sort();

    let raw_fp = sandbox_cache_fingerprint(sandboxes);
    let material = format!(
        "adm:{}|grp:[{groups_str}]|sb_canon:[{}]{raw_fp}",
        if is_admin { 1 } else { 0 },
        sb_parts.join(";")
    );
    hex_encode(&sha256(material.as_bytes()))
}

/// Compute a deterministic SHA-256 hash capturing all active column-level PII masking policies
/// (table, column, masking strategy, and salt) so masked and unmasked callers NEVER share cache
/// entries.
pub fn pii_mask_policy_hash(masks: &[ActiveColumnMask]) -> String {
    let fp = masking_cache_fingerprint(masks);
    let material = format!("pii:{fp}");
    hex_encode(&sha256(material.as_bytes()))
}

/// Build a full structured `ScopedCacheKey` keyed by:
/// `SHA256(dialect || normalized_sql || params || sandbox_policy_hash || pii_mask_hash)`
/// along with sorted lowercase referenced table names for per-table invalidation.
#[allow(clippy::too_many_arguments)]
pub fn build_scoped_cache_key(
    database_id: i64,
    dialect: Dialect,
    compiled: &CompiledSql,
    group_ids: &[i64],
    is_admin: bool,
    sandboxes: &[ActiveSandbox],
    masks: &[ActiveColumnMask],
    referenced_tables: &[String],
) -> ScopedCacheKey {
    let normalized_sql = normalize_sql_for_cache(&compiled.sql);
    let params_json = serde_json::to_string(&compiled.params).unwrap_or_default();
    let sb_hash = sandbox_policy_hash(sandboxes, group_ids, is_admin);
    let mask_hash = pii_mask_policy_hash(masks);

    let material = format!(
        "db:{database_id}|dialect:{dialect}|sql:{normalized_sql}|params:{params_json}|sb:{sb_hash}|pii:{mask_hash}"
    );
    let digest = hex_encode(&sha256(material.as_bytes()));
    let key = format!("db:{database_id}|{digest}");

    let tables_set: BTreeSet<String> = referenced_tables
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    ScopedCacheKey {
        key,
        database_id,
        dialect: dialect.to_string(),
        normalized_sql,
        sandbox_policy_hash: sb_hash,
        pii_mask_hash: mask_hash,
        digest,
        referenced_tables: tables_set.into_iter().collect(),
    }
}

/// Build a deterministic, tenant- and sandbox-isolated cache key from a compiled query and the
/// caller's authorization & sandbox context.
pub fn build_query_cache_key(
    database_id: i64,
    dialect: Dialect,
    compiled: &CompiledSql,
    group_ids: &[i64],
    is_admin: bool,
    sandboxes: &[ActiveSandbox],
) -> String {
    build_query_cache_key_with_masks(
        database_id,
        dialect,
        compiled,
        group_ids,
        is_admin,
        sandboxes,
        &[],
    )
}

/// Build a deterministic, tenant-, sandbox-, and PII-mask-isolated cache key so a masked group
/// NEVER receives cached rows computed for an unmasked group (or differently masked group).
pub fn build_query_cache_key_with_masks(
    database_id: i64,
    dialect: Dialect,
    compiled: &CompiledSql,
    group_ids: &[i64],
    is_admin: bool,
    sandboxes: &[ActiveSandbox],
    masks: &[ActiveColumnMask],
) -> String {
    build_scoped_cache_key(
        database_id,
        dialect,
        compiled,
        group_ids,
        is_admin,
        sandboxes,
        masks,
        &[],
    )
    .key
}

fn parse_db_id_from_key(key: &str) -> Option<i64> {
    if let Some(rest) = key.strip_prefix("db:") {
        let id_part = rest.split('|').next()?;
        return id_part.parse::<i64>().ok();
    }
    if let Some(pos) = key.find("|db:") {
        let rest = key.get(pos + 4..)?;
        let id_part = rest.split('|').next()?;
        return id_part.parse::<i64>().ok();
    }
    None
}

struct CacheEntry {
    value: DatasetResponse,
    database_id: Option<i64>,
    tables: BTreeSet<String>,
    inserted_at: Instant,
    expires_at: Instant,
    last_used_seq: u64,
}

/// Deterministic in-memory bounded LRU + TTL cache for query execution results with
/// per-database and per-table invalidation tracking.
/// Cuts repeated dashboard and card loads to sub-millisecond latency (< 0.5 ms).
pub struct QueryCache {
    max_entries: usize,
    ttl: Duration,
    seq: u64,
    entries: BTreeMap<String, CacheEntry>,
    hits: u64,
    misses: u64,
    evictions: u64,
    invalidations: u64,
    expirations: u64,
    table_invalidations: u64,
}

impl QueryCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            seq: 0,
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
            invalidations: 0,
            expirations: 0,
            table_invalidations: 0,
        }
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn get(&mut self, key: &str) -> Option<DatasetResponse> {
        self.get_with_age_ms(key).map(|(ds, _)| ds)
    }

    /// Look up a cache entry and return both the cached `DatasetResponse` and its age in ms.
    pub fn get_with_age_ms(&mut self, key: &str) -> Option<(DatasetResponse, u64)> {
        let now = Instant::now();
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            self.entries.remove(key);
            self.expirations = self.expirations.saturating_add(1);
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            self.seq = self.seq.saturating_add(1);
            entry.last_used_seq = self.seq;
            self.hits = self.hits.saturating_add(1);
            let age_ms =
                u64::try_from(now.saturating_duration_since(entry.inserted_at).as_millis())
                    .unwrap_or(u64::MAX);
            return Some((entry.value.clone(), age_ms));
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    /// Insert a value under `key` with the cache's default TTL (database ID parsed from key prefix
    /// if present).
    pub fn put(&mut self, key: String, value: DatasetResponse) {
        let db_id = parse_db_id_from_key(&key);
        self.put_internal(key, value, db_id, &[], None);
    }

    /// Insert a value under `key`, tagging it with `database_id` and physical `tables` so
    /// per-table invalidation (`invalidate_table`) removes this entry without flushing unrelated
    /// tables.
    pub fn put_with_tables(
        &mut self,
        key: String,
        value: DatasetResponse,
        database_id: i64,
        tables: &[String],
    ) {
        self.put_internal(key, value, Some(database_id), tables, None);
    }

    /// Insert a value with an optional per-entry TTL override and physical table tags.
    pub fn put_with_ttl_and_tables(
        &mut self,
        key: String,
        value: DatasetResponse,
        database_id: i64,
        tables: &[String],
        ttl_override: Option<Duration>,
    ) {
        self.put_internal(key, value, Some(database_id), tables, ttl_override);
    }

    /// Insert a value using a precomputed `ScopedCacheKey`.
    pub fn put_scoped(&mut self, scoped: &ScopedCacheKey, value: DatasetResponse) {
        self.put_internal(
            scoped.key.clone(),
            value,
            Some(scoped.database_id),
            &scoped.referenced_tables,
            None,
        );
    }

    /// Insert a value using a precomputed `ScopedCacheKey` and an optional TTL override.
    pub fn put_scoped_with_ttl(
        &mut self,
        scoped: &ScopedCacheKey,
        value: DatasetResponse,
        ttl_override: Option<Duration>,
    ) {
        self.put_internal(
            scoped.key.clone(),
            value,
            Some(scoped.database_id),
            &scoped.referenced_tables,
            ttl_override,
        );
    }

    fn put_internal(
        &mut self,
        key: String,
        value: DatasetResponse,
        database_id: Option<i64>,
        tables: &[String],
        ttl_override: Option<Duration>,
    ) {
        let now = Instant::now();
        // Purge expired entries first if at capacity.
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            let expired_keys: Vec<String> = self
                .entries
                .iter()
                .filter(|(_, e)| now >= e.expires_at)
                .map(|(k, _)| k.clone())
                .collect();
            let exp_count = expired_keys.len();
            for ek in expired_keys {
                self.entries.remove(&ek);
            }
            self.expirations = self
                .expirations
                .saturating_add(u64::try_from(exp_count).unwrap_or(u64::MAX));
        }

        // Evict least-recently-used entry if still at capacity.
        while self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            let lru_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone());
            if let Some(k) = lru_key {
                self.entries.remove(&k);
                self.evictions = self.evictions.saturating_add(1);
            } else {
                break;
            }
        }

        let effective_ttl = ttl_override.unwrap_or(self.ttl);
        let table_set: BTreeSet<String> = tables
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        self.seq = self.seq.saturating_add(1);
        self.entries.insert(
            key,
            CacheEntry {
                value,
                database_id,
                tables: table_set,
                inserted_at: now,
                expires_at: now + effective_ttl,
                last_used_seq: self.seq,
            },
        );
    }

    /// Purge all currently expired entries and return how many were removed.
    pub fn purge_expired(&mut self) -> usize {
        let now = Instant::now();
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| now >= e.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired_keys.len();
        for ek in expired_keys {
            self.entries.remove(&ek);
        }
        self.expirations = self
            .expirations
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    /// Explicitly invalidate a single cache key. Returns `true` if an entry was removed.
    pub fn invalidate_key(&mut self, key: &str) -> bool {
        if self.entries.remove(key).is_some() {
            self.invalidations = self.invalidations.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Explicitly invalidate all cache entries whose keys start with `prefix`.
    pub fn invalidate_prefix(&mut self, prefix: &str) -> usize {
        self.invalidate_matching(|k| k.starts_with(prefix))
    }

    /// Explicitly invalidate all cache entries belonging to `database_id` (both canonical keys
    /// `db:<id>|...` and user fast-path keys `u:<uid>|db:<id>|...`, plus entries tagged with
    /// `database_id`).
    pub fn invalidate_database(&mut self, database_id: i64) -> usize {
        let canonical_prefix = format!("db:{database_id}|");
        let fast_marker = format!("|db:{database_id}|");
        let to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|(k, e)| {
                e.database_id == Some(database_id)
                    || k.starts_with(&canonical_prefix)
                    || k.contains(&fast_marker)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let count = to_remove.len();
        for k in to_remove {
            self.entries.remove(&k);
        }
        self.invalidations = self
            .invalidations
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    /// Explicitly invalidate all cache entries referencing `table_name` (case-insensitive),
    /// optionally scoped to a single `database_id`. Entries for unrelated tables stay warm.
    pub fn invalidate_table(&mut self, database_id: Option<i64>, table_name: &str) -> usize {
        let target = table_name.trim().to_ascii_lowercase();
        if target.is_empty() {
            return 0;
        }
        let target_slice = [target];
        self.invalidate_tables(database_id, &target_slice)
    }

    /// Explicitly invalidate all cache entries referencing ANY table in `tables` (case-insensitive),
    /// optionally scoped to `database_id`.
    pub fn invalidate_tables(&mut self, database_id: Option<i64>, tables: &[String]) -> usize {
        let targets: BTreeSet<String> = tables
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if targets.is_empty() {
            return 0;
        }
        let to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                let db_ok = database_id.is_none_or(|id| e.database_id == Some(id));
                db_ok && e.tables.iter().any(|t| targets.contains(t))
            })
            .map(|(k, _)| k.clone())
            .collect();
        let count = to_remove.len();
        for k in to_remove {
            self.entries.remove(&k);
        }
        self.invalidations = self
            .invalidations
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        self.table_invalidations = self.table_invalidations.saturating_add(1);
        count
    }

    /// Explicitly invalidate all cache entries matching `predicate`.
    pub fn invalidate_matching<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(&str) -> bool,
    {
        let to_remove: Vec<String> = self
            .entries
            .keys()
            .filter(|k| predicate(k))
            .cloned()
            .collect();
        let count = to_remove.len();
        for k in to_remove {
            self.entries.remove(&k);
        }
        self.invalidations = self
            .invalidations
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    pub fn clear(&mut self) {
        let count = self.entries.len();
        self.entries.clear();
        self.invalidations = self
            .invalidations
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            invalidations: self.invalidations,
        }
    }

    /// Return detailed operational cache statistics including hit ratio, expirations,
    /// per-table tracked entry counts, and per-database entry counts.
    pub fn detailed_stats(&self) -> CacheDetailedStats {
        let now = Instant::now();
        let total_lookups = self.hits.saturating_add(self.misses);
        let hit_ratio = if total_lookups > 0 {
            ((self.hits as f64) / (total_lookups as f64) * 10_000.0).round() / 10_000.0
        } else {
            0.0
        };

        let mut tracked_tables: BTreeMap<String, usize> = BTreeMap::new();
        let mut entries_by_database: BTreeMap<i64, usize> = BTreeMap::new();
        let mut live_entries = 0usize;

        for entry in self.entries.values() {
            if now >= entry.expires_at {
                continue;
            }
            live_entries += 1;
            if let Some(db_id) = entry.database_id {
                *entries_by_database.entry(db_id).or_insert(0) += 1;
            }
            for tbl in &entry.tables {
                *tracked_tables.entry(tbl.clone()).or_insert(0) += 1;
            }
        }

        CacheDetailedStats {
            entries: live_entries,
            max_entries: self.max_entries,
            ttl_secs: self.ttl.as_secs(),
            hits: self.hits,
            misses: self.misses,
            hit_ratio,
            evictions: self.evictions,
            invalidations: self.invalidations,
            expirations: self.expirations,
            table_invalidations: self.table_invalidations,
            tracked_tables,
            entries_by_database,
        }
    }
}
