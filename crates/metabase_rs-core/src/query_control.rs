use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::postgres_driver::PostgresConfig;
use postgres::{CancelToken, NoTls};
use rusqlite::InterruptHandle;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Default per-query timeout (30 seconds) used when configuring guarded analytical execution.
pub const DEFAULT_STATEMENT_TIMEOUT_MS: u64 = 30_000;

/// Maximum permitted `statement_timeout` (10 minutes) to prevent pool starvation.
pub const MAX_STATEMENT_TIMEOUT_MS: u64 = 600_000;

/// Maximum length of a caller-supplied `query_id`.
pub const MAX_QUERY_ID_LEN: usize = 64;

/// Maximum length of the SQL preview exposed by `GET /api/dataset/active`.
const MAX_SQL_PREVIEW_LEN: usize = 160;

/// Execution guard options for live SQLite and PostgreSQL queries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryExecutionOptions {
    /// Optional explicit query identifier (auto-generated if `None`).
    pub query_id: Option<String>,
    /// Optional per-query execution deadline in milliseconds.
    /// On PostgreSQL this executes `SET LOCAL statement_timeout = '<ms>ms'` inside a
    /// read-only transaction; on SQLite it triggers `sqlite3_interrupt` upon deadline expiry.
    pub statement_timeout_ms: Option<u64>,
    /// Enforce a read-only transaction (`BEGIN TRANSACTION READ ONLY ... ROLLBACK`) on PostgreSQL.
    pub read_only: bool,
    /// Optional user ID owning this query (for RBAC on `GET /api/dataset/active` & cancellation).
    pub user_id: Option<i64>,
    /// Optional database ID being queried.
    pub database_id: Option<i64>,
}

impl QueryExecutionOptions {
    pub fn read_only_with_timeout(timeout_ms: u64) -> Self {
        Self {
            query_id: None,
            statement_timeout_ms: Some(timeout_ms),
            read_only: true,
            user_id: None,
            database_id: None,
        }
    }
}

/// Validate a caller-supplied `statement_timeout_ms` value.
pub fn validate_statement_timeout_ms(ms: Option<u64>) -> Result<Option<u64>, QueryError> {
    match ms {
        None => Ok(None),
        Some(0) => Err(QueryError::InvalidMbql(
            "statement_timeout_ms must be >= 1 ms".into(),
        )),
        Some(v) if v > MAX_STATEMENT_TIMEOUT_MS => Err(QueryError::InvalidMbql(format!(
            "statement_timeout_ms ({v}) exceeds maximum allowed limit ({MAX_STATEMENT_TIMEOUT_MS} ms)"
        ))),
        Some(v) => Ok(Some(v)),
    }
}

/// Validate a caller-supplied `query_id` (alphanumeric, `-`, `_`, `.`; max 64 chars).
pub fn validate_query_id(raw: &str) -> Result<String, QueryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_QUERY_ID_LEN {
        return Err(QueryError::InvalidMbql(format!(
            "query_id must be 1..={MAX_QUERY_ID_LEN} characters"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(QueryError::InvalidMbql(
            "query_id may only contain ASCII letters, digits, '-', '_', and '.'".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Public snapshot of an active in-flight query returned by `GET /api/dataset/active`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveQueryInfo {
    pub query_id: String,
    pub database_id: Option<i64>,
    pub dialect: String,
    pub user_id: Option<i64>,
    pub sql_preview: String,
    pub started_at_unix: u64,
    pub elapsed_ms: u64,
    pub statement_timeout_ms: Option<u64>,
    pub backend_pid: Option<i32>,
    pub cancel_requested: bool,
}

/// Result returned by `DELETE /api/dataset/cancel/:query_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CancelQueryResult {
    pub query_id: String,
    pub cancelled: bool,
    pub dialect: String,
    pub backend_pid: Option<i32>,
    pub method: String,
}

/// Engine-specific cancellation handle stored inside `ActiveQueryRegistry`.
pub enum CancelHandle {
    Postgres {
        cancel_token: Box<CancelToken>,
        backend_pid: Option<i32>,
        admin_config: Option<Box<PostgresConfig>>,
    },
    Sqlite {
        interrupt_handle: Arc<InterruptHandle>,
    },
    Flag(Arc<AtomicBool>),
}

struct ActiveQueryEntry {
    query_id: String,
    database_id: Option<i64>,
    dialect: Dialect,
    user_id: Option<i64>,
    sql_preview: String,
    started_at_unix: u64,
    started_instant: Instant,
    statement_timeout_ms: Option<u64>,
    backend_pid: Option<i32>,
    cancel_requested: Arc<AtomicBool>,
    handle: CancelHandle,
}

impl ActiveQueryEntry {
    fn to_info(&self) -> ActiveQueryInfo {
        let elapsed_ms =
            u64::try_from(self.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        ActiveQueryInfo {
            query_id: self.query_id.clone(),
            database_id: self.database_id,
            dialect: self.dialect.to_string(),
            user_id: self.user_id,
            sql_preview: self.sql_preview.clone(),
            started_at_unix: self.started_at_unix,
            elapsed_ms,
            statement_timeout_ms: self.statement_timeout_ms,
            backend_pid: self.backend_pid,
            cancel_requested: self.cancel_requested.load(Ordering::SeqCst),
        }
    }
}

/// Thread-safe registry of currently executing queries supporting live inspection
/// (`GET /api/dataset/active`) and cooperative/backend cancellation
/// (`DELETE /api/dataset/cancel/:query_id`).
pub struct ActiveQueryRegistry {
    seq: AtomicU64,
    entries: Mutex<BTreeMap<String, ActiveQueryEntry>>,
}

impl Default for ActiveQueryRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ActiveQueryRegistry {
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Generate a unique, URL-safe, monotonically ordered query identifier.
    pub fn generate_query_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        format!("q_{unix_ms}_{n}")
    }

    /// Register an active query and return an RAII guard that removes the entry on drop.
    #[allow(clippy::too_many_arguments)]
    pub fn register<'a>(
        &'a self,
        query_id: String,
        database_id: Option<i64>,
        dialect: Dialect,
        user_id: Option<i64>,
        sql: &str,
        statement_timeout_ms: Option<u64>,
        backend_pid: Option<i32>,
        handle: CancelHandle,
    ) -> Result<ActiveQueryGuard<'a>, QueryError> {
        let valid_id = validate_query_id(&query_id)?;
        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let entry = ActiveQueryEntry {
            query_id: valid_id.clone(),
            database_id,
            dialect,
            user_id,
            sql_preview: make_sql_preview(sql),
            started_at_unix,
            started_instant: Instant::now(),
            statement_timeout_ms,
            backend_pid,
            cancel_requested: Arc::clone(&cancel_flag),
            handle,
        };

        let mut map = self
            .entries
            .lock()
            .map_err(|_| QueryError::Database("active query registry lock poisoned".into()))?;
        if map.contains_key(&valid_id) {
            return Err(QueryError::Conflict(format!(
                "query_id '{valid_id}' is already active"
            )));
        }
        map.insert(valid_id.clone(), entry);

        Ok(ActiveQueryGuard {
            registry: self,
            query_id: valid_id,
            cancel_flag,
        })
    }

    /// Snapshot all currently active queries in deterministic `query_id` order.
    pub fn list_active(&self) -> Vec<ActiveQueryInfo> {
        let Ok(map) = self.entries.lock() else {
            return Vec::new();
        };
        map.values().map(ActiveQueryEntry::to_info).collect()
    }

    /// Look up a single active query by ID.
    pub fn get(&self, query_id: &str) -> Option<ActiveQueryInfo> {
        let Ok(map) = self.entries.lock() else {
            return None;
        };
        map.get(query_id).map(ActiveQueryEntry::to_info)
    }

    /// Return the count of currently running queries.
    pub fn active_count(&self) -> usize {
        self.entries.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Return whether cancellation was explicitly requested for `query_id`.
    pub fn is_cancel_requested(&self, query_id: &str) -> bool {
        let Ok(map) = self.entries.lock() else {
            return false;
        };
        map.get(query_id)
            .is_some_and(|e| e.cancel_requested.load(Ordering::SeqCst))
    }

    /// Cancel an active in-flight query by ID.
    ///
    /// - For PostgreSQL queries: sends an out-of-band `CancelToken::cancel_query` packet
    ///   (and falls back to `SELECT pg_cancel_backend($1)` if an admin config & PID are present).
    /// - For SQLite queries: calls `rusqlite::InterruptHandle::interrupt()` (`sqlite3_interrupt`).
    /// - For flag-backed queries: sets the atomic cancellation flag to `true`.
    pub fn cancel(&self, query_id: &str) -> Result<CancelQueryResult, QueryError> {
        enum Action {
            Postgres {
                token: Box<CancelToken>,
                backend_pid: Option<i32>,
                admin_config: Option<Box<PostgresConfig>>,
            },
            Sqlite {
                handle: Arc<InterruptHandle>,
            },
            Flag {
                flag: Arc<AtomicBool>,
            },
        }

        let (dialect, backend_pid, action) = {
            let map = self
                .entries
                .lock()
                .map_err(|_| QueryError::Database("active query registry lock poisoned".into()))?;
            let Some(entry) = map.get(query_id) else {
                return Err(QueryError::NotFound(format!(
                    "active query '{query_id}' not found"
                )));
            };
            entry.cancel_requested.store(true, Ordering::SeqCst);
            let act = match &entry.handle {
                CancelHandle::Postgres {
                    cancel_token,
                    backend_pid,
                    admin_config,
                } => Action::Postgres {
                    token: cancel_token.clone(),
                    backend_pid: *backend_pid,
                    admin_config: admin_config.clone(),
                },
                CancelHandle::Sqlite { interrupt_handle } => Action::Sqlite {
                    handle: Arc::clone(interrupt_handle),
                },
                CancelHandle::Flag(flag) => Action::Flag {
                    flag: Arc::clone(flag),
                },
            };
            (entry.dialect, entry.backend_pid, act)
        };

        // Execute the network / engine cancel outside the registry mutex so other callers
        // never block on I/O.
        let method = match action {
            Action::Postgres {
                token,
                backend_pid,
                admin_config,
            } => match token.cancel_query(NoTls) {
                Ok(()) => "pg_cancel_token".to_string(),
                Err(token_err) => {
                    if let (Some(pid), Some(cfg)) = (backend_pid, admin_config) {
                        let drv = crate::postgres_driver::PostgresDriver::connect_config(&cfg)?;
                        let _ = drv.cancel_backend_pid(pid)?;
                        "pg_cancel_backend".to_string()
                    } else {
                        return Err(QueryError::Database(format!(
                            "failed to cancel PostgreSQL query '{query_id}': {token_err}"
                        )));
                    }
                }
            },
            Action::Sqlite { handle } => {
                handle.interrupt();
                "sqlite3_interrupt".to_string()
            }
            Action::Flag { flag } => {
                flag.store(true, Ordering::SeqCst);
                "cancel_flag".to_string()
            }
        };

        Ok(CancelQueryResult {
            query_id: query_id.to_string(),
            cancelled: true,
            dialect: dialect.to_string(),
            backend_pid,
            method,
        })
    }

    fn remove(&self, query_id: &str) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(query_id);
        }
    }
}

/// RAII guard returned by `ActiveQueryRegistry::register` that guarantees cleanup on scope exit.
pub struct ActiveQueryGuard<'a> {
    registry: &'a ActiveQueryRegistry,
    query_id: String,
    cancel_flag: Arc<AtomicBool>,
}

impl<'a> ActiveQueryGuard<'a> {
    pub fn query_id(&self) -> &str {
        &self.query_id
    }

    pub fn was_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::SeqCst)
    }
}

impl Drop for ActiveQueryGuard<'_> {
    fn drop(&mut self) {
        self.registry.remove(&self.query_id);
    }
}

fn make_sql_preview(sql: &str) -> String {
    let normalized: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.chars().count() <= MAX_SQL_PREVIEW_LEN {
        normalized
    } else {
        let truncated: String = normalized.chars().take(MAX_SQL_PREVIEW_LEN).collect();
        format!("{truncated}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lifecycle_and_raii_drop() {
        let reg = ActiveQueryRegistry::new();
        assert_eq!(reg.active_count(), 0);

        let flag = Arc::new(AtomicBool::new(false));
        {
            let guard = reg
                .register(
                    "q_test_1".to_string(),
                    Some(1),
                    Dialect::Postgres,
                    Some(42),
                    "SELECT   *  FROM   orders",
                    Some(5000),
                    Some(12345),
                    CancelHandle::Flag(Arc::clone(&flag)),
                )
                .ok();
            assert!(guard.is_some());
            assert_eq!(reg.active_count(), 1);
            let list = reg.list_active();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].sql_preview, "SELECT * FROM orders");
            assert_eq!(list[0].backend_pid, Some(12345));

            let cancel_res = reg.cancel("q_test_1").ok();
            assert!(cancel_res.as_ref().is_some_and(|r| r.cancelled));
            assert!(flag.load(Ordering::SeqCst));
            assert!(guard.as_ref().is_some_and(ActiveQueryGuard::was_cancelled));
        }

        // Guard dropped -> automatically cleaned up.
        assert_eq!(reg.active_count(), 0);
        assert!(matches!(
            reg.cancel("q_test_1"),
            Err(QueryError::NotFound(_))
        ));
    }

    #[test]
    fn validates_query_id_and_timeout_bounds() {
        assert!(validate_query_id("q_123-abc.1").is_ok());
        assert!(validate_query_id("").is_err());
        assert!(validate_query_id("../evil").is_err());
        assert!(validate_query_id("q; DROP TABLE users").is_err());

        assert_eq!(validate_statement_timeout_ms(None).ok(), Some(None));
        assert_eq!(
            validate_statement_timeout_ms(Some(250)).ok(),
            Some(Some(250))
        );
        assert!(validate_statement_timeout_ms(Some(0)).is_err());
        assert!(validate_statement_timeout_ms(Some(MAX_STATEMENT_TIMEOUT_MS + 1)).is_err());
    }
}
