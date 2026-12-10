use crate::dialect::Dialect;
use crate::engine::{
    compile_dataset_request, DatasetColumn, DatasetData, DatasetResponse, IntrospectedColumn,
    IntrospectedTable, NativeForm, QueryDriver,
};
use crate::error::QueryError;
use crate::explain::{parse_postgres_explain_json, ExplainPlanSummary};
use crate::mbql::compile_mbql;
use crate::native::compile_native_sql;
use crate::quality::{LiveColumnSchema, LiveTableSchema};
use crate::query_control::{
    validate_statement_timeout_ms, ActiveQueryRegistry, CancelHandle, QueryExecutionOptions,
};
use crate::security::analyze_native_sql;
use crate::types::{CompiledSql, SqlValue, TemplateTag};
use postgres::types::{private::BytesMut, FromSql, IsNull, ToSql, Type};
use postgres::{CancelToken, Client, NoTls};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PG_EPOCH_UNIX_DAYS: i64 = 10_957; // Days from 1970-01-01 to 2000-01-01
const MICROS_PER_SEC: i64 = 1_000_000;
const SECS_PER_DAY: i64 = 86_400;

/// Connection configuration for a PostgreSQL analytics database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostgresConfig {
    pub host: String,
    pub port: u16,
    pub dbname: String,
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub sslmode: Option<String>,
}

impl PostgresConfig {
    /// Parse PostgreSQL connection details from either a `postgres://` URI or a Metabase
    /// `details` JSON object (`host`, `port`, `dbname`/`db`, `user`, `password`, `sslmode`).
    pub fn from_details(details: &Value) -> Result<Self, QueryError> {
        let obj = details.as_object().ok_or_else(|| {
            QueryError::InvalidMbql("postgres database details must be a JSON object".into())
        })?;

        if let Some(uri) = obj
            .get("uri")
            .or_else(|| obj.get("connection_uri"))
            .or_else(|| obj.get("url"))
            .and_then(Value::as_str)
        {
            if !uri.trim().is_empty() {
                return Self::from_uri(uri);
            }
        }

        let host = obj
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1")
            .to_string();

        let port = match obj.get("port") {
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| QueryError::InvalidMbql("invalid postgres port".into()))?,
            Some(Value::String(s)) => s
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| QueryError::InvalidMbql("invalid postgres port string".into()))?,
            Some(Value::Null) | None => 5432,
            Some(_) => {
                return Err(QueryError::InvalidMbql(
                    "postgres port must be an integer".into(),
                ))
            }
        };

        let dbname = obj
            .get("dbname")
            .or_else(|| obj.get("db"))
            .or_else(|| obj.get("database"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                QueryError::InvalidMbql("postgres details missing 'dbname' or 'db'".into())
            })?
            .to_string();

        let user = obj
            .get("user")
            .or_else(|| obj.get("username"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| QueryError::InvalidMbql("postgres details missing 'user'".into()))?
            .to_string();

        let password = obj
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let sslmode = obj
            .get("sslmode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        Ok(Self {
            host,
            port,
            dbname,
            user,
            password,
            sslmode,
        })
    }

    /// Parse a `postgres://user:password@host:port/dbname?sslmode=disable` URI.
    pub fn from_uri(uri: &str) -> Result<Self, QueryError> {
        let trimmed = uri.trim();
        let rest = trimmed
            .strip_prefix("postgres://")
            .or_else(|| trimmed.strip_prefix("postgresql://"))
            .ok_or_else(|| {
                QueryError::InvalidMbql(
                    "postgres URI must start with 'postgres://' or 'postgresql://'".into(),
                )
            })?;

        let (before_query, query_part) = match rest.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };

        let (authority, path_part) = before_query
            .split_once('/')
            .ok_or_else(|| QueryError::InvalidMbql("postgres URI missing '/dbname' path".into()))?;
        let dbname = path_part.trim().to_string();
        if dbname.is_empty() {
            return Err(QueryError::InvalidMbql(
                "postgres URI database name cannot be empty".into(),
            ));
        }

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };

        let (user, password) = match userinfo {
            Some(ui) => match ui.split_once(':') {
                Some((u, p)) => (u.to_string(), p.to_string()),
                None => (ui.to_string(), String::new()),
            },
            None => ("postgres".to_string(), String::new()),
        };

        let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            match bracketed.split_once(']') {
                Some((h, port_rest)) => {
                    let port = if let Some(p_str) = port_rest.strip_prefix(':') {
                        p_str.parse::<u16>().map_err(|_| {
                            QueryError::InvalidMbql("invalid port in postgres URI".into())
                        })?
                    } else {
                        5432
                    };
                    (h.to_string(), port)
                }
                None => {
                    return Err(QueryError::InvalidMbql(
                        "unclosed IPv6 host bracket in postgres URI".into(),
                    ))
                }
            }
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| QueryError::InvalidMbql("invalid port in postgres URI".into()))?;
            (h.to_string(), port)
        } else {
            (hostport.to_string(), 5432)
        };

        if host.trim().is_empty() {
            return Err(QueryError::InvalidMbql(
                "postgres URI host cannot be empty".into(),
            ));
        }

        let mut sslmode = None;
        if let Some(q) = query_part {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.eq_ignore_ascii_case("sslmode") && !v.trim().is_empty() {
                        sslmode = Some(v.trim().to_string());
                    }
                }
            }
        }

        Ok(Self {
            host,
            port,
            dbname,
            user,
            password,
            sslmode,
        })
    }

    /// Build a safe libpq key-value connection string with properly escaped values.
    pub fn to_connection_string(&self) -> String {
        let mut out = format!(
            "host={} port={} dbname={} user={} connect_timeout=5",
            quote_libpq_value(&self.host),
            self.port,
            quote_libpq_value(&self.dbname),
            quote_libpq_value(&self.user),
        );
        if !self.password.is_empty() {
            out.push_str(&format!(" password={}", quote_libpq_value(&self.password)));
        }
        if let Some(ssl) = &self.sslmode {
            out.push_str(&format!(" sslmode={}", quote_libpq_value(ssl)));
        }
        out
    }

    pub fn to_details_json(&self) -> Value {
        json!({
            "host": self.host,
            "port": self.port,
            "dbname": self.dbname,
            "user": self.user,
            "password": self.password,
            "sslmode": self.sslmode,
        })
    }
}

fn quote_libpq_value(raw: &str) -> String {
    let escaped = raw.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

/// Pure-Rust live PostgreSQL database driver implementing `QueryDriver`.
///
/// Wraps `postgres::Client` in a `Mutex` so the driver is `Send + Sync` and exposes the exact same
/// `&self` execution and introspection surface as `SqliteEngine`, plus out-of-band query
/// cancellation (`CancelToken` + `pg_backend_pid()`) and per-query `SET LOCAL statement_timeout`.
pub struct PostgresDriver {
    client: Mutex<Client>,
    cancel_token: CancelToken,
    backend_pid: i32,
    config: Option<PostgresConfig>,
}

impl PostgresDriver {
    /// Connect using a `postgres://` URI or libpq key-value connection string.
    pub fn connect(conn_str: &str) -> Result<Self, QueryError> {
        let parsed_cfg = PostgresConfig::from_uri(conn_str).ok();
        Self::connect_internal(conn_str, parsed_cfg)
    }

    /// Connect using structured `PostgresConfig`.
    pub fn connect_config(config: &PostgresConfig) -> Result<Self, QueryError> {
        Self::connect_internal(&config.to_connection_string(), Some(config.clone()))
    }

    fn connect_internal(
        conn_str: &str,
        config: Option<PostgresConfig>,
    ) -> Result<Self, QueryError> {
        let mut cfg: postgres::Config = conn_str.parse().map_err(|e| {
            QueryError::Database(format!("invalid postgres connection config: {e}"))
        })?;
        cfg.connect_timeout(Duration::from_secs(5));
        let mut client = cfg
            .connect(NoTls)
            .map_err(|e| QueryError::Database(format!("postgres connection failed: {e}")))?;
        let cancel_token = client.cancel_token();
        let backend_pid: i32 = client
            .query_one("SELECT pg_backend_pid()", &[])
            .and_then(|r| r.try_get(0))
            .map_err(|e| {
                QueryError::Database(format!("failed to read PostgreSQL backend PID: {e}"))
            })?;
        Ok(Self {
            client: Mutex::new(client),
            cancel_token,
            backend_pid,
            config,
        })
    }

    /// Return the PostgreSQL server backend PID (`pg_backend_pid()`) for this connection.
    pub fn backend_pid(&self) -> i32 {
        self.backend_pid
    }

    /// Return a thread-safe out-of-band `CancelToken` capable of cancelling an active query on
    /// this connection without acquiring the client mutex.
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel_token.clone()
    }

    /// Issue `SELECT pg_cancel_backend($1)` on this connection to cancel another PostgreSQL backend.
    pub fn cancel_backend_pid(&self, target_pid: i32) -> Result<bool, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        let row = client
            .query_one("SELECT pg_cancel_backend($1)", &[&target_pid])
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        row.try_get::<_, bool>(0)
            .map_err(|e| QueryError::Database(e.to_string()))
    }

    /// Execute raw DDL/DML SQL batches (useful for schema seeding and test fixtures).
    pub fn execute_batch(&self, sql: &str) -> Result<(), QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        client
            .batch_execute(sql)
            .map_err(|e| QueryError::Database(e.to_string()))
    }

    /// Execute a single SQL statement in autocommit mode (required for `CREATE INDEX CONCURRENTLY`).
    pub fn execute_statement(&self, sql: &str) -> Result<u64, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        client
            .execute(sql, &[])
            .map_err(|e| QueryError::Database(format_pg_error(&e)))
    }

    /// Atomically create (optionally replacing) a table and insert parameterized rows inside a
    /// single PostgreSQL transaction using binary typed parameter encoding (`PgParam`).
    pub fn ingest_table(
        &self,
        drop_sql: Option<&str>,
        create_sql: &str,
        insert_sql: &str,
        rows: &[Vec<SqlValue>],
    ) -> Result<usize, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        let mut tx = client
            .transaction()
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;

        if let Some(drop_stmt) = drop_sql {
            tx.batch_execute(drop_stmt)
                .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        }
        tx.batch_execute(create_sql)
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;

        let stmt = tx
            .prepare(insert_sql)
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        let expected_types = stmt.params();

        let mut inserted = 0usize;
        for row in rows {
            if row.len() != expected_types.len() {
                return Err(QueryError::Database(format!(
                    "row column count mismatch: expected {}, got {}",
                    expected_types.len(),
                    row.len()
                )));
            }
            let bound: Vec<PgParam<'_>> = row
                .iter()
                .zip(expected_types.iter())
                .map(|(value, target_type)| PgParam { value, target_type })
                .collect();
            let refs: Vec<&(dyn ToSql + Sync)> =
                bound.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            tx.execute(&stmt, &refs)
                .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
            inserted += 1;
        }

        tx.commit()
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        Ok(inserted)
    }

    pub fn ping(&self) -> Result<(), QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        let row = client
            .query_one("SELECT 1", &[])
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let val: i32 = row
            .try_get(0)
            .map_err(|e| QueryError::Database(e.to_string()))?;
        if val != 1 {
            return Err(QueryError::Database(
                "unexpected response to SELECT 1".into(),
            ));
        }
        Ok(())
    }

    /// Execute a compiled PostgreSQL query (`$1`, `$2`, ...) and return an exact Metabase
    /// `/api/dataset` JSON response contract.
    pub fn execute_compiled(&self, compiled: &CompiledSql) -> Result<DatasetResponse, QueryError> {
        if compiled.dialect != Dialect::Postgres {
            return Err(QueryError::UnsupportedDialect(format!(
                "PostgresDriver requires postgres dialect, got {}",
                compiled.dialect
            )));
        }

        let start = Instant::now();
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;

        let stmt = match client.prepare(&compiled.sql) {
            Ok(s) => s,
            Err(err) => {
                // PostgreSQL returns SQLSTATE 42P18 ("indeterminate_datatype") when a parameter
                // appears inside variadic `CONCAT(..., $N, ...)` or untyped `CASE`/`COALESCE`.
                // Retry with explicit parameter type hints derived from the bound `SqlValue`s.
                let is_indeterminate = err
                    .as_db_error()
                    .is_some_and(|db| db.code().code() == "42P18");
                if is_indeterminate && !compiled.params.is_empty() {
                    let hint_types: Vec<Type> = compiled
                        .params
                        .iter()
                        .map(default_pg_type_for_sql_value)
                        .collect();
                    client
                        .prepare_typed(&compiled.sql, &hint_types)
                        .map_err(|e2| {
                            QueryError::Database(format!(
                                "{} (sql: {})",
                                format_pg_error(&e2),
                                compiled.sql
                            ))
                        })?
                } else {
                    return Err(QueryError::Database(format!(
                        "{} (sql: {})",
                        format_pg_error(&err),
                        compiled.sql
                    )));
                }
            }
        };

        let expected_types = stmt.params();
        if compiled.params.len() != expected_types.len() {
            return Err(QueryError::Database(format!(
                "parameter count mismatch: SQL expects {}, got {}",
                expected_types.len(),
                compiled.params.len()
            )));
        }

        let bound_params: Vec<PgParam<'_>> = compiled
            .params
            .iter()
            .zip(expected_types.iter())
            .map(|(value, target_type)| PgParam { value, target_type })
            .collect();
        let param_refs: Vec<&(dyn ToSql + Sync)> = bound_params
            .iter()
            .map(|p| p as &(dyn ToSql + Sync))
            .collect();

        let rows = client.query(&stmt, &param_refs).map_err(|e| {
            QueryError::Database(format!("{} (sql: {})", format_pg_error(&e), compiled.sql))
        })?;

        let stmt_cols = stmt.columns();
        let mut cols = Vec::with_capacity(stmt_cols.len());
        for col in stmt_cols {
            let name = col.name().to_string();
            let base_type = pg_type_to_metabase_base_type(col.type_()).to_string();
            cols.push(DatasetColumn {
                display_name: name.clone(),
                name,
                effective_type: base_type.clone(),
                base_type,
                source: "native".to_string(),
            });
        }

        let mut rows_out = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut row_vals = Vec::with_capacity(stmt_cols.len());
            for idx in 0..stmt_cols.len() {
                let cell: PgCellValue = row
                    .try_get(idx)
                    .map_err(|e| QueryError::Database(format!("column {idx} decode error: {e}")))?;
                row_vals.push(cell.0);
            }
            rows_out.push(row_vals);
        }

        let row_count = rows_out.len();
        let running_time = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(DatasetResponse {
            data: DatasetData {
                rows: rows_out,
                cols,
                native_form: NativeForm {
                    query: compiled.sql.clone(),
                    params: compiled.params.clone(),
                },
            },
            row_count,
            status: "completed".to_string(),
            running_time,
        })
    }

    /// Execute a compiled PostgreSQL query inside a guarded transaction with optional
    /// `SET LOCAL statement_timeout = '<ms>ms'`, `READ ONLY` enforcement, and live registration
    /// in `ActiveQueryRegistry` for out-of-band cancellation (`CancelToken` / `pg_cancel_backend`).
    pub fn execute_compiled_with_options(
        &self,
        compiled: &CompiledSql,
        options: &QueryExecutionOptions,
        registry: Option<&ActiveQueryRegistry>,
    ) -> Result<DatasetResponse, QueryError> {
        if compiled.dialect != Dialect::Postgres {
            return Err(QueryError::UnsupportedDialect(format!(
                "PostgresDriver requires postgres dialect, got {}",
                compiled.dialect
            )));
        }

        let timeout_ms = validate_statement_timeout_ms(options.statement_timeout_ms)?;

        let active_guard = if let Some(reg) = registry {
            let qid = options
                .query_id
                .clone()
                .unwrap_or_else(|| reg.generate_query_id());
            Some(reg.register(
                qid,
                options.database_id,
                Dialect::Postgres,
                options.user_id,
                &compiled.sql,
                timeout_ms,
                Some(self.backend_pid),
                CancelHandle::Postgres {
                    cancel_token: Box::new(self.cancel_token.clone()),
                    backend_pid: Some(self.backend_pid),
                    admin_config: self.config.clone().map(Box::new),
                },
            )?)
        } else {
            None
        };

        let start = Instant::now();
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;

        let mut tx_builder = client.build_transaction();
        if options.read_only {
            tx_builder = tx_builder.read_only(true);
        }
        let mut tx = tx_builder
            .start()
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;

        if let Some(ms) = timeout_ms {
            // `ms` is a validated `u64`, so formatting `<ms>ms` has zero SQL injection surface.
            tx.batch_execute(&format!("SET LOCAL statement_timeout = '{ms}ms'"))
                .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        }

        let query_res: Result<(Vec<DatasetColumn>, Vec<Vec<Value>>), QueryError> = (|| {
            let stmt = match tx.prepare(&compiled.sql) {
                Ok(s) => s,
                Err(err) => {
                    let is_indeterminate = err
                        .as_db_error()
                        .is_some_and(|db| db.code().code() == "42P18");
                    if is_indeterminate && !compiled.params.is_empty() {
                        let hint_types: Vec<Type> = compiled
                            .params
                            .iter()
                            .map(default_pg_type_for_sql_value)
                            .collect();
                        tx.prepare_typed(&compiled.sql, &hint_types).map_err(|e2| {
                            map_pg_exec_error(
                                &e2,
                                &compiled.sql,
                                timeout_ms,
                                active_guard.as_ref().is_some_and(|g| g.was_cancelled()),
                            )
                        })?
                    } else {
                        return Err(map_pg_exec_error(
                            &err,
                            &compiled.sql,
                            timeout_ms,
                            active_guard.as_ref().is_some_and(|g| g.was_cancelled()),
                        ));
                    }
                }
            };

            let expected_types = stmt.params();
            if compiled.params.len() != expected_types.len() {
                return Err(QueryError::Database(format!(
                    "parameter count mismatch: SQL expects {}, got {}",
                    expected_types.len(),
                    compiled.params.len()
                )));
            }

            let bound_params: Vec<PgParam<'_>> = compiled
                .params
                .iter()
                .zip(expected_types.iter())
                .map(|(value, target_type)| PgParam { value, target_type })
                .collect();
            let param_refs: Vec<&(dyn ToSql + Sync)> = bound_params
                .iter()
                .map(|p| p as &(dyn ToSql + Sync))
                .collect();

            let rows = tx.query(&stmt, &param_refs).map_err(|e| {
                map_pg_exec_error(
                    &e,
                    &compiled.sql,
                    timeout_ms,
                    active_guard.as_ref().is_some_and(|g| g.was_cancelled()),
                )
            })?;

            let stmt_cols = stmt.columns();
            let mut cols = Vec::with_capacity(stmt_cols.len());
            for col in stmt_cols {
                let name = col.name().to_string();
                let base_type = pg_type_to_metabase_base_type(col.type_()).to_string();
                cols.push(DatasetColumn {
                    display_name: name.clone(),
                    name,
                    effective_type: base_type.clone(),
                    base_type,
                    source: "native".to_string(),
                });
            }

            let mut rows_out = Vec::with_capacity(rows.len());
            for row in &rows {
                let mut row_vals = Vec::with_capacity(stmt_cols.len());
                for idx in 0..stmt_cols.len() {
                    let cell: PgCellValue = row.try_get(idx).map_err(|e| {
                        QueryError::Database(format!("column {idx} decode error: {e}"))
                    })?;
                    row_vals.push(cell.0);
                }
                rows_out.push(row_vals);
            }

            Ok((cols, rows_out))
        })();

        // Always roll back so `SET LOCAL statement_timeout` never leaks and read-only guarantees hold.
        let _ = tx.rollback();

        let (cols, rows_out) = query_res?;
        let row_count = rows_out.len();
        let running_time = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(DatasetResponse {
            data: DatasetData {
                rows: rows_out,
                cols,
                native_form: NativeForm {
                    query: compiled.sql.clone(),
                    params: compiled.params.clone(),
                },
            },
            row_count,
            status: "completed".to_string(),
            running_time,
        })
    }

    pub fn execute_mbql(&self, mbql: &Value) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_mbql(mbql, Dialect::Postgres)?;
        self.execute_compiled(&compiled)
    }

    pub fn execute_native(
        &self,
        template: &str,
        vars: &BTreeMap<String, Value>,
        tags: &BTreeMap<String, TemplateTag>,
    ) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_native_sql(template, vars, tags, Dialect::Postgres)?;
        self.execute_compiled(&compiled)
    }

    pub fn execute_dataset_request(&self, req: &Value) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_dataset_request(req, Dialect::Postgres)?;
        self.execute_compiled(&compiled)
    }

    /// Execute `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` (or `EXPLAIN (FORMAT JSON)` when
    /// `analyze == false`) inside a strict `BEGIN TRANSACTION READ ONLY ... ROLLBACK` transaction
    /// so even `EXPLAIN ANALYZE` can NEVER mutate database state.
    pub fn explain_compiled(
        &self,
        compiled: &CompiledSql,
        analyze: bool,
    ) -> Result<ExplainPlanSummary, QueryError> {
        if compiled.dialect != Dialect::Postgres {
            return Err(QueryError::UnsupportedDialect(format!(
                "PostgresDriver requires postgres dialect, got {}",
                compiled.dialect
            )));
        }

        let trimmed_sql = compiled.sql.trim().trim_end_matches(';').trim();
        let analysis = analyze_native_sql(trimmed_sql);
        if analysis.has_multiple_statements {
            return Err(QueryError::Forbidden(
                "multiple SQL statements are not allowed in EXPLAIN".to_string(),
            ));
        }
        if analysis.is_write_or_ddl {
            return Err(QueryError::Forbidden(
                "write/DDL statements are not allowed in read-only EXPLAIN".to_string(),
            ));
        }

        let explain_sql = if analyze {
            format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {trimmed_sql}")
        } else {
            format!("EXPLAIN (FORMAT JSON) {trimmed_sql}")
        };

        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;

        let mut tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;

        let plan_result: Result<Value, QueryError> = (|| {
            let stmt = match tx.prepare(&explain_sql) {
                Ok(s) => s,
                Err(err) => {
                    let is_indeterminate = err
                        .as_db_error()
                        .is_some_and(|db| db.code().code() == "42P18");
                    if is_indeterminate && !compiled.params.is_empty() {
                        let hint_types: Vec<Type> = compiled
                            .params
                            .iter()
                            .map(default_pg_type_for_sql_value)
                            .collect();
                        tx.prepare_typed(&explain_sql, &hint_types).map_err(|e2| {
                            QueryError::Database(format!(
                                "{} (sql: {})",
                                format_pg_error(&e2),
                                explain_sql
                            ))
                        })?
                    } else {
                        return Err(QueryError::Database(format!(
                            "{} (sql: {})",
                            format_pg_error(&err),
                            explain_sql
                        )));
                    }
                }
            };

            let expected_types = stmt.params();
            if compiled.params.len() != expected_types.len() {
                return Err(QueryError::Database(format!(
                    "parameter count mismatch: SQL expects {}, got {}",
                    expected_types.len(),
                    compiled.params.len()
                )));
            }

            let bound_params: Vec<PgParam<'_>> = compiled
                .params
                .iter()
                .zip(expected_types.iter())
                .map(|(value, target_type)| PgParam { value, target_type })
                .collect();
            let param_refs: Vec<&(dyn ToSql + Sync)> = bound_params
                .iter()
                .map(|p| p as &(dyn ToSql + Sync))
                .collect();

            let rows = tx.query(&stmt, &param_refs).map_err(|e| {
                QueryError::Database(format!("{} (sql: {})", format_pg_error(&e), explain_sql))
            })?;
            let first = rows.first().ok_or_else(|| {
                QueryError::Database("PostgreSQL EXPLAIN returned zero rows".into())
            })?;
            let cell: PgCellValue = first.try_get(0).map_err(|e| {
                QueryError::Database(format!("failed to decode EXPLAIN JSON plan: {e}"))
            })?;
            Ok(cell.0)
        })();

        // Unconditionally roll back the read-only transaction.
        let _ = tx.rollback();

        let raw_plan = plan_result?;
        parse_postgres_explain_json(&raw_plan, trimmed_sql, analyze, true)
    }

    /// Return ordered column names for any PostgreSQL table, view, or materialized view via
    /// `pg_catalog.pg_attribute`.
    pub fn list_relation_columns(
        &self,
        schema: &str,
        relation: &str,
    ) -> Result<Vec<String>, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        let rows = client
            .query(
                "SELECT a.attname
                 FROM pg_catalog.pg_attribute a
                 JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1
                   AND c.relname = $2
                   AND a.attnum > 0
                   AND NOT a.attisdropped
                 ORDER BY a.attnum ASC",
                &[&schema, &relation],
            )
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        let mut cols = Vec::with_capacity(rows.len());
        for r in rows {
            let name: String = r
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            cols.push(name);
        }
        Ok(cols)
    }

    /// Return exact `COUNT(*)` for a schema-qualified PostgreSQL relation (table or materialized view).
    pub fn count_relation_rows(&self, schema: &str, relation: &str) -> Result<i64, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;
        let qualified = format!(
            "{}.{}",
            Dialect::Postgres.quote_ident(schema),
            Dialect::Postgres.quote_ident(relation)
        );
        let row = client
            .query_one(&format!("SELECT COUNT(*) FROM {qualified}"), &[])
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;
        row.try_get::<_, i64>(0)
            .map_err(|e| QueryError::Database(e.to_string()))
    }

    /// Introspect user schemas, tables, columns, PostgreSQL types, primary keys, and foreign keys
    /// via `information_schema` + `pg_catalog`.
    pub fn introspect_tables(&self) -> Result<Vec<IntrospectedTable>, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;

        // 1. Discover user tables and views in deterministic schema/name order.
        let tbl_rows = client
            .query(
                "SELECT table_schema, table_name
                 FROM information_schema.tables
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                   AND table_type IN ('BASE TABLE', 'VIEW')
                 ORDER BY table_schema ASC, table_name ASC",
                &[],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let mut table_list: Vec<(String, String)> = Vec::with_capacity(tbl_rows.len());
        for row in tbl_rows {
            let schema: String = row
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let name: String = row
                .try_get(1)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            table_list.push((schema, name));
        }

        // 2. Discover primary keys from pg_catalog.pg_constraint.
        let pk_rows = client
            .query(
                "SELECT n.nspname, c.relname, a.attname
                 FROM pg_catalog.pg_constraint con
                 JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 JOIN pg_catalog.pg_attribute a
                   ON a.attrelid = c.oid AND a.attnum = ANY(con.conkey)
                 WHERE con.contype = 'p'
                   AND n.nspname NOT IN ('pg_catalog', 'information_schema')",
                &[],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut pk_set: BTreeSet<(String, String, String)> = BTreeSet::new();
        for row in pk_rows {
            let schema: String = row
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let table: String = row
                .try_get(1)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let col: String = row
                .try_get(2)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            pk_set.insert((schema, table, col));
        }

        // 3. Discover foreign keys from pg_catalog.pg_constraint.
        let fk_rows = client
            .query(
                "SELECT n.nspname, c.relname, a.attname, rc.relname, ra.attname
                 FROM pg_catalog.pg_constraint con
                 JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
                 JOIN LATERAL unnest(con.conkey, con.confkey) AS cols(src_att, dst_att) ON TRUE
                 JOIN pg_catalog.pg_attribute a
                   ON a.attrelid = c.oid AND a.attnum = cols.src_att
                 JOIN pg_catalog.pg_attribute ra
                   ON ra.attrelid = rc.oid AND ra.attnum = cols.dst_att
                 WHERE con.contype = 'f'
                   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                 ORDER BY n.nspname, c.relname, a.attname",
                &[],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut fk_map: BTreeMap<(String, String, String), (String, String)> = BTreeMap::new();
        for row in fk_rows {
            let schema: String = row
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let table: String = row
                .try_get(1)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let col: String = row
                .try_get(2)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ref_table: String = row
                .try_get(3)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ref_col: String = row
                .try_get(4)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            fk_map.insert((schema, table, col), (ref_table, ref_col));
        }

        // 4. Discover columns via information_schema.columns.
        let col_rows = client
            .query(
                "SELECT table_schema, table_name, column_name, data_type, udt_name, ordinal_position
                 FROM information_schema.columns
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                 ORDER BY table_schema ASC, table_name ASC, ordinal_position ASC",
                &[],
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;

        struct RawPgColumn {
            name: String,
            data_type: String,
            udt_name: String,
            position: i64,
        }

        let mut cols_by_table: BTreeMap<(String, String), Vec<RawPgColumn>> = BTreeMap::new();
        for row in col_rows {
            let schema: String = row
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let table: String = row
                .try_get(1)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let col_name: String = row
                .try_get(2)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let data_type: String = row
                .try_get(3)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let udt_name: String = row
                .try_get(4)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let pos: i32 = row
                .try_get(5)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            cols_by_table
                .entry((schema, table))
                .or_default()
                .push(RawPgColumn {
                    name: col_name,
                    data_type,
                    udt_name,
                    position: i64::from(pos - 1),
                });
        }

        // 5. Assemble IntrospectedTable records with exact row counts and text samples.
        let mut out = Vec::with_capacity(table_list.len());
        for (schema, table_name) in table_list {
            let qualified_tbl = format!(
                "{}.{}",
                Dialect::Postgres.quote_ident(&schema),
                Dialect::Postgres.quote_ident(&table_name)
            );
            let row_count: i64 = client
                .query_one(&format!("SELECT COUNT(*) FROM {qualified_tbl}"), &[])
                .ok()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .unwrap_or(0);

            let raw_cols = cols_by_table
                .remove(&(schema.clone(), table_name.clone()))
                .unwrap_or_default();
            let mut columns = Vec::with_capacity(raw_cols.len());
            for RawPgColumn {
                name: col_name,
                data_type,
                udt_name,
                position,
            } in raw_cols
            {
                let effective_pg_type = if data_type.eq_ignore_ascii_case("USER-DEFINED") {
                    udt_name.as_str()
                } else {
                    data_type.as_str()
                };
                let base_type = pg_type_name_to_base_type(effective_pg_type).to_string();
                let is_pk =
                    pk_set.contains(&(schema.clone(), table_name.clone(), col_name.clone()));
                let fk_target = fk_map
                    .get(&(schema.clone(), table_name.clone(), col_name.clone()))
                    .cloned();

                let sample_values = if base_type == "type/Text" {
                    let qcol = Dialect::Postgres.quote_ident(&col_name);
                    let sample_sql = format!(
                        "SELECT CAST({qcol} AS TEXT) FROM {qualified_tbl} WHERE {qcol} IS NOT NULL LIMIT 100"
                    );
                    client
                        .query(&sample_sql, &[])
                        .ok()
                        .map(|rows| {
                            rows.into_iter()
                                .filter_map(|r| r.try_get::<_, String>(0).ok())
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };

                columns.push(IntrospectedColumn {
                    name: col_name,
                    database_type: udt_name,
                    base_type,
                    is_pk,
                    fk_target,
                    position,
                    sample_values,
                });
            }

            out.push(IntrospectedTable {
                schema: Some(schema),
                name: table_name,
                row_count,
                columns,
            });
        }

        Ok(out)
    }

    /// Lightweight live PostgreSQL schema snapshot queried directly from
    /// `information_schema.tables` and `information_schema.columns` (zero table scans) for
    /// real-time schema-drift detection.
    pub fn fetch_live_schema_snapshot(
        &self,
        include_cache_schema: bool,
    ) -> Result<Vec<LiveTableSchema>, QueryError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| QueryError::Database("postgres client lock poisoned".into()))?;

        let tbl_rows = client
            .query(
                "SELECT table_schema, table_name
                 FROM information_schema.tables
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                   AND table_type IN ('BASE TABLE', 'VIEW')
                 ORDER BY table_schema ASC, table_name ASC",
                &[],
            )
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;

        let mut table_list: Vec<(String, String)> = Vec::with_capacity(tbl_rows.len());
        for row in tbl_rows {
            let schema: String = row
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let name: String = row
                .try_get(1)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            if !include_cache_schema
                && schema.eq_ignore_ascii_case(crate::model_persistence::DEFAULT_PERSIST_SCHEMA)
            {
                continue;
            }
            table_list.push((schema, name));
        }

        let col_rows = client
            .query(
                "SELECT table_schema, table_name, column_name, data_type, udt_name, is_nullable, ordinal_position
                 FROM information_schema.columns
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                 ORDER BY table_schema ASC, table_name ASC, ordinal_position ASC",
                &[],
            )
            .map_err(|e| QueryError::Database(format_pg_error(&e)))?;

        let mut cols_by_table: BTreeMap<(String, String), Vec<LiveColumnSchema>> = BTreeMap::new();
        for row in col_rows {
            let schema: String = row
                .try_get(0)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let table: String = row
                .try_get(1)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            if !include_cache_schema
                && schema.eq_ignore_ascii_case(crate::model_persistence::DEFAULT_PERSIST_SCHEMA)
            {
                continue;
            }
            let col_name: String = row
                .try_get(2)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let data_type: String = row
                .try_get(3)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let udt_name: String = row
                .try_get(4)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let is_nullable_str: String = row
                .try_get(5)
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let ordinal_pos: i32 = row
                .try_get(6)
                .map_err(|e| QueryError::Database(e.to_string()))?;

            let effective_pg_type = if data_type.eq_ignore_ascii_case("USER-DEFINED") {
                udt_name.as_str()
            } else {
                data_type.as_str()
            };
            let base_type = pg_type_name_to_base_type(effective_pg_type).to_string();

            cols_by_table
                .entry((schema, table))
                .or_default()
                .push(LiveColumnSchema {
                    name: col_name,
                    database_type: udt_name,
                    data_type,
                    base_type,
                    is_nullable: !is_nullable_str.eq_ignore_ascii_case("NO"),
                    position: i64::from(ordinal_pos - 1),
                });
        }

        let mut out = Vec::with_capacity(table_list.len());
        for (schema, name) in table_list {
            let columns = cols_by_table
                .remove(&(schema.clone(), name.clone()))
                .unwrap_or_default();
            out.push(LiveTableSchema {
                schema: Some(schema),
                name,
                columns,
            });
        }
        Ok(out)
    }
}

impl QueryDriver for PostgresDriver {
    fn dialect(&self) -> Dialect {
        Dialect::Postgres
    }

    fn execute_compiled(&self, compiled: &CompiledSql) -> Result<DatasetResponse, QueryError> {
        PostgresDriver::execute_compiled(self, compiled)
    }

    fn introspect_tables(&self) -> Result<Vec<IntrospectedTable>, QueryError> {
        PostgresDriver::introspect_tables(self)
    }

    fn fetch_live_schema_snapshot(
        &self,
        include_cache_schema: bool,
    ) -> Result<Vec<LiveTableSchema>, QueryError> {
        PostgresDriver::fetch_live_schema_snapshot(self, include_cache_schema)
    }

    fn ping(&self) -> Result<(), QueryError> {
        PostgresDriver::ping(self)
    }

    fn explain_compiled(
        &self,
        compiled: &CompiledSql,
        analyze: bool,
    ) -> Result<ExplainPlanSummary, QueryError> {
        PostgresDriver::explain_compiled(self, compiled, analyze)
    }

    fn execute_compiled_with_options(
        &self,
        compiled: &CompiledSql,
        options: &QueryExecutionOptions,
        registry: Option<&ActiveQueryRegistry>,
    ) -> Result<DatasetResponse, QueryError> {
        PostgresDriver::execute_compiled_with_options(self, compiled, options, registry)
    }
}

fn map_pg_exec_error(
    err: &postgres::Error,
    sql: &str,
    timeout_ms: Option<u64>,
    was_cancelled: bool,
) -> QueryError {
    if let Some(db) = err.as_db_error() {
        let code = db.code().code();
        let msg_lower = db.message().to_ascii_lowercase();
        if code == "57014" {
            if was_cancelled || msg_lower.contains("user request") {
                return QueryError::Cancelled(format!(
                    "PostgreSQL query cancelled by request: {}",
                    format_pg_error(err)
                ));
            }
            if msg_lower.contains("statement timeout") || timeout_ms.is_some() {
                let limit_note = timeout_ms
                    .map(|ms| format!(" after {ms}ms"))
                    .unwrap_or_default();
                return QueryError::Timeout(format!(
                    "PostgreSQL query aborted by statement_timeout{limit_note}: {}",
                    format_pg_error(err)
                ));
            }
            return QueryError::Cancelled(format!(
                "PostgreSQL query cancelled: {}",
                format_pg_error(err)
            ));
        }
        if code == "25006" {
            return QueryError::Forbidden(format!(
                "read-only transaction rejected write statement: {}",
                format_pg_error(err)
            ));
        }
    }
    QueryError::Database(format!("{} (sql: {sql})", format_pg_error(err)))
}

fn format_pg_error(err: &postgres::Error) -> String {
    if let Some(db) = err.as_db_error() {
        if let Some(detail) = db.detail() {
            format!(
                "{} [{}]: {} ({detail})",
                db.severity(),
                db.code().code(),
                db.message()
            )
        } else {
            format!("{} [{}]: {}", db.severity(), db.code().code(), db.message())
        }
    } else {
        err.to_string()
    }
}

fn default_pg_type_for_sql_value(val: &SqlValue) -> Type {
    match val {
        SqlValue::Null => Type::TEXT,
        SqlValue::Bool(_) => Type::BOOL,
        SqlValue::Int(_) => Type::INT8,
        SqlValue::Float(_) => Type::FLOAT8,
        SqlValue::Text(_) => Type::TEXT,
    }
}

/// Map a PostgreSQL SQL or `udt_name` type string to its Metabase `base_type`.
pub fn pg_type_name_to_base_type(pg_type: &str) -> &'static str {
    let lower = pg_type.trim().to_ascii_lowercase();
    match lower.as_str() {
        "smallint" | "integer" | "bigint" | "int2" | "int4" | "int8" | "smallserial" | "serial"
        | "bigserial" | "oid" => "type/Integer",
        "numeric" | "decimal" | "money" => "type/Decimal",
        "real" | "double precision" | "float4" | "float8" => "type/Float",
        "boolean" | "bool" => "type/Boolean",
        "uuid" => "type/UUID",
        "date" => "type/Date",
        "timestamp"
        | "timestamptz"
        | "timestamp without time zone"
        | "timestamp with time zone" => "type/DateTime",
        "time" | "timetz" | "time without time zone" | "time with time zone" => "type/Time",
        "text" | "character varying" | "varchar" | "character" | "char" | "bpchar" | "citext"
        | "name" => "type/Text",
        "json" | "jsonb" => "type/JSON",
        _ => {
            if lower.contains("int") || lower.contains("serial") {
                "type/Integer"
            } else if lower.contains("numeric") || lower.contains("decimal") {
                "type/Decimal"
            } else if lower.contains("float") || lower.contains("double") || lower.contains("real")
            {
                "type/Float"
            } else if lower.contains("bool") {
                "type/Boolean"
            } else if lower.contains("uuid") {
                "type/UUID"
            } else if lower.contains("timestamp") {
                "type/DateTime"
            } else if lower.contains("date") {
                "type/Date"
            } else if lower.contains("char") || lower.contains("text") {
                "type/Text"
            } else {
                "type/*"
            }
        }
    }
}

/// Map a `postgres::types::Type` OID from an executed statement column to its Metabase `base_type`.
pub fn pg_type_to_metabase_base_type(ty: &Type) -> &'static str {
    match *ty {
        Type::INT2 | Type::INT4 | Type::INT8 | Type::OID => "type/Integer",
        Type::NUMERIC => "type/Decimal",
        Type::FLOAT4 | Type::FLOAT8 => "type/Float",
        Type::BOOL => "type/Boolean",
        Type::UUID => "type/UUID",
        Type::DATE => "type/Date",
        Type::TIMESTAMP | Type::TIMESTAMPTZ => "type/DateTime",
        Type::TIME | Type::TIMETZ => "type/Time",
        Type::JSON | Type::JSONB => "type/JSON",
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::CHAR | Type::UNKNOWN => {
            "type/Text"
        }
        _ => pg_type_name_to_base_type(ty.name()),
    }
}

// -----------------------------------------------------------------------------
// PostgreSQL Dynamic Parameter Binding (ToSql) & Row Decoding (FromSql)
// -----------------------------------------------------------------------------

#[derive(Debug)]
struct PgParam<'a> {
    value: &'a SqlValue,
    target_type: &'a Type,
}

impl ToSql for PgParam<'_> {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn StdError + Sync + Send>> {
        match self.value {
            SqlValue::Null => Ok(IsNull::Yes),
            SqlValue::Bool(b) => match *ty {
                Type::BOOL => {
                    out.extend_from_slice(&[if *b { 1u8 } else { 0u8 }]);
                    Ok(IsNull::No)
                }
                Type::INT2 => i16::from(*b).to_sql(ty, out),
                Type::INT4 => i32::from(*b).to_sql(ty, out),
                Type::INT8 => i64::from(*b).to_sql(ty, out),
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::UNKNOWN => {
                    let s = if *b { "true" } else { "false" };
                    out.extend_from_slice(s.as_bytes());
                    Ok(IsNull::No)
                }
                _ => Err(format!("cannot bind bool to PostgreSQL type {ty}").into()),
            },
            SqlValue::Int(i) => match *ty {
                Type::INT2 => {
                    let v = i16::try_from(*i)
                        .map_err(|_| format!("integer {i} out of range for int2"))?;
                    v.to_sql(ty, out)
                }
                Type::INT4 => {
                    let v = i32::try_from(*i)
                        .map_err(|_| format!("integer {i} out of range for int4"))?;
                    v.to_sql(ty, out)
                }
                Type::INT8 => i.to_sql(ty, out),
                Type::FLOAT4 => (*i as f32).to_sql(ty, out),
                Type::FLOAT8 => (*i as f64).to_sql(ty, out),
                Type::NUMERIC => {
                    let bytes = encode_pg_numeric(&i.to_string())?;
                    out.extend_from_slice(&bytes);
                    Ok(IsNull::No)
                }
                Type::BOOL => {
                    out.extend_from_slice(&[if *i != 0 { 1u8 } else { 0u8 }]);
                    Ok(IsNull::No)
                }
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::UNKNOWN => {
                    out.extend_from_slice(i.to_string().as_bytes());
                    Ok(IsNull::No)
                }
                _ => Err(format!("cannot bind int {i} to PostgreSQL type {ty}").into()),
            },
            SqlValue::Float(f) => match *ty {
                Type::FLOAT4 => (*f as f32).to_sql(ty, out),
                Type::FLOAT8 => f.to_sql(ty, out),
                Type::NUMERIC => {
                    let bytes = encode_pg_numeric(&format!("{f}"))?;
                    out.extend_from_slice(&bytes);
                    Ok(IsNull::No)
                }
                Type::INT8 => (*f as i64).to_sql(ty, out),
                Type::INT4 => {
                    let v = i32::try_from(*f as i64)
                        .map_err(|_| format!("float {f} out of range for int4"))?;
                    v.to_sql(ty, out)
                }
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::UNKNOWN => {
                    out.extend_from_slice(format!("{f}").as_bytes());
                    Ok(IsNull::No)
                }
                _ => Err(format!("cannot bind float {f} to PostgreSQL type {ty}").into()),
            },
            SqlValue::Text(s) => match *ty {
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
                    out.extend_from_slice(s.as_bytes());
                    Ok(IsNull::No)
                }
                Type::DATE => {
                    let days = encode_pg_date(s)?;
                    out.extend_from_slice(&days.to_be_bytes());
                    Ok(IsNull::No)
                }
                Type::TIMESTAMP | Type::TIMESTAMPTZ => {
                    let micros = encode_pg_timestamp_micros(s)?;
                    out.extend_from_slice(&micros.to_be_bytes());
                    Ok(IsNull::No)
                }
                Type::UUID => {
                    let raw = encode_pg_uuid(s)?;
                    out.extend_from_slice(&raw);
                    Ok(IsNull::No)
                }
                Type::NUMERIC => {
                    let bytes = encode_pg_numeric(s)?;
                    out.extend_from_slice(&bytes);
                    Ok(IsNull::No)
                }
                Type::INT2 => {
                    let v = s
                        .trim()
                        .parse::<i16>()
                        .map_err(|_| format!("cannot parse '{s}' as int2"))?;
                    v.to_sql(ty, out)
                }
                Type::INT4 => {
                    let v = s
                        .trim()
                        .parse::<i32>()
                        .map_err(|_| format!("cannot parse '{s}' as int4"))?;
                    v.to_sql(ty, out)
                }
                Type::INT8 => {
                    let v = s
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| format!("cannot parse '{s}' as int8"))?;
                    v.to_sql(ty, out)
                }
                Type::FLOAT4 => {
                    let v = s
                        .trim()
                        .parse::<f32>()
                        .map_err(|_| format!("cannot parse '{s}' as float4"))?;
                    v.to_sql(ty, out)
                }
                Type::FLOAT8 => {
                    let v = s
                        .trim()
                        .parse::<f64>()
                        .map_err(|_| format!("cannot parse '{s}' as float8"))?;
                    v.to_sql(ty, out)
                }
                Type::BOOL => {
                    let b = match s.trim().to_ascii_lowercase().as_str() {
                        "true" | "t" | "1" | "yes" => true,
                        "false" | "f" | "0" | "no" => false,
                        _ => return Err(format!("cannot parse '{s}' as bool").into()),
                    };
                    out.extend_from_slice(&[if b { 1u8 } else { 0u8 }]);
                    Ok(IsNull::No)
                }
                Type::JSON => {
                    out.extend_from_slice(s.as_bytes());
                    Ok(IsNull::No)
                }
                Type::JSONB => {
                    out.extend_from_slice(&[1u8]);
                    out.extend_from_slice(s.as_bytes());
                    Ok(IsNull::No)
                }
                _ => {
                    out.extend_from_slice(s.as_bytes());
                    Ok(IsNull::No)
                }
            },
        }
    }

    fn accepts(ty: &Type) -> bool {
        let _ = ty;
        true
    }

    fn to_sql_checked(
        &self,
        ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn StdError + Sync + Send>> {
        let effective = if *ty == Type::UNKNOWN {
            self.target_type
        } else {
            ty
        };
        self.to_sql(effective, out)
    }
}

struct PgCellValue(Value);

impl<'a> FromSql<'a> for PgCellValue {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        let val = match *ty {
            Type::BOOL => Value::Bool(raw.first().copied().unwrap_or(0) != 0),
            Type::INT2 => {
                let bytes: [u8; 2] = raw
                    .try_into()
                    .map_err(|_| format!("invalid int2 byte length: {}", raw.len()))?;
                Value::Number(i16::from_be_bytes(bytes).into())
            }
            Type::INT4 => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| format!("invalid int4 byte length: {}", raw.len()))?;
                Value::Number(i32::from_be_bytes(bytes).into())
            }
            Type::INT8 => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| format!("invalid int8 byte length: {}", raw.len()))?;
                Value::Number(i64::from_be_bytes(bytes).into())
            }
            Type::OID => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| format!("invalid oid byte length: {}", raw.len()))?;
                Value::Number(u32::from_be_bytes(bytes).into())
            }
            Type::FLOAT4 => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| format!("invalid float4 byte length: {}", raw.len()))?;
                let f = f64::from(f32::from_be_bytes(bytes));
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            }
            Type::FLOAT8 => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| format!("invalid float8 byte length: {}", raw.len()))?;
                let f = f64::from_be_bytes(bytes);
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            }
            Type::NUMERIC => decode_pg_numeric(raw)?,
            Type::DATE => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| format!("invalid date byte length: {}", raw.len()))?;
                Value::String(decode_pg_date(i32::from_be_bytes(bytes)))
            }
            Type::TIMESTAMP | Type::TIMESTAMPTZ => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| format!("invalid timestamp byte length: {}", raw.len()))?;
                Value::String(decode_pg_timestamp_micros(i64::from_be_bytes(bytes)))
            }
            Type::UUID => Value::String(decode_pg_uuid(raw)?),
            Type::JSON => serde_json::from_slice(raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(raw).into_owned())),
            Type::JSONB => {
                let payload = raw.get(1..).unwrap_or(&[]);
                serde_json::from_slice(payload).unwrap_or_else(|_| {
                    Value::String(String::from_utf8_lossy(payload).into_owned())
                })
            }
            Type::BYTEA => {
                let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                Value::String(hex)
            }
            _ => Value::String(String::from_utf8_lossy(raw).into_owned()),
        };
        Ok(Self(val))
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        Ok(Self(Value::Null))
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

// -----------------------------------------------------------------------------
// Pure-Rust PostgreSQL Binary Wire Codecs (NUMERIC, DATE, TIMESTAMP, UUID)
// -----------------------------------------------------------------------------

/// Encode a decimal string (e.g. `"-12345.67"`) into PostgreSQL's binary `NUMERIC` wire format.
pub fn encode_pg_numeric(decimal_str: &str) -> Result<Vec<u8>, QueryError> {
    let trimmed = decimal_str.trim();
    if trimmed.is_empty() {
        return Err(QueryError::Database("empty numeric literal".into()));
    }

    let (is_neg, unsigned) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };

    let (int_raw, frac_raw) = match unsigned.split_once('.') {
        Some((i, f)) => (i, f),
        None => (unsigned, ""),
    };

    if (int_raw.is_empty() && frac_raw.is_empty())
        || !int_raw.bytes().all(|b| b.is_ascii_digit())
        || !frac_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(QueryError::Database(format!(
            "invalid numeric value: '{decimal_str}'"
        )));
    }

    let dscale = u16::try_from(frac_raw.len())
        .map_err(|_| QueryError::Database("numeric scale overflow".into()))?;
    let int_trimmed = int_raw.trim_start_matches('0');

    // Build base-10000 integer groups (most-significant first).
    let mut int_groups: Vec<u16> = Vec::new();
    if !int_trimmed.is_empty() {
        let mut idx = int_trimmed.len();
        while idx > 0 {
            let start = idx.saturating_sub(4);
            let chunk = int_trimmed.get(start..idx).unwrap_or("0");
            let g = chunk
                .parse::<u16>()
                .map_err(|_| QueryError::Database("invalid numeric group".into()))?;
            int_groups.push(g);
            idx = start;
        }
        int_groups.reverse();
    }

    // Build base-10000 fractional groups (left-aligned, padded right with zeros).
    let mut frac_groups: Vec<u16> = Vec::new();
    let frac_trimmed_end = frac_raw.trim_end_matches('0');
    if !frac_trimmed_end.is_empty() {
        let mut pos = 0usize;
        while pos < frac_trimmed_end.len() {
            let end = (pos + 4).min(frac_trimmed_end.len());
            let mut chunk = frac_trimmed_end.get(pos..end).unwrap_or("").to_string();
            while chunk.len() < 4 {
                chunk.push('0');
            }
            let g = chunk
                .parse::<u16>()
                .map_err(|_| QueryError::Database("invalid fractional numeric group".into()))?;
            frac_groups.push(g);
            pos += 4;
        }
    }

    // Combine groups and compute weight of the first non-zero base-10000 digit.
    let mut all_digits: Vec<u16> = Vec::new();
    let weight: i16;
    if !int_groups.is_empty() {
        weight = i16::try_from(int_groups.len().saturating_sub(1))
            .map_err(|_| QueryError::Database("numeric weight overflow".into()))?;
        all_digits.extend(int_groups);
        all_digits.extend(frac_groups);
    } else if let Some(first_nz) = frac_groups.iter().position(|&d| d != 0) {
        let neg_weight = i32::try_from(first_nz + 1)
            .map_err(|_| QueryError::Database("numeric negative weight overflow".into()))?;
        weight = i16::try_from(-neg_weight)
            .map_err(|_| QueryError::Database("numeric negative weight overflow".into()))?;
        all_digits.extend(frac_groups.into_iter().skip(first_nz));
    } else {
        // Exact zero
        weight = 0;
    }

    // Strip trailing zero base-10000 groups.
    while all_digits.last() == Some(&0) {
        all_digits.pop();
    }

    let ndigits = u16::try_from(all_digits.len())
        .map_err(|_| QueryError::Database("numeric ndigits overflow".into()))?;
    let sign: u16 = if is_neg && ndigits > 0 {
        0x4000
    } else {
        0x0000
    };

    let mut buf = Vec::with_capacity(8 + all_digits.len() * 2);
    buf.extend_from_slice(&ndigits.to_be_bytes());
    buf.extend_from_slice(&weight.to_be_bytes());
    buf.extend_from_slice(&sign.to_be_bytes());
    buf.extend_from_slice(&dscale.to_be_bytes());
    for d in all_digits {
        buf.extend_from_slice(&d.to_be_bytes());
    }
    Ok(buf)
}

/// Decode PostgreSQL's binary `NUMERIC` wire format into a JSON `Value` (exact `i64` when scale is
/// 0 and fits, otherwise `f64` JSON number; NaN/Infinity decode to `Value::Null`).
pub fn decode_pg_numeric(raw: &[u8]) -> Result<Value, QueryError> {
    if raw.len() < 8 {
        return Err(QueryError::Database(format!(
            "invalid numeric header length: {}",
            raw.len()
        )));
    }
    let ndigits = u16::from_be_bytes([
        raw.first().copied().unwrap_or(0),
        raw.get(1).copied().unwrap_or(0),
    ]) as usize;
    let weight = i16::from_be_bytes([
        raw.get(2).copied().unwrap_or(0),
        raw.get(3).copied().unwrap_or(0),
    ]) as i32;
    let sign = u16::from_be_bytes([
        raw.get(4).copied().unwrap_or(0),
        raw.get(5).copied().unwrap_or(0),
    ]);
    let dscale = u16::from_be_bytes([
        raw.get(6).copied().unwrap_or(0),
        raw.get(7).copied().unwrap_or(0),
    ]) as usize;

    // NaN (0xC000), +Inf (0xD000), -Inf (0xF000)
    if sign == 0xC000 || sign == 0xD000 || sign == 0xF000 {
        return Ok(Value::Null);
    }

    if raw.len() < 8 + ndigits * 2 {
        return Err(QueryError::Database(format!(
            "truncated numeric body: expected {} bytes, got {}",
            8 + ndigits * 2,
            raw.len()
        )));
    }

    if ndigits == 0 {
        return if dscale == 0 {
            Ok(Value::Number(0i64.into()))
        } else {
            Ok(serde_json::Number::from_f64(0.0)
                .map(Value::Number)
                .unwrap_or(Value::Null))
        };
    }

    let mut digits = Vec::with_capacity(ndigits);
    for i in 0..ndigits {
        let off = 8 + i * 2;
        let d = u16::from_be_bytes([
            raw.get(off).copied().unwrap_or(0),
            raw.get(off + 1).copied().unwrap_or(0),
        ]);
        digits.push(d);
    }

    let mut dec_str = String::new();
    if sign == 0x4000 {
        dec_str.push('-');
    }

    // Integer part
    if weight < 0 {
        dec_str.push('0');
    } else {
        for idx in 0..=(weight as usize) {
            let d = digits.get(idx).copied().unwrap_or(0);
            if idx == 0 {
                dec_str.push_str(&d.to_string());
            } else {
                dec_str.push_str(&format!("{d:04}"));
            }
        }
    }

    // Fractional part
    let frac_start_idx = if weight >= 0 {
        (weight + 1) as usize
    } else {
        0
    };
    let mut frac_digits = String::new();
    if weight < -1 {
        let leading_zero_groups = (-weight - 1) as usize;
        for _ in 0..leading_zero_groups {
            frac_digits.push_str("0000");
        }
    }
    for d in digits.iter().skip(frac_start_idx) {
        frac_digits.push_str(&format!("{d:04}"));
    }

    let effective_frac = if dscale > 0 {
        if frac_digits.len() > dscale {
            frac_digits.truncate(dscale);
        } else {
            while frac_digits.len() < dscale {
                frac_digits.push('0');
            }
        }
        frac_digits
    } else {
        frac_digits.trim_end_matches('0').to_string()
    };

    if effective_frac.is_empty() && dscale == 0 {
        if let Ok(int_val) = dec_str.parse::<i64>() {
            return Ok(Value::Number(int_val.into()));
        }
    }

    if !effective_frac.is_empty() {
        dec_str.push('.');
        dec_str.push_str(&effective_frac);
    }

    match dec_str.parse::<f64>() {
        Ok(f) => Ok(serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null)),
        Err(_) => Ok(Value::String(dec_str)),
    }
}

/// Howard Hinnant's civil-from-days algorithm (pure arithmetic, zero deps).
fn civil_from_unix_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32)
}

/// Howard Hinnant's days-from-civil algorithm (days since 1970-01-01).
fn unix_days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Encode an ISO-8601 date (`YYYY-MM-DD` or prefix of a timestamp) to PostgreSQL binary `DATE`
/// (days since 2000-01-01).
pub fn encode_pg_date(iso: &str) -> Result<i32, QueryError> {
    let s = iso.trim();
    if s.len() < 10 {
        return Err(QueryError::Database(format!("invalid ISO date: '{iso}'")));
    }
    let year = s
        .get(0..4)
        .and_then(|v| v.parse::<i32>().ok())
        .ok_or_else(|| QueryError::Database(format!("invalid year in date '{iso}'")))?;
    let month = s
        .get(5..7)
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|m| (1..=12).contains(m))
        .ok_or_else(|| QueryError::Database(format!("invalid month in date '{iso}'")))?;
    let day = s
        .get(8..10)
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|d| (1..=31).contains(d))
        .ok_or_else(|| QueryError::Database(format!("invalid day in date '{iso}'")))?;
    if s.as_bytes().get(4) != Some(&b'-') || s.as_bytes().get(7) != Some(&b'-') {
        return Err(QueryError::Database(format!(
            "invalid ISO date separator: '{iso}'"
        )));
    }

    let unix_days = unix_days_from_civil(year, month, day);
    i32::try_from(unix_days - PG_EPOCH_UNIX_DAYS)
        .map_err(|_| QueryError::Database(format!("date out of PostgreSQL range: '{iso}'")))
}

/// Decode PostgreSQL binary `DATE` (days since 2000-01-01) to `YYYY-MM-DD`.
pub fn decode_pg_date(days_since_2000: i32) -> String {
    let unix_days = i64::from(days_since_2000) + PG_EPOCH_UNIX_DAYS;
    let (year, month, day) = civil_from_unix_days(unix_days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Encode an ISO-8601 date or timestamp (`YYYY-MM-DD[T ]HH:MM:SS(.ffffff)?Z?`) to PostgreSQL binary
/// `TIMESTAMP` / `TIMESTAMPTZ` (microseconds since 2000-01-01 00:00:00 UTC).
pub fn encode_pg_timestamp_micros(iso: &str) -> Result<i64, QueryError> {
    let s = iso.trim();
    let days = i64::from(encode_pg_date(s)?);
    if s.len() == 10 {
        return Ok(days * SECS_PER_DAY * MICROS_PER_SEC);
    }

    let sep = s.as_bytes().get(10).copied();
    if sep != Some(b'T') && sep != Some(b' ') {
        return Err(QueryError::Database(format!(
            "invalid ISO timestamp separator: '{iso}'"
        )));
    }
    let time_part = s.get(11..).unwrap_or("");
    if time_part.len() < 8 {
        return Err(QueryError::Database(format!(
            "truncated ISO timestamp: '{iso}'"
        )));
    }
    let hour = time_part
        .get(0..2)
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|h| (0..=23).contains(h))
        .ok_or_else(|| QueryError::Database(format!("invalid hour in '{iso}'")))?;
    let minute = time_part
        .get(3..5)
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|m| (0..=59).contains(m))
        .ok_or_else(|| QueryError::Database(format!("invalid minute in '{iso}'")))?;
    let second = time_part
        .get(6..8)
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|sec| (0..=59).contains(sec))
        .ok_or_else(|| QueryError::Database(format!("invalid second in '{iso}'")))?;

    let mut rest = time_part.get(8..).unwrap_or("");
    let mut micros = 0i64;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        let frac_str = after_dot.get(..frac_len).unwrap_or("");
        let mut padded = frac_str.chars().take(6).collect::<String>();
        while padded.len() < 6 {
            padded.push('0');
        }
        micros = padded.parse::<i64>().unwrap_or(0);
        rest = after_dot.get(frac_len..).unwrap_or("");
    }

    // Optional timezone offset [+-]HH:MM
    let mut tz_offset_secs = 0i64;
    if !rest.is_empty() && rest != "Z" && rest != "z" {
        let sign = match rest.as_bytes().first().copied() {
            Some(b'+') => 1i64,
            Some(b'-') => -1i64,
            _ => {
                return Err(QueryError::Database(format!(
                    "invalid timezone offset in '{iso}'"
                )))
            }
        };
        let tz_h = rest
            .get(1..3)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        let tz_m = if rest.as_bytes().get(3) == Some(&b':') {
            rest.get(4..6)
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0)
        } else {
            rest.get(3..5)
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0)
        };
        tz_offset_secs = sign * (tz_h * 3600 + tz_m * 60);
    }

    let total_secs = days * SECS_PER_DAY + hour * 3600 + minute * 60 + second - tz_offset_secs;
    Ok(total_secs * MICROS_PER_SEC + micros)
}

/// Decode PostgreSQL binary `TIMESTAMP` / `TIMESTAMPTZ` (microseconds since 2000-01-01 UTC) to
/// ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` (with fractional microseconds when non-zero).
pub fn decode_pg_timestamp_micros(micros_since_2000: i64) -> String {
    let total_secs = micros_since_2000.div_euclid(MICROS_PER_SEC);
    let sub_micros = micros_since_2000.rem_euclid(MICROS_PER_SEC);
    let days_since_2000 = total_secs.div_euclid(SECS_PER_DAY);
    let secs_in_day = total_secs.rem_euclid(SECS_PER_DAY);

    let (year, month, day) = civil_from_unix_days(days_since_2000 + PG_EPOCH_UNIX_DAYS);
    let hour = secs_in_day / 3600;
    let minute = (secs_in_day % 3600) / 60;
    let second = secs_in_day % 60;

    if sub_micros == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        let frac = format!("{sub_micros:06}");
        let trimmed = frac.trim_end_matches('0');
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z")
    }
}

/// Encode a canonical UUID string (with or without hyphens) to 16 raw bytes.
pub fn encode_pg_uuid(s: &str) -> Result<[u8; 16], QueryError> {
    let clean: String = s.trim().chars().filter(|&c| c != '-').collect();
    if clean.len() != 32 {
        return Err(QueryError::Database(format!("invalid UUID literal: '{s}'")));
    }
    let mut out = [0u8; 16];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hex_pair = clean
            .get(idx * 2..idx * 2 + 2)
            .ok_or_else(|| QueryError::Database("UUID slice out of range".into()))?;
        *slot = u8::from_str_radix(hex_pair, 16)
            .map_err(|_| QueryError::Database(format!("invalid hex in UUID: '{s}'")))?;
    }
    Ok(out)
}

/// Decode 16 raw PostgreSQL `UUID` bytes to lowercase hyphenated canonical form.
pub fn decode_pg_uuid(raw: &[u8]) -> Result<String, QueryError> {
    if raw.len() != 16 {
        return Err(QueryError::Database(format!(
            "invalid UUID byte length: {}",
            raw.len()
        )));
    }
    let mut out = String::with_capacity(36);
    for (idx, b) in raw.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}
