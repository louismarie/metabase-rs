use crate::dialect::Dialect;
use crate::error::QueryError;
use crate::explain::{parse_sqlite_explain_plan, ExplainPlanSummary};
use crate::mbql::compile_mbql;
use crate::native::compile_native_sql;
use crate::quality::{live_schema_from_introspected, LiveColumnSchema, LiveTableSchema};
use crate::query_control::{
    validate_statement_timeout_ms, ActiveQueryRegistry, CancelHandle, QueryExecutionOptions,
};
use crate::security::{analyze_native_sql, sanitize_spreadsheet_cell};
use crate::types::{CompiledSql, SqlValue, TemplateTag};
use rusqlite::functions::{Aggregate, Context, FunctionFlags};
use rusqlite::{params_from_iter, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Options controlling CSV and XLSX spreadsheet exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportOptions {
    /// Neutralize leading formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`) in exported string
    /// cells and headers by prefixing a single quote (`'`). Enabled by default.
    pub neutralize_formulas: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            neutralize_formulas: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatasetColumn {
    pub name: String,
    pub display_name: String,
    pub base_type: String,
    pub effective_type: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeForm {
    pub query: String,
    pub params: Vec<SqlValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatasetData {
    pub rows: Vec<Vec<Value>>,
    pub cols: Vec<DatasetColumn>,
    pub native_form: NativeForm,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatasetResponse {
    pub data: DatasetData,
    pub row_count: usize,
    pub status: String,
    pub running_time: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntrospectedColumn {
    pub name: String,
    pub database_type: String,
    pub base_type: String,
    pub is_pk: bool,
    pub fk_target: Option<(String, String)>,
    pub position: i64,
    pub sample_values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntrospectedTable {
    pub schema: Option<String>,
    pub name: String,
    pub row_count: i64,
    pub columns: Vec<IntrospectedColumn>,
}

/// Unified database execution and schema introspection driver interface implemented by
/// `SqliteEngine` and `PostgresDriver`.
pub trait QueryDriver {
    fn dialect(&self) -> Dialect;

    fn execute_compiled(&self, compiled: &CompiledSql) -> Result<DatasetResponse, QueryError>;

    fn introspect_tables(&self) -> Result<Vec<IntrospectedTable>, QueryError>;

    /// Fetch a lightweight live schema snapshot (without full table scans or value sampling) for
    /// schema-drift comparison against catalog metadata.
    fn fetch_live_schema_snapshot(
        &self,
        _include_cache_schema: bool,
    ) -> Result<Vec<LiveTableSchema>, QueryError> {
        let introspected = self.introspect_tables()?;
        Ok(live_schema_from_introspected(&introspected))
    }

    fn ping(&self) -> Result<(), QueryError>;

    fn explain_compiled(
        &self,
        compiled: &CompiledSql,
        analyze: bool,
    ) -> Result<ExplainPlanSummary, QueryError>;

    fn execute_compiled_with_options(
        &self,
        compiled: &CompiledSql,
        _options: &QueryExecutionOptions,
        _registry: Option<&ActiveQueryRegistry>,
    ) -> Result<DatasetResponse, QueryError> {
        self.execute_compiled(compiled)
    }

    fn execute_mbql(&self, mbql: &Value) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_mbql(mbql, self.dialect())?;
        self.execute_compiled(&compiled)
    }

    fn execute_native(
        &self,
        template: &str,
        vars: &BTreeMap<String, Value>,
        tags: &BTreeMap<String, TemplateTag>,
    ) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_native_sql(template, vars, tags, self.dialect())?;
        self.execute_compiled(&compiled)
    }

    fn execute_dataset_request(&self, req: &Value) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_dataset_request(req, self.dialect())?;
        self.execute_compiled(&compiled)
    }
}

/// SQLite-backed live query execution engine returning Metabase `/api/dataset` contracts.
pub struct SqliteEngine {
    conn: Connection,
}

impl SqliteEngine {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QueryError> {
        let conn = Connection::open(path).map_err(|e| QueryError::Database(e.to_string()))?;
        register_sqlite_analytical_functions(&conn)?;
        Ok(Self { conn })
    }

    pub fn in_memory() -> Result<Self, QueryError> {
        let conn = Connection::open_in_memory().map_err(|e| QueryError::Database(e.to_string()))?;
        register_sqlite_analytical_functions(&conn)?;
        Ok(Self { conn })
    }

    pub fn execute_batch(&self, sql: &str) -> Result<(), QueryError> {
        self.conn
            .execute_batch(sql)
            .map_err(|e| QueryError::Database(e.to_string()))
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Execute a compiled SQLite query and return an exact Metabase `/api/dataset` JSON response.
    pub fn execute_compiled(&self, compiled: &CompiledSql) -> Result<DatasetResponse, QueryError> {
        if compiled.dialect != Dialect::Sqlite {
            return Err(QueryError::UnsupportedDialect(format!(
                "SqliteEngine requires sqlite dialect, got {}",
                compiled.dialect
            )));
        }

        let start = Instant::now();
        let mut stmt = self
            .conn
            .prepare(&compiled.sql)
            .map_err(|e| QueryError::Database(format!("{e} (sql: {})", compiled.sql)))?;

        let col_count = stmt.column_count();
        let mut col_names = Vec::with_capacity(col_count);
        let mut col_decl_types: Vec<Option<String>> = Vec::with_capacity(col_count);
        for i in 0..col_count {
            let name = stmt
                .column_name(i)
                .map_err(|e| QueryError::Database(e.to_string()))?
                .to_string();
            let decl = stmt
                .columns()
                .get(i)
                .and_then(|c| c.decl_type())
                .map(ToString::to_string);
            col_names.push(name);
            col_decl_types.push(decl);
        }

        let bound_values: Vec<rusqlite::types::Value> = compiled
            .params
            .iter()
            .map(SqlValue::to_rusqlite_value)
            .collect();

        let mut rows_out: Vec<Vec<Value>> = Vec::new();
        let mut inferred_types: Vec<Option<&'static str>> = vec![None; col_count];

        let mut raw_rows = stmt
            .query(params_from_iter(bound_values.iter()))
            .map_err(|e| QueryError::Database(e.to_string()))?;

        while let Some(row) = raw_rows
            .next()
            .map_err(|e| QueryError::Database(e.to_string()))?
        {
            let mut row_vals = Vec::with_capacity(col_count);
            for (idx, inferred_slot) in inferred_types.iter_mut().enumerate() {
                let raw_val = row
                    .get_ref(idx)
                    .map_err(|e| QueryError::Database(e.to_string()))?;
                let (json_val, runtime_type) = rusqlite_ref_to_json(raw_val);
                if inferred_slot.is_none() {
                    *inferred_slot = runtime_type;
                }
                row_vals.push(json_val);
            }
            rows_out.push(row_vals);
        }

        let mut cols = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let name = col_names.get(idx).cloned().unwrap_or_default();
            let decl = col_decl_types.get(idx).and_then(|d| d.as_deref());
            let runtime = inferred_types.get(idx).copied().flatten();
            let base_type = resolve_metabase_type(decl, runtime).to_string();
            cols.push(DatasetColumn {
                display_name: name.clone(),
                name,
                effective_type: base_type.clone(),
                base_type,
                source: "native".to_string(),
            });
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

    /// Execute a compiled SQLite query with live `ActiveQueryRegistry` registration
    /// (`sqlite3_interrupt` cancellation) and an optional millisecond execution deadline.
    pub fn execute_compiled_with_options(
        &self,
        compiled: &CompiledSql,
        options: &QueryExecutionOptions,
        registry: Option<&ActiveQueryRegistry>,
    ) -> Result<DatasetResponse, QueryError> {
        if compiled.dialect != Dialect::Sqlite {
            return Err(QueryError::UnsupportedDialect(format!(
                "SqliteEngine requires sqlite dialect, got {}",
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
                Dialect::Sqlite,
                options.user_id,
                &compiled.sql,
                timeout_ms,
                None,
                CancelHandle::Sqlite {
                    interrupt_handle: Arc::new(self.conn.get_interrupt_handle()),
                },
            )?)
        } else {
            None
        };

        struct WatchdogGuard {
            state: Arc<(Mutex<bool>, Condvar)>,
            handle: Option<std::thread::JoinHandle<()>>,
        }
        impl Drop for WatchdogGuard {
            fn drop(&mut self) {
                let (lock, cvar) = &*self.state;
                if let Ok(mut done) = lock.lock() {
                    *done = true;
                    cvar.notify_one();
                }
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
            }
        }

        let timed_out = Arc::new(AtomicBool::new(false));
        let _watchdog = timeout_ms.map(|ms| {
            let state = Arc::new((Mutex::new(false), Condvar::new()));
            let state_bg = Arc::clone(&state);
            let timed_out_bg = Arc::clone(&timed_out);
            let interrupt = self.conn.get_interrupt_handle();
            let join = std::thread::spawn(move || {
                let (lock, cvar) = &*state_bg;
                if let Ok(guard) = lock.lock() {
                    let deadline = Instant::now() + Duration::from_millis(ms);
                    let mut done = guard;
                    while !*done {
                        let now = Instant::now();
                        if now >= deadline {
                            timed_out_bg.store(true, Ordering::SeqCst);
                            interrupt.interrupt();
                            break;
                        }
                        let rem = deadline.saturating_duration_since(now);
                        match cvar.wait_timeout(done, rem) {
                            Ok((g, _)) => done = g,
                            Err(_) => break,
                        }
                    }
                }
            });
            WatchdogGuard {
                state,
                handle: Some(join),
            }
        });

        let map_err = |e: rusqlite::Error, with_sql: bool| -> QueryError {
            if matches!(
                &e,
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::OperationInterrupted
            ) {
                if active_guard.as_ref().is_some_and(|g| g.was_cancelled()) {
                    return QueryError::Cancelled(
                        "SQLite query cancelled via sqlite3_interrupt".into(),
                    );
                }
                if timed_out.load(Ordering::SeqCst) {
                    let ms_note = timeout_ms
                        .map(|ms| format!(" after {ms}ms"))
                        .unwrap_or_default();
                    return QueryError::Timeout(format!(
                        "SQLite query aborted by statement_timeout{ms_note}"
                    ));
                }
                return QueryError::Cancelled("SQLite query interrupted".into());
            }
            if with_sql {
                QueryError::Database(format!("{e} (sql: {})", compiled.sql))
            } else {
                QueryError::Database(e.to_string())
            }
        };

        let start = Instant::now();
        let mut stmt = self
            .conn
            .prepare(&compiled.sql)
            .map_err(|e| map_err(e, true))?;

        let col_count = stmt.column_count();
        let mut col_names = Vec::with_capacity(col_count);
        let mut col_decl_types: Vec<Option<String>> = Vec::with_capacity(col_count);
        for i in 0..col_count {
            let name = stmt
                .column_name(i)
                .map_err(|e| map_err(e, false))?
                .to_string();
            let decl = stmt
                .columns()
                .get(i)
                .and_then(|c| c.decl_type())
                .map(ToString::to_string);
            col_names.push(name);
            col_decl_types.push(decl);
        }

        let bound_values: Vec<rusqlite::types::Value> = compiled
            .params
            .iter()
            .map(SqlValue::to_rusqlite_value)
            .collect();

        let mut rows_out: Vec<Vec<Value>> = Vec::new();
        let mut inferred_types: Vec<Option<&'static str>> = vec![None; col_count];

        let mut raw_rows = stmt
            .query(params_from_iter(bound_values.iter()))
            .map_err(|e| map_err(e, false))?;

        while let Some(row) = raw_rows.next().map_err(|e| map_err(e, false))? {
            let mut row_vals = Vec::with_capacity(col_count);
            for (idx, inferred_slot) in inferred_types.iter_mut().enumerate() {
                let raw_val = row.get_ref(idx).map_err(|e| map_err(e, false))?;
                let (json_val, runtime_type) = rusqlite_ref_to_json(raw_val);
                if inferred_slot.is_none() {
                    *inferred_slot = runtime_type;
                }
                row_vals.push(json_val);
            }
            rows_out.push(row_vals);
        }

        let mut cols = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let name = col_names.get(idx).cloned().unwrap_or_default();
            let decl = col_decl_types.get(idx).and_then(|d| d.as_deref());
            let runtime = inferred_types.get(idx).copied().flatten();
            let base_type = resolve_metabase_type(decl, runtime).to_string();
            cols.push(DatasetColumn {
                display_name: name.clone(),
                name,
                effective_type: base_type.clone(),
                base_type,
                source: "native".to_string(),
            });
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

    pub fn execute_mbql(&self, mbql: &Value) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_mbql(mbql, Dialect::Sqlite)?;
        self.execute_compiled(&compiled)
    }

    pub fn execute_native(
        &self,
        template: &str,
        vars: &BTreeMap<String, Value>,
        tags: &BTreeMap<String, TemplateTag>,
    ) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_native_sql(template, vars, tags, Dialect::Sqlite)?;
        self.execute_compiled(&compiled)
    }

    /// Execute a standard Metabase `/api/dataset` request JSON (either `type: "query"` or `type: "native"`).
    pub fn execute_dataset_request(&self, req: &Value) -> Result<DatasetResponse, QueryError> {
        let compiled = compile_dataset_request(req, Dialect::Sqlite)?;
        self.execute_compiled(&compiled)
    }

    pub fn ping(&self) -> Result<(), QueryError> {
        let _: i64 = self
            .conn
            .query_row("SELECT 1", [], |r| r.get(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn introspect_tables(&self) -> Result<Vec<IntrospectedTable>, QueryError> {
        introspect_sqlite_connection(&self.conn)
    }

    /// Lightweight live SQLite schema snapshot via `sqlite_master` + `PRAGMA table_info`.
    pub fn fetch_live_schema_snapshot(&self) -> Result<Vec<LiveTableSchema>, QueryError> {
        let mut tbl_stmt = self
            .conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'
                 ORDER BY name ASC",
            )
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let table_names_iter = tbl_stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let mut discovered_tables = Vec::new();
        for t in table_names_iter {
            discovered_tables.push(t.map_err(|e| QueryError::Database(e.to_string()))?);
        }

        let mut out = Vec::with_capacity(discovered_tables.len());
        for table_name in discovered_tables {
            let quoted_table = Dialect::Sqlite.quote_ident(&table_name);
            let mut col_stmt = self
                .conn
                .prepare(&format!("PRAGMA table_info({quoted_table})"))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let col_rows = col_stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(|e| QueryError::Database(e.to_string()))?;

            let mut columns = Vec::new();
            for col_res in col_rows {
                let (position, col_name, decl_type, notnull) =
                    col_res.map_err(|e| QueryError::Database(e.to_string()))?;
                let base_type = resolve_metabase_type(Some(&decl_type), None).to_string();
                let db_type = if decl_type.trim().is_empty() {
                    "TEXT".to_string()
                } else {
                    decl_type
                };
                columns.push(LiveColumnSchema {
                    name: col_name,
                    database_type: db_type.clone(),
                    data_type: db_type,
                    base_type,
                    is_nullable: notnull == 0,
                    position,
                });
            }
            out.push(LiveTableSchema {
                schema: None,
                name: table_name,
                columns,
            });
        }
        Ok(out)
    }

    /// Execute `EXPLAIN QUERY PLAN` inside a rolled-back transaction and emit `ExplainPlanSummary`
    /// with sequential scan detection and index recommendations.
    pub fn explain_compiled(
        &self,
        compiled: &CompiledSql,
        _analyze: bool,
    ) -> Result<ExplainPlanSummary, QueryError> {
        if compiled.dialect != Dialect::Sqlite {
            return Err(QueryError::UnsupportedDialect(format!(
                "SqliteEngine requires sqlite dialect, got {}",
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
                "write/DDL SQL statements are not allowed in read-only EXPLAIN".to_string(),
            ));
        }

        let explain_sql = format!("EXPLAIN QUERY PLAN {trimmed_sql}");
        let bound_values: Vec<rusqlite::types::Value> = compiled
            .params
            .iter()
            .map(SqlValue::to_rusqlite_value)
            .collect();

        let _ = self.conn.execute_batch("BEGIN;");
        let lines_res: Result<Vec<String>, QueryError> = (|| {
            let mut stmt = self
                .conn
                .prepare(&explain_sql)
                .map_err(|e| QueryError::Database(format!("{e} (sql: {explain_sql})")))?;
            let mut rows = stmt
                .query(params_from_iter(bound_values.iter()))
                .map_err(|e| QueryError::Database(e.to_string()))?;
            let mut lines = Vec::new();
            while let Some(row) = rows
                .next()
                .map_err(|e| QueryError::Database(e.to_string()))?
            {
                let detail: String = row
                    .get(3)
                    .map_err(|e| QueryError::Database(e.to_string()))?;
                lines.push(detail);
            }
            Ok(lines)
        })();
        let _ = self.conn.execute_batch("ROLLBACK;");

        let lines = lines_res?;
        Ok(parse_sqlite_explain_plan(&lines, trimmed_sql, true))
    }
}

impl QueryDriver for SqliteEngine {
    fn dialect(&self) -> Dialect {
        Dialect::Sqlite
    }

    fn execute_compiled(&self, compiled: &CompiledSql) -> Result<DatasetResponse, QueryError> {
        SqliteEngine::execute_compiled(self, compiled)
    }

    fn introspect_tables(&self) -> Result<Vec<IntrospectedTable>, QueryError> {
        SqliteEngine::introspect_tables(self)
    }

    fn fetch_live_schema_snapshot(
        &self,
        _include_cache_schema: bool,
    ) -> Result<Vec<LiveTableSchema>, QueryError> {
        SqliteEngine::fetch_live_schema_snapshot(self)
    }

    fn ping(&self) -> Result<(), QueryError> {
        SqliteEngine::ping(self)
    }

    fn explain_compiled(
        &self,
        compiled: &CompiledSql,
        analyze: bool,
    ) -> Result<ExplainPlanSummary, QueryError> {
        SqliteEngine::explain_compiled(self, compiled, analyze)
    }

    fn execute_compiled_with_options(
        &self,
        compiled: &CompiledSql,
        options: &QueryExecutionOptions,
        registry: Option<&ActiveQueryRegistry>,
    ) -> Result<DatasetResponse, QueryError> {
        SqliteEngine::execute_compiled_with_options(self, compiled, options, registry)
    }
}

/// Introspect all user tables and views from an open SQLite connection into the unified
/// `IntrospectedTable` representation.
pub fn introspect_sqlite_connection(
    conn: &Connection,
) -> Result<Vec<IntrospectedTable>, QueryError> {
    let mut tbl_stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'
             ORDER BY name ASC",
        )
        .map_err(|e| QueryError::Database(e.to_string()))?;
    let table_names_iter = tbl_stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| QueryError::Database(e.to_string()))?;
    let mut discovered_tables = Vec::new();
    for t in table_names_iter {
        discovered_tables.push(t.map_err(|e| QueryError::Database(e.to_string()))?);
    }

    let mut tables = Vec::with_capacity(discovered_tables.len());
    for table_name in discovered_tables {
        let quoted_table = Dialect::Sqlite.quote_ident(&table_name);
        let row_count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {quoted_table}"), [], |r| {
                r.get(0)
            })
            .unwrap_or(0);

        let mut explicit_fks: BTreeMap<String, (String, String)> = BTreeMap::new();
        if let Ok(mut fk_stmt) = conn.prepare(&format!("PRAGMA foreign_key_list({quoted_table})")) {
            if let Ok(rows) = fk_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(4)?,
                ))
            }) {
                for item in rows.flatten() {
                    let (from_col, ref_table, ref_col) = item;
                    explicit_fks.insert(from_col, (ref_table, ref_col));
                }
            }
        }

        let mut col_stmt = conn
            .prepare(&format!("PRAGMA table_info({quoted_table})"))
            .map_err(|e| QueryError::Database(e.to_string()))?;
        let col_rows = col_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .map_err(|e| QueryError::Database(e.to_string()))?;

        let mut columns = Vec::new();
        for col_res in col_rows {
            let (position, col_name, decl_type, pk_flag) =
                col_res.map_err(|e| QueryError::Database(e.to_string()))?;
            let base_type = resolve_metabase_type(Some(&decl_type), None).to_string();
            let sample_values = if base_type == "type/Text" {
                sample_sqlite_text_values(conn, &quoted_table, &col_name)
            } else {
                Vec::new()
            };
            columns.push(IntrospectedColumn {
                fk_target: explicit_fks.get(&col_name).cloned(),
                name: col_name,
                database_type: decl_type,
                base_type,
                is_pk: pk_flag > 0,
                position,
                sample_values,
            });
        }

        tables.push(IntrospectedTable {
            schema: Some("main".to_string()),
            name: table_name,
            row_count,
            columns,
        });
    }

    Ok(tables)
}

fn sample_sqlite_text_values(conn: &Connection, quoted_table: &str, col_name: &str) -> Vec<String> {
    let quoted_col = Dialect::Sqlite.quote_ident(col_name);
    let sql =
        format!("SELECT {quoted_col} FROM {quoted_table} WHERE {quoted_col} IS NOT NULL LIMIT 100");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

/// Compile any Metabase `/api/dataset` request payload (`type: "query"` or `type: "native"`).
pub fn compile_dataset_request(req: &Value, dialect: Dialect) -> Result<CompiledSql, QueryError> {
    let obj = req
        .as_object()
        .ok_or_else(|| QueryError::InvalidMbql("request body must be a JSON object".into()))?;

    let req_type = obj.get("type").and_then(Value::as_str);
    if req_type == Some("native") || obj.contains_key("native") || obj.contains_key("native_sql") {
        let mut parsed = extract_native_request(obj)?;

        // Also extract standard Metabase `parameters` array:
        // [{"target": ["variable", ["template-tag", "status"]], "value": "paid"}]
        if let Some(params_arr) = obj.get("parameters").and_then(Value::as_array) {
            for p in params_arr {
                if let Some(name) = extract_parameter_tag_name(p) {
                    if let Some(val) = p.get("value") {
                        parsed.vars.insert(name, val.clone());
                    }
                }
            }
        }
        compile_native_sql(&parsed.template, &parsed.vars, &parsed.tags, dialect)
    } else {
        compile_mbql(req, dialect)
    }
}

pub(crate) struct ParsedNativeRequest {
    pub(crate) template: String,
    pub(crate) tags: BTreeMap<String, TemplateTag>,
    pub(crate) vars: BTreeMap<String, Value>,
}

pub(crate) fn extract_native_request_with_params(
    obj: &serde_json::Map<String, Value>,
) -> Result<ParsedNativeRequest, QueryError> {
    let mut parsed = extract_native_request(obj)?;
    if let Some(params_arr) = obj.get("parameters").and_then(Value::as_array) {
        for p in params_arr {
            if let Some(name) = extract_parameter_tag_name(p) {
                if let Some(val) = p.get("value") {
                    parsed.vars.insert(name, val.clone());
                }
            }
        }
    }
    Ok(parsed)
}

fn extract_native_request(
    obj: &serde_json::Map<String, Value>,
) -> Result<ParsedNativeRequest, QueryError> {
    let mut tags = BTreeMap::new();
    let mut vars = BTreeMap::new();

    let template = if let Some(native_obj) = obj.get("native").and_then(Value::as_object) {
        let q = native_obj
            .get("query")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                QueryError::InvalidNativeTemplate("native request missing 'native.query'".into())
            })?
            .to_string();

        if let Some(tags_obj) = native_obj.get("template-tags").and_then(Value::as_object) {
            for (k, v) in tags_obj {
                let tag: TemplateTag = serde_json::from_value(v.clone()).map_err(|e| {
                    QueryError::InvalidNativeTemplate(format!("invalid template-tag '{k}': {e}"))
                })?;
                tags.insert(k.clone(), tag);
            }
        }

        if let Some(params_obj) = native_obj.get("params").and_then(Value::as_object) {
            for (k, v) in params_obj {
                vars.insert(k.clone(), v.clone());
            }
        }
        q
    } else if let Some(q) = obj.get("native_sql").and_then(Value::as_str) {
        q.to_string()
    } else {
        return Err(QueryError::InvalidNativeTemplate(
            "missing 'native.query' or 'native_sql'".into(),
        ));
    };

    if let Some(tags_obj) = obj.get("template-tags").and_then(Value::as_object) {
        for (k, v) in tags_obj {
            let tag: TemplateTag = serde_json::from_value(v.clone()).map_err(|e| {
                QueryError::InvalidNativeTemplate(format!("invalid template-tag '{k}': {e}"))
            })?;
            tags.insert(k.clone(), tag);
        }
    }

    if let Some(params_obj) = obj.get("params").and_then(Value::as_object) {
        for (k, v) in params_obj {
            vars.insert(k.clone(), v.clone());
        }
    }

    Ok(ParsedNativeRequest {
        template,
        tags,
        vars,
    })
}

fn extract_parameter_tag_name(param: &Value) -> Option<String> {
    let obj = param.as_object()?;
    if let Some(name) = obj.get("name").and_then(Value::as_str) {
        return Some(name.to_string());
    }
    let target = obj.get("target")?.as_array()?;
    // ["variable", ["template-tag", "name"]] or ["dimension", ["template-tag", "name"]]
    if matches!(
        target.first().and_then(Value::as_str),
        Some("variable" | "dimension")
    ) {
        let inner = target.get(1)?.as_array()?;
        if inner.first().and_then(Value::as_str) == Some("template-tag") {
            return inner.get(1)?.as_str().map(ToString::to_string);
        }
    }
    None
}

fn rusqlite_ref_to_json(val: rusqlite::types::ValueRef<'_>) -> (Value, Option<&'static str>) {
    match val {
        rusqlite::types::ValueRef::Null => (Value::Null, None),
        rusqlite::types::ValueRef::Integer(i) => (Value::Number(i.into()), Some("type/Integer")),
        rusqlite::types::ValueRef::Real(f) => {
            let json = serde_json::Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or(Value::Null);
            (json, Some("type/Float"))
        }
        rusqlite::types::ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes).into_owned();
            (Value::String(s), Some("type/Text"))
        }
        rusqlite::types::ValueRef::Blob(bytes) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            (Value::String(hex), Some("type/Text"))
        }
    }
}

fn resolve_metabase_type(decl: Option<&str>, runtime: Option<&'static str>) -> &'static str {
    if let Some(d) = decl {
        let upper = d.to_ascii_uppercase();
        if upper.contains("INT") {
            return "type/Integer";
        }
        if upper.contains("REAL")
            || upper.contains("FLOA")
            || upper.contains("DOUB")
            || upper.contains("DEC")
            || upper.contains("NUM")
        {
            return "type/Float";
        }
        if upper.contains("BOOL") {
            return "type/Boolean";
        }
        if upper.contains("TIMESTAMP") || upper.contains("DATETIME") {
            return "type/DateTime";
        }
        if upper.contains("DATE") {
            return "type/Date";
        }
        if upper.contains("CHAR") || upper.contains("TEXT") || upper.contains("CLOB") {
            return "type/Text";
        }
    }
    runtime.unwrap_or("type/*")
}

/// Stream a `DatasetResponse` as RFC 4180 CSV matching Metabase `/api/dataset/csv` with
/// spreadsheet formula-injection neutralization enabled by default.
pub fn write_dataset_csv<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
) -> Result<(), QueryError> {
    write_dataset_csv_with_options(dataset, writer, ExportOptions::default())
}

/// Stream a `DatasetResponse` as RFC 4180 CSV with explicit `ExportOptions`.
pub fn write_dataset_csv_with_options<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
    options: ExportOptions,
) -> Result<(), QueryError> {
    for (idx, col) in dataset.data.cols.iter().enumerate() {
        if idx > 0 {
            writer
                .write_all(b",")
                .map_err(|e| QueryError::Io(e.to_string()))?;
        }
        if options.neutralize_formulas {
            let safe = sanitize_spreadsheet_cell(&col.display_name);
            write_csv_field(&safe, writer)?;
        } else {
            write_csv_field(&col.display_name, writer)?;
        }
    }
    writer
        .write_all(b"\n")
        .map_err(|e| QueryError::Io(e.to_string()))?;

    for row in &dataset.data.rows {
        for (idx, cell) in row.iter().enumerate() {
            if idx > 0 {
                writer
                    .write_all(b",")
                    .map_err(|e| QueryError::Io(e.to_string()))?;
            }
            match cell {
                Value::String(s) if options.neutralize_formulas => {
                    let safe = sanitize_spreadsheet_cell(s);
                    write_csv_field(&safe, writer)?;
                }
                _ => {
                    let text = json_cell_to_csv_text(cell);
                    write_csv_field(&text, writer)?;
                }
            }
        }
        writer
            .write_all(b"\n")
            .map_err(|e| QueryError::Io(e.to_string()))?;
    }

    Ok(())
}

pub fn dataset_to_csv(dataset: &DatasetResponse) -> Result<String, QueryError> {
    dataset_to_csv_with_options(dataset, ExportOptions::default())
}

pub fn dataset_to_csv_with_options(
    dataset: &DatasetResponse,
    options: ExportOptions,
) -> Result<String, QueryError> {
    let mut buf = Vec::new();
    write_dataset_csv_with_options(dataset, &mut buf, options)?;
    String::from_utf8(buf).map_err(|e| QueryError::Serialization(e.to_string()))
}

fn json_cell_to_csv_text(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn write_csv_field<W: Write>(field: &str, writer: &mut W) -> Result<(), QueryError> {
    let needs_quotes =
        field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r');
    if needs_quotes {
        writer
            .write_all(b"\"")
            .map_err(|e| QueryError::Io(e.to_string()))?;
        for ch in field.chars() {
            if ch == '"' {
                writer
                    .write_all(b"\"\"")
                    .map_err(|e| QueryError::Io(e.to_string()))?;
            } else {
                let mut utf8 = [0u8; 4];
                let encoded = ch.encode_utf8(&mut utf8);
                writer
                    .write_all(encoded.as_bytes())
                    .map_err(|e| QueryError::Io(e.to_string()))?;
            }
        }
        writer
            .write_all(b"\"")
            .map_err(|e| QueryError::Io(e.to_string()))?;
    } else {
        writer
            .write_all(field.as_bytes())
            .map_err(|e| QueryError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Stream a `DatasetResponse` as a JSON array of row objects matching Metabase `/api/dataset/json`.
/// Columns are emitted in deterministic column order.
pub fn write_dataset_json<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
) -> Result<(), QueryError> {
    writer
        .write_all(b"[")
        .map_err(|e| QueryError::Io(e.to_string()))?;

    for (row_idx, row) in dataset.data.rows.iter().enumerate() {
        if row_idx > 0 {
            writer
                .write_all(b",")
                .map_err(|e| QueryError::Io(e.to_string()))?;
        }
        writer
            .write_all(b"{")
            .map_err(|e| QueryError::Io(e.to_string()))?;
        for (col_idx, col) in dataset.data.cols.iter().enumerate() {
            if col_idx > 0 {
                writer
                    .write_all(b",")
                    .map_err(|e| QueryError::Io(e.to_string()))?;
            }
            serde_json::to_writer(&mut *writer, &col.display_name)
                .map_err(|e| QueryError::Serialization(e.to_string()))?;
            writer
                .write_all(b":")
                .map_err(|e| QueryError::Io(e.to_string()))?;
            let val = row.get(col_idx).unwrap_or(&Value::Null);
            serde_json::to_writer(&mut *writer, val)
                .map_err(|e| QueryError::Serialization(e.to_string()))?;
        }
        writer
            .write_all(b"}")
            .map_err(|e| QueryError::Io(e.to_string()))?;
    }

    writer
        .write_all(b"]")
        .map_err(|e| QueryError::Io(e.to_string()))?;
    Ok(())
}

/// Default maximum number of rows streamed in a single NDJSON export (bounded memory & payload).
pub const DEFAULT_NDJSON_MAX_ROWS: usize = 100_000;
/// Hard ceiling on `max_rows` accepted by NDJSON export options.
pub const MAX_NDJSON_ROWS: usize = 500_000;
/// Default maximum byte budget for a single streaming NDJSON export (32 MiB).
pub const DEFAULT_NDJSON_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Options controlling bounded streaming `application/x-ndjson` (and Parquet-style schema-annotated)
/// dataset exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdjsonExportOptions {
    /// Neutralize leading formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`) in exported string
    /// values and column keys by prefixing a single quote (`'`), matching CSV/XLSX formula safety.
    pub neutralize_formulas: bool,
    /// Maximum number of data rows emitted before stopping (bounded by `MAX_NDJSON_ROWS`).
    pub max_rows: usize,
    /// Hard maximum output byte cap; exceeding this returns `QueryError::PayloadTooLarge` (HTTP 413).
    pub max_bytes: usize,
    /// When `true`, emit a Parquet-style schema metadata header line as line 1:
    /// `{"__schema__":[...],"__row_count__":N,"__truncated__":bool}\n`.
    pub include_schema_header: bool,
}

impl Default for NdjsonExportOptions {
    fn default() -> Self {
        Self {
            neutralize_formulas: true,
            max_rows: DEFAULT_NDJSON_MAX_ROWS,
            max_bytes: DEFAULT_NDJSON_MAX_BYTES,
            include_schema_header: false,
        }
    }
}

/// Summary statistics returned by `write_dataset_ndjson_with_options`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct NdjsonExportStats {
    pub rows_emitted: usize,
    pub total_rows: usize,
    pub truncated: bool,
    pub bytes_written: usize,
}

struct BoundedByteWriter<'a, W: Write> {
    inner: &'a mut W,
    written: usize,
    max_bytes: usize,
    overflowed: bool,
}

impl<'a, W: Write> BoundedByteWriter<'a, W> {
    fn new(inner: &'a mut W, max_bytes: usize) -> Self {
        Self {
            inner,
            written: 0,
            max_bytes,
            overflowed: false,
        }
    }
}

impl<W: Write> Write for BoundedByteWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.max_bytes {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "ndjson byte limit exceeded",
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Stream a `DatasetResponse` line-by-line as bounded `application/x-ndjson` records in
/// deterministic column order, preserving CSV/XLSX formula-neutralization and optional
/// Parquet-style `__schema__` header framing.
pub fn write_dataset_ndjson_with_options<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
    options: NdjsonExportOptions,
) -> Result<NdjsonExportStats, QueryError> {
    let effective_max_rows = options.max_rows.min(MAX_NDJSON_ROWS);
    let total_rows = dataset.data.rows.len();
    let rows_to_emit = total_rows.min(effective_max_rows);
    let truncated = total_rows > rows_to_emit;

    let mut bw = BoundedByteWriter::new(writer, options.max_bytes);
    let map_write_err = |overflowed: bool, err_msg: String, max_bytes: usize| -> QueryError {
        if overflowed {
            QueryError::PayloadTooLarge(format!(
                "NDJSON export exceeded maximum byte limit of {max_bytes} bytes"
            ))
        } else {
            QueryError::Io(err_msg)
        }
    };

    if options.include_schema_header {
        let schema_cols: Vec<serde_json::Value> = dataset
            .data
            .cols
            .iter()
            .map(|c| {
                let name = if options.neutralize_formulas {
                    sanitize_spreadsheet_cell(&c.display_name).into_owned()
                } else {
                    c.display_name.clone()
                };
                serde_json::json!({
                    "name": name,
                    "base_type": c.base_type,
                    "effective_type": c.effective_type,
                })
            })
            .collect();
        let header = serde_json::json!({
            "__schema__": schema_cols,
            "__row_count__": rows_to_emit,
            "__total_rows__": total_rows,
            "__truncated__": truncated,
        });
        serde_json::to_writer(&mut bw, &header)
            .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
        bw.write_all(b"\n")
            .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
    }

    let safe_col_names: Vec<String> = dataset
        .data
        .cols
        .iter()
        .map(|c| {
            if options.neutralize_formulas {
                sanitize_spreadsheet_cell(&c.display_name).into_owned()
            } else {
                c.display_name.clone()
            }
        })
        .collect();

    for row in dataset.data.rows.iter().take(rows_to_emit) {
        bw.write_all(b"{")
            .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
        for (col_idx, col_name) in safe_col_names.iter().enumerate() {
            if col_idx > 0 {
                bw.write_all(b",")
                    .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
            }
            serde_json::to_writer(&mut bw, col_name)
                .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
            bw.write_all(b":")
                .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
            let val = row.get(col_idx).unwrap_or(&Value::Null);
            match val {
                Value::String(s) if options.neutralize_formulas => {
                    let safe = sanitize_spreadsheet_cell(s);
                    serde_json::to_writer(&mut bw, &safe).map_err(|e| {
                        map_write_err(bw.overflowed, e.to_string(), options.max_bytes)
                    })?;
                }
                _ => {
                    serde_json::to_writer(&mut bw, val).map_err(|e| {
                        map_write_err(bw.overflowed, e.to_string(), options.max_bytes)
                    })?;
                }
            }
        }
        bw.write_all(b"}\n")
            .map_err(|e| map_write_err(bw.overflowed, e.to_string(), options.max_bytes))?;
    }

    Ok(NdjsonExportStats {
        rows_emitted: rows_to_emit,
        total_rows,
        truncated,
        bytes_written: bw.written,
    })
}

pub fn write_dataset_ndjson<W: Write>(
    dataset: &DatasetResponse,
    writer: &mut W,
) -> Result<NdjsonExportStats, QueryError> {
    write_dataset_ndjson_with_options(dataset, writer, NdjsonExportOptions::default())
}

pub fn dataset_to_ndjson(dataset: &DatasetResponse) -> Result<String, QueryError> {
    dataset_to_ndjson_with_options(dataset, NdjsonExportOptions::default()).map(|(s, _)| s)
}

pub fn dataset_to_ndjson_with_options(
    dataset: &DatasetResponse,
    options: NdjsonExportOptions,
) -> Result<(String, NdjsonExportStats), QueryError> {
    let mut buf = Vec::new();
    let stats = write_dataset_ndjson_with_options(dataset, &mut buf, options)?;
    let text = String::from_utf8(buf).map_err(|e| QueryError::Serialization(e.to_string()))?;
    Ok((text, stats))
}

pub fn dataset_to_json(dataset: &DatasetResponse) -> Result<String, QueryError> {
    let mut buf = Vec::new();
    write_dataset_json(dataset, &mut buf)?;
    String::from_utf8(buf).map_err(|e| QueryError::Serialization(e.to_string()))
}

#[derive(Default)]
struct PercentileAcc {
    values: Vec<f64>,
    percentile: Option<f64>,
}

fn push_sqlite_numeric(val: rusqlite::types::ValueRef<'_>, out: &mut Vec<f64>) {
    match val {
        rusqlite::types::ValueRef::Integer(i) => out.push(i as f64),
        rusqlite::types::ValueRef::Real(f) if f.is_finite() => out.push(f),
        rusqlite::types::ValueRef::Text(bytes) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                if let Ok(f) = s.trim().parse::<f64>() {
                    if f.is_finite() {
                        out.push(f);
                    }
                }
            }
        }
        _ => {}
    }
}

fn compute_continuous_percentile(mut values: Vec<f64>, percentile: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let n = values.len();
    if n == 1 {
        return values.first().copied();
    }
    let p = percentile.clamp(0.0, 1.0);
    let pos = p * ((n - 1) as f64);
    let lo = (pos.floor() as usize).min(n - 1);
    let hi = (pos.ceil() as usize).min(n - 1);
    let frac = pos - (lo as f64);
    let lo_v = values.get(lo).copied()?;
    let hi_v = values.get(hi).copied()?;
    Some(lo_v + frac * (hi_v - lo_v))
}

struct PercentileAgg;

impl Aggregate<PercentileAcc, Option<f64>> for PercentileAgg {
    fn init(&self, _ctx: &mut Context<'_>) -> rusqlite::Result<PercentileAcc> {
        Ok(PercentileAcc::default())
    }

    fn step(&self, ctx: &mut Context<'_>, acc: &mut PercentileAcc) -> rusqlite::Result<()> {
        push_sqlite_numeric(ctx.get_raw(0), &mut acc.values);
        let p = ctx.get::<f64>(1)?;
        if p.is_finite() {
            acc.percentile = Some(p.clamp(0.0, 1.0));
        }
        Ok(())
    }

    fn finalize(
        &self,
        _ctx: &mut Context<'_>,
        acc: Option<PercentileAcc>,
    ) -> rusqlite::Result<Option<f64>> {
        let Some(acc) = acc else {
            return Ok(None);
        };
        let p = acc.percentile.unwrap_or(0.5);
        Ok(compute_continuous_percentile(acc.values, p))
    }
}

struct MedianAgg;

impl Aggregate<PercentileAcc, Option<f64>> for MedianAgg {
    fn init(&self, _ctx: &mut Context<'_>) -> rusqlite::Result<PercentileAcc> {
        Ok(PercentileAcc::default())
    }

    fn step(&self, ctx: &mut Context<'_>, acc: &mut PercentileAcc) -> rusqlite::Result<()> {
        push_sqlite_numeric(ctx.get_raw(0), &mut acc.values);
        Ok(())
    }

    fn finalize(
        &self,
        _ctx: &mut Context<'_>,
        acc: Option<PercentileAcc>,
    ) -> rusqlite::Result<Option<f64>> {
        let Some(acc) = acc else {
            return Ok(None);
        };
        Ok(compute_continuous_percentile(acc.values, 0.5))
    }
}

/// Register deterministic continuous `PERCENTILE(val, p)`, `MEDIAN(val)`, `SHA256_HEX(val)`,
/// `REGEXP_SUBSTR(text, pattern)`, and `REGEXP_MATCH(text, pattern, case_sensitive)` functions
/// on a SQLite connection so MBQL analytical aggregations, regex expressions/filters, and dynamic
/// SQL PII masking execute with exact PostgreSQL 16 parity.
pub fn register_sqlite_analytical_functions(conn: &Connection) -> Result<(), QueryError> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_aggregate_function("PERCENTILE", 2, flags, PercentileAgg)
        .map_err(|e| QueryError::Database(e.to_string()))?;
    conn.create_aggregate_function("MEDIAN", 1, flags, MedianAgg)
        .map_err(|e| QueryError::Database(e.to_string()))?;
    conn.create_scalar_function("SHA256_HEX", 1, flags, |ctx| {
        let raw = ctx.get_raw(0);
        match raw {
            rusqlite::types::ValueRef::Null => Ok(None::<String>),
            rusqlite::types::ValueRef::Text(bytes) => {
                let digest = crate::security::sha256(bytes);
                Ok(Some(crate::security::hex_encode(&digest)))
            }
            rusqlite::types::ValueRef::Blob(bytes) => {
                let digest = crate::security::sha256(bytes);
                Ok(Some(crate::security::hex_encode(&digest)))
            }
            rusqlite::types::ValueRef::Integer(i) => {
                let s = i.to_string();
                let digest = crate::security::sha256(s.as_bytes());
                Ok(Some(crate::security::hex_encode(&digest)))
            }
            rusqlite::types::ValueRef::Real(f) => {
                let s = f.to_string();
                let digest = crate::security::sha256(s.as_bytes());
                Ok(Some(crate::security::hex_encode(&digest)))
            }
        }
    })
    .map_err(|e| QueryError::Database(e.to_string()))?;
    conn.create_scalar_function("REGEXP_SUBSTR", 2, flags, |ctx| {
        let text: Option<String> = ctx.get(0)?;
        let pattern: Option<String> = ctx.get(1)?;
        let (Some(text), Some(pattern)) = (text, pattern) else {
            return Ok(None::<String>);
        };
        crate::regex_lite::regex_find_first(&text, &pattern, true)
            .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))
    })
    .map_err(|e| QueryError::Database(e.to_string()))?;
    conn.create_scalar_function("REGEXP_MATCH", 3, flags, |ctx| {
        let text: Option<String> = ctx.get(0)?;
        let pattern: Option<String> = ctx.get(1)?;
        let cs_flag: i64 = ctx.get(2)?;
        let (Some(text), Some(pattern)) = (text, pattern) else {
            return Ok(None::<i64>);
        };
        let matched = crate::regex_lite::regex_is_match(&text, &pattern, cs_flag != 0)
            .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))?;
        Ok(Some(if matched { 1 } else { 0 }))
    })
    .map_err(|e| QueryError::Database(e.to_string()))?;
    Ok(())
}
