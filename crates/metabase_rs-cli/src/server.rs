use crate::ui::INDEX_HTML;
use metabase_rs_core::{
    apply_parameters_to_dataset_query, apply_parameters_with_defs, ask_question_with_driver,
    build_cohort_base_mbql, build_cohort_matrix_from_dataset, build_drill_through_query,
    build_lineage_graph, build_pivot_response, combine_dashboard_inputs,
    compile_cohort_retention_sql, compile_dataset_request, compile_mbql_all_dialects,
    dataset_to_csv, dataset_to_json, dataset_to_ndjson_with_options, dataset_to_xlsx,
    detect_schema_drift_with_driver, embed_params_to_supplied_list, evaluate_alert,
    evaluate_alert_at, execute_federated_query, extract_pivot_axes_from_request,
    generate_session_token, generate_xray_dashboard, get_collection_permission_graph,
    hash_session_token, infer_chart_type, ingest_csv_postgres, ingest_csv_sqlite,
    materialize_model_postgres, materialize_model_sqlite, notification_audit_summary,
    now_unix_secs, params_for_dashcard, parse_and_infer_csv, persist_model_postgres,
    persist_model_sqlite, plan_dashboard_drill, profile_table_with_driver, refresh_model_postgres,
    refresh_model_sqlite, render_dataset_svg, resolve_embed_params, resolve_embed_user,
    sign_embed_token, simulate_policy_access, unpersist_model_postgres, unpersist_model_sqlite,
    update_collection_permission_graph, validate_cohort_request, validate_json_nesting_depth,
    validate_query_id, validate_statement_timeout_ms, verify_embed_token_for_card,
    verify_embed_token_for_dashboard, ActiveQueriesHealthSummary, ActiveQueryRegistry,
    AddDashcardInput, AlertChannelType, AskDatasetRequest, CacheHealthSummary, Catalog,
    ChartOptions, ChartTheme, ChartType, CohortRetentionMatrix, CohortRetentionRequest,
    ColumnMaskingPolicy, CreateAlertInput, CreateCardInput, CreateDashboardInput,
    CreateMetricInput, CreateSegmentInput, CreateSnippetInput, CronSchedule, CrossFilterSelection,
    CsvUploadLimits, DashboardDrillRequest, DashboardDrillResponse, DashboardExecutionResponse,
    DashcardExecutionResult, DatabaseHealthProbe, DatabaseRecord, DatasetResponse,
    DetailedHealthReport, Dialect, DrillThroughAction, DrilledDashcardResult, EmbedResource,
    EmbedTokenClaims, EmbeddedCardExecutionResponse, FederatedQueryRequest, HttpWebhookSink,
    MaskingStrategy, MaterializeModelOptions, MetricsRegistry, NdjsonExportOptions,
    NotificationSink, PermissionLevel, PolicySimulationRequest, PostgresConfig, PostgresDriver,
    PreparedQuery, QueryCache, QueryDriver, QueryError, QueryExecutionOptions, RecordingSink,
    RevertEntityInput, ScheduledAlertRun, SchemaDriftOptions, SqliteEngine, TableProfileRequest,
    TableSandboxPolicy, UpdateCardInput, UpdateDashboardInput, UpdateMetricInput,
    UpdatePermissionGraphInput, UpdateSegmentInput, UpdateSnippetInput, UserRecord, ADMIN_GROUP_ID,
    DEFAULT_NDJSON_MAX_BYTES, DEFAULT_NDJSON_MAX_ROWS, DEFAULT_SESSION_TTL_SECS,
    MAX_JSON_NESTING_DEPTH, MAX_NDJSON_ROWS,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_COUNT: usize = 64;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub db_path: Option<PathBuf>,
    pub pg_url: Option<String>,
    pub meta_db_path: Option<PathBuf>,
    pub host: String,
    pub port: u16,
    pub admin_email: String,
    pub admin_password: String,
    pub cache_ttl_secs: u64,
    pub cache_max_entries: usize,
    pub require_auth: bool,
    pub embedding_secret_key: Option<String>,
    pub statement_timeout_ms: Option<u64>,
}

#[cfg(test)]
impl ServerConfig {
    pub fn for_db(db_path: PathBuf) -> Self {
        Self {
            db_path: Some(db_path),
            pg_url: None,
            meta_db_path: None,
            host: "127.0.0.1".to_string(),
            port: 3000,
            admin_email: "admin@metabase.local".to_string(),
            admin_password: "metabase".to_string(),
            cache_ttl_secs: 60,
            cache_max_entries: 512,
            require_auth: true,
            embedding_secret_key: None,
            statement_timeout_ms: None,
        }
    }
}

enum AuditMsg {
    Record {
        user_id: Option<i64>,
        action: String,
        database_id: Option<i64>,
        target_type: Option<String>,
        target_id: Option<String>,
        detail: Value,
        status: String,
        duration_ms: i64,
    },
    Flush(Sender<()>),
}

struct AsyncAuditWriter {
    tx: Mutex<Sender<AuditMsg>>,
}

impl AsyncAuditWriter {
    fn spawn(meta_path: PathBuf) -> Option<Self> {
        let (tx, rx) = mpsc::channel::<AuditMsg>();
        std::thread::spawn(move || {
            let Ok(catalog) = Catalog::open(&meta_path) else {
                return;
            };
            while let Ok(msg) = rx.recv() {
                match msg {
                    AuditMsg::Record {
                        user_id,
                        action,
                        database_id,
                        target_type,
                        target_id,
                        detail,
                        status,
                        duration_ms,
                    } => {
                        let _ = catalog.record_audit_event(
                            user_id,
                            &action,
                            database_id,
                            target_type.as_deref(),
                            target_id.as_deref(),
                            &detail,
                            &status,
                            duration_ms,
                        );
                    }
                    AuditMsg::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        });
        Some(Self { tx: Mutex::new(tx) })
    }

    fn send(&self, msg: AuditMsg) {
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(msg);
        }
    }

    fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        self.send(AuditMsg::Flush(ack_tx));
        let _ = ack_rx.recv_timeout(Duration::from_secs(2));
    }
}

pub struct ServerState {
    pub catalog: Mutex<Catalog>,
    pub cache: Mutex<QueryCache>,
    pub session_cache: RwLock<BTreeMap<String, (UserRecord, Instant)>>,
    pub dashboard_cache: RwLock<BTreeMap<i64, metabase_rs_core::DashboardRecord>>,
    pub alert_sink: RecordingSink,
    pub metrics: MetricsRegistry,
    pub active_queries: Arc<ActiveQueryRegistry>,
    pub default_statement_timeout_ms: Option<u64>,
    audit_writer: Option<AsyncAuditWriter>,
    pub default_db_id: i64,
    pub require_auth: bool,
    pub embedding_secret_key: String,
    pub started_at: Instant,
}

impl ServerState {
    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        user_id: Option<i64>,
        action: &str,
        database_id: Option<i64>,
        target_type: Option<&str>,
        target_id: Option<&str>,
        detail: Value,
        status: &str,
        duration_ms: i64,
    ) {
        if let Some(writer) = &self.audit_writer {
            writer.send(AuditMsg::Record {
                user_id,
                action: action.to_string(),
                database_id,
                target_type: target_type.map(ToString::to_string),
                target_id: target_id.map(ToString::to_string),
                detail,
                status: status.to_string(),
                duration_ms,
            });
        } else if let Ok(catalog) = self.catalog.lock() {
            let _ = catalog.record_audit_event(
                user_id,
                action,
                database_id,
                target_type,
                target_id,
                &detail,
                status,
                duration_ms,
            );
        }
    }

    fn flush_audit(&self) {
        if let Some(writer) = &self.audit_writer {
            writer.flush();
        }
    }

    fn invalidate_auth_and_query_caches(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
        if let Ok(mut s) = self.session_cache.write() {
            s.clear();
        }
    }

    fn invalidate_dashboard_cache(&self) {
        if let Ok(mut d) = self.dashboard_cache.write() {
            d.clear();
        }
    }
    pub fn initialize(config: &ServerConfig) -> Result<Self, Box<dyn std::error::Error>> {
        if config.db_path.is_none() && config.pg_url.is_none() {
            return Err("ServerConfig requires at least db_path or pg_url".into());
        }

        if let Some(path) = &config.db_path {
            // Verify primary SQLite analytics DB is readable.
            let _ = SqliteEngine::open(path)?;
        }

        let resolved_meta_path: Option<PathBuf> = match &config.meta_db_path {
            Some(path) if path.to_string_lossy() == ":memory:" => None,
            Some(path) => Some(path.clone()),
            None => {
                if let Some(db_path) = &config.db_path {
                    let mut meta_path = db_path.clone();
                    let file_name = db_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("analytics.sqlite");
                    meta_path.set_file_name(format!("{file_name}.metabase.sqlite"));
                    Some(meta_path)
                } else {
                    Some(PathBuf::from("metabase_rs.catalog.sqlite"))
                }
            }
        };

        let catalog = match &resolved_meta_path {
            Some(path) => Catalog::open(path)?,
            None => Catalog::in_memory()?,
        };

        let _ = catalog.ensure_admin_user(&config.admin_email, &config.admin_password)?;

        let mut default_db_id: Option<i64> = None;

        if let Some(path) = &config.db_path {
            let db_path_str = path.to_string_lossy().into_owned();
            let db_rec = catalog.register_sqlite_database("Analytics DB", &db_path_str)?;
            let _ = catalog.sync_database_schema(db_rec.id)?;
            default_db_id = Some(db_rec.id);
        }

        if let Some(pg_url) = &config.pg_url {
            let pg_cfg = PostgresConfig::from_uri(pg_url)?;
            let driver = PostgresDriver::connect_config(&pg_cfg)?;
            driver.ping()?;
            let pg_rec = catalog.register_postgres_database("PostgreSQL DB", &pg_cfg)?;
            let _ = catalog.sync_postgres_driver(pg_rec.id, &driver)?;
            if default_db_id.is_none() {
                default_db_id = Some(pg_rec.id);
            }
        }

        let audit_writer = resolved_meta_path.and_then(AsyncAuditWriter::spawn);
        let embedding_secret_key = config
            .embedding_secret_key
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(generate_session_token);

        Ok(Self {
            catalog: Mutex::new(catalog),
            cache: Mutex::new(QueryCache::new(
                config.cache_max_entries,
                Duration::from_secs(config.cache_ttl_secs),
            )),
            session_cache: RwLock::new(BTreeMap::new()),
            dashboard_cache: RwLock::new(BTreeMap::new()),
            alert_sink: RecordingSink::new(),
            metrics: MetricsRegistry::new(),
            active_queries: Arc::new(ActiveQueryRegistry::new()),
            default_statement_timeout_ms: config.statement_timeout_ms,
            audit_writer,
            default_db_id: default_db_id.unwrap_or(1),
            require_auth: config.require_auth,
            embedding_secret_key,
            started_at: Instant::now(),
        })
    }

    #[cfg(test)]
    pub fn in_memory_for_db(
        db_path: &Path,
        require_auth: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut cfg = ServerConfig::for_db(db_path.to_path_buf());
        cfg.meta_db_path = Some(PathBuf::from(":memory:"));
        cfg.require_auth = require_auth;
        Self::initialize(&cfg)
    }
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query_params: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

fn parse_query_params(raw_query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) = (
                bytes.get(i + 1).and_then(|&c| hex_nibble(c)),
                bytes.get(i + 2).and_then(|&c| hex_nibble(c)),
            ) {
                out.push((h1 << 4) | h2);
                i += 3;
                continue;
            }
            out.push(b);
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl HttpRequest {
    pub fn session_token(&self) -> Option<String> {
        if let Some(tok) = self.headers.get("x-metabase-session") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(auth) = self.headers.get("authorization") {
            if let Some(bearer) = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
            {
                let trimmed = bearer.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        if let Some(cookie_hdr) = self.headers.get("cookie") {
            for part in cookie_hdr.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "metabase.SESSION" && !v.trim().is_empty() {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }
}

pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json(status_code: u16, status_text: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status_code,
            status_text,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body,
        }
    }

    fn text(
        status_code: u16,
        status_text: &'static str,
        content_type: &'static str,
        body: String,
    ) -> Self {
        Self {
            status_code,
            status_text,
            content_type,
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    fn bytes(
        status_code: u16,
        status_text: &'static str,
        content_type: &'static str,
        body: Vec<u8>,
    ) -> Self {
        Self {
            status_code,
            status_text,
            content_type,
            extra_headers: Vec::new(),
            body,
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    fn from_error(err: QueryError) -> Self {
        match err {
            QueryError::Unauthorized(msg) => Self::json(
                401,
                "Unauthorized",
                &json!({"status": "failed", "error": msg}),
            ),
            QueryError::Forbidden(msg) => {
                Self::json(403, "Forbidden", &json!({"status": "failed", "error": msg}))
            }
            QueryError::NotFound(msg) => {
                Self::json(404, "Not Found", &json!({"status": "failed", "error": msg}))
            }
            QueryError::Conflict(msg) => {
                Self::json(409, "Conflict", &json!({"status": "failed", "error": msg}))
            }
            QueryError::PayloadTooLarge(msg) => Self::json(
                413,
                "Payload Too Large",
                &json!({"status": "failed", "error": msg}),
            ),
            QueryError::Timeout(msg) => Self::json(
                504,
                "Gateway Timeout",
                &json!({"status": "timeout", "error": msg}),
            ),
            QueryError::Cancelled(msg) => Self::json(
                499,
                "Client Closed Request",
                &json!({"status": "cancelled", "error": msg}),
            ),
            other => Self::json(
                400,
                "Bad Request",
                &json!({"status": "failed", "error": other.to_string()}),
            ),
        }
    }
}

pub fn serve(config: &ServerConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = Arc::new(ServerState::initialize(config)?);
    let addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&addr)?;
    let bound_addr = listener.local_addr()?;
    let db_summary = match (&config.db_path, &config.pg_url) {
        (Some(p), Some(_)) => format!("{}, postgres", p.display()),
        (Some(p), None) => p.display().to_string(),
        (None, Some(_)) => "postgres".to_string(),
        (None, None) => "none".to_string(),
    };
    eprintln!(
        "metabase-rs listening on http://{bound_addr} (db: {db_summary}, auth: {})",
        if config.require_auth {
            "required"
        } else {
            "open"
        }
    );
    serve_listener(listener, state)
}

pub fn serve_listener(
    listener: TcpListener,
    state: Arc<ServerState>,
) -> Result<(), Box<dyn std::error::Error>> {
    let queue: Arc<(Mutex<VecDeque<TcpStream>>, Condvar)> =
        Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get().clamp(4, 16))
        .unwrap_or(8);

    for _ in 0..worker_count {
        let q = Arc::clone(&queue);
        let st = Arc::clone(&state);
        std::thread::spawn(move || loop {
            let stream = {
                let Ok(mut guard) = q.0.lock() else {
                    break;
                };
                while guard.is_empty() {
                    match q.1.wait(guard) {
                        Ok(g) => guard = g,
                        Err(_) => return,
                    }
                }
                guard.pop_front()
            };
            if let Some(s) = stream {
                let _ = handle_connection(s, &st);
            }
        });
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                if let Ok(mut guard) = queue.0.lock() {
                    guard.push_back(stream);
                    queue.1.notify_one();
                }
            }
            Err(err) => {
                eprintln!("accept error: {err}");
            }
        }
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Result<String, ()>> {
    let mut buf = Vec::new();
    let mut limited = reader.take(u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX));
    let n = limited.read_until(b'\n', &mut buf)?;
    if n > max_bytes {
        return Ok(Err(()));
    }
    Ok(Ok(String::from_utf8_lossy(&buf).into_owned()))
}

pub fn handle_connection(
    mut stream: TcpStream,
    state: &ServerState,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let request_line = match read_bounded_line(&mut reader, MAX_REQUEST_LINE_BYTES)? {
        Ok(line) => line,
        Err(()) => {
            let resp = HttpResponse::json(
                414,
                "URI Too Long",
                &json!({"status": "failed", "error": "request line exceeds maximum length"}),
            );
            write_response(&mut stream, &resp)?;
            return Ok(());
        }
    };
    if request_line.is_empty() {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let (path, query_params) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query_params(q)),
        None => (raw_target.to_string(), BTreeMap::new()),
    };

    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut header_count: usize = 0;
    loop {
        let line = match read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? {
            Ok(l) => l,
            Err(()) => {
                let resp = HttpResponse::json(
                    431,
                    "Request Header Fields Too Large",
                    &json!({"status": "failed", "error": "HTTP header line exceeds maximum length"}),
                );
                write_response(&mut stream, &resp)?;
                return Ok(());
            }
        };
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            let resp = HttpResponse::json(
                431,
                "Request Header Fields Too Large",
                &json!({"status": "failed", "error": "too many HTTP headers"}),
            );
            write_response(&mut stream, &resp)?;
            return Ok(());
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                match val.parse::<usize>() {
                    Ok(len) => {
                        if let Some(prev) = content_length {
                            if prev != len {
                                let resp = bad_request("conflicting Content-Length headers");
                                write_response(&mut stream, &resp)?;
                                return Ok(());
                            }
                        }
                        content_length = Some(len);
                    }
                    Err(_) => {
                        let resp = bad_request("invalid Content-Length header");
                        write_response(&mut stream, &resp)?;
                        return Ok(());
                    }
                }
            }
            headers.insert(key, val);
        }
    }

    let body_len = content_length.unwrap_or(0);
    let response = if body_len > MAX_BODY_BYTES {
        state.metrics.record_http_request(&method, &path, 413);
        if path == "/api/upload/csv" {
            state.metrics.record_csv_upload(false);
        }
        HttpResponse::json(
            413,
            "Payload Too Large",
            &json!({"status": "failed", "error": "request body exceeds maximum size"}),
        )
    } else {
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            reader.read_exact(&mut body)?;
        }
        let req = HttpRequest {
            method,
            path,
            query_params,
            headers,
            body,
        };
        route_request(&req, state)
    };

    write_response(&mut stream, &response)?;
    Ok(())
}

pub fn route_request(req: &HttpRequest, state: &ServerState) -> HttpResponse {
    let resp = route_request_inner(req, state);
    state
        .metrics
        .record_http_request(&req.method, &req.path, resp.status_code);
    resp
}

fn route_request_inner(req: &HttpRequest, state: &ServerState) -> HttpResponse {
    let method = req.method.as_str();
    let path = req.path.as_str();

    // Public endpoints
    if method == "GET" && (path == "/" || path == "/index.html") {
        return HttpResponse::text(
            200,
            "OK",
            "text/html; charset=utf-8",
            INDEX_HTML.to_string(),
        );
    }
    if path == "/api/health" {
        return if method == "GET" {
            HttpResponse::json(200, "OK", &json!({"status": "ok"}))
        } else {
            method_not_allowed(method, path)
        };
    }
    if path == "/api/health/detailed" {
        return if method == "GET" {
            handle_detailed_health(state)
        } else {
            method_not_allowed(method, path)
        };
    }
    if path == "/metrics" {
        return if method == "GET" {
            handle_metrics(state)
        } else {
            method_not_allowed(method, path)
        };
    }
    if path == "/api/session" {
        return match method {
            "POST" => handle_login(&req.body, state),
            "DELETE" => handle_logout(req, state),
            _ => method_not_allowed(method, path),
        };
    }

    // Signed JWT static embedding endpoints (authenticated by HS256 JWT signature, not session cookie).
    let public_segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, public_segments.as_slice()) {
        ("GET", ["api", "embed", "dashboard", jwt_token]) => {
            return handle_embed_dashboard(jwt_token, req, state);
        }
        ("GET", ["api", "embed", "dashboard", jwt_token, "card", card_id_str]) => {
            return handle_embed_dashboard_card(jwt_token, card_id_str, req, state);
        }
        ("GET", ["api", "embed", "card", jwt_token]) => {
            return handle_embed_card(jwt_token, req, state, DatasetExport::Contract);
        }
        ("GET", ["api", "embed", "card", jwt_token, "csv"]) => {
            return handle_embed_card(jwt_token, req, state, DatasetExport::Csv);
        }
        ("GET", ["api", "embed", "card", jwt_token, "json"]) => {
            return handle_embed_card(jwt_token, req, state, DatasetExport::Json);
        }
        ("GET", ["api", "embed", "card", jwt_token, "xlsx"]) => {
            return handle_embed_card(jwt_token, req, state, DatasetExport::Xlsx);
        }
        ("GET", ["api", "embed", "card", jwt_token, "ndjson"]) => {
            return handle_embed_card(jwt_token, req, state, DatasetExport::Ndjson);
        }
        ("GET", ["api", "embed", "card", jwt_token, "chart.svg"]) => {
            return handle_embed_card_svg(jwt_token, req, state);
        }
        _ => {}
    }

    // `/api/user/current` ALWAYS requires a valid session token.
    if path == "/api/user/current" {
        if method != "GET" {
            return method_not_allowed(method, path);
        }
        return match authenticate_request(req, state, true) {
            Ok(Some(user)) => json_ok(&user),
            Ok(None) => HttpResponse::json(
                401,
                "Unauthorized",
                &json!({"status": "failed", "error": "authentication required"}),
            ),
            Err(resp) => resp,
        };
    }

    // Authenticate all other `/api/*` routes.
    let current_user = match authenticate_request(req, state, state.require_auth) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        // Users (admin)
        ("GET", ["api", "user"]) => handle_list_users(current_user.as_ref(), state),
        ("POST", ["api", "user"]) => handle_create_user(current_user.as_ref(), &req.body, state),
        ("GET", ["api", "user", id_str, "attributes"]) => {
            handle_get_user_attributes(current_user.as_ref(), id_str, state)
        }
        ("PUT" | "POST", ["api", "user", id_str, "attributes"]) => {
            handle_set_user_attributes(current_user.as_ref(), id_str, &req.body, state)
        }

        // RBAC permissions & sandboxing (admin)
        ("GET", ["api", "permissions", "group"]) => {
            handle_list_groups(current_user.as_ref(), state)
        }
        ("POST", ["api", "permissions", "group"]) => {
            handle_create_group(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "permissions", "membership"]) => {
            handle_add_membership(current_user.as_ref(), &req.body, state)
        }
        ("PUT" | "POST", ["api", "permissions", "table"]) => {
            handle_set_table_permission(current_user.as_ref(), &req.body, state)
        }
        ("PUT" | "POST", ["api", "permissions", "collection"]) => {
            handle_set_collection_permission(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "permissions", "graph"] | ["api", "collection", "graph"]) => {
            handle_get_permission_graph(current_user.as_ref(), state)
        }
        ("PUT", ["api", "permissions", "graph"] | ["api", "collection", "graph"]) => {
            handle_update_permission_graph(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "permissions", "sandbox"]) => {
            handle_list_sandboxes(current_user.as_ref(), state)
        }
        ("PUT" | "POST", ["api", "permissions", "sandbox"]) => {
            handle_set_sandbox(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "permissions", "masking"]) => {
            handle_list_masking_policies(current_user.as_ref(), req, state)
        }
        ("PUT" | "POST", ["api", "permissions", "masking"]) => {
            handle_set_masking_policy(current_user.as_ref(), &req.body, state)
        }
        ("DELETE", ["api", "permissions", "masking"]) => {
            handle_delete_masking_policy(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "permissions", "simulate"]) => {
            handle_simulate_permissions(current_user.as_ref(), &req.body, state)
        }

        // Governed Semantic Metrics & Segments Layer
        ("GET", ["api", "metric"]) => handle_list_metrics(req, state),
        ("GET", ["api", "metric", id_str]) => handle_get_metric(id_str, state),
        ("POST", ["api", "metric"]) => {
            handle_create_metric(current_user.as_ref(), &req.body, state)
        }
        ("PUT", ["api", "metric", id_str]) => {
            handle_update_metric(id_str, current_user.as_ref(), &req.body, state)
        }
        ("DELETE", ["api", "metric", id_str]) => {
            handle_delete_metric(id_str, current_user.as_ref(), state)
        }
        ("GET", ["api", "segment"]) => handle_list_segments(req, state),
        ("GET", ["api", "segment", id_str]) => handle_get_segment(id_str, state),
        ("POST", ["api", "segment"]) => {
            handle_create_segment(current_user.as_ref(), &req.body, state)
        }
        ("PUT", ["api", "segment", id_str]) => {
            handle_update_segment(id_str, current_user.as_ref(), &req.body, state)
        }
        ("DELETE", ["api", "segment", id_str]) => {
            handle_delete_segment(id_str, current_user.as_ref(), state)
        }

        // Collections
        ("GET", ["api", "collection"]) => handle_list_collections(current_user.as_ref(), state),
        ("GET", ["api", "collection", id_str]) => {
            handle_get_collection(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "collection"]) => {
            handle_create_collection(current_user.as_ref(), &req.body, state)
        }

        // Databases & schema introspection (SQLite + PostgreSQL)
        ("GET", ["api", "database"]) => handle_list_databases(state),
        ("POST", ["api", "database"]) => {
            handle_register_database(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "database", "validate"]) => {
            handle_validate_database(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "database", id_str, "metadata"]) => handle_database_metadata(id_str, state),
        ("POST", ["api", "database", id_str, "sync_schema"]) => {
            handle_sync_database_schema(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "database", id_str, "drift"]) => {
            handle_database_schema_drift(id_str, current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "table", id_str, "profile"]) => {
            handle_table_quality_profile(id_str, current_user.as_ref(), &req.body, state)
        }

        // Cards (Saved Questions) & Models (including Model Persistence / Materialization)
        ("GET", ["api", "card"]) => handle_list_cards(current_user.as_ref(), state),
        ("GET", ["api", "model"]) => handle_list_models(current_user.as_ref(), state),
        ("POST", ["api", "model", id_str, "materialize"]) => {
            handle_materialize_model(id_str, current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "model", id_str, "persist"]) => {
            handle_persist_model(id_str, current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "model", id_str, "refresh"]) => {
            handle_refresh_model(id_str, current_user.as_ref(), state)
        }
        ("GET", ["api", "model", id_str, "persistence"]) => {
            handle_get_model_persistence(id_str, current_user.as_ref(), state)
        }
        ("DELETE", ["api", "model", id_str, "persist"]) => {
            handle_unpersist_model(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "card"]) => handle_create_card(current_user.as_ref(), &req.body, state),
        ("GET", ["api", "card", id_str]) => handle_get_card(id_str, current_user.as_ref(), state),
        ("PUT", ["api", "card", id_str]) => {
            handle_update_card(id_str, current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "card", id_str, "revisions"]) => {
            handle_list_card_revisions(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "card", id_str, "revert"]) => {
            handle_revert_card(id_str, current_user.as_ref(), &req.body, state)
        }
        ("DELETE", ["api", "card", id_str]) => {
            handle_delete_card(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "card", id_str, "query"]) => handle_card_query(
            id_str,
            current_user.as_ref(),
            &req.body,
            state,
            DatasetExport::Contract,
        ),
        ("POST", ["api", "card", id_str, "query", "csv"]) => handle_card_query(
            id_str,
            current_user.as_ref(),
            &req.body,
            state,
            DatasetExport::Csv,
        ),
        ("POST", ["api", "card", id_str, "query", "json"]) => handle_card_query(
            id_str,
            current_user.as_ref(),
            &req.body,
            state,
            DatasetExport::Json,
        ),
        ("POST", ["api", "card", id_str, "query", "xlsx"]) => handle_card_query(
            id_str,
            current_user.as_ref(),
            &req.body,
            state,
            DatasetExport::Xlsx,
        ),
        ("POST", ["api", "card", id_str, "query", "ndjson"]) => handle_card_query(
            id_str,
            current_user.as_ref(),
            &req.body,
            state,
            DatasetExport::Ndjson,
        ),
        ("GET", ["api", "card", id_str, "chart.svg"]) => {
            handle_card_chart_svg(id_str, current_user.as_ref(), req, state)
        }

        // Alerts / Pulses
        ("GET", ["api", "alert"]) => handle_list_alerts(state),
        ("POST", ["api", "alert"]) => handle_create_alert(current_user.as_ref(), &req.body, state),
        ("GET", ["api", "alert", "deliveries"]) => handle_list_alert_deliveries(state),
        ("POST", ["api", "alert", "evaluate-due"]) => {
            handle_evaluate_due_alerts(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "alert", id_str]) => handle_get_alert(id_str, state),
        ("DELETE", ["api", "alert", id_str]) => handle_delete_alert(id_str, state),
        ("POST", ["api", "alert", id_str, "evaluate"]) => {
            handle_evaluate_alert(id_str, &req.body, current_user.as_ref(), state)
        }

        // Signed JWT Static Embedding (admin token signing)
        ("POST", ["api", "embed", "sign"]) => {
            handle_embed_sign(current_user.as_ref(), &req.body, state)
        }

        // Audit Log (admin)
        ("GET", ["api", "audit"]) => handle_list_audit_logs(current_user.as_ref(), req, state),

        // Instant CSV-to-Table Analytical Upload
        ("POST", ["api", "upload", "csv"]) => handle_csv_upload(current_user.as_ref(), req, state),

        // Automatic X-Ray Dashboard Generator
        ("POST", ["api", "automagic-dashboards", "table", id_str]) => {
            handle_xray_table_dashboard(id_str, current_user.as_ref(), req, state, true)
        }
        ("GET", ["api", "automagic-dashboards", "table", id_str]) => {
            handle_xray_table_dashboard(id_str, current_user.as_ref(), req, state, false)
        }

        // Dashboards
        ("GET", ["api", "dashboard"]) => handle_list_dashboards(current_user.as_ref(), state),
        ("POST", ["api", "dashboard"]) => {
            handle_create_dashboard(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "dashboard", id_str]) => {
            handle_get_dashboard(id_str, current_user.as_ref(), state)
        }
        ("PUT", ["api", "dashboard", id_str]) => {
            handle_update_dashboard(id_str, current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "dashboard", id_str, "revisions"]) => {
            handle_list_dashboard_revisions(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "dashboard", id_str, "revert"]) => {
            handle_revert_dashboard(id_str, current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dashboard", id_str, "cards"]) => {
            handle_add_dashboard_card(id_str, current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dashboard", id_str, "execute"]) => {
            handle_execute_dashboard(id_str, current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dashboard", id_str, "drill"]) => {
            handle_drill_dashboard(id_str, current_user.as_ref(), &req.body, state)
        }

        // Data Lineage & Impact Graph
        ("GET", ["api", "lineage"]) => handle_lineage(current_user.as_ref(), req, state),
        ("GET", ["api", "lineage", "impact"]) => {
            handle_lineage_impact(current_user.as_ref(), req, state)
        }
        ("GET", ["api", "lineage", "table", table_name]) => {
            handle_lineage_table(table_name, current_user.as_ref(), req, state)
        }
        ("GET", ["api", "lineage", "card", id_str]) => {
            handle_lineage_card(id_str, current_user.as_ref(), state)
        }

        // Reusable SQL Snippets (`{{snippet: Name}}`)
        ("GET", ["api", "native-query-snippet"]) => {
            handle_list_snippets(current_user.as_ref(), req, state)
        }
        ("GET", ["api", "native-query-snippet", id_str]) => {
            handle_get_snippet(id_str, current_user.as_ref(), state)
        }
        ("POST", ["api", "native-query-snippet"]) => {
            handle_create_snippet(current_user.as_ref(), &req.body, state)
        }
        ("PUT", ["api", "native-query-snippet", id_str]) => {
            handle_update_snippet(id_str, current_user.as_ref(), &req.body, state)
        }
        ("DELETE", ["api", "native-query-snippet", id_str]) => {
            handle_delete_snippet(id_str, current_user.as_ref(), state)
        }

        // Dataset query, multi-dialect compiler, active cancel, explain advisor, pivot, drill-through, SVG & exports
        ("POST", ["api", "dataset"]) => {
            execute_http_dataset(current_user.as_ref(), req, state, DatasetExport::Contract)
        }
        ("POST", ["api", "dataset", "compile"]) => {
            handle_compile_dataset(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "dataset", "active"]) => {
            handle_list_active_queries(current_user.as_ref(), state)
        }
        ("DELETE", ["api", "dataset", "cancel", query_id]) => {
            handle_cancel_dataset_query(query_id, current_user.as_ref(), state)
        }
        ("POST", ["api", "dataset", "chart.svg"]) => {
            handle_dataset_chart_svg(current_user.as_ref(), req, state)
        }
        ("POST", ["api", "dataset", "explain"]) => {
            handle_explain_dataset(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dataset", "cohort"]) => {
            handle_cohort_dataset(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dataset", "federated"]) => {
            handle_federated_dataset(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dataset", "ask"]) => {
            handle_ask_dataset(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dataset", "pivot"]) => {
            handle_pivot_dataset(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dataset", "drill-through"]) => {
            handle_drill_through(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "dataset", "json"]) => {
            execute_http_dataset(current_user.as_ref(), req, state, DatasetExport::Json)
        }
        ("POST", ["api", "dataset", "csv"]) => {
            execute_http_dataset(current_user.as_ref(), req, state, DatasetExport::Csv)
        }
        ("POST", ["api", "dataset", "xlsx"]) => {
            execute_http_dataset(current_user.as_ref(), req, state, DatasetExport::Xlsx)
        }
        ("POST", ["api", "dataset", "export", "ndjson"] | ["api", "dataset", "ndjson"]) => {
            handle_export_ndjson(current_user.as_ref(), req, state)
        }

        // Cache metrics & explicit invalidation
        ("GET", ["api", "cache", "stats"]) => {
            if let Ok(cache) = state.cache.lock() {
                let s = cache.detailed_stats();
                json_ok(&s)
            } else {
                internal_error("cache lock poisoned")
            }
        }
        ("POST", ["api", "cache", "invalidate"]) => {
            handle_invalidate_cache(current_user.as_ref(), &req.body, state)
        }

        (
            _,
            ["api", "dataset"]
            | ["api", "dataset", "json" | "csv" | "xlsx" | "ndjson" | "cohort" | "explain"]
            | ["api", "dataset", "export", "ndjson"],
        ) => method_not_allowed(method, path),
        _ => HttpResponse::json(
            404,
            "Not Found",
            &json!({"status": "failed", "error": format!("unknown route: {path}")}),
        ),
    }
}

fn authenticate_request(
    req: &HttpRequest,
    state: &ServerState,
    required: bool,
) -> Result<Option<UserRecord>, HttpResponse> {
    if let Some(token) = req.session_token() {
        let token_hash = hash_session_token(&token);
        if let Ok(sc) = state.session_cache.read() {
            if let Some((cached_user, expires_at)) = sc.get(&token_hash) {
                if Instant::now() < *expires_at {
                    return Ok(Some(cached_user.clone()));
                }
            }
        }
        let catalog = state
            .catalog
            .lock()
            .map_err(|_| internal_error("catalog lock poisoned"))?;
        match catalog.get_session_with_user(&token) {
            Ok((user, session_exp_unix)) => {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                    .unwrap_or(0);
                let remaining = session_exp_unix.saturating_sub(now_unix).max(0);
                let ttl_secs = u64::try_from(remaining).unwrap_or(0).min(5);
                if ttl_secs > 0 {
                    if let Ok(mut sc) = state.session_cache.write() {
                        sc.insert(
                            token_hash,
                            (user.clone(), Instant::now() + Duration::from_secs(ttl_secs)),
                        );
                    }
                }
                Ok(Some(user))
            }
            Err(err) => {
                drop(catalog);
                state.metrics.record_auth_failure();
                state.record_audit(
                    None,
                    "auth_failed",
                    None,
                    Some("session"),
                    None,
                    json!({"path": req.path, "reason": "invalid or expired session"}),
                    "auth_failed",
                    0,
                );
                Err(HttpResponse::from_error(err))
            }
        }
    } else if required {
        state.metrics.record_auth_failure();
        state.record_audit(
            None,
            "auth_failed",
            None,
            Some("session"),
            None,
            json!({"path": req.path, "reason": "missing session token"}),
            "auth_failed",
            0,
        );
        Err(HttpResponse::json(
            401,
            "Unauthorized",
            &json!({"status": "failed", "error": "missing X-Metabase-Session token"}),
        ))
    } else {
        Ok(None)
    }
}

fn require_admin(user: Option<&UserRecord>, state: &ServerState) -> Result<(), HttpResponse> {
    if !state.require_auth && user.is_none() {
        return Ok(());
    }
    match user {
        Some(u) if u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID) => Ok(()),
        Some(_) => Err(HttpResponse::json(
            403,
            "Forbidden",
            &json!({"status": "failed", "error": "administrator privileges required"}),
        )),
        None => Err(HttpResponse::json(
            401,
            "Unauthorized",
            &json!({"status": "failed", "error": "authentication required"}),
        )),
    }
}

fn handle_login(body: &[u8], state: &ServerState) -> HttpResponse {
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let username = payload
        .get("username")
        .and_then(Value::as_str)
        .or_else(|| payload.get("email").and_then(Value::as_str))
        .unwrap_or("");
    let password = payload
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("");

    let auth_res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.authenticate(username, password, DEFAULT_SESSION_TTL_SECS)
    };
    match auth_res {
        Ok(session) => {
            state.record_audit(
                Some(session.user_id),
                "login",
                None,
                Some("user"),
                Some(&session.user_id.to_string()),
                json!({"email": username}),
                "ok",
                0,
            );
            HttpResponse::json(200, "OK", &json!({"id": session.id})).with_header(
                "Set-Cookie",
                format!(
                    "metabase.SESSION={}; Path=/; HttpOnly; SameSite=Lax",
                    session.id
                ),
            )
        }
        Err(err) => {
            state.metrics.record_auth_failure();
            state.record_audit(
                None,
                "login_failed",
                None,
                Some("user"),
                None,
                json!({"email": username, "reason": "invalid credentials"}),
                "auth_failed",
                0,
            );
            HttpResponse::from_error(err)
        }
    }
}

fn handle_logout(req: &HttpRequest, state: &ServerState) -> HttpResponse {
    if let Some(tok) = req.session_token() {
        let tok_hash = hash_session_token(&tok);
        if let Ok(mut sc) = state.session_cache.write() {
            sc.remove(&tok_hash);
        }
        if let Ok(catalog) = state.catalog.lock() {
            let _ = catalog.revoke_session(&tok);
        }
    }
    HttpResponse::bytes(204, "No Content", "text/plain; charset=utf-8", Vec::new())
}

fn handle_list_users(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_users() {
        Ok(users) => HttpResponse::json(200, "OK", &json!({"data": users, "total": users.len()})),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_user(user: Option<&UserRecord>, body: &[u8], state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let email = payload.get("email").and_then(Value::as_str).unwrap_or("");
    let first_name = payload
        .get("first_name")
        .and_then(Value::as_str)
        .unwrap_or("User");
    let last_name = payload
        .get("last_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let password = payload
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_superuser = payload
        .get("is_superuser")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let created = match catalog.create_user(email, first_name, last_name, password, is_superuser) {
        Ok(u) => u,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Some(group_ids) = payload.get("group_ids").and_then(Value::as_array) {
        for gid in group_ids.iter().filter_map(Value::as_i64) {
            let _ = catalog.add_user_to_group(created.id, gid);
        }
    }
    match catalog.get_user(created.id) {
        Ok(refreshed) => json_ok(&refreshed),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_groups(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_groups() {
        Ok(groups) => json_ok(&groups),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_group(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.create_group(name) {
        Ok(group) => json_ok(&group),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_add_membership(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(user_id) = payload.get("user_id").and_then(Value::as_i64) else {
        return bad_request("missing 'user_id'");
    };
    let Some(group_id) = payload.get("group_id").and_then(Value::as_i64) else {
        return bad_request("missing 'group_id'");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.add_user_to_group(user_id, group_id) {
        Ok(()) => {
            state.invalidate_auth_and_query_caches();
            HttpResponse::json(
                200,
                "OK",
                &json!({"user_id": user_id, "group_id": group_id}),
            )
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_set_table_permission(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(group_id) = payload.get("group_id").and_then(Value::as_i64) else {
        return bad_request("missing 'group_id'");
    };
    let database_id = payload
        .get("database_id")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    let table_name = payload
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or("*");
    let access_str = payload
        .get("access")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let level = match PermissionLevel::from_str_level(access_str) {
        Ok(l) => l,
        Err(err) => return HttpResponse::from_error(err),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.set_table_permission(group_id, database_id, table_name, level) {
        Ok(()) => {
            state.invalidate_auth_and_query_caches();
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "group_id": group_id,
                    "database_id": database_id,
                    "table_name": table_name,
                    "access": level.as_str()
                }),
            )
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_set_collection_permission(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(group_id) = payload.get("group_id").and_then(Value::as_i64) else {
        return bad_request("missing 'group_id'");
    };
    let Some(collection_id) = payload.get("collection_id").and_then(Value::as_i64) else {
        return bad_request("missing 'collection_id'");
    };
    let access_str = payload
        .get("access")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let level = match PermissionLevel::from_str_level(access_str) {
        Ok(l) => l,
        Err(err) => return HttpResponse::from_error(err),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.set_collection_permission(group_id, collection_id, level) {
        Ok(()) => {
            state.invalidate_auth_and_query_caches();
            state.invalidate_dashboard_cache();
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "group_id": group_id,
                    "collection_id": collection_id,
                    "access": level.as_str()
                }),
            )
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_collections(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_collections() {
        Ok(cols) => {
            let visible: Vec<_> = cols
                .into_iter()
                .filter(|c| {
                    catalog
                        .authorize_collection_access(user, Some(c.id), PermissionLevel::Read)
                        .is_ok()
                })
                .collect();
            json_ok(&visible)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_collection(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid collection id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let col = match catalog.get_collection(id) {
        Ok(c) => c,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Err(err) = catalog.authorize_collection_access(user, Some(col.id), PermissionLevel::Read)
    {
        return HttpResponse::from_error(err);
    }
    json_ok(&col)
}

fn handle_create_collection(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let description = payload.get("description").and_then(Value::as_str);
    let color = payload.get("color").and_then(Value::as_str);
    let parent_id = payload.get("parent_id").and_then(Value::as_i64);
    let is_personal = payload
        .get("is_personal")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let owner_id = if is_personal {
        user.map(|u| u.id)
    } else {
        None
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    if let Err(err) = catalog.authorize_collection_access(user, parent_id, PermissionLevel::Write) {
        return HttpResponse::from_error(err);
    }
    match catalog.create_collection_with_owner(name, description, color, parent_id, owner_id) {
        Ok(col) => json_ok(&col),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_databases(state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_databases() {
        Ok(dbs) => HttpResponse::json(200, "OK", &json!({"data": dbs, "total": dbs.len()})),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_register_database(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let engine = payload
        .get("engine")
        .and_then(Value::as_str)
        .unwrap_or("sqlite")
        .trim()
        .to_ascii_lowercase();

    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };

    let registered = match engine.as_str() {
        "postgres" | "postgresql" | "pg" => {
            let details_val = payload.get("details").unwrap_or(&payload);
            let pg_cfg = match PostgresConfig::from_details(details_val) {
                Ok(c) => c,
                Err(err) => return HttpResponse::from_error(err),
            };
            catalog.register_postgres_database(name, &pg_cfg)
        }
        "sqlite" | "sqlite3" => {
            let path = payload
                .get("path")
                .and_then(Value::as_str)
                .or_else(|| {
                    payload
                        .get("details")
                        .and_then(|d| d.get("db"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("");
            if path.trim().is_empty() {
                return bad_request("missing 'path' or 'details.db'");
            }
            catalog.register_sqlite_database(name, path)
        }
        other => {
            return bad_request(&format!("unsupported database engine: {other}"));
        }
    };

    match registered {
        Ok(db) => {
            let _ = catalog.sync_database_schema(db.id);
            let _ = catalog.record_audit_event(
                user.map(|u| u.id),
                "database_register",
                Some(db.id),
                Some("database"),
                Some(&db.id.to_string()),
                &json!({"name": db.name, "engine": db.engine}),
                "ok",
                0,
            );
            json_ok(&db)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_validate_database(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let details = payload.get("details").unwrap_or(&payload);
    let engine = payload
        .get("engine")
        .and_then(Value::as_str)
        .or_else(|| details.get("engine").and_then(Value::as_str))
        .unwrap_or("sqlite")
        .trim()
        .to_ascii_lowercase();

    match engine.as_str() {
        "postgres" | "postgresql" | "pg" => {
            let cfg = match PostgresConfig::from_details(details) {
                Ok(c) => c,
                Err(err) => {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"valid": false, "engine": "postgres", "error": err.to_string()}),
                    );
                }
            };
            match PostgresDriver::connect_config(&cfg).and_then(|d| d.ping()) {
                Ok(()) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({"valid": true, "engine": "postgres", "host": cfg.host, "port": cfg.port, "dbname": cfg.dbname}),
                ),
                Err(err) => HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"valid": false, "engine": "postgres", "error": err.to_string()}),
                ),
            }
        }
        "sqlite" | "sqlite3" => {
            let path = payload
                .get("path")
                .and_then(Value::as_str)
                .or_else(|| details.get("db").and_then(Value::as_str))
                .unwrap_or("");
            if path.trim().is_empty() {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"valid": false, "engine": "sqlite", "error": "missing 'path' or 'details.db'"}),
                );
            }
            match SqliteEngine::open(path).and_then(|e| e.ping()) {
                Ok(()) => {
                    HttpResponse::json(200, "OK", &json!({"valid": true, "engine": "sqlite"}))
                }
                Err(err) => HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"valid": false, "engine": "sqlite", "error": err.to_string()}),
                ),
            }
        }
        other => HttpResponse::json(
            400,
            "Bad Request",
            &json!({"valid": false, "error": format!("unsupported engine: {other}")}),
        ),
    }
}

fn handle_get_user_attributes(
    user: Option<&UserRecord>,
    id_str: &str,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(uid) = id_str.parse::<i64>() else {
        return bad_request("invalid user id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_user_attributes(uid) {
        Ok(attrs) => json_ok(&attrs),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_set_user_attributes(
    user: Option<&UserRecord>,
    id_str: &str,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(uid) = id_str.parse::<i64>() else {
        return bad_request("invalid user id");
    };
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(obj) = payload
        .get("attributes")
        .and_then(Value::as_object)
        .or_else(|| payload.as_object())
    else {
        return bad_request("expected JSON object of user attributes");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    for (k, v) in obj {
        let val_str = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        if let Err(err) = catalog.set_user_attribute(uid, k, &val_str) {
            return HttpResponse::from_error(err);
        }
    }
    state.invalidate_auth_and_query_caches();
    match catalog.get_user_attributes(uid) {
        Ok(attrs) => json_ok(&attrs),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_sandboxes(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_table_sandboxes(None) {
        Ok(policies) => json_ok(&policies),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_set_sandbox(user: Option<&UserRecord>, body: &[u8], state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(group_id) = payload.get("group_id").and_then(Value::as_i64) else {
        return bad_request("missing 'group_id'");
    };
    let database_id = payload
        .get("database_id")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    let table_name = payload
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let column_name = payload
        .get("column_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let attribute_key = payload
        .get("attribute_key")
        .and_then(Value::as_str)
        .unwrap_or(&column_name)
        .to_string();
    let allowed_fields = payload
        .get("allowed_fields")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        });
    let policy = TableSandboxPolicy {
        group_id,
        database_id,
        table_name,
        column_name,
        attribute_key,
        allowed_fields,
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.set_table_sandbox(&policy) {
        Ok(()) => {
            state.invalidate_auth_and_query_caches();
            json_ok(&policy)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_models(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_models() {
        Ok(models) => {
            let visible: Vec<_> = models
                .into_iter()
                .filter(|m| {
                    catalog
                        .authorize_collection_access(user, m.collection_id, PermissionLevel::Read)
                        .is_ok()
                })
                .collect();
            json_ok(&visible)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_alerts(state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_alerts() {
        Ok(alerts) => json_ok(&alerts),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_alert(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: CreateAlertInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid alert payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.create_alert(&input, user.map(|u| u.id)) {
        Ok(alert) => json_ok(&alert),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_alert(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid alert id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_alert(id) {
        Ok(alert) => json_ok(&alert),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_alert(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid alert id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.delete_alert(id) {
        Ok(()) => HttpResponse::bytes(204, "No Content", "text/plain; charset=utf-8", Vec::new()),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_alert_deliveries(state: &ServerState) -> HttpResponse {
    let deliveries = state.alert_sink.recorded();
    json_ok(&deliveries)
}

fn handle_evaluate_alert(
    id_str: &str,
    body: &[u8],
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(alert_id) = id_str.parse::<i64>() else {
        return bad_request("invalid alert id");
    };
    let explicit_ts: Option<i64> = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v.get("evaluated_at").and_then(Value::as_i64),
            Err(err) => return bad_request(&format!("invalid alert evaluate payload: {err}")),
        }
    };

    let (alert, card, db, prepared) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let alert = match catalog.get_alert(alert_id) {
            Ok(a) => a,
            Err(err) => return HttpResponse::from_error(err),
        };
        let card = match catalog.get_card(alert.card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        let db = match catalog.get_database(card.database_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let dialect = match Dialect::from_name(&db.engine) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let prepared =
            match catalog.authorize_and_prepare_query(user, db.id, &card.dataset_query, dialect) {
                Ok(p) => p,
                Err(err) => return HttpResponse::from_error(err),
            };
        (alert, card, db, prepared)
    };

    let exec_opts = QueryExecutionOptions {
        statement_timeout_ms: state.default_statement_timeout_ms,
        read_only: true,
        user_id: user.map(|u| u.id),
        database_id: Some(db.id),
        ..Default::default()
    };
    let dataset =
        match execute_prepared_on_db(&db, &prepared, &exec_opts, Some(&state.active_queries)) {
            Ok(ds) => ds,
            Err(err) => return HttpResponse::from_error(err),
        };

    let eval_res = if alert.channel_type == AlertChannelType::Webhook
        && alert.channel_target.starts_with("http://")
    {
        let http_sink = HttpWebhookSink::default();
        let res = match explicit_ts {
            Some(ts) => evaluate_alert_at(&alert, &card.name, &dataset, &http_sink, ts),
            None => evaluate_alert(&alert, &card.name, &dataset, &http_sink),
        };
        if let Ok(ref ok_res) = res {
            if let Some(ref notif) = ok_res.notification {
                let _ = state.alert_sink.deliver(notif);
            }
        }
        res
    } else {
        match explicit_ts {
            Some(ts) => evaluate_alert_at(&alert, &card.name, &dataset, &state.alert_sink, ts),
            None => evaluate_alert(&alert, &card.name, &dataset, &state.alert_sink),
        }
    };

    match eval_res {
        Ok(res) => {
            if let Ok(catalog) = state.catalog.lock() {
                if let Some(obs) = res.observed_value {
                    let _ = catalog.update_alert_observed_value(alert.id, obs);
                }
                if res.triggered {
                    match explicit_ts {
                        Some(ts) => {
                            let _ = catalog.mark_alert_triggered_at(alert.id, ts);
                        }
                        None => {
                            let _ = catalog.mark_alert_triggered(alert.id);
                        }
                    }
                    if let Some(ref notif) = res.notification {
                        let _ = catalog.record_audit_event(
                            user.map(|u| u.id),
                            "alert_triggered",
                            Some(db.id),
                            Some("alert"),
                            Some(&alert.id.to_string()),
                            &notification_audit_summary(notif),
                            "ok",
                            i64::try_from(dataset.running_time).unwrap_or(0),
                        );
                    }
                }
            }
            json_ok(&res)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_metrics(state: &ServerState) -> HttpResponse {
    let cache_stats = state.cache.lock().map(|c| c.stats()).unwrap_or_default();
    let active_sessions = state
        .catalog
        .lock()
        .ok()
        .and_then(|c| c.count_active_sessions().ok())
        .unwrap_or(0);
    let body = state
        .metrics
        .render_prometheus(&cache_stats, active_sessions);
    HttpResponse::text(200, "OK", "text/plain; version=0.0.4; charset=utf-8", body)
}

fn handle_list_audit_logs(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    state.flush_audit();
    let action = req.query_params.get("action").map(String::as_str);
    let status = req.query_params.get("status").map(String::as_str);
    let limit = req
        .query_params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100);
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_audit_logs_filtered(action, status, limit) {
        Ok(entries) => {
            HttpResponse::json(200, "OK", &json!({"data": entries, "total": entries.len()}))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_csv_upload(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let t0 = Instant::now();
    let content_type = req
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let (raw_table_name, csv_bytes, db_id, replace, limits): (
        String,
        Vec<u8>,
        i64,
        bool,
        CsvUploadLimits,
    ) = if content_type.starts_with("text/csv") || content_type.starts_with("text/plain") {
        let tbl = req
            .headers
            .get("x-table-name")
            .cloned()
            .or_else(|| req.query_params.get("table_name").cloned())
            .unwrap_or_default();
        let db_id = req
            .query_params
            .get("database_id")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(state.default_db_id);
        let replace = req
            .query_params
            .get("replace")
            .map(|s| s != "false" && s != "0")
            .unwrap_or(true);
        let mut lim = CsvUploadLimits::default();
        if let Some(mb) = req
            .query_params
            .get("max_bytes")
            .and_then(|s| s.parse::<usize>().ok())
        {
            lim.max_bytes = mb.min(lim.max_bytes);
        }
        if let Some(mr) = req
            .query_params
            .get("max_rows")
            .and_then(|s| s.parse::<usize>().ok())
        {
            lim.max_rows = mr.min(lim.max_rows);
        }
        (tbl, req.body.clone(), db_id, replace, lim)
    } else {
        let payload: Value = match parse_json_body(&req.body) {
            Ok(v) => v,
            Err(resp) => {
                state.metrics.record_csv_upload(false);
                return resp;
            }
        };
        let tbl = payload
            .get("table_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let csv_str = payload
            .get("csv")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let db_id = payload
            .get("database_id")
            .and_then(Value::as_i64)
            .unwrap_or(state.default_db_id);
        let replace = payload
            .get("replace")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let mut lim = CsvUploadLimits::default();
        if let Some(mb) = payload
            .get("max_bytes")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
        {
            lim.max_bytes = mb.min(lim.max_bytes);
        }
        if let Some(mr) = payload
            .get("max_rows")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
        {
            lim.max_rows = mr.min(lim.max_rows);
        }
        (tbl, csv_str, db_id, replace, lim)
    };

    // Enforce admin or explicit database write permission.
    if let Some(u) = user {
        let is_admin = u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID);
        if !is_admin {
            let allowed = state
                .catalog
                .lock()
                .ok()
                .and_then(|c| c.effective_table_permission(u, db_id, "*").ok())
                .is_some_and(|p| p >= PermissionLevel::Write);
            if !allowed {
                state.metrics.record_csv_upload(false);
                state.record_audit(
                    Some(u.id),
                    "csv_upload",
                    Some(db_id),
                    Some("table"),
                    Some(&raw_table_name),
                    json!({"group_ids": u.group_ids, "reason": "write permission required"}),
                    "denied",
                    i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
                );
                return HttpResponse::from_error(QueryError::Forbidden(
                    "write permission required for CSV table upload".into(),
                ));
            }
        }
    }

    let parsed = match parse_and_infer_csv(&raw_table_name, &csv_bytes, limits) {
        Ok(p) => p,
        Err(err) => {
            state.metrics.record_csv_upload(false);
            state.record_audit(
                user.map(|u| u.id),
                "csv_upload",
                Some(db_id),
                Some("table"),
                Some(&raw_table_name),
                json!({"error": err.to_string()}),
                "rejected",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            return HttpResponse::from_error(err);
        }
    };

    let db = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => {
                state.metrics.record_csv_upload(false);
                return HttpResponse::from_error(err);
            }
        }
    };

    let ingest_res = match db.engine.to_ascii_lowercase().as_str() {
        "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
            Ok(engine) => ingest_csv_sqlite(engine.connection(), &parsed, replace),
            Err(e) => Err(e),
        },
        "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
            .and_then(|cfg| PostgresDriver::connect_config(&cfg))
        {
            Ok(driver) => ingest_csv_postgres(&driver, &parsed, replace),
            Err(e) => Err(e),
        },
        other => Err(QueryError::UnsupportedDialect(format!(
            "unsupported engine for CSV upload: {other}"
        ))),
    };

    let summary = match ingest_res {
        Ok(s) => s,
        Err(err) => {
            state.metrics.record_csv_upload(false);
            return HttpResponse::from_error(err);
        }
    };

    let table_id = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let meta = match catalog.sync_database_schema(db_id) {
            Ok(m) => m,
            Err(err) => return HttpResponse::from_error(err),
        };
        meta.tables
            .iter()
            .find(|t| t.name == summary.table_name)
            .map(|t| t.id)
    };

    if let Ok(mut cache) = state.cache.lock() {
        cache.invalidate_database(db_id);
    }

    state.metrics.record_csv_upload(true);
    state.record_audit(
        user.map(|u| u.id),
        "csv_upload",
        Some(db_id),
        Some("table"),
        Some(&summary.table_name),
        json!({
            "table_name": summary.table_name,
            "table_id": table_id,
            "row_count": summary.row_count,
            "column_count": summary.columns.len(),
            "engine": db.engine,
        }),
        "ok",
        i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
    );

    HttpResponse::json(
        200,
        "OK",
        &json!({
            "database_id": db_id,
            "table_id": table_id,
            "table_name": summary.table_name,
            "row_count": summary.row_count,
            "columns": summary.columns,
        }),
    )
}

fn handle_xray_table_dashboard(
    id_str: &str,
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
    default_save: bool,
) -> HttpResponse {
    let t0 = Instant::now();
    let Ok(table_id) = id_str.parse::<i64>() else {
        return bad_request("invalid table id");
    };
    let save = if let Some(s) = req.query_params.get("save") {
        s != "false" && s != "0"
    } else if !req.body.is_empty() {
        match parse_json_body(&req.body) {
            Ok(v) => v
                .get("save")
                .and_then(Value::as_bool)
                .unwrap_or(default_save),
            Err(resp) => return resp,
        }
    } else {
        default_save
    };

    let db = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let tbl = match catalog.get_table_metadata(table_id) {
            Ok(t) => t,
            Err(err) => return HttpResponse::from_error(err),
        };
        match catalog.get_database(tbl.db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        }
    };

    let xray_res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match db.engine.to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => generate_xray_dashboard(&catalog, &engine, user, table_id, save),
                Err(e) => Err(e),
            },
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => generate_xray_dashboard(&catalog, &driver, user, table_id, save),
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for X-Ray dashboard: {other}"
            ))),
        }
    };

    let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    let dur_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
    match xray_res {
        Ok(dash) => {
            if save {
                state.invalidate_dashboard_cache();
            }
            state.metrics.record_xray_dashboard();
            state.record_audit(
                user.map(|u| u.id),
                "xray_dashboard",
                Some(dash.database_id),
                Some("table"),
                Some(&dash.table_id.to_string()),
                json!({
                    "table_name": dash.table_name,
                    "cards": dash.cards.len(),
                    "sandboxed": dash.sandboxed,
                    "saved": dash.dashboard_id.is_some(),
                    "group_ids": user.map(|u| &u.group_ids),
                }),
                "ok",
                dur_ms,
            );
            json_ok(&dash)
        }
        Err(err) => {
            if matches!(err, QueryError::Forbidden(_)) {
                state.metrics.record_query_denied(dur_us);
                state.record_audit(
                    user.map(|u| u.id),
                    "xray_dashboard",
                    Some(db.id),
                    Some("table"),
                    Some(id_str),
                    json!({"error": err.to_string(), "group_ids": user.map(|u| &u.group_ids)}),
                    "denied",
                    dur_ms,
                );
            }
            HttpResponse::from_error(err)
        }
    }
}

fn handle_pivot_dataset(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let t0 = Instant::now();
    let req_json: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db_id = req_json
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);

    let (pivot_rows, pivot_cols, breakout_count) = match extract_pivot_axes_from_request(&req_json)
    {
        Ok(axes) => axes,
        Err(err) => return HttpResponse::from_error(err),
    };

    let (db, prepared) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let db = match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let dialect = match Dialect::from_name(&db.engine) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match catalog.authorize_and_prepare_pivot_query(
            user,
            db_id,
            &req_json,
            &pivot_rows,
            &pivot_cols,
            dialect,
        ) {
            Ok(p) => (db, p),
            Err(err) => {
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                    state.record_audit(
                        user.map(|u| u.id),
                        "pivot_query",
                        Some(db_id),
                        Some("database"),
                        Some(&db_id.to_string()),
                        json!({"error": err.to_string(), "group_ids": user.map(|u| &u.group_ids)}),
                        "denied",
                        i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
                    );
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                return HttpResponse::from_error(err);
            }
        }
    };

    let cached = state
        .cache
        .lock()
        .ok()
        .and_then(|mut c| c.get(&prepared.cache_key));

    let (dataset, cache_status) = if let Some(hit) = cached {
        (hit, "HIT")
    } else {
        let exec_opts = QueryExecutionOptions {
            statement_timeout_ms: state.default_statement_timeout_ms,
            read_only: true,
            user_id: user.map(|u| u.id),
            database_id: Some(db.id),
            ..Default::default()
        };
        match execute_prepared_on_db(&db, &prepared, &exec_opts, Some(&state.active_queries)) {
            Ok(fresh) => {
                if let Ok(mut cache) = state.cache.lock() {
                    cache.put(prepared.cache_key.clone(), fresh.clone());
                }
                (fresh, "MISS")
            }
            Err(err) => {
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                state.metrics.record_query_error(dur_us);
                return HttpResponse::from_error(err);
            }
        }
    };

    let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    let dur_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
    state.metrics.record_pivot_query();
    state.metrics.record_query_ok(cache_status == "HIT", dur_us);
    state.record_audit(
        user.map(|u| u.id),
        "pivot_query",
        Some(db_id),
        Some("database"),
        Some(&db_id.to_string()),
        json!({
            "engine": db.engine,
            "row_count": dataset.row_count,
            "cache": cache_status,
            "sandboxed": !prepared.sandboxes.is_empty(),
            "group_ids": user.map(|u| &u.group_ids),
        }),
        "ok",
        dur_ms,
    );

    let pivot_resp = build_pivot_response(dataset, pivot_rows, pivot_cols, breakout_count);
    json_ok(&pivot_resp).with_header("X-Metabase-Cache", cache_status)
}

fn handle_database_metadata(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(db_id) = id_str.parse::<i64>() else {
        return bad_request("invalid database id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_database_metadata(db_id) {
        Ok(meta) => json_ok(&meta),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_sync_database_schema(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(db_id) = id_str.parse::<i64>() else {
        return bad_request("invalid database id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.sync_database_schema(db_id) {
        Ok(meta) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(db_id);
            }
            json_ok(&meta)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_cards(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_cards(None) {
        Ok(cards) => {
            let visible: Vec<_> = cards
                .into_iter()
                .filter(|c| {
                    catalog
                        .authorize_collection_access(user, c.collection_id, PermissionLevel::Read)
                        .is_ok()
                })
                .collect();
            json_ok(&visible)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_card(user: Option<&UserRecord>, body: &[u8], state: &ServerState) -> HttpResponse {
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: CreateCardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid card payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, input.collection_id, PermissionLevel::Write)
    {
        return HttpResponse::from_error(err);
    }
    match catalog.create_card(&input, user.map(|u| u.id)) {
        Ok(card) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(card.database_id);
            }
            json_ok(&card)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_card(id_str: &str, user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_card(id) {
        Ok(card) => {
            if let Err(err) =
                catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
            {
                return HttpResponse::from_error(err);
            }
            json_ok(&card)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_card(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let card = match catalog.get_card(id) {
        Ok(c) => c,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Some(u) = user {
        let is_admin = u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID);
        if !is_admin {
            if card.collection_id.is_some() {
                if let Err(err) = catalog.authorize_collection_access(
                    Some(u),
                    card.collection_id,
                    PermissionLevel::Write,
                ) {
                    return HttpResponse::from_error(err);
                }
            } else if card.creator_id != Some(u.id) {
                return HttpResponse::from_error(QueryError::Forbidden(
                    "only the creator or an administrator can delete this card".to_string(),
                ));
            }
        }
    }
    match catalog.delete_card(id) {
        Ok(()) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(card.database_id);
            }
            state.invalidate_dashboard_cache();
            HttpResponse::bytes(204, "No Content", "text/plain; charset=utf-8", Vec::new())
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_card_query(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
    export: DatasetExport,
) -> HttpResponse {
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let extra: Value = if body.is_empty() {
        json!({})
    } else {
        match parse_json_body(body) {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };

    let (card, mappings) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let card = match catalog.get_card(card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Err(err) =
            catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
        {
            return HttpResponse::from_error(err);
        }
        let mappings = if let Some(dash_id) = extra.get("dashboard_id").and_then(Value::as_i64) {
            catalog
                .get_dashboard(dash_id)
                .ok()
                .and_then(|d| {
                    if catalog
                        .authorize_collection_access(user, d.collection_id, PermissionLevel::Read)
                        .is_err()
                    {
                        return None;
                    }
                    d.dashcards
                        .into_iter()
                        .find(|dc| dc.card_id == card_id)
                        .map(|dc| dc.parameter_mappings)
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        (card, mappings)
    };

    let supplied_params = extra
        .get("parameters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let effective_query =
        match apply_parameters_to_dataset_query(&card.dataset_query, &mappings, &supplied_params) {
            Ok(q) => q,
            Err(err) => return HttpResponse::from_error(err),
        };

    execute_dataset_value(user, card.database_id, &effective_query, state, export)
}

fn handle_list_dashboards(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_dashboards() {
        Ok(ds) => {
            let visible: Vec<_> = ds
                .into_iter()
                .filter(|d| {
                    catalog
                        .authorize_collection_access(user, d.collection_id, PermissionLevel::Read)
                        .is_ok()
                })
                .collect();
            json_ok(&visible)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_dashboard(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: CreateDashboardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid dashboard payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, input.collection_id, PermissionLevel::Write)
    {
        return HttpResponse::from_error(err);
    }
    match catalog.create_dashboard(&input, user.map(|u| u.id)) {
        Ok(dash) => json_ok(&dash),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_dashboard(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    if let Ok(dc) = state.dashboard_cache.read() {
        if let Some(dash) = dc.get(&id) {
            let is_admin =
                user.is_none_or(|u| u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID));
            if dash.collection_id.is_none() || is_admin {
                return json_ok(dash);
            }
            let catalog = match state.catalog.lock() {
                Ok(c) => c,
                Err(_) => return internal_error("catalog lock poisoned"),
            };
            if let Err(err) =
                catalog.authorize_collection_access(user, dash.collection_id, PermissionLevel::Read)
            {
                return HttpResponse::from_error(err);
            }
            return json_ok(dash);
        }
    }
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_dashboard(id) {
        Ok(dash) => {
            if let Err(err) =
                catalog.authorize_collection_access(user, dash.collection_id, PermissionLevel::Read)
            {
                return HttpResponse::from_error(err);
            }
            if let Ok(mut dc) = state.dashboard_cache.write() {
                dc.insert(id, dash.clone());
            }
            json_ok(&dash)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_add_dashboard_card(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let Ok(dash_id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    let input: AddDashcardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid dashcard payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let dash = match catalog.get_dashboard(dash_id) {
        Ok(d) => d,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, dash.collection_id, PermissionLevel::Write)
    {
        return HttpResponse::from_error(err);
    }
    let card = match catalog.get_card(input.card_id) {
        Ok(c) => c,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
    {
        return HttpResponse::from_error(err);
    }
    match catalog.add_card_to_dashboard(dash_id, &input) {
        Ok(dc) => {
            state.invalidate_dashboard_cache();
            json_ok(&dc)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_execute_dashboard(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(dash_id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    let payload: Value = if body.is_empty() {
        json!({})
    } else {
        match parse_json_body(body) {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };

    let parameters = payload
        .get("parameters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let params_map: Option<BTreeMap<String, Value>> = payload
        .get("params")
        .and_then(Value::as_object)
        .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
    let cross_filters: Vec<CrossFilterSelection> = match payload.get("cross_filters") {
        Some(v) => match serde_json::from_value(v.clone()) {
            Ok(cfs) => cfs,
            Err(err) => return bad_request(&format!("invalid cross_filters payload: {err}")),
        },
        None => Vec::new(),
    };

    execute_dashboard_http_inner(
        dash_id,
        user,
        &parameters,
        params_map.as_ref(),
        &cross_filters,
        false,
        "dashboard_execute",
        state,
    )
}

fn handle_drill_dashboard(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(dash_id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    let drill_req: DashboardDrillRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid dashboard drill payload: {err}")),
    };

    let t0 = Instant::now();
    let plan = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match plan_dashboard_drill(&catalog, user, dash_id, &drill_req) {
            Ok(p) => p,
            Err(err) => return HttpResponse::from_error(err),
        }
    };

    let mut results = Vec::with_capacity(plan.targets.len());
    let mut failed_count = 0usize;
    let mut any_sandboxed = false;
    let mut any_masked = false;

    for target in plan.targets {
        let prep_step = {
            let catalog = match state.catalog.lock() {
                Ok(c) => c,
                Err(_) => return internal_error("catalog lock poisoned"),
            };
            if let Err(err) = catalog.authorize_collection_access(
                user,
                target.collection_id,
                PermissionLevel::Read,
            ) {
                failed_count += 1;
                results.push(DrilledDashcardResult {
                    dashcard_id: target.dashcard_id,
                    card_id: target.card_id,
                    card_name: target.card_name,
                    display: target.display,
                    action_applied: target.action_applied,
                    status: "denied".to_string(),
                    sandboxed: false,
                    masked: false,
                    rewritten_query: target.rewritten_query,
                    compiled_sql: None,
                    dataset: None,
                    error: Some(err.to_string()),
                });
                continue;
            }
            let db = match catalog.get_database(target.database_id) {
                Ok(d) => d,
                Err(err) => {
                    failed_count += 1;
                    results.push(DrilledDashcardResult {
                        dashcard_id: target.dashcard_id,
                        card_id: target.card_id,
                        card_name: target.card_name,
                        display: target.display,
                        action_applied: target.action_applied,
                        status: "failed".to_string(),
                        sandboxed: false,
                        masked: false,
                        rewritten_query: target.rewritten_query,
                        compiled_sql: None,
                        dataset: None,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };
            let dialect = match Dialect::from_name(&db.engine) {
                Ok(d) => d,
                Err(err) => {
                    failed_count += 1;
                    results.push(DrilledDashcardResult {
                        dashcard_id: target.dashcard_id,
                        card_id: target.card_id,
                        card_name: target.card_name,
                        display: target.display,
                        action_applied: target.action_applied,
                        status: "failed".to_string(),
                        sandboxed: false,
                        masked: false,
                        rewritten_query: target.rewritten_query,
                        compiled_sql: None,
                        dataset: None,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };
            match catalog.authorize_and_prepare_query(user, db.id, &target.rewritten_query, dialect)
            {
                Ok(prepared) => Ok((db, prepared)),
                Err(err) => Err(err),
            }
        };

        let (db, prepared) = match prep_step {
            Ok(v) => v,
            Err(err) => {
                failed_count += 1;
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                results.push(DrilledDashcardResult {
                    dashcard_id: target.dashcard_id,
                    card_id: target.card_id,
                    card_name: target.card_name,
                    display: target.display,
                    action_applied: target.action_applied,
                    status: if matches!(err, QueryError::Forbidden(_)) {
                        "denied".to_string()
                    } else {
                        "failed".to_string()
                    },
                    sandboxed: false,
                    masked: false,
                    rewritten_query: target.rewritten_query,
                    compiled_sql: None,
                    dataset: None,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };

        let is_sb = !prepared.sandboxes.is_empty();
        let is_masked = !prepared.masks.is_empty();
        if is_sb {
            any_sandboxed = true;
        }
        if is_masked {
            any_masked = true;
        }
        let compiled_sql = prepared.compiled.sql.clone();

        if drill_req.compile_only {
            results.push(DrilledDashcardResult {
                dashcard_id: target.dashcard_id,
                card_id: target.card_id,
                card_name: target.card_name,
                display: target.display,
                action_applied: target.action_applied,
                status: "compiled".to_string(),
                sandboxed: is_sb,
                masked: is_masked,
                rewritten_query: target.rewritten_query,
                compiled_sql: Some(compiled_sql),
                dataset: None,
                error: None,
            });
            continue;
        }

        let cached = state
            .cache
            .lock()
            .ok()
            .and_then(|mut c| c.get(&prepared.cache_key));
        let card_t0 = Instant::now();
        let (ds_res, cache_hit) = if let Some(hit) = cached {
            (Ok(hit), true)
        } else {
            let exec_opts = QueryExecutionOptions {
                statement_timeout_ms: state.default_statement_timeout_ms,
                read_only: true,
                user_id: user.map(|u| u.id),
                database_id: Some(db.id),
                ..Default::default()
            };
            match execute_prepared_on_db(&db, &prepared, &exec_opts, Some(&state.active_queries)) {
                Ok(fresh) => {
                    if let Ok(mut cache) = state.cache.lock() {
                        cache.put(prepared.cache_key.clone(), fresh.clone());
                    }
                    (Ok(fresh), false)
                }
                Err(err) => (Err(err), false),
            }
        };
        let card_us = u64::try_from(card_t0.elapsed().as_micros()).unwrap_or(u64::MAX);

        match ds_res {
            Ok(dataset) => {
                state.metrics.record_query_ok(cache_hit, card_us);
                results.push(DrilledDashcardResult {
                    dashcard_id: target.dashcard_id,
                    card_id: target.card_id,
                    card_name: target.card_name,
                    display: target.display,
                    action_applied: target.action_applied,
                    status: "completed".to_string(),
                    sandboxed: is_sb,
                    masked: is_masked,
                    rewritten_query: target.rewritten_query,
                    compiled_sql: Some(compiled_sql),
                    dataset: Some(dataset),
                    error: None,
                });
            }
            Err(err) => {
                failed_count += 1;
                state.metrics.record_query_error(card_us);
                results.push(DrilledDashcardResult {
                    dashcard_id: target.dashcard_id,
                    card_id: target.card_id,
                    card_name: target.card_name,
                    display: target.display,
                    action_applied: target.action_applied,
                    status: "failed".to_string(),
                    sandboxed: is_sb,
                    masked: is_masked,
                    rewritten_query: target.rewritten_query,
                    compiled_sql: Some(compiled_sql),
                    dataset: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let card_count = results.len();
    let dur_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
    state.record_audit(
        user.map(|u| u.id),
        "dashboard_drill",
        None,
        Some("dashboard"),
        Some(&plan.dashboard.id.to_string()),
        json!({
            "action": plan.action,
            "card_count": card_count,
            "failed_count": failed_count,
            "sandboxed": any_sandboxed,
            "masked": any_masked,
        }),
        if failed_count == 0 { "ok" } else { "partial" },
        dur_ms,
    );

    let resp = DashboardDrillResponse {
        dashboard_id: plan.dashboard.id,
        dashboard_name: plan.dashboard.name,
        action: plan.action,
        source_dashcard_id: plan.source_dashcard_id,
        source_card_id: plan.source_card_id,
        applied_parameters: plan.applied_parameters,
        active_cross_filters: plan.active_cross_filters,
        results,
        card_count,
        failed_count,
        sandboxed: any_sandboxed,
        masked: any_masked,
    };
    json_ok(&resp)
}

#[allow(clippy::too_many_arguments)]
fn execute_dashboard_http_inner(
    dash_id: i64,
    user: Option<&UserRecord>,
    parameters: &[Value],
    params_map: Option<&BTreeMap<String, Value>>,
    cross_filters: &[CrossFilterSelection],
    fallback_unmapped_to_fields: bool,
    audit_action: &str,
    state: &ServerState,
) -> HttpResponse {
    let t0 = Instant::now();
    let dash = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let d = match catalog.get_dashboard(dash_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Err(err) =
            catalog.authorize_collection_access(user, d.collection_id, PermissionLevel::Read)
        {
            return HttpResponse::from_error(err);
        }
        d
    };

    let (combined_params, applied_summary) =
        combine_dashboard_inputs(&dash.parameters, parameters, params_map, cross_filters);

    let mut card_results = Vec::with_capacity(dash.dashcards.len());
    let mut failed_count = 0usize;
    let mut any_sandboxed = false;

    for dc in &dash.dashcards {
        let dc_params = params_for_dashcard(&combined_params, dc.id);
        let prep_step = {
            let catalog = match state.catalog.lock() {
                Ok(c) => c,
                Err(_) => return internal_error("catalog lock poisoned"),
            };
            let card = match catalog.get_card(dc.card_id) {
                Ok(c) => c,
                Err(err) => {
                    failed_count += 1;
                    card_results.push(DashcardExecutionResult {
                        dashcard_id: dc.id,
                        card_id: dc.card_id,
                        card_name: format!("card {}", dc.card_id),
                        display: "table".to_string(),
                        row: dc.row,
                        col: dc.col,
                        size_x: dc.size_x,
                        size_y: dc.size_y,
                        status: "failed".to_string(),
                        cache: "NONE".to_string(),
                        sandboxed: false,
                        dataset: None,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };
            if let Err(err) =
                catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
            {
                failed_count += 1;
                card_results.push(DashcardExecutionResult {
                    dashcard_id: dc.id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    row: dc.row,
                    col: dc.col,
                    size_x: dc.size_x,
                    size_y: dc.size_y,
                    status: "denied".to_string(),
                    cache: "NONE".to_string(),
                    sandboxed: false,
                    dataset: None,
                    error: Some(err.to_string()),
                });
                continue;
            }
            let effective_query = match apply_parameters_with_defs(
                &card.dataset_query,
                &dash.parameters,
                &dc.parameter_mappings,
                &dc_params,
                fallback_unmapped_to_fields,
            ) {
                Ok(q) => q,
                Err(err) => {
                    failed_count += 1;
                    card_results.push(DashcardExecutionResult {
                        dashcard_id: dc.id,
                        card_id: card.id,
                        card_name: card.name,
                        display: card.display,
                        row: dc.row,
                        col: dc.col,
                        size_x: dc.size_x,
                        size_y: dc.size_y,
                        status: "failed".to_string(),
                        cache: "NONE".to_string(),
                        sandboxed: false,
                        dataset: None,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };
            let db = match catalog.get_database(card.database_id) {
                Ok(d) => d,
                Err(err) => {
                    failed_count += 1;
                    card_results.push(DashcardExecutionResult {
                        dashcard_id: dc.id,
                        card_id: card.id,
                        card_name: card.name,
                        display: card.display,
                        row: dc.row,
                        col: dc.col,
                        size_x: dc.size_x,
                        size_y: dc.size_y,
                        status: "failed".to_string(),
                        cache: "NONE".to_string(),
                        sandboxed: false,
                        dataset: None,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };
            let dialect = match Dialect::from_name(&db.engine) {
                Ok(d) => d,
                Err(err) => {
                    failed_count += 1;
                    card_results.push(DashcardExecutionResult {
                        dashcard_id: dc.id,
                        card_id: card.id,
                        card_name: card.name,
                        display: card.display,
                        row: dc.row,
                        col: dc.col,
                        size_x: dc.size_x,
                        size_y: dc.size_y,
                        status: "failed".to_string(),
                        cache: "NONE".to_string(),
                        sandboxed: false,
                        dataset: None,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };
            match catalog.authorize_and_prepare_query(user, db.id, &effective_query, dialect) {
                Ok(prepared) => Ok((card, db, prepared)),
                Err(err) => Err((card, err)),
            }
        };

        let (card, db, prepared) = match prep_step {
            Ok(v) => v,
            Err((card, err)) => {
                failed_count += 1;
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                card_results.push(DashcardExecutionResult {
                    dashcard_id: dc.id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    row: dc.row,
                    col: dc.col,
                    size_x: dc.size_x,
                    size_y: dc.size_y,
                    status: if matches!(err, QueryError::Forbidden(_)) {
                        "denied".to_string()
                    } else {
                        "failed".to_string()
                    },
                    cache: "NONE".to_string(),
                    sandboxed: false,
                    dataset: None,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };

        let is_sb = !prepared.sandboxes.is_empty();
        if is_sb {
            any_sandboxed = true;
        }
        let cached = state
            .cache
            .lock()
            .ok()
            .and_then(|mut c| c.get(&prepared.cache_key));

        let card_t0 = Instant::now();
        let (ds_res, cache_label) = if let Some(hit) = cached {
            (Ok(hit), "HIT")
        } else {
            let exec_opts = QueryExecutionOptions {
                statement_timeout_ms: state.default_statement_timeout_ms,
                read_only: true,
                user_id: user.map(|u| u.id),
                database_id: Some(db.id),
                ..Default::default()
            };
            match execute_prepared_on_db(&db, &prepared, &exec_opts, Some(&state.active_queries)) {
                Ok(fresh) => {
                    if let Ok(mut cache) = state.cache.lock() {
                        cache.put(prepared.cache_key.clone(), fresh.clone());
                    }
                    (Ok(fresh), "MISS")
                }
                Err(err) => (Err(err), "NONE"),
            }
        };
        let card_us = u64::try_from(card_t0.elapsed().as_micros()).unwrap_or(u64::MAX);

        match ds_res {
            Ok(dataset) => {
                state.metrics.record_query_ok(cache_label == "HIT", card_us);
                card_results.push(DashcardExecutionResult {
                    dashcard_id: dc.id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    row: dc.row,
                    col: dc.col,
                    size_x: dc.size_x,
                    size_y: dc.size_y,
                    status: "completed".to_string(),
                    cache: cache_label.to_string(),
                    sandboxed: is_sb,
                    dataset: Some(dataset),
                    error: None,
                });
            }
            Err(err) => {
                failed_count += 1;
                state.metrics.record_query_error(card_us);
                card_results.push(DashcardExecutionResult {
                    dashcard_id: dc.id,
                    card_id: card.id,
                    card_name: card.name,
                    display: card.display,
                    row: dc.row,
                    col: dc.col,
                    size_x: dc.size_x,
                    size_y: dc.size_y,
                    status: "failed".to_string(),
                    cache: "NONE".to_string(),
                    sandboxed: is_sb,
                    dataset: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let card_count = card_results.len();
    let dur_ms = i64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
    state.record_audit(
        user.map(|u| u.id),
        audit_action,
        None,
        Some("dashboard"),
        Some(&dash.id.to_string()),
        json!({
            "card_count": card_count,
            "failed_count": failed_count,
            "sandboxed": any_sandboxed,
            "applied_param_keys": applied_summary.keys().collect::<Vec<_>>(),
        }),
        if failed_count == 0 { "ok" } else { "partial" },
        dur_ms,
    );

    let resp = DashboardExecutionResponse {
        dashboard_id: dash.id,
        dashboard_name: dash.name,
        description: dash.description,
        parameters: dash.parameters,
        applied_parameters: applied_summary,
        cards: card_results,
        card_count,
        failed_count,
        sandboxed: any_sandboxed,
    };
    json_ok(&resp)
}

fn handle_embed_sign(user: Option<&UserRecord>, body: &[u8], state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let Some(res_val) = payload.get("resource") else {
        return bad_request("missing 'resource' object ({ dashboard: id } or { card: id })");
    };
    let resource: EmbedResource = match serde_json::from_value(res_val.clone()) {
        Ok(r) => r,
        Err(err) => return bad_request(&format!("invalid embed resource: {err}")),
    };

    // Verify target resource exists in catalog.
    {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let exists_res = match resource {
            EmbedResource::Dashboard(id) => catalog.get_dashboard(id).map(|_| ()),
            EmbedResource::Card(id) => catalog.get_card(id).map(|_| ()),
        };
        if let Err(err) = exists_res {
            return HttpResponse::from_error(err);
        }
    }

    let params: BTreeMap<String, Value> = match payload.get("params") {
        Some(v) => match serde_json::from_value(v.clone()) {
            Ok(m) => m,
            Err(err) => return bad_request(&format!("invalid 'params' object: {err}")),
        },
        None => BTreeMap::new(),
    };

    let now = now_unix_secs();
    let exp = if let Some(explicit_exp) = payload.get("exp").and_then(Value::as_i64) {
        explicit_exp
    } else {
        let ttl = payload
            .get("exp_secs")
            .and_then(Value::as_i64)
            .unwrap_or(600)
            .max(1);
        now.saturating_add(ttl)
    };
    let user_id = payload.get("user_id").and_then(Value::as_i64);

    let claims = EmbedTokenClaims {
        resource,
        params: params.clone(),
        exp,
        iat: Some(now),
        user_id,
    };

    let token = match sign_embed_token(&claims, &state.embedding_secret_key) {
        Ok(t) => t,
        Err(err) => return HttpResponse::from_error(err),
    };

    let url = match resource {
        EmbedResource::Dashboard(_) => format!("/api/embed/dashboard/{token}"),
        EmbedResource::Card(_) => format!("/api/embed/card/{token}"),
    };

    state.record_audit(
        user.map(|u| u.id),
        "embed_sign",
        None,
        Some(resource.kind_name()),
        Some(&resource.id().to_string()),
        json!({
            "locked_param_keys": params.keys().collect::<Vec<_>>(),
            "exp": exp,
            "scoped_user_id": user_id,
        }),
        "ok",
        0,
    );

    HttpResponse::json(
        200,
        "OK",
        &json!({
            "token": token,
            "url": url,
            "resource": resource,
            "params": params,
            "exp": exp,
        }),
    )
}

fn handle_embed_dashboard(jwt_token: &str, req: &HttpRequest, state: &ServerState) -> HttpResponse {
    let now = now_unix_secs();
    let (dash_id, claims) =
        match verify_embed_token_for_dashboard(jwt_token, &state.embedding_secret_key, now) {
            Ok(v) => v,
            Err(err) => {
                state.metrics.record_auth_failure();
                state.record_audit(
                    None,
                    "embed_auth_failed",
                    None,
                    Some("dashboard"),
                    None,
                    json!({"error": err.to_string()}),
                    "auth_failed",
                    0,
                );
                return HttpResponse::from_error(err);
            }
        };

    let merged_params = match resolve_embed_params(&claims.params, &req.query_params) {
        Ok(p) => p,
        Err(err) => {
            state.metrics.record_query_denied(0);
            state.record_audit(
                claims.user_id,
                "embed_param_override_denied",
                None,
                Some("dashboard"),
                Some(&dash_id.to_string()),
                json!({"error": err.to_string()}),
                "denied",
                0,
            );
            return HttpResponse::from_error(err);
        }
    };

    let effective_user = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match resolve_embed_user(&catalog, &claims, None) {
            Ok(u) => u,
            Err(err) => return HttpResponse::from_error(err),
        }
    };

    execute_dashboard_http_inner(
        dash_id,
        effective_user.as_ref(),
        &[],
        Some(&merged_params),
        &[],
        true,
        "embed_dashboard_execute",
        state,
    )
}

fn handle_embed_dashboard_card(
    jwt_token: &str,
    card_id_str: &str,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let Ok(requested_card_id) = card_id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let now = now_unix_secs();
    let (dash_id, claims) =
        match verify_embed_token_for_dashboard(jwt_token, &state.embedding_secret_key, now) {
            Ok(v) => v,
            Err(err) => {
                state.metrics.record_auth_failure();
                return HttpResponse::from_error(err);
            }
        };
    let merged_params = match resolve_embed_params(&claims.params, &req.query_params) {
        Ok(p) => p,
        Err(err) => {
            state.metrics.record_query_denied(0);
            return HttpResponse::from_error(err);
        }
    };

    let (card, effective_query, effective_user) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let dash = match catalog.get_dashboard(dash_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let Some(dc) = dash
            .dashcards
            .iter()
            .find(|d| d.card_id == requested_card_id)
        else {
            return HttpResponse::from_error(QueryError::Forbidden(format!(
                "card {requested_card_id} does not belong to embedded dashboard {dash_id}"
            )));
        };
        let effective_user = match resolve_embed_user(&catalog, &claims, None) {
            Ok(u) => u,
            Err(err) => return HttpResponse::from_error(err),
        };
        let card = match catalog.get_card(requested_card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Err(err) = catalog.authorize_collection_access(
            effective_user.as_ref(),
            card.collection_id,
            PermissionLevel::Read,
        ) {
            return HttpResponse::from_error(err);
        }
        let supplied = embed_params_to_supplied_list(&merged_params);
        let eff_q = match apply_parameters_with_defs(
            &card.dataset_query,
            &dash.parameters,
            &dc.parameter_mappings,
            &supplied,
            true,
        ) {
            Ok(q) => q,
            Err(err) => return HttpResponse::from_error(err),
        };
        (card, eff_q, effective_user)
    };

    execute_dataset_value(
        effective_user.as_ref(),
        card.database_id,
        &effective_query,
        state,
        DatasetExport::Contract,
    )
}

fn handle_embed_card(
    jwt_token: &str,
    req: &HttpRequest,
    state: &ServerState,
    export: DatasetExport,
) -> HttpResponse {
    let now = now_unix_secs();
    let (card_id, claims) =
        match verify_embed_token_for_card(jwt_token, &state.embedding_secret_key, now) {
            Ok(v) => v,
            Err(err) => {
                state.metrics.record_auth_failure();
                state.record_audit(
                    None,
                    "embed_auth_failed",
                    None,
                    Some("card"),
                    None,
                    json!({"error": err.to_string()}),
                    "auth_failed",
                    0,
                );
                return HttpResponse::from_error(err);
            }
        };

    let merged_params = match resolve_embed_params(&claims.params, &req.query_params) {
        Ok(p) => p,
        Err(err) => {
            state.metrics.record_query_denied(0);
            state.record_audit(
                claims.user_id,
                "embed_param_override_denied",
                None,
                Some("card"),
                Some(&card_id.to_string()),
                json!({"error": err.to_string()}),
                "denied",
                0,
            );
            return HttpResponse::from_error(err);
        }
    };

    let (card, effective_query, effective_user) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let effective_user = match resolve_embed_user(&catalog, &claims, None) {
            Ok(u) => u,
            Err(err) => return HttpResponse::from_error(err),
        };
        let card = match catalog.get_card(card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Err(err) = catalog.authorize_collection_access(
            effective_user.as_ref(),
            card.collection_id,
            PermissionLevel::Read,
        ) {
            return HttpResponse::from_error(err);
        }
        let supplied = embed_params_to_supplied_list(&merged_params);
        let eff_q = match apply_parameters_with_defs(&card.dataset_query, &[], &[], &supplied, true)
        {
            Ok(q) => q,
            Err(err) => return HttpResponse::from_error(err),
        };
        (card, eff_q, effective_user)
    };

    if !matches!(export, DatasetExport::Contract) {
        return execute_dataset_value(
            effective_user.as_ref(),
            card.database_id,
            &effective_query,
            state,
            export,
        );
    }

    let ds_resp = execute_dataset_value(
        effective_user.as_ref(),
        card.database_id,
        &effective_query,
        state,
        DatasetExport::Contract,
    );
    if ds_resp.status_code != 200 {
        return ds_resp;
    }
    let Ok(dataset) = serde_json::from_slice::<DatasetResponse>(&ds_resp.body) else {
        return ds_resp;
    };
    let sandboxed = effective_user
        .as_ref()
        .is_some_and(|u| !u.is_superuser && !u.group_ids.contains(&ADMIN_GROUP_ID));
    let wrapped = EmbeddedCardExecutionResponse {
        card_id: card.id,
        card_name: card.name,
        display: card.display,
        applied_parameters: merged_params,
        sandboxed,
        dataset,
    };
    let mut out = json_ok(&wrapped);
    out.extra_headers = ds_resp.extra_headers;
    out
}

fn handle_evaluate_due_alerts(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = if body.is_empty() {
        json!({})
    } else {
        match parse_json_body(body) {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };
    let now_unix = payload
        .get("now_unix")
        .and_then(Value::as_i64)
        .unwrap_or_else(now_unix_secs);

    let alerts = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match catalog.list_alerts() {
            Ok(list) => list,
            Err(err) => return HttpResponse::from_error(err),
        }
    };

    let mut runs = Vec::with_capacity(alerts.len());
    for alert in alerts {
        if !alert.enabled {
            runs.push(ScheduledAlertRun {
                alert_id: alert.id,
                alert_name: alert.name,
                cron_schedule: alert.cron_schedule,
                due: false,
                result: None,
            });
            continue;
        }
        let is_due = match &alert.cron_schedule {
            Some(expr) if !expr.trim().is_empty() => match CronSchedule::parse(expr) {
                Ok(s) => s.is_due(now_unix, alert.last_triggered_at),
                Err(err) => return HttpResponse::from_error(err),
            },
            _ => true,
        };
        if !is_due {
            runs.push(ScheduledAlertRun {
                alert_id: alert.id,
                alert_name: alert.name,
                cron_schedule: alert.cron_schedule,
                due: false,
                result: None,
            });
            continue;
        }

        let (card, db, prepared) = {
            let catalog = match state.catalog.lock() {
                Ok(c) => c,
                Err(_) => return internal_error("catalog lock poisoned"),
            };
            let card = match catalog.get_card(alert.card_id) {
                Ok(c) => c,
                Err(err) => return HttpResponse::from_error(err),
            };
            let db = match catalog.get_database(card.database_id) {
                Ok(d) => d,
                Err(err) => return HttpResponse::from_error(err),
            };
            let dialect = match Dialect::from_name(&db.engine) {
                Ok(d) => d,
                Err(err) => return HttpResponse::from_error(err),
            };
            let prepared = match catalog.authorize_and_prepare_query(
                user,
                db.id,
                &card.dataset_query,
                dialect,
            ) {
                Ok(p) => p,
                Err(err) => return HttpResponse::from_error(err),
            };
            (card, db, prepared)
        };

        let exec_opts = QueryExecutionOptions {
            statement_timeout_ms: state.default_statement_timeout_ms,
            read_only: true,
            user_id: user.map(|u| u.id),
            database_id: Some(db.id),
            ..Default::default()
        };
        let dataset =
            match execute_prepared_on_db(&db, &prepared, &exec_opts, Some(&state.active_queries)) {
                Ok(ds) => ds,
                Err(err) => return HttpResponse::from_error(err),
            };

        let eval_res = if alert.channel_type == AlertChannelType::Webhook
            && alert.channel_target.starts_with("http://")
        {
            let http_sink = HttpWebhookSink::default();
            let res = evaluate_alert_at(&alert, &card.name, &dataset, &http_sink, now_unix);
            if let Ok(ref ok_res) = res {
                if let Some(ref notif) = ok_res.notification {
                    let _ = state.alert_sink.deliver(notif);
                }
            }
            res
        } else {
            evaluate_alert_at(&alert, &card.name, &dataset, &state.alert_sink, now_unix)
        };

        match eval_res {
            Ok(res) => {
                if let Ok(catalog) = state.catalog.lock() {
                    if let Some(obs) = res.observed_value {
                        let _ = catalog.update_alert_observed_value(alert.id, obs);
                    }
                    if res.triggered {
                        let _ = catalog.mark_alert_triggered_at(alert.id, now_unix);
                        if let Some(ref notif) = res.notification {
                            let _ = catalog.record_audit_event(
                                user.map(|u| u.id),
                                "scheduled_alert_triggered",
                                Some(db.id),
                                Some("alert"),
                                Some(&alert.id.to_string()),
                                &notification_audit_summary(notif),
                                "ok",
                                i64::try_from(dataset.running_time).unwrap_or(0),
                            );
                        }
                    }
                }
                runs.push(ScheduledAlertRun {
                    alert_id: alert.id,
                    alert_name: alert.name,
                    cron_schedule: alert.cron_schedule,
                    due: true,
                    result: Some(res),
                });
            }
            Err(err) => return HttpResponse::from_error(err),
        }
    }

    HttpResponse::json(
        200,
        "OK",
        &json!({
            "evaluated_at": now_unix,
            "total": runs.len(),
            "runs": runs,
        }),
    )
}

fn handle_drill_through(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(base_query) = payload
        .get("dataset_query")
        .or_else(|| payload.get("query"))
    else {
        return bad_request("missing 'dataset_query' or 'query'");
    };
    let Some(drill_val) = payload.get("drill") else {
        return bad_request("missing 'drill' action payload");
    };
    let action: DrillThroughAction = match serde_json::from_value(drill_val.clone()) {
        Ok(a) => a,
        Err(err) => return bad_request(&format!("invalid drill action: {err}")),
    };
    let drilled = match build_drill_through_query(base_query, &action) {
        Ok(q) => q,
        Err(err) => return HttpResponse::from_error(err),
    };
    let execute = payload
        .get("execute")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !execute {
        return HttpResponse::json(200, "OK", &json!({"dataset_query": drilled}));
    }
    let db_id = drilled
        .get("database")
        .and_then(Value::as_i64)
        .or_else(|| payload.get("database").and_then(Value::as_i64))
        .unwrap_or(state.default_db_id);

    let resp = execute_dataset_value(user, db_id, &drilled, state, DatasetExport::Contract);
    if resp.status_code != 200 {
        return resp;
    }
    let Ok(mut val) = serde_json::from_slice::<Value>(&resp.body) else {
        return resp;
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert("dataset_query".to_string(), drilled);
    }
    let mut out = HttpResponse::json(200, "OK", &val);
    out.extra_headers = resp.extra_headers;
    out
}

fn handle_invalidate_cache(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let parsed: Option<Value> = if body.is_empty() {
        None
    } else {
        match parse_json_body(body) {
            Ok(v) => Some(v),
            Err(resp) => return resp,
        }
    };
    let db_id = parsed
        .as_ref()
        .and_then(|v| v.get("database_id").and_then(Value::as_i64));
    let single_table = parsed
        .as_ref()
        .and_then(|v| v.get("table").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut table_list: Vec<String> = parsed
        .as_ref()
        .and_then(|v| v.get("tables").and_then(Value::as_array))
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    if let Some(t) = single_table {
        table_list.push(t);
    }

    let Ok(mut cache) = state.cache.lock() else {
        return internal_error("cache lock poisoned");
    };
    let (scope, removed) = if !table_list.is_empty() {
        ("table", cache.invalidate_tables(db_id, &table_list))
    } else if let Some(id) = db_id {
        ("database", cache.invalidate_database(id))
    } else {
        let before = cache.stats().entries;
        cache.clear();
        ("all", before)
    };
    let s = cache.detailed_stats();
    HttpResponse::json(
        200,
        "OK",
        &json!({
            "scope": scope,
            "database_id": db_id,
            "tables": table_list,
            "invalidated": removed,
            "entries": s.entries,
            "invalidations": s.invalidations,
            "table_invalidations": s.table_invalidations,
            "tracked_tables": s.tracked_tables,
        }),
    )
}

#[derive(Clone, Copy)]
enum DatasetExport {
    Contract,
    Json,
    Csv,
    Xlsx,
    Ndjson,
}

fn execute_http_dataset(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
    export: DatasetExport,
) -> HttpResponse {
    let req_json: Value = match parse_json_body(&req.body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db_id = req_json
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);

    let raw_query_id = req_json
        .get("query_id")
        .and_then(Value::as_str)
        .or_else(|| req.headers.get("x-metabase-query-id").map(String::as_str));
    let query_id = match raw_query_id {
        Some(raw) if !raw.trim().is_empty() => match validate_query_id(raw) {
            Ok(id) => Some(id),
            Err(err) => return HttpResponse::from_error(err),
        },
        _ => None,
    };

    let raw_timeout = req_json
        .get("statement_timeout_ms")
        .or_else(|| req_json.get("timeout_ms"))
        .and_then(Value::as_u64)
        .or_else(|| {
            req.headers
                .get("x-metabase-timeout-ms")
                .and_then(|s| s.trim().parse::<u64>().ok())
        });
    let bypass_cache = query_id.is_some()
        || raw_timeout.is_some()
        || req_json
            .get("nocache")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let effective_timeout =
        match validate_statement_timeout_ms(raw_timeout.or(state.default_statement_timeout_ms)) {
            Ok(ms) => ms,
            Err(err) => return HttpResponse::from_error(err),
        };

    let options = QueryExecutionOptions {
        query_id,
        statement_timeout_ms: effective_timeout,
        read_only: true,
        user_id: user.map(|u| u.id),
        database_id: Some(db_id),
    };
    execute_dataset_value_with_options(
        user,
        db_id,
        &req_json,
        state,
        export,
        &options,
        bypass_cache,
    )
}

fn execute_prepared_on_db(
    db: &DatabaseRecord,
    prepared: &PreparedQuery,
    options: &QueryExecutionOptions,
    registry: Option<&ActiveQueryRegistry>,
) -> Result<DatasetResponse, QueryError> {
    match db.engine.to_ascii_lowercase().as_str() {
        "sqlite" | "sqlite3" => {
            let engine = SqliteEngine::open(&db.path)?;
            engine.execute_compiled_with_options(&prepared.compiled, options, registry)
        }
        "postgres" | "postgresql" | "pg" => {
            let pg_cfg = PostgresConfig::from_details(&db.details)?;
            let driver = PostgresDriver::connect_config(&pg_cfg)?;
            driver.execute_compiled_with_options(&prepared.compiled, options, registry)
        }
        other => Err(QueryError::UnsupportedDialect(format!(
            "unsupported execution engine: {other}"
        ))),
    }
}

fn execute_dataset_value(
    user: Option<&UserRecord>,
    db_id: i64,
    req_json: &Value,
    state: &ServerState,
    export: DatasetExport,
) -> HttpResponse {
    let options = QueryExecutionOptions {
        query_id: None,
        statement_timeout_ms: state.default_statement_timeout_ms,
        read_only: true,
        user_id: user.map(|u| u.id),
        database_id: Some(db_id),
    };
    execute_dataset_value_with_options(user, db_id, req_json, state, export, &options, false)
}

fn execute_dataset_value_with_options(
    user: Option<&UserRecord>,
    db_id: i64,
    req_json: &Value,
    state: &ServerState,
    export: DatasetExport,
    options: &QueryExecutionOptions,
    bypass_cache: bool,
) -> HttpResponse {
    match execute_dataset_result_with_options(user, db_id, req_json, state, options, bypass_cache) {
        Ok((dataset, cache_status, qid)) => {
            let mut resp = format_dataset_response(&dataset, export)
                .with_header("X-Metabase-Cache", cache_status);
            if let Some(id) = qid {
                resp = resp.with_header("X-Metabase-Query-Id", id);
            }
            resp
        }
        Err(resp) => resp,
    }
}

fn execute_dataset_result_with_options(
    user: Option<&UserRecord>,
    db_id: i64,
    req_json: &Value,
    state: &ServerState,
    options: &QueryExecutionOptions,
    bypass_cache: bool,
) -> Result<(DatasetResponse, &'static str, Option<String>), HttpResponse> {
    let t0 = Instant::now();
    // 0. Fast-path per-user cache lookup (strictly keyed by user_id + db_id + canonical request;
    //    entries are only inserted AFTER RBAC & sandbox authorization, and any permission,
    //    membership, attribute, sandbox, or schema mutation clears the cache).
    let fast_key = format!(
        "u:{}|db:{db_id}|{}",
        user.map(|u| u.id).unwrap_or(0),
        serde_json::to_string(req_json).unwrap_or_default()
    );
    if !bypass_cache {
        if let Some(hit) = state.cache.lock().ok().and_then(|mut c| c.get(&fast_key)) {
            let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            state.metrics.record_query_ok(true, dur_us);
            state.record_audit(
                user.map(|u| u.id),
                "dataset_query",
                Some(db_id),
                Some("database"),
                Some(&db_id.to_string()),
                json!({
                    "cache": "HIT",
                    "row_count": hit.row_count,
                    "group_ids": user.map(|u| &u.group_ids),
                }),
                "ok",
                0,
            );
            return Ok((hit, "HIT", None));
        }
    }

    // 1. Resolve database engine + enforce RBAC, saved models & row/field sandboxing BEFORE execution.
    let (db, prepared) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return Err(internal_error("catalog lock poisoned")),
        };
        let db = match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return Err(HttpResponse::from_error(err)),
        };
        let dialect = match Dialect::from_name(&db.engine) {
            Ok(d) => d,
            Err(err) => return Err(HttpResponse::from_error(err)),
        };
        let prepared = match catalog.authorize_and_prepare_query(user, db_id, req_json, dialect) {
            Ok(p) => p,
            Err(err) => {
                drop(catalog);
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                    state.record_audit(
                        user.map(|u| u.id),
                        "dataset_query",
                        Some(db_id),
                        Some("database"),
                        Some(&db_id.to_string()),
                        json!({"error": err.to_string(), "cache": "NONE", "group_ids": user.map(|u| &u.group_ids)}),
                        "denied",
                        i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
                    );
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                return Err(HttpResponse::from_error(err));
            }
        };
        (db, prepared)
    };

    // 2. Check tenant-isolated canonical LRU TTL cache (shares hits across same-sandbox users).
    let cached = if bypass_cache {
        None
    } else {
        state
            .cache
            .lock()
            .ok()
            .and_then(|mut c| c.get(&prepared.cache_key))
    };

    if let Some(hit) = cached {
        if let Ok(mut cache) = state.cache.lock() {
            cache.put_with_tables(fast_key, hit.clone(), db_id, &prepared.referenced_tables);
        }
        let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        state.metrics.record_query_ok(true, dur_us);
        state.record_audit(
            user.map(|u| u.id),
            "dataset_query",
            Some(db_id),
            Some("database"),
            Some(&db_id.to_string()),
            json!({
                "engine": db.engine,
                "cache": "HIT",
                "row_count": hit.row_count,
                "sandboxed": !prepared.sandboxes.is_empty(),
                "group_ids": user.map(|u| &u.group_ids),
            }),
            "ok",
            i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        );
        return Ok((hit, "HIT", None));
    }

    let mut effective_opts = options.clone();
    let assigned_qid = effective_opts
        .query_id
        .clone()
        .unwrap_or_else(|| state.active_queries.generate_query_id());
    effective_opts.query_id = Some(assigned_qid.clone());

    let fresh = match execute_prepared_on_db(
        &db,
        &prepared,
        &effective_opts,
        Some(&state.active_queries),
    ) {
        Ok(res) => res,
        Err(err) => {
            let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            state.metrics.record_query_error(dur_us);
            let status_label = match &err {
                QueryError::Timeout(_) => "timeout",
                QueryError::Cancelled(_) => "cancelled",
                _ => "error",
            };
            state.record_audit(
                user.map(|u| u.id),
                "dataset_query",
                Some(db_id),
                Some("database"),
                Some(&db_id.to_string()),
                json!({
                    "engine": db.engine,
                    "query_id": assigned_qid,
                    "error": err.to_string(),
                    "timeout_ms": effective_opts.statement_timeout_ms,
                }),
                status_label,
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            return Err(HttpResponse::from_error(err));
        }
    };
    if !bypass_cache {
        if let Ok(mut cache) = state.cache.lock() {
            cache.put_with_tables(
                prepared.cache_key.clone(),
                fresh.clone(),
                db_id,
                &prepared.referenced_tables,
            );
            cache.put_with_tables(fast_key, fresh.clone(), db_id, &prepared.referenced_tables);
        }
    }
    let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    state.metrics.record_query_ok(false, dur_us);
    state.record_audit(
        user.map(|u| u.id),
        "dataset_query",
        Some(db_id),
        Some("database"),
        Some(&db_id.to_string()),
        json!({
            "engine": db.engine,
            "cache": "MISS",
            "query_id": assigned_qid,
            "row_count": fresh.row_count,
            "sandboxed": !prepared.sandboxes.is_empty(),
            "group_ids": user.map(|u| &u.group_ids),
        }),
        "ok",
        i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
    );
    Ok((fresh, "MISS", Some(assigned_qid)))
}

fn svg_response(svg: String) -> HttpResponse {
    HttpResponse::text(200, "OK", "image/svg+xml; charset=utf-8", svg)
        .with_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'",
        )
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Cache-Control", "no-store")
}

fn parse_chart_options_from_query(
    params: &BTreeMap<String, String>,
    default_title: Option<String>,
    fallback_display: Option<&str>,
    dataset: &DatasetResponse,
) -> Result<ChartOptions, QueryError> {
    let chart_type = match params.get("type").or_else(|| params.get("chart")) {
        Some(raw) if !raw.trim().is_empty() => Some(ChartType::from_str_chart(raw)?),
        _ => Some(infer_chart_type(fallback_display, dataset)),
    };
    let theme = match params.get("theme") {
        Some(raw) if !raw.trim().is_empty() => ChartTheme::from_str_theme(raw)?,
        _ => ChartTheme::Light,
    };
    let width = match params.get("width") {
        Some(raw) if !raw.trim().is_empty() => raw.trim().parse::<u32>().map_err(|_| {
            QueryError::InvalidMbql("chart width must be a positive integer".into())
        })?,
        _ => metabase_rs_core::DEFAULT_CHART_WIDTH,
    };
    let height = match params.get("height") {
        Some(raw) if !raw.trim().is_empty() => raw.trim().parse::<u32>().map_err(|_| {
            QueryError::InvalidMbql("chart height must be a positive integer".into())
        })?,
        _ => metabase_rs_core::DEFAULT_CHART_HEIGHT,
    };
    let title = params
        .get("title")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(default_title);
    let x_column = params
        .get("x")
        .or_else(|| params.get("x_column"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let y_column = params
        .get("y")
        .or_else(|| params.get("y_column"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(ChartOptions {
        chart_type,
        title,
        width,
        height,
        theme,
        x_column,
        y_column,
    })
}

fn handle_compile_dataset(
    _user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let req_json: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let raw_target = req_json.get("mbql").unwrap_or(&req_json);
    let expanded_buf;
    let target = if let Some(db_id) = req_json
        .get("database")
        .or_else(|| raw_target.get("database"))
        .and_then(Value::as_i64)
    {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match catalog.expand_semantics_for_database(db_id, raw_target, &BTreeMap::new()) {
            Ok(exp) => {
                expanded_buf = exp.query;
                &expanded_buf
            }
            Err(err) => return HttpResponse::from_error(err),
        }
    } else {
        raw_target
    };
    let dialect_opt = req_json
        .get("dialect")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match dialect_opt {
        None | Some("all") | Some("ALL") => match compile_mbql_all_dialects(target) {
            Ok(bundle) => json_ok(&bundle),
            Err(err) => HttpResponse::from_error(err),
        },
        Some(d_str) => {
            let dialect = match Dialect::from_name(d_str) {
                Ok(d) => d,
                Err(err) => return HttpResponse::from_error(err),
            };
            match compile_dataset_request(target, dialect) {
                Ok(compiled) => json_ok(&compiled),
                Err(err) => HttpResponse::from_error(err),
            }
        }
    }
}

fn handle_list_active_queries(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    let is_admin = !state.require_auth || user.is_some_and(|u| u.is_superuser);
    let uid = user.map(|u| u.id);
    let active: Vec<_> = state
        .active_queries
        .list_active()
        .into_iter()
        .filter(|q| is_admin || q.user_id == uid)
        .collect();
    let count = active.len();
    HttpResponse::json(
        200,
        "OK",
        &json!({
            "active_queries": active,
            "count": count,
        }),
    )
}

fn handle_cancel_dataset_query(
    query_id: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let valid_id = match validate_query_id(query_id) {
        Ok(id) => id,
        Err(err) => return HttpResponse::from_error(err),
    };
    let Some(info) = state.active_queries.get(&valid_id) else {
        return HttpResponse::from_error(QueryError::NotFound(format!(
            "active query '{valid_id}' not found"
        )));
    };
    let is_admin = !state.require_auth || user.is_some_and(|u| u.is_superuser);
    let is_owner = user.is_some_and(|u| info.user_id == Some(u.id));
    if !is_admin && !is_owner {
        return HttpResponse::from_error(QueryError::Forbidden(
            "only administrators or the query owner may cancel an active query".into(),
        ));
    }

    match state.active_queries.cancel(&valid_id) {
        Ok(result) => {
            state.record_audit(
                user.map(|u| u.id),
                "dataset_query_cancel",
                info.database_id,
                Some("query"),
                Some(&valid_id),
                json!({
                    "method": result.method,
                    "dialect": result.dialect,
                    "backend_pid": result.backend_pid,
                }),
                "ok",
                0,
            );
            json_ok(&result)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_card_chart_svg(
    id_str: &str,
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let card = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let card = match catalog.get_card(card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Err(err) =
            catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
        {
            return HttpResponse::from_error(err);
        }
        card
    };

    let options = QueryExecutionOptions {
        query_id: None,
        statement_timeout_ms: state.default_statement_timeout_ms,
        read_only: true,
        user_id: user.map(|u| u.id),
        database_id: Some(card.database_id),
    };
    let (dataset, cache_status, _) = match execute_dataset_result_with_options(
        user,
        card.database_id,
        &card.dataset_query,
        state,
        &options,
        false,
    ) {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let chart_opts = match parse_chart_options_from_query(
        &req.query_params,
        Some(card.name.clone()),
        Some(&card.display),
        &dataset,
    ) {
        Ok(o) => o,
        Err(err) => return HttpResponse::from_error(err),
    };
    match render_dataset_svg(&dataset, &chart_opts) {
        Ok(svg) => svg_response(svg).with_header("X-Metabase-Cache", cache_status),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_dataset_chart_svg(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let req_json: Value = match parse_json_body(&req.body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db_id = req_json
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);

    let options = QueryExecutionOptions {
        query_id: None,
        statement_timeout_ms: state.default_statement_timeout_ms,
        read_only: true,
        user_id: user.map(|u| u.id),
        database_id: Some(db_id),
    };
    let (dataset, cache_status, _) =
        match execute_dataset_result_with_options(user, db_id, &req_json, state, &options, false) {
            Ok(res) => res,
            Err(resp) => return resp,
        };

    let mut params = req.query_params.clone();
    if let Some(t) = req_json.get("chart_type").and_then(Value::as_str) {
        params
            .entry("type".to_string())
            .or_insert_with(|| t.to_string());
    }
    if let Some(title) = req_json.get("title").and_then(Value::as_str) {
        params
            .entry("title".to_string())
            .or_insert_with(|| title.to_string());
    }
    if let Some(theme) = req_json.get("theme").and_then(Value::as_str) {
        params
            .entry("theme".to_string())
            .or_insert_with(|| theme.to_string());
    }

    let chart_opts = match parse_chart_options_from_query(&params, None, None, &dataset) {
        Ok(o) => o,
        Err(err) => return HttpResponse::from_error(err),
    };
    match render_dataset_svg(&dataset, &chart_opts) {
        Ok(svg) => svg_response(svg).with_header("X-Metabase-Cache", cache_status),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_embed_card_svg(jwt_token: &str, req: &HttpRequest, state: &ServerState) -> HttpResponse {
    let now = now_unix_secs();
    let (card_id, claims) =
        match verify_embed_token_for_card(jwt_token, &state.embedding_secret_key, now) {
            Ok(v) => v,
            Err(err) => {
                state.metrics.record_auth_failure();
                return HttpResponse::from_error(err);
            }
        };

    // Strip chart rendering query params before validating locked embed parameters.
    let mut embed_query_params = req.query_params.clone();
    for k in [
        "type", "chart", "width", "height", "theme", "title", "x", "y", "x_column", "y_column",
    ] {
        embed_query_params.remove(k);
    }

    let merged_params = match resolve_embed_params(&claims.params, &embed_query_params) {
        Ok(p) => p,
        Err(err) => {
            state.metrics.record_query_denied(0);
            return HttpResponse::from_error(err);
        }
    };

    let (card, effective_query, effective_user) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let effective_user = match resolve_embed_user(&catalog, &claims, None) {
            Ok(u) => u,
            Err(err) => return HttpResponse::from_error(err),
        };
        let card = match catalog.get_card(card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Err(err) = catalog.authorize_collection_access(
            effective_user.as_ref(),
            card.collection_id,
            PermissionLevel::Read,
        ) {
            return HttpResponse::from_error(err);
        }
        let supplied = embed_params_to_supplied_list(&merged_params);
        let eff_q = match apply_parameters_with_defs(&card.dataset_query, &[], &[], &supplied, true)
        {
            Ok(q) => q,
            Err(err) => return HttpResponse::from_error(err),
        };
        (card, eff_q, effective_user)
    };

    let options = QueryExecutionOptions {
        query_id: None,
        statement_timeout_ms: state.default_statement_timeout_ms,
        read_only: true,
        user_id: effective_user.as_ref().map(|u| u.id),
        database_id: Some(card.database_id),
    };
    let (dataset, cache_status, _) = match execute_dataset_result_with_options(
        effective_user.as_ref(),
        card.database_id,
        &effective_query,
        state,
        &options,
        false,
    ) {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let chart_opts = match parse_chart_options_from_query(
        &req.query_params,
        Some(card.name.clone()),
        Some(&card.display),
        &dataset,
    ) {
        Ok(o) => o,
        Err(err) => return HttpResponse::from_error(err),
    };
    match render_dataset_svg(&dataset, &chart_opts) {
        Ok(svg) => svg_response(svg).with_header("X-Metabase-Cache", cache_status),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn format_dataset_response(dataset: &DatasetResponse, export: DatasetExport) -> HttpResponse {
    match export {
        DatasetExport::Contract => match serde_json::to_value(dataset) {
            Ok(v) => HttpResponse::json(200, "OK", &v),
            Err(err) => internal_error(&err.to_string()),
        },
        DatasetExport::Json => match dataset_to_json(dataset) {
            Ok(text) => HttpResponse::text(200, "OK", "application/json; charset=utf-8", text),
            Err(err) => internal_error(&err.to_string()),
        },
        DatasetExport::Csv => match dataset_to_csv(dataset) {
            Ok(text) => HttpResponse::text(200, "OK", "text/csv; charset=utf-8", text).with_header(
                "Content-Disposition",
                "attachment; filename=\"query_result.csv\"",
            ),
            Err(err) => internal_error(&err.to_string()),
        },
        DatasetExport::Xlsx => match dataset_to_xlsx(dataset) {
            Ok(bytes) => HttpResponse::bytes(
                200,
                "OK",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                bytes,
            )
            .with_header(
                "Content-Disposition",
                "attachment; filename=\"query_result.xlsx\"",
            ),
            Err(err) => internal_error(&err.to_string()),
        },
        DatasetExport::Ndjson => {
            match dataset_to_ndjson_with_options(dataset, NdjsonExportOptions::default()) {
                Ok((text, stats)) => {
                    HttpResponse::text(200, "OK", "application/x-ndjson; charset=utf-8", text)
                        .with_header(
                            "Content-Disposition",
                            "attachment; filename=\"query_result.ndjson\"",
                        )
                        .with_header("X-Metabase-Row-Count", stats.rows_emitted.to_string())
                        .with_header(
                            "X-Metabase-Truncated",
                            if stats.truncated { "true" } else { "false" },
                        )
                }
                Err(err) => HttpResponse::from_error(err),
            }
        }
    }
}

fn handle_get_permission_graph(user: Option<&UserRecord>, state: &ServerState) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match get_collection_permission_graph(&catalog) {
        Ok(graph) => json_ok(&graph),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_update_permission_graph(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: UpdatePermissionGraphInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid permission graph payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        update_collection_permission_graph(&catalog, &input)
    };
    match res {
        Ok(updated) => {
            state.invalidate_auth_and_query_caches();
            state.invalidate_dashboard_cache();
            state.record_audit(
                user.map(|u| u.id),
                "permissions_graph_update",
                None,
                Some("permissions_graph"),
                Some(&updated.revision.to_string()),
                json!({"revision": updated.revision, "groups": updated.groups.len()}),
                "ok",
                0,
            );
            json_ok(&updated)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_persist_model(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid model id");
    };
    let schema_override = if body.is_empty() {
        None
    } else {
        match parse_json_body(body) {
            Ok(v) => v
                .get("schema")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            Err(resp) => return resp,
        }
    };

    let t0 = Instant::now();
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let card = match catalog.get_card(card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        let db = match catalog.get_database(card.database_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match db.engine.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => {
                    persist_model_postgres(&catalog, &driver, card_id, schema_override.as_deref())
                }
                Err(e) => Err(e),
            },
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => persist_model_sqlite(&catalog, &engine, card_id),
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for model persistence: {other}"
            ))),
        }
    };

    match res {
        Ok(rec) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(rec.database_id);
            }
            state.record_audit(
                user.map(|u| u.id),
                "model_persist",
                Some(rec.database_id),
                Some("model"),
                Some(&rec.card_id.to_string()),
                json!({
                    "schema": rec.schema_name,
                    "view_name": rec.view_name,
                    "row_count": rec.row_count,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&rec)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_refresh_model(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid model id");
    };
    let t0 = Instant::now();
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let existing = match catalog.get_persisted_model(card_id) {
            Ok(p) => p,
            Err(err) => return HttpResponse::from_error(err),
        };
        let db = match catalog.get_database(existing.database_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match db.engine.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => refresh_model_postgres(&catalog, &driver, card_id),
                Err(e) => Err(e),
            },
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => refresh_model_sqlite(&catalog, &engine, card_id),
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for model refresh: {other}"
            ))),
        }
    };

    match res {
        Ok(rec) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(rec.database_id);
            }
            state.record_audit(
                user.map(|u| u.id),
                "model_refresh",
                Some(rec.database_id),
                Some("model"),
                Some(&rec.card_id.to_string()),
                json!({
                    "view_name": rec.view_name,
                    "row_count": rec.row_count,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&rec)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_model_persistence(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid model id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let card = match catalog.get_card(card_id) {
        Ok(c) => c,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, card.collection_id, PermissionLevel::Read)
    {
        return HttpResponse::from_error(err);
    }
    match catalog.get_persisted_model(card_id) {
        Ok(rec) => json_ok(&rec),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_unpersist_model(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid model id");
    };
    let db_id_res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let existing = match catalog.get_persisted_model(card_id) {
            Ok(p) => p,
            Err(err) => return HttpResponse::from_error(err),
        };
        let db = match catalog.get_database(existing.database_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let res = match db.engine.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => unpersist_model_postgres(&catalog, &driver, card_id),
                Err(e) => Err(e),
            },
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => unpersist_model_sqlite(&catalog, &engine, card_id),
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for model unpersist: {other}"
            ))),
        };
        res.map(|()| db.id)
    };
    match db_id_res {
        Ok(db_id) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(db_id);
            }
            HttpResponse::bytes(204, "No Content", "text/plain; charset=utf-8", Vec::new())
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_materialize_model(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid model id");
    };
    let opts: MaterializeModelOptions = if body.is_empty() {
        MaterializeModelOptions::default()
    } else {
        match parse_json_body(body).and_then(|v| {
            serde_json::from_value::<MaterializeModelOptions>(v)
                .map_err(|e| bad_request(&format!("invalid materialize options: {e}")))
        }) {
            Ok(o) => o,
            Err(resp) => return resp,
        }
    };

    let t0 = Instant::now();
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let card = match catalog.get_card(card_id) {
            Ok(c) => c,
            Err(err) => return HttpResponse::from_error(err),
        };
        let db = match catalog.get_database(card.database_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match db.engine.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => materialize_model_postgres(&catalog, &driver, card_id, &opts),
                Err(e) => Err(e),
            },
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => materialize_model_sqlite(&catalog, &engine, card_id, &opts),
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for model materialization: {other}"
            ))),
        }
    };

    match res {
        Ok(report) => {
            let mut inv_tables = report.lineage_upstream_tables.clone();
            inv_tables.push(report.record.view_name.clone());
            let invalidated = if let Ok(mut cache) = state.cache.lock() {
                let by_tbl = cache.invalidate_tables(Some(report.record.database_id), &inv_tables);
                let by_db = if by_tbl == 0 {
                    cache.invalidate_database(report.record.database_id)
                } else {
                    0
                };
                by_tbl + by_db
            } else {
                0
            };
            state.record_audit(
                user.map(|u| u.id),
                "model_materialize",
                Some(report.record.database_id),
                Some("model"),
                Some(&report.record.card_id.to_string()),
                json!({
                    "qualified_target": report.qualified_target,
                    "storage_kind": report.storage_kind,
                    "atomic_swap": report.atomic_swap,
                    "row_count": report.record.row_count,
                    "refresh_count": report.refresh_count,
                    "cache_invalidated": invalidated,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            let mut body_val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            if let Some(obj) = body_val.as_object_mut() {
                obj.insert("cache_invalidated_entries".into(), json!(invalidated));
            }
            HttpResponse::json(200, "OK", &body_val)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_database_schema_drift(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(db_id) = id_str.parse::<i64>() else {
        return bad_request("invalid database id");
    };
    let opts: SchemaDriftOptions = if body.is_empty() {
        SchemaDriftOptions::default()
    } else {
        match parse_json_body(body).and_then(|v| {
            serde_json::from_value::<SchemaDriftOptions>(v)
                .map_err(|e| bad_request(&format!("invalid schema drift options: {e}")))
        }) {
            Ok(o) => o,
            Err(resp) => return resp,
        }
    };

    let t0 = Instant::now();
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let db = match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match db.engine.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => {
                    detect_schema_drift_with_driver(&catalog, &driver, db_id, user, &opts)
                }
                Err(e) => Err(e),
            },
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => {
                    detect_schema_drift_with_driver(&catalog, &engine, db_id, user, &opts)
                }
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for live schema-drift detection: {other}"
            ))),
        }
    };

    match res {
        Ok(report) => {
            state.record_audit(
                user.map(|u| u.id),
                "schema_drift_check",
                Some(db_id),
                Some("database"),
                Some(&db_id.to_string()),
                json!({
                    "has_drift": report.has_drift,
                    "has_breaking_drift": report.has_breaking_drift,
                    "breaking_count": report.breaking_count,
                    "warning_count": report.warning_count,
                    "total_broken_assets": report.broken_assets.total_broken,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&report)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_table_quality_profile(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(table_id) = id_str.parse::<i64>() else {
        return bad_request("invalid table id");
    };
    let req_opts: TableProfileRequest = if body.is_empty() {
        TableProfileRequest::default()
    } else {
        match parse_json_body(body).and_then(|v| {
            serde_json::from_value::<TableProfileRequest>(v)
                .map_err(|e| bad_request(&format!("invalid table profile request: {e}")))
        }) {
            Ok(o) => o,
            Err(resp) => return resp,
        }
    };

    let t0 = Instant::now();
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let tbl = match catalog.get_table_metadata(table_id) {
            Ok(t) => t,
            Err(err) => return HttpResponse::from_error(err),
        };
        let db = match catalog.get_database(tbl.db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match db.engine.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
            {
                Ok(driver) => {
                    profile_table_with_driver(&catalog, &driver, user, table_id, &req_opts)
                }
                Err(e) => Err(e),
            },
            "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
                Ok(engine) => {
                    profile_table_with_driver(&catalog, &engine, user, table_id, &req_opts)
                }
                Err(e) => Err(e),
            },
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine for live data-quality profiling: {other}"
            ))),
        }
    };

    match res {
        Ok(profile) => {
            state.record_audit(
                user.map(|u| u.id),
                "table_quality_profile",
                Some(profile.database_id),
                Some("table"),
                Some(&table_id.to_string()),
                json!({
                    "table_name": profile.table_name,
                    "row_count": profile.row_count,
                    "quality_score": profile.quality_score,
                    "quality_grade": profile.quality_grade,
                    "assertions_passed": profile.assertions_passed,
                    "assertions_failed": profile.assertions_failed,
                    "sandboxed": profile.sandboxed,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&profile)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_lineage(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let graph = match build_lineage_graph(&catalog, user) {
        Ok(g) => g,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Some(table) = req.query_params.get("table") {
        let column = req.query_params.get("column").map(String::as_str);
        let db_id = req
            .query_params
            .get("database_id")
            .and_then(|s| s.parse::<i64>().ok());
        let impact = graph.query_impact(table, column, db_id);
        return json_ok(&impact);
    }
    json_ok(&graph)
}

fn handle_lineage_impact(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let Some(table) = req.query_params.get("table") else {
        return bad_request("missing required query parameter 'table'");
    };
    let column = req.query_params.get("column").map(String::as_str);
    let db_id = req
        .query_params
        .get("database_id")
        .and_then(|s| s.parse::<i64>().ok());
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let graph = match build_lineage_graph(&catalog, user) {
        Ok(g) => g,
        Err(err) => return HttpResponse::from_error(err),
    };
    let impact = graph.query_impact(table, column, db_id);
    json_ok(&impact)
}

fn handle_lineage_table(
    table_name: &str,
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let column = req.query_params.get("column").map(String::as_str);
    let db_id = req
        .query_params
        .get("database_id")
        .and_then(|s| s.parse::<i64>().ok());
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let graph = match build_lineage_graph(&catalog, user) {
        Ok(g) => g,
        Err(err) => return HttpResponse::from_error(err),
    };
    let report = graph.inspect_table(table_name, column, db_id);
    json_ok(&report)
}

fn handle_lineage_card(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(card_id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let graph = match build_lineage_graph(&catalog, user) {
        Ok(g) => g,
        Err(err) => return HttpResponse::from_error(err),
    };
    match graph.inspect_card(card_id) {
        Some(report) => json_ok(&report),
        None => HttpResponse::from_error(QueryError::NotFound(format!("card {card_id} not found"))),
    }
}

fn handle_list_snippets(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let include_archived = req
        .query_params
        .get("archived")
        .is_some_and(|v| v == "true" || v == "1");
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_snippets(include_archived) {
        Ok(snips) => {
            let visible: Vec<_> = snips
                .into_iter()
                .filter(|s| {
                    catalog
                        .authorize_collection_access(user, s.collection_id, PermissionLevel::Read)
                        .is_ok()
                })
                .collect();
            json_ok(&visible)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_snippet(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid snippet id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_snippet(id) {
        Ok(snip) => {
            if let Err(err) =
                catalog.authorize_collection_access(user, snip.collection_id, PermissionLevel::Read)
            {
                return HttpResponse::from_error(err);
            }
            json_ok(&snip)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_snippet(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: CreateSnippetInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid SQL snippet payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, input.collection_id, PermissionLevel::Write)
    {
        return HttpResponse::from_error(err);
    }
    match catalog.create_snippet(&input, user.map(|u| u.id)) {
        Ok(snip) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.clear();
            }
            json_ok(&snip)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_update_snippet(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid snippet id");
    };
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: UpdateSnippetInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid SQL snippet update payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let existing = match catalog.get_snippet(id) {
        Ok(s) => s,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Err(err) =
        catalog.authorize_collection_access(user, existing.collection_id, PermissionLevel::Write)
    {
        return HttpResponse::from_error(err);
    }
    if let Some(target_col) = input.collection_id {
        if let Err(err) =
            catalog.authorize_collection_access(user, target_col, PermissionLevel::Write)
        {
            return HttpResponse::from_error(err);
        }
    }
    match catalog.update_snippet(id, &input) {
        Ok(updated) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.clear();
            }
            json_ok(&updated)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_snippet(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid snippet id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    let existing = match catalog.get_snippet(id) {
        Ok(s) => s,
        Err(err) => return HttpResponse::from_error(err),
    };
    if let Some(u) = user {
        let is_admin = u.is_superuser || u.group_ids.contains(&ADMIN_GROUP_ID);
        if !is_admin {
            if existing.collection_id.is_some() {
                if let Err(err) = catalog.authorize_collection_access(
                    Some(u),
                    existing.collection_id,
                    PermissionLevel::Write,
                ) {
                    return HttpResponse::from_error(err);
                }
            } else if existing.creator_id != Some(u.id) {
                return HttpResponse::from_error(QueryError::Forbidden(
                    "only the creator or an administrator can delete this SQL snippet".into(),
                ));
            }
        }
    }
    match catalog.delete_snippet(id) {
        Ok(()) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.clear();
            }
            HttpResponse::bytes(204, "No Content", "text/plain; charset=utf-8", Vec::new())
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_explain_dataset(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let t0 = Instant::now();
    let req_json: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db_id = req_json
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    let analyze = req_json
        .get("analyze")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let (db, prepared) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let db = match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let dialect = match Dialect::from_name(&db.engine) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        match catalog.authorize_and_prepare_query(user, db_id, &req_json, dialect) {
            Ok(p) => (db, p),
            Err(err) => {
                drop(catalog);
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                return HttpResponse::from_error(err);
            }
        }
    };

    let explain_res = match db.engine.to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => match PostgresConfig::from_details(&db.details)
            .and_then(|cfg| PostgresDriver::connect_config(&cfg))
        {
            Ok(driver) => driver.explain_compiled(&prepared.compiled, analyze),
            Err(e) => Err(e),
        },
        "sqlite" | "sqlite3" => match SqliteEngine::open(&db.path) {
            Ok(engine) => engine.explain_compiled(&prepared.compiled, analyze),
            Err(e) => Err(e),
        },
        other => Err(QueryError::UnsupportedDialect(format!(
            "unsupported engine for EXPLAIN: {other}"
        ))),
    };

    match explain_res {
        Ok(summary) => {
            state.record_audit(
                user.map(|u| u.id),
                "dataset_explain",
                Some(db.id),
                Some("database"),
                Some(&db.id.to_string()),
                json!({
                    "dialect": summary.dialect,
                    "analyze": summary.analyze,
                    "total_cost": summary.total_cost,
                    "cost_score": summary.advisor.query_cost_score,
                    "grade": summary.advisor.performance_grade,
                    "seq_scans": summary.seq_scans.len(),
                    "recommendations": summary.index_recommendations.len(),
                    "advisor_findings": summary.advisor.findings.len(),
                    "concurrent_recommendations": summary.advisor.index_recommendations.len(),
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&summary)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_cohort_dataset(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let t0 = Instant::now();
    let req_json: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let cohort_req: CohortRetentionRequest = match serde_json::from_value(req_json) {
        Ok(r) => r,
        Err(e) => {
            return HttpResponse::from_error(QueryError::InvalidMbql(format!(
                "invalid cohort retention request: {e}"
            )));
        }
    };
    let unit = match validate_cohort_request(&cohort_req) {
        Ok(u) => u,
        Err(err) => return HttpResponse::from_error(err),
    };
    let db_id = cohort_req.database.unwrap_or(state.default_db_id);
    let base_mbql = match build_cohort_base_mbql(&cohort_req, db_id) {
        Ok(v) => v,
        Err(err) => return HttpResponse::from_error(err),
    };

    if cohort_req.compile_only {
        let target_name = cohort_req.dialect.as_deref().unwrap_or("postgres");
        let compile_res: Result<CohortRetentionMatrix, QueryError> = (|| {
            let catalog = state
                .catalog
                .lock()
                .map_err(|_| QueryError::Database("catalog lock poisoned".into()))?;
            let _ = catalog.get_database(db_id)?;
            if target_name.eq_ignore_ascii_case("all") {
                let mut compiled_dialects = BTreeMap::new();
                let mut primary_sql = String::new();
                for d in Dialect::all() {
                    let prepared =
                        catalog.authorize_and_prepare_query(user, db_id, &base_mbql, d)?;
                    let compiled =
                        compile_cohort_retention_sql(&cohort_req, &prepared.compiled, d)?;
                    if d == Dialect::Postgres {
                        primary_sql = compiled.sql.clone();
                    }
                    compiled_dialects.insert(d.to_string(), compiled.sql);
                }
                Ok(CohortRetentionMatrix {
                    source_table: cohort_req.source_table.clone(),
                    entity_column: cohort_req.entity_column.clone(),
                    timestamp_column: cohort_req.timestamp_column.clone(),
                    cohort_unit: cohort_req.cohort_unit.to_ascii_lowercase(),
                    max_periods: cohort_req.max_periods,
                    dialect: "all".to_string(),
                    compiled_sql: primary_sql,
                    compiled_dialects: Some(compiled_dialects),
                    total_entities: 0,
                    cohorts: Vec::new(),
                    overall_retention_pct: Vec::new(),
                })
            } else {
                let target_dialect = Dialect::from_name(target_name)?;
                let prepared =
                    catalog.authorize_and_prepare_query(user, db_id, &base_mbql, target_dialect)?;
                let compiled =
                    compile_cohort_retention_sql(&cohort_req, &prepared.compiled, target_dialect)?;
                Ok(CohortRetentionMatrix {
                    source_table: cohort_req.source_table.clone(),
                    entity_column: cohort_req.entity_column.clone(),
                    timestamp_column: cohort_req.timestamp_column.clone(),
                    cohort_unit: cohort_req.cohort_unit.to_ascii_lowercase(),
                    max_periods: cohort_req.max_periods,
                    dialect: target_dialect.to_string(),
                    compiled_sql: compiled.sql,
                    compiled_dialects: None,
                    total_entities: 0,
                    cohorts: Vec::new(),
                    overall_retention_pct: Vec::new(),
                })
            }
        })();

        return match compile_res {
            Ok(matrix) => json_ok(&matrix),
            Err(err) => {
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                HttpResponse::from_error(err)
            }
        };
    }

    let (db, dialect, cohort_compiled) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let db = match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let dialect = match Dialect::from_name(&db.engine) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let prepared = match catalog.authorize_and_prepare_query(user, db_id, &base_mbql, dialect) {
            Ok(p) => p,
            Err(err) => {
                drop(catalog);
                let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                if matches!(err, QueryError::Forbidden(_)) {
                    state.metrics.record_query_denied(dur_us);
                } else {
                    state.metrics.record_query_error(dur_us);
                }
                return HttpResponse::from_error(err);
            }
        };
        let cohort_compiled =
            match compile_cohort_retention_sql(&cohort_req, &prepared.compiled, dialect) {
                Ok(c) => c,
                Err(err) => return HttpResponse::from_error(err),
            };
        (db, dialect, cohort_compiled)
    };

    let exec_res = open_driver_for_record(&db)
        .and_then(|driver| driver.execute_compiled(&cohort_compiled))
        .and_then(|ds| {
            build_cohort_matrix_from_dataset(
                &cohort_req,
                unit,
                dialect,
                cohort_compiled.sql.clone(),
                None,
                &ds,
            )
        });

    match exec_res {
        Ok(matrix) => {
            state.record_audit(
                user.map(|u| u.id),
                "dataset_cohort",
                Some(db.id),
                Some("database"),
                Some(&db.id.to_string()),
                json!({
                    "source_table": matrix.source_table,
                    "cohort_unit": matrix.cohort_unit,
                    "dialect": matrix.dialect,
                    "cohorts": matrix.cohorts.len(),
                    "total_entities": matrix.total_entities,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&matrix)
        }
        Err(err) => {
            let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            state.metrics.record_query_error(dur_us);
            HttpResponse::from_error(err)
        }
    }
}

fn open_driver_for_record(db: &DatabaseRecord) -> Result<Box<dyn QueryDriver>, QueryError> {
    match db.engine.to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => {
            let cfg = PostgresConfig::from_details(&db.details)?;
            let driver = PostgresDriver::connect_config(&cfg)?;
            Ok(Box::new(driver))
        }
        "sqlite" | "sqlite3" => {
            let engine = SqliteEngine::open(&db.path)?;
            Ok(Box::new(engine))
        }
        other => Err(QueryError::UnsupportedDialect(format!(
            "unsupported database engine: {other}"
        ))),
    }
}

fn handle_list_masking_policies(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let db_filter = req
        .query_params
        .get("database_id")
        .and_then(|s| s.parse::<i64>().ok());
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_column_masking_policies(db_filter) {
        Ok(policies) => json_ok(&policies),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_set_masking_policy(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(group_id) = payload.get("group_id").and_then(Value::as_i64) else {
        return bad_request("missing 'group_id'");
    };
    let database_id = payload
        .get("database_id")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    let table_name = payload
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let column_name = payload
        .get("column_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let strategy_str = payload
        .get("strategy")
        .and_then(Value::as_str)
        .unwrap_or("");
    let strategy = match MaskingStrategy::from_str_strategy(strategy_str) {
        Ok(s) => s,
        Err(err) => return HttpResponse::from_error(err),
    };
    let salt = payload
        .get("salt")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let policy = ColumnMaskingPolicy {
        group_id,
        database_id,
        table_name,
        column_name,
        strategy,
        salt,
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.set_column_masking_policy(&policy)
    };
    match res {
        Ok(saved) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(saved.database_id);
            }
            state.invalidate_dashboard_cache();
            state.record_audit(
                user.map(|u| u.id),
                "masking.set",
                Some(saved.database_id),
                Some("table"),
                Some(&format!("{}.{}", saved.table_name, saved.column_name)),
                json!({
                    "group_id": saved.group_id,
                    "strategy": saved.strategy.as_str(),
                }),
                "ok",
                0,
            );
            json_ok(&saved)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_masking_policy(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(group_id) = payload.get("group_id").and_then(Value::as_i64) else {
        return bad_request("missing 'group_id'");
    };
    let database_id = payload
        .get("database_id")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    let table_name = payload
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let column_name = payload
        .get("column_name")
        .and_then(Value::as_str)
        .unwrap_or("");

    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.delete_column_masking_policy(group_id, database_id, table_name, column_name)
    };
    match res {
        Ok(deleted) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(database_id);
            }
            state.invalidate_dashboard_cache();
            state.record_audit(
                user.map(|u| u.id),
                "masking.delete",
                Some(database_id),
                Some("table"),
                Some(&format!("{table_name}.{column_name}")),
                json!({"group_id": group_id, "deleted": deleted}),
                "ok",
                0,
            );
            json_ok(&json!({"deleted": deleted}))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_update_card(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: UpdateCardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid card update payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.update_card(id, &input, user)
    };
    match res {
        Ok((card, revision)) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(card.database_id);
            }
            state.invalidate_dashboard_cache();
            json_ok(&json!({
                "card": card,
                "revision": revision,
            }))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_card_revisions(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_card_revisions(id, user) {
        Ok(revs) => json_ok(&revs),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_revert_card(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: RevertEntityInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid card revert payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.revert_card(id, &input, user)
    };
    match res {
        Ok((card, revision)) => {
            if let Ok(mut cache) = state.cache.lock() {
                cache.invalidate_database(card.database_id);
            }
            state.invalidate_dashboard_cache();
            json_ok(&json!({
                "card": card,
                "revision": revision,
            }))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_update_dashboard(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: UpdateDashboardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid dashboard update payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.update_dashboard(id, &input, user)
    };
    match res {
        Ok((dashboard, revision)) => {
            state.invalidate_dashboard_cache();
            json_ok(&json!({
                "dashboard": dashboard,
                "revision": revision,
            }))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_dashboard_revisions(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_dashboard_revisions(id, user) {
        Ok(revs) => json_ok(&revs),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_revert_dashboard(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let input: RevertEntityInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid dashboard revert payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.revert_dashboard(id, &input, user)
    };
    match res {
        Ok((dashboard, revision)) => {
            state.invalidate_dashboard_cache();
            json_ok(&json!({
                "dashboard": dashboard,
                "revision": revision,
            }))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_federated_dataset(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let t0 = Instant::now();
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let req: FederatedQueryRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid federated query payload: {err}")),
    };

    let (left_db, right_db) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let l = match catalog.get_database(req.left.database) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let r = match catalog.get_database(req.right.database) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        (l, r)
    };

    let left_driver = match open_driver_for_record(&left_db) {
        Ok(d) => d,
        Err(err) => return HttpResponse::from_error(err),
    };
    let right_driver = match open_driver_for_record(&right_db) {
        Ok(d) => d,
        Err(err) => return HttpResponse::from_error(err),
    };

    let fed_res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        execute_federated_query(
            &catalog,
            user,
            &req,
            left_driver.as_ref(),
            right_driver.as_ref(),
        )
    };

    let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    match fed_res {
        Ok(resp) => {
            state.metrics.record_query_ok(false, dur_us);
            state.record_audit(
                user.map(|u| u.id),
                "dataset.federated",
                Some(req.left.database),
                Some("federation"),
                Some(&format!("{}+{}", req.left.database, req.right.database)),
                json!({
                    "left_rows": resp.left_row_count,
                    "right_rows": resp.right_row_count,
                    "joined_rows": resp.row_count,
                    "left_masks": resp.left_masks_applied,
                    "right_masks": resp.right_masks_applied,
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&resp)
        }
        Err(err) => {
            if matches!(err, QueryError::Forbidden(_)) {
                state.metrics.record_query_denied(dur_us);
            } else {
                state.metrics.record_query_error(dur_us);
            }
            HttpResponse::from_error(err)
        }
    }
}

fn handle_ask_dataset(user: Option<&UserRecord>, body: &[u8], state: &ServerState) -> HttpResponse {
    let t0 = Instant::now();
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return HttpResponse::from_error(err);
    }
    let payload: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid ask query payload: {err}")),
    };
    let db_id = payload
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    let question = match payload.get("question").and_then(Value::as_str) {
        Some(q) => q.to_string(),
        None => return bad_request("missing 'question' string"),
    };
    let as_of = payload
        .get("as_of")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let dry_run = payload
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let ask_req = AskDatasetRequest {
        database: db_id,
        question,
        as_of,
        dry_run,
    };

    let db = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        }
    };
    let driver = match open_driver_for_record(&db) {
        Ok(d) => d,
        Err(err) => return HttpResponse::from_error(err),
    };

    let ask_res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        ask_question_with_driver(&catalog, user, &ask_req, driver.as_ref())
    };

    let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    match ask_res {
        Ok(resp) => {
            state.metrics.record_query_ok(false, dur_us);
            state.record_audit(
                user.map(|u| u.id),
                "dataset.ask",
                Some(db_id),
                Some("table"),
                Some(&resp.plan.source_table),
                json!({
                    "question": resp.plan.question,
                    "dry_run": dry_run,
                    "rows": resp.dataset.as_ref().map(|d| d.row_count).unwrap_or(0),
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&resp)
        }
        Err(err) => {
            if matches!(err, QueryError::Forbidden(_)) {
                state.metrics.record_query_denied(dur_us);
            } else {
                state.metrics.record_query_error(dur_us);
            }
            HttpResponse::from_error(err)
        }
    }
}

// -----------------------------------------------------------------------------
// Pass 10: Governed Semantic Metrics & Segments, RBAC Policy Simulator,
// Bounded Streaming NDJSON Export, and Detailed Operational Health
// -----------------------------------------------------------------------------

fn parse_bool_param(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn handle_detailed_health(state: &ServerState) -> HttpResponse {
    let (dbs, catalog_counts) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let dbs = match catalog.list_databases() {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let counts = catalog.entity_counts().unwrap_or_default();
        (dbs, counts)
    };

    let mut probes = Vec::with_capacity(dbs.len());
    let mut all_ok = true;
    for db in dbs {
        let t0 = Instant::now();
        let ping_res = match db.engine.to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => SqliteEngine::open(&db.path).and_then(|e| e.ping()),
            "postgres" | "postgresql" | "pg" => PostgresConfig::from_details(&db.details)
                .and_then(|cfg| PostgresDriver::connect_config(&cfg))
                .and_then(|drv| drv.ping()),
            other => Err(QueryError::UnsupportedDialect(format!(
                "unsupported engine: {other}"
            ))),
        };
        let latency_ms = (t0.elapsed().as_micros() as f64) / 1000.0;
        match ping_res {
            Ok(()) => probes.push(DatabaseHealthProbe {
                id: db.id,
                name: db.name,
                engine: db.engine,
                status: "ok".to_string(),
                latency_ms,
                error: None,
            }),
            Err(err) => {
                all_ok = false;
                probes.push(DatabaseHealthProbe {
                    id: db.id,
                    name: db.name,
                    engine: db.engine,
                    status: "degraded".to_string(),
                    latency_ms,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let cache_summary = state
        .cache
        .lock()
        .map(|c| CacheHealthSummary::from_stats(c.stats()))
        .unwrap_or(CacheHealthSummary {
            entries: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            invalidations: 0,
            hit_ratio: 0.0,
        });

    let active_list = state.active_queries.list_active();
    let max_running_ms = active_list.iter().map(|q| q.elapsed_ms).max().unwrap_or(0);
    let report = DetailedHealthReport {
        status: if all_ok {
            "ok".to_string()
        } else {
            "degraded".to_string()
        },
        uptime_secs: state.started_at.elapsed().as_secs(),
        databases: probes,
        cache: cache_summary,
        active_queries: ActiveQueriesHealthSummary {
            count: active_list.len(),
            max_running_ms,
        },
        catalog_counts,
    };
    json_ok(&report)
}

fn handle_simulate_permissions(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let req_val = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let sim_req: PolicySimulationRequest = match serde_json::from_value(req_val) {
        Ok(r) => r,
        Err(err) => return bad_request(&format!("invalid policy simulation payload: {err}")),
    };
    let t0 = Instant::now();
    let result = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        simulate_policy_access(&catalog, &sim_req)
    };
    match result {
        Ok(sim) => {
            state.record_audit(
                user.map(|u| u.id),
                "permissions_simulate",
                sim.target.database_id,
                Some(&sim.target.kind),
                sim.target
                    .card_id
                    .or(sim.target.dashboard_id)
                    .or(sim.target.collection_id)
                    .map(|id| id.to_string())
                    .or_else(|| sim.target.table_name.clone())
                    .as_deref(),
                json!({
                    "allowed": sim.allowed,
                    "effective_permission": sim.effective_permission.as_str(),
                    "sandboxes": sim.injected_sandboxes.len(),
                    "masks": sim.active_masks.len(),
                }),
                "ok",
                i64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
            );
            json_ok(&sim)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_export_ndjson(
    user: Option<&UserRecord>,
    req: &HttpRequest,
    state: &ServerState,
) -> HttpResponse {
    let req_json: Value = match parse_json_body(&req.body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db_id = req_json
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);

    let max_rows = req_json
        .get("max_rows")
        .and_then(Value::as_u64)
        .or_else(|| {
            req.query_params
                .get("max_rows")
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
        .map(|n| {
            usize::try_from(n)
                .unwrap_or(MAX_NDJSON_ROWS)
                .min(MAX_NDJSON_ROWS)
        })
        .unwrap_or(DEFAULT_NDJSON_MAX_ROWS);

    let max_bytes = req_json
        .get("max_bytes")
        .and_then(Value::as_u64)
        .or_else(|| {
            req.query_params
                .get("max_bytes")
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
        .map(|n| {
            usize::try_from(n)
                .unwrap_or(DEFAULT_NDJSON_MAX_BYTES)
                .min(DEFAULT_NDJSON_MAX_BYTES)
        })
        .unwrap_or(DEFAULT_NDJSON_MAX_BYTES);

    let neutralize_formulas = req_json
        .get("neutralize_formulas")
        .and_then(Value::as_bool)
        .or_else(|| {
            req.query_params
                .get("neutralize_formulas")
                .map(|s| parse_bool_param(s))
        })
        .unwrap_or(true);

    let include_schema_header = req_json
        .get("include_schema_header")
        .or_else(|| req_json.get("schema"))
        .and_then(Value::as_bool)
        .or_else(|| {
            req.query_params
                .get("include_schema_header")
                .or_else(|| req.query_params.get("schema"))
                .map(|s| parse_bool_param(s))
        })
        .unwrap_or(false);

    let raw_timeout = req_json
        .get("statement_timeout_ms")
        .or_else(|| req_json.get("timeout_ms"))
        .and_then(Value::as_u64);
    let effective_timeout =
        match validate_statement_timeout_ms(raw_timeout.or(state.default_statement_timeout_ms)) {
            Ok(ms) => ms,
            Err(err) => return HttpResponse::from_error(err),
        };
    let options = QueryExecutionOptions {
        query_id: None,
        statement_timeout_ms: effective_timeout,
        read_only: true,
        user_id: user.map(|u| u.id),
        database_id: Some(db_id),
    };

    let (dataset, cache_status, qid) = match execute_dataset_result_with_options(
        user,
        db_id,
        &req_json,
        state,
        &options,
        raw_timeout.is_some(),
    ) {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let export_opts = NdjsonExportOptions {
        neutralize_formulas,
        max_rows,
        max_bytes,
        include_schema_header,
    };
    match dataset_to_ndjson_with_options(&dataset, export_opts) {
        Ok((text, stats)) => {
            let mut resp =
                HttpResponse::text(200, "OK", "application/x-ndjson; charset=utf-8", text)
                    .with_header(
                        "Content-Disposition",
                        "attachment; filename=\"query_result.ndjson\"",
                    )
                    .with_header("X-Metabase-Cache", cache_status)
                    .with_header("X-Metabase-Row-Count", stats.rows_emitted.to_string())
                    .with_header("X-Metabase-Total-Rows", stats.total_rows.to_string())
                    .with_header(
                        "X-Metabase-Truncated",
                        if stats.truncated { "true" } else { "false" },
                    );
            if let Some(id) = qid {
                resp = resp.with_header("X-Metabase-Query-Id", id);
            }
            resp
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_metrics(req: &HttpRequest, state: &ServerState) -> HttpResponse {
    let db_id = req
        .query_params
        .get("database_id")
        .or_else(|| req.query_params.get("database"))
        .and_then(|s| s.trim().parse::<i64>().ok());
    let table_name = req
        .query_params
        .get("table")
        .or_else(|| req.query_params.get("table_name"))
        .map(String::as_str);
    let include_archived = req
        .query_params
        .get("include_archived")
        .is_some_and(|s| parse_bool_param(s));
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_metrics(db_id, table_name, include_archived) {
        Ok(list) => json_ok(&list),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_metric(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid metric id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_metric(id) {
        Ok(m) => json_ok(&m),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_metric(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let val = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut input: CreateMetricInput = match serde_json::from_value(val) {
        Ok(i) => i,
        Err(err) => return bad_request(&format!("invalid metric payload: {err}")),
    };
    if input.database_id.is_none() && input.table_id.is_none() {
        input.database_id = Some(state.default_db_id);
    }
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.create_metric(&input, user.map(|u| u.id))
    };
    match res {
        Ok(metric) => {
            state.invalidate_auth_and_query_caches();
            state.record_audit(
                user.map(|u| u.id),
                "metric_create",
                Some(metric.database_id),
                Some("metric"),
                Some(&metric.id.to_string()),
                json!({"name": metric.name, "table": metric.table_name}),
                "ok",
                0,
            );
            json_ok(&metric)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_update_metric(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid metric id");
    };
    let val = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let input: UpdateMetricInput = match serde_json::from_value(val) {
        Ok(i) => i,
        Err(err) => return bad_request(&format!("invalid metric update payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.update_metric(id, &input)
    };
    match res {
        Ok(metric) => {
            state.invalidate_auth_and_query_caches();
            state.record_audit(
                user.map(|u| u.id),
                "metric_update",
                Some(metric.database_id),
                Some("metric"),
                Some(&metric.id.to_string()),
                json!({"name": metric.name, "archived": metric.archived}),
                "ok",
                0,
            );
            json_ok(&metric)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_metric(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid metric id");
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.delete_metric(id)
    };
    match res {
        Ok(()) => {
            state.invalidate_auth_and_query_caches();
            state.record_audit(
                user.map(|u| u.id),
                "metric_delete",
                None,
                Some("metric"),
                Some(&id.to_string()),
                json!({}),
                "ok",
                0,
            );
            HttpResponse::json(200, "OK", &json!({"deleted": id}))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_segments(req: &HttpRequest, state: &ServerState) -> HttpResponse {
    let db_id = req
        .query_params
        .get("database_id")
        .or_else(|| req.query_params.get("database"))
        .and_then(|s| s.trim().parse::<i64>().ok());
    let table_name = req
        .query_params
        .get("table")
        .or_else(|| req.query_params.get("table_name"))
        .map(String::as_str);
    let include_archived = req
        .query_params
        .get("include_archived")
        .is_some_and(|s| parse_bool_param(s));
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_segments(db_id, table_name, include_archived) {
        Ok(list) => json_ok(&list),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_segment(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid segment id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_segment(id) {
        Ok(s) => json_ok(&s),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_segment(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let val = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut input: CreateSegmentInput = match serde_json::from_value(val) {
        Ok(i) => i,
        Err(err) => return bad_request(&format!("invalid segment payload: {err}")),
    };
    if input.database_id.is_none() && input.table_id.is_none() {
        input.database_id = Some(state.default_db_id);
    }
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.create_segment(&input, user.map(|u| u.id))
    };
    match res {
        Ok(seg) => {
            state.invalidate_auth_and_query_caches();
            state.record_audit(
                user.map(|u| u.id),
                "segment_create",
                Some(seg.database_id),
                Some("segment"),
                Some(&seg.id.to_string()),
                json!({"name": seg.name, "table": seg.table_name}),
                "ok",
                0,
            );
            json_ok(&seg)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_update_segment(
    id_str: &str,
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid segment id");
    };
    let val = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let input: UpdateSegmentInput = match serde_json::from_value(val) {
        Ok(i) => i,
        Err(err) => return bad_request(&format!("invalid segment update payload: {err}")),
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.update_segment(id, &input)
    };
    match res {
        Ok(seg) => {
            state.invalidate_auth_and_query_caches();
            state.record_audit(
                user.map(|u| u.id),
                "segment_update",
                Some(seg.database_id),
                Some("segment"),
                Some(&seg.id.to_string()),
                json!({"name": seg.name, "archived": seg.archived}),
                "ok",
                0,
            );
            json_ok(&seg)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_segment(
    id_str: &str,
    user: Option<&UserRecord>,
    state: &ServerState,
) -> HttpResponse {
    if let Err(resp) = require_admin(user, state) {
        return resp;
    }
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid segment id");
    };
    let res = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        catalog.delete_segment(id)
    };
    match res {
        Ok(()) => {
            state.invalidate_auth_and_query_caches();
            state.record_audit(
                user.map(|u| u.id),
                "segment_delete",
                None,
                Some("segment"),
                Some(&id.to_string()),
                json!({}),
                "ok",
                0,
            );
            HttpResponse::json(200, "OK", &json!({"deleted": id}))
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn parse_json_body(body: &[u8]) -> Result<Value, HttpResponse> {
    if let Err(err) = validate_json_nesting_depth(body, MAX_JSON_NESTING_DEPTH) {
        return Err(HttpResponse::from_error(err));
    }
    serde_json::from_slice(body).map_err(|err| {
        HttpResponse::json(
            400,
            "Bad Request",
            &json!({"status": "failed", "error": format!("invalid JSON payload: {err}")}),
        )
    })
}

fn json_ok<T: serde::Serialize>(val: &T) -> HttpResponse {
    match serde_json::to_value(val) {
        Ok(v) => HttpResponse::json(200, "OK", &v),
        Err(err) => internal_error(&err.to_string()),
    }
}

fn bad_request(msg: &str) -> HttpResponse {
    HttpResponse::json(
        400,
        "Bad Request",
        &json!({"status": "failed", "error": msg}),
    )
}

fn internal_error(msg: &str) -> HttpResponse {
    HttpResponse::json(
        500,
        "Internal Server Error",
        &json!({"status": "failed", "error": msg}),
    )
}

fn method_not_allowed(method: &str, path: &str) -> HttpResponse {
    HttpResponse::json(
        405,
        "Method Not Allowed",
        &json!({"status": "failed", "error": format!("method {method} not allowed for {path}")}),
    )
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n",
        resp.status_code,
        resp.status_text,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        header.push_str(&format!("{k}: {v}\r\n"));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}
