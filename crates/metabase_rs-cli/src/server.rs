use crate::ui::INDEX_HTML;
use metabase_rs_core::{
    apply_parameters_to_dataset_query, dataset_to_csv, dataset_to_json, dataset_to_xlsx,
    AddDashcardInput, Catalog, CreateCardInput, CreateDashboardInput, DatasetResponse,
    PermissionLevel, QueryCache, QueryError, SqliteEngine, UserRecord, ADMIN_GROUP_ID,
    DEFAULT_SESSION_TTL_SECS,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub db_path: PathBuf,
    pub meta_db_path: Option<PathBuf>,
    pub host: String,
    pub port: u16,
    pub admin_email: String,
    pub admin_password: String,
    pub cache_ttl_secs: u64,
    pub cache_max_entries: usize,
    pub require_auth: bool,
}

#[cfg(test)]
impl ServerConfig {
    pub fn for_db(db_path: PathBuf) -> Self {
        Self {
            db_path,
            meta_db_path: None,
            host: "127.0.0.1".to_string(),
            port: 3000,
            admin_email: "admin@metabase.local".to_string(),
            admin_password: "metabase".to_string(),
            cache_ttl_secs: 60,
            cache_max_entries: 512,
            require_auth: true,
        }
    }
}

pub struct ServerState {
    pub catalog: Mutex<Catalog>,
    pub cache: Mutex<QueryCache>,
    pub default_db_id: i64,
    pub require_auth: bool,
}

impl ServerState {
    pub fn initialize(config: &ServerConfig) -> Result<Self, Box<dyn std::error::Error>> {
        // Verify primary analytics DB is readable.
        let _ = SqliteEngine::open(&config.db_path)?;

        let catalog = match &config.meta_db_path {
            Some(path) if path.to_string_lossy() == ":memory:" => Catalog::in_memory()?,
            Some(path) => Catalog::open(path)?,
            None => {
                let mut meta_path = config.db_path.clone();
                let file_name = config
                    .db_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("analytics.sqlite");
                meta_path.set_file_name(format!("{file_name}.metabase.sqlite"));
                Catalog::open(meta_path)?
            }
        };

        let _ = catalog.ensure_admin_user(&config.admin_email, &config.admin_password)?;
        let db_path_str = config.db_path.to_string_lossy().into_owned();
        let db_rec = catalog.register_sqlite_database("Analytics DB", &db_path_str)?;
        let _ = catalog.sync_database_schema(db_rec.id)?;

        Ok(Self {
            catalog: Mutex::new(catalog),
            cache: Mutex::new(QueryCache::new(
                config.cache_max_entries,
                Duration::from_secs(config.cache_ttl_secs),
            )),
            default_db_id: db_rec.id,
            require_auth: config.require_auth,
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
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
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
    eprintln!(
        "metabase-rs listening on http://{bound_addr} (db: {}, auth: {})",
        config.db_path.display(),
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
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let state_clone = Arc::clone(&state);
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, &state_clone);
                });
            }
            Err(err) => {
                eprintln!("accept error: {err}");
            }
        }
    }
    Ok(())
}

pub fn handle_connection(
    mut stream: TcpStream,
    state: &ServerState,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let bytes_read = reader.read_line(&mut request_line)?;
    if bytes_read == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = len;
                }
            }
            headers.insert(key, val);
        }
    }

    let response = if content_length > MAX_BODY_BYTES {
        HttpResponse::json(
            413,
            "Payload Too Large",
            &json!({"status": "failed", "error": "request body exceeds maximum size"}),
        )
    } else {
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }
        let req = HttpRequest {
            method,
            path,
            headers,
            body,
        };
        route_request(&req, state)
    };

    write_response(&mut stream, &response)?;
    Ok(())
}

pub fn route_request(req: &HttpRequest, state: &ServerState) -> HttpResponse {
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
    if path == "/api/session" {
        return match method {
            "POST" => handle_login(&req.body, state),
            "DELETE" => handle_logout(req, state),
            _ => method_not_allowed(method, path),
        };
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

        // RBAC permissions (admin)
        ("GET", ["api", "permissions", "group"]) => handle_list_groups(state),
        ("POST", ["api", "permissions", "group"]) => {
            handle_create_group(current_user.as_ref(), &req.body, state)
        }
        ("POST", ["api", "permissions", "membership"]) => {
            handle_add_membership(current_user.as_ref(), &req.body, state)
        }
        ("PUT" | "POST", ["api", "permissions", "table"]) => {
            handle_set_table_permission(current_user.as_ref(), &req.body, state)
        }

        // Collections
        ("GET", ["api", "collection"]) => handle_list_collections(state),
        ("POST", ["api", "collection"]) => handle_create_collection(&req.body, state),

        // Databases & schema introspection
        ("GET", ["api", "database"]) => handle_list_databases(state),
        ("POST", ["api", "database"]) => {
            handle_register_database(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "database", id_str, "metadata"]) => handle_database_metadata(id_str, state),
        ("POST", ["api", "database", id_str, "sync_schema"]) => {
            handle_sync_database_schema(id_str, state)
        }

        // Cards (Saved Questions)
        ("GET", ["api", "card"]) => handle_list_cards(state),
        ("POST", ["api", "card"]) => handle_create_card(current_user.as_ref(), &req.body, state),
        ("GET", ["api", "card", id_str]) => handle_get_card(id_str, state),
        ("DELETE", ["api", "card", id_str]) => handle_delete_card(id_str, state),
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

        // Dashboards
        ("GET", ["api", "dashboard"]) => handle_list_dashboards(state),
        ("POST", ["api", "dashboard"]) => {
            handle_create_dashboard(current_user.as_ref(), &req.body, state)
        }
        ("GET", ["api", "dashboard", id_str]) => handle_get_dashboard(id_str, state),
        ("POST", ["api", "dashboard", id_str, "cards"]) => {
            handle_add_dashboard_card(id_str, &req.body, state)
        }

        // Dataset query & exports
        ("POST", ["api", "dataset"]) => execute_http_dataset(
            current_user.as_ref(),
            &req.body,
            state,
            DatasetExport::Contract,
        ),
        ("POST", ["api", "dataset", "json"]) => {
            execute_http_dataset(current_user.as_ref(), &req.body, state, DatasetExport::Json)
        }
        ("POST", ["api", "dataset", "csv"]) => {
            execute_http_dataset(current_user.as_ref(), &req.body, state, DatasetExport::Csv)
        }
        ("POST", ["api", "dataset", "xlsx"]) => {
            execute_http_dataset(current_user.as_ref(), &req.body, state, DatasetExport::Xlsx)
        }

        // Cache metrics
        ("GET", ["api", "cache", "stats"]) => {
            if let Ok(cache) = state.cache.lock() {
                let s = cache.stats();
                HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "entries": s.entries,
                        "hits": s.hits,
                        "misses": s.misses,
                        "evictions": s.evictions
                    }),
                )
            } else {
                internal_error("cache lock poisoned")
            }
        }

        (_, ["api", "dataset"] | ["api", "dataset", "json" | "csv" | "xlsx"]) => {
            method_not_allowed(method, path)
        }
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
        let catalog = state
            .catalog
            .lock()
            .map_err(|_| internal_error("catalog lock poisoned"))?;
        match catalog.get_user_by_session(&token) {
            Ok(user) => Ok(Some(user)),
            Err(err) => Err(HttpResponse::from_error(err)),
        }
    } else if required {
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

    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.authenticate(username, password, DEFAULT_SESSION_TTL_SECS) {
        Ok(session) => HttpResponse::json(200, "OK", &json!({"id": session.id})).with_header(
            "Set-Cookie",
            format!(
                "metabase.SESSION={}; Path=/; HttpOnly; SameSite=Lax",
                session.id
            ),
        ),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_logout(req: &HttpRequest, state: &ServerState) -> HttpResponse {
    if let Some(tok) = req.session_token() {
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

fn handle_list_groups(state: &ServerState) -> HttpResponse {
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
        Ok(()) => HttpResponse::json(
            200,
            "OK",
            &json!({"user_id": user_id, "group_id": group_id}),
        ),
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
        Ok(()) => HttpResponse::json(
            200,
            "OK",
            &json!({
                "group_id": group_id,
                "database_id": database_id,
                "table_name": table_name,
                "access": level.as_str()
            }),
        ),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_collections(state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_collections() {
        Ok(cols) => json_ok(&cols),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_collection(body: &[u8], state: &ServerState) -> HttpResponse {
    let payload: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let description = payload.get("description").and_then(Value::as_str);
    let color = payload.get("color").and_then(Value::as_str);
    let parent_id = payload.get("parent_id").and_then(Value::as_i64);
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.create_collection(name, description, color, parent_id) {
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
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.register_sqlite_database(name, path) {
        Ok(db) => {
            let _ = catalog.sync_database_schema(db.id);
            json_ok(&db)
        }
        Err(err) => HttpResponse::from_error(err),
    }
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

fn handle_sync_database_schema(id_str: &str, state: &ServerState) -> HttpResponse {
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
                cache.clear();
            }
            json_ok(&meta)
        }
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_list_cards(state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_cards(None) {
        Ok(cards) => json_ok(&cards),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_card(user: Option<&UserRecord>, body: &[u8], state: &ServerState) -> HttpResponse {
    let input: CreateCardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid card payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.create_card(&input, user.map(|u| u.id)) {
        Ok(card) => json_ok(&card),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_card(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_card(id) {
        Ok(card) => json_ok(&card),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_delete_card(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid card id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.delete_card(id) {
        Ok(()) => HttpResponse::bytes(204, "No Content", "text/plain; charset=utf-8", Vec::new()),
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
        let mappings = if let Some(dash_id) = extra.get("dashboard_id").and_then(Value::as_i64) {
            catalog
                .get_dashboard(dash_id)
                .ok()
                .and_then(|d| {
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

fn handle_list_dashboards(state: &ServerState) -> HttpResponse {
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.list_dashboards() {
        Ok(ds) => json_ok(&ds),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_create_dashboard(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
) -> HttpResponse {
    let input: CreateDashboardInput = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return bad_request(&format!("invalid dashboard payload: {err}")),
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.create_dashboard(&input, user.map(|u| u.id)) {
        Ok(dash) => json_ok(&dash),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_get_dashboard(id_str: &str, state: &ServerState) -> HttpResponse {
    let Ok(id) = id_str.parse::<i64>() else {
        return bad_request("invalid dashboard id");
    };
    let catalog = match state.catalog.lock() {
        Ok(c) => c,
        Err(_) => return internal_error("catalog lock poisoned"),
    };
    match catalog.get_dashboard(id) {
        Ok(dash) => json_ok(&dash),
        Err(err) => HttpResponse::from_error(err),
    }
}

fn handle_add_dashboard_card(id_str: &str, body: &[u8], state: &ServerState) -> HttpResponse {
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
    match catalog.add_card_to_dashboard(dash_id, &input) {
        Ok(dc) => json_ok(&dc),
        Err(err) => HttpResponse::from_error(err),
    }
}

#[derive(Clone, Copy)]
enum DatasetExport {
    Contract,
    Json,
    Csv,
    Xlsx,
}

fn execute_http_dataset(
    user: Option<&UserRecord>,
    body: &[u8],
    state: &ServerState,
    export: DatasetExport,
) -> HttpResponse {
    let req_json: Value = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let db_id = req_json
        .get("database")
        .and_then(Value::as_i64)
        .unwrap_or(state.default_db_id);
    execute_dataset_value(user, db_id, &req_json, state, export)
}

fn execute_dataset_value(
    user: Option<&UserRecord>,
    db_id: i64,
    req_json: &Value,
    state: &ServerState,
    export: DatasetExport,
) -> HttpResponse {
    // 1. Resolve database path + enforce RBAC BEFORE checking cache or executing query.
    let (db_path, resolved_query) = {
        let catalog = match state.catalog.lock() {
            Ok(c) => c,
            Err(_) => return internal_error("catalog lock poisoned"),
        };
        let db = match catalog.get_database(db_id) {
            Ok(d) => d,
            Err(err) => return HttpResponse::from_error(err),
        };
        let resolved = if let Some(u) = user {
            match catalog.authorize_and_resolve_query(u, db_id, req_json) {
                Ok(q) => q,
                Err(err) => return HttpResponse::from_error(err),
            }
        } else {
            let (t_map, f_map) = catalog.id_maps_for_database(db_id).unwrap_or_default();
            metabase_rs_core::resolve_mbql_ids(req_json, &t_map, &f_map)
        };
        (db.path, resolved)
    };

    // 2. Check in-memory LRU TTL cache.
    let cache_key = format!(
        "db:{db_id}|{}",
        serde_json::to_string(&resolved_query).unwrap_or_default()
    );
    let cached = state.cache.lock().ok().and_then(|mut c| c.get(&cache_key));

    let (dataset, cache_status) = if let Some(hit) = cached {
        (hit, "HIT")
    } else {
        let engine = match SqliteEngine::open(&db_path) {
            Ok(e) => e,
            Err(err) => return internal_error(&err.to_string()),
        };
        let fresh = match engine.execute_dataset_request(&resolved_query) {
            Ok(res) => res,
            Err(err) => return HttpResponse::from_error(err),
        };
        if let Ok(mut cache) = state.cache.lock() {
            cache.put(cache_key, fresh.clone());
        }
        (fresh, "MISS")
    };

    format_dataset_response(&dataset, export).with_header("X-Metabase-Cache", cache_status)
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
    }
}

fn parse_json_body(body: &[u8]) -> Result<Value, HttpResponse> {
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
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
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
