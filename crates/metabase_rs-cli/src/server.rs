use metabase_rs_core::{dataset_to_csv, dataset_to_json, SqliteEngine};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json(status_code: u16, status_text: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status_code,
            status_text,
            content_type: "application/json; charset=utf-8",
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
            body: body.into_bytes(),
        }
    }
}

pub fn serve(db_path: &Path, host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    // Verify the database is accessible before binding.
    let _ = SqliteEngine::open(db_path)?;
    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr)?;
    eprintln!(
        "metabase-rs listening on http://{addr} (db: {})",
        db_path.display()
    );

    let db_path = db_path.to_path_buf();
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let path_clone = db_path.clone();
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, &path_clone);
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
    db_path: &Path,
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
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(len) = v.trim().parse::<usize>() {
                    content_length = len;
                }
            }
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
        route_request(method, path, &body, db_path)
    };

    write_response(&mut stream, &response)?;
    Ok(())
}

pub fn route_request(method: &str, path: &str, body: &[u8], db_path: &Path) -> HttpResponse {
    match (method, path) {
        ("GET", "/api/health") => HttpResponse::json(200, "OK", &json!({"status": "ok"})),
        ("POST", "/api/dataset") => execute_http_dataset(body, db_path, DatasetExport::Contract),
        ("POST", "/api/dataset/json") => execute_http_dataset(body, db_path, DatasetExport::Json),
        ("POST", "/api/dataset/csv") => execute_http_dataset(body, db_path, DatasetExport::Csv),
        (_, "/api/health" | "/api/dataset" | "/api/dataset/json" | "/api/dataset/csv") => {
            HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"status": "failed", "error": format!("method {method} not allowed for {path}")}),
            )
        }
        _ => HttpResponse::json(
            404,
            "Not Found",
            &json!({"status": "failed", "error": format!("unknown route: {path}")}),
        ),
    }
}

enum DatasetExport {
    Contract,
    Json,
    Csv,
}

fn execute_http_dataset(body: &[u8], db_path: &Path, export: DatasetExport) -> HttpResponse {
    let req_json: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"status": "failed", "error": format!("invalid JSON payload: {err}")}),
            )
        }
    };

    let engine = match SqliteEngine::open(db_path) {
        Ok(e) => e,
        Err(err) => {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"status": "failed", "error": err.to_string()}),
            )
        }
    };

    let dataset = match engine.execute_dataset_request(&req_json) {
        Ok(res) => res,
        Err(err) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"status": "failed", "error": err.to_string()}),
            )
        }
    };

    match export {
        DatasetExport::Contract => match serde_json::to_value(&dataset) {
            Ok(v) => HttpResponse::json(200, "OK", &v),
            Err(err) => HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"status": "failed", "error": err.to_string()}),
            ),
        },
        DatasetExport::Json => match dataset_to_json(&dataset) {
            Ok(text) => HttpResponse::text(200, "OK", "application/json; charset=utf-8", text),
            Err(err) => HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"status": "failed", "error": err.to_string()}),
            ),
        },
        DatasetExport::Csv => match dataset_to_csv(&dataset) {
            Ok(text) => HttpResponse::text(200, "OK", "text/csv; charset=utf-8", text),
            Err(err) => HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"status": "failed", "error": err.to_string()}),
            ),
        },
    }
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status_code,
        resp.status_text,
        resp.content_type,
        resp.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}
