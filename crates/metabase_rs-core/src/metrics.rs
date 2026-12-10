use crate::cache::CacheStats;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Per-database live connectivity & latency probe reported by `GET /api/health/detailed`.
/// Never exposes credentials, passwords, or raw connection URIs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseHealthProbe {
    pub id: i64,
    pub name: String,
    pub engine: String,
    pub status: String,
    pub latency_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Summary of currently running queries reported by `GET /api/health/detailed`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveQueriesHealthSummary {
    pub count: usize,
    pub max_running_ms: u64,
}

/// Cache telemetry snapshot reported by `GET /api/health/detailed`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CacheHealthSummary {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
    pub hit_ratio: f64,
}

impl CacheHealthSummary {
    pub fn from_stats(s: CacheStats) -> Self {
        let total = s.hits.saturating_add(s.misses);
        let hit_ratio = if total > 0 {
            (s.hits as f64) / (total as f64)
        } else {
            0.0
        };
        Self {
            entries: s.entries,
            hits: s.hits,
            misses: s.misses,
            evictions: s.evictions,
            invalidations: s.invalidations,
            hit_ratio,
        }
    }
}

/// Structured operational health report returned by `GET /api/health/detailed`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetailedHealthReport {
    pub status: String,
    pub uptime_secs: u64,
    pub databases: Vec<DatabaseHealthProbe>,
    pub cache: CacheHealthSummary,
    pub active_queries: ActiveQueriesHealthSummary,
    pub catalog_counts: BTreeMap<String, i64>,
}

/// Fixed latency histogram upper bounds in seconds (1 ms to 5 s).
pub const QUERY_LATENCY_BUCKETS_SECS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Thread-safe, zero-`unsafe` Prometheus metrics registry emitting deterministic
/// Prometheus text exposition format (`text/plain; version=0.0.4; charset=utf-8`).
pub struct MetricsRegistry {
    http_requests: Mutex<BTreeMap<(String, String, u16), u64>>,
    queries_ok_hit: AtomicU64,
    queries_ok_miss: AtomicU64,
    queries_denied: AtomicU64,
    queries_error: AtomicU64,
    sandbox_denials: AtomicU64,
    auth_failures: AtomicU64,
    csv_uploads_ok: AtomicU64,
    csv_uploads_rejected: AtomicU64,
    xray_dashboards: AtomicU64,
    pivot_queries: AtomicU64,
    query_duration_buckets: [AtomicU64; 11],
    query_duration_inf: AtomicU64,
    query_duration_sum_us: AtomicU64,
    query_duration_count: AtomicU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            http_requests: Mutex::new(BTreeMap::new()),
            queries_ok_hit: AtomicU64::new(0),
            queries_ok_miss: AtomicU64::new(0),
            queries_denied: AtomicU64::new(0),
            queries_error: AtomicU64::new(0),
            sandbox_denials: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            csv_uploads_ok: AtomicU64::new(0),
            csv_uploads_rejected: AtomicU64::new(0),
            xray_dashboards: AtomicU64::new(0),
            pivot_queries: AtomicU64::new(0),
            query_duration_buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            query_duration_inf: AtomicU64::new(0),
            query_duration_sum_us: AtomicU64::new(0),
            query_duration_count: AtomicU64::new(0),
        }
    }

    pub fn record_http_request(&self, method: &str, route: &str, status: u16) {
        let norm_route = normalize_route_label(route);
        if let Ok(mut map) = self.http_requests.lock() {
            let key = (method.to_string(), norm_route, status);
            let entry = map.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    pub fn record_query_ok(&self, cache_hit: bool, duration_us: u64) {
        if cache_hit {
            self.queries_ok_hit.fetch_add(1, Ordering::Relaxed);
        } else {
            self.queries_ok_miss.fetch_add(1, Ordering::Relaxed);
        }
        self.observe_query_duration_us(duration_us);
    }

    pub fn record_query_denied(&self, duration_us: u64) {
        self.queries_denied.fetch_add(1, Ordering::Relaxed);
        self.sandbox_denials.fetch_add(1, Ordering::Relaxed);
        self.observe_query_duration_us(duration_us);
    }

    pub fn record_query_error(&self, duration_us: u64) {
        self.queries_error.fetch_add(1, Ordering::Relaxed);
        self.observe_query_duration_us(duration_us);
    }

    pub fn record_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_csv_upload(&self, ok: bool) {
        if ok {
            self.csv_uploads_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.csv_uploads_rejected.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_xray_dashboard(&self) {
        self.xray_dashboards.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_pivot_query(&self) {
        self.pivot_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_query_duration_us(&self, duration_us: u64) {
        let secs = (duration_us as f64) / 1_000_000.0;
        for (idx, &bound) in QUERY_LATENCY_BUCKETS_SECS.iter().enumerate() {
            if secs <= bound {
                if let Some(slot) = self.query_duration_buckets.get(idx) {
                    slot.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.query_duration_inf.fetch_add(1, Ordering::Relaxed);
        self.query_duration_sum_us
            .fetch_add(duration_us, Ordering::Relaxed);
        self.query_duration_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Render all metrics in deterministic Prometheus 0.0.4 text exposition format.
    pub fn render_prometheus(&self, cache: &CacheStats, active_sessions: u64) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP metabase_rs_http_requests_total Total HTTP requests handled.\n");
        out.push_str("# TYPE metabase_rs_http_requests_total counter\n");
        if let Ok(map) = self.http_requests.lock() {
            for ((method, route, status), count) in map.iter() {
                out.push_str(&format!(
                    "metabase_rs_http_requests_total{{method=\"{}\",route=\"{}\",status=\"{}\"}} {}\n",
                    escape_prom_label(method),
                    escape_prom_label(route),
                    status,
                    count
                ));
            }
        }

        out.push_str(
            "# HELP metabase_rs_queries_total Total dataset queries by cache & outcome.\n",
        );
        out.push_str("# TYPE metabase_rs_queries_total counter\n");
        out.push_str(&format!(
            "metabase_rs_queries_total{{cache=\"hit\",status=\"ok\"}} {}\n",
            self.queries_ok_hit.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "metabase_rs_queries_total{{cache=\"miss\",status=\"ok\"}} {}\n",
            self.queries_ok_miss.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "metabase_rs_queries_total{{cache=\"none\",status=\"denied\"}} {}\n",
            self.queries_denied.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "metabase_rs_queries_total{{cache=\"none\",status=\"error\"}} {}\n",
            self.queries_error.load(Ordering::Relaxed)
        ));

        let total_cache_ops = cache.hits.saturating_add(cache.misses);
        let hit_ratio = if total_cache_ops == 0 {
            0.0
        } else {
            (cache.hits as f64) / (total_cache_ops as f64)
        };
        out.push_str("# HELP metabase_rs_cache_hits_total Total query cache hits.\n");
        out.push_str("# TYPE metabase_rs_cache_hits_total counter\n");
        out.push_str(&format!("metabase_rs_cache_hits_total {}\n", cache.hits));
        out.push_str("# HELP metabase_rs_cache_misses_total Total query cache misses.\n");
        out.push_str("# TYPE metabase_rs_cache_misses_total counter\n");
        out.push_str(&format!(
            "metabase_rs_cache_misses_total {}\n",
            cache.misses
        ));
        out.push_str("# HELP metabase_rs_cache_entries Current number of cached query entries.\n");
        out.push_str("# TYPE metabase_rs_cache_entries gauge\n");
        out.push_str(&format!("metabase_rs_cache_entries {}\n", cache.entries));
        out.push_str("# HELP metabase_rs_cache_hit_ratio Query cache hit ratio (0.0 to 1.0).\n");
        out.push_str("# TYPE metabase_rs_cache_hit_ratio gauge\n");
        out.push_str(&format!("metabase_rs_cache_hit_ratio {:.6}\n", hit_ratio));

        out.push_str(
            "# HELP metabase_rs_active_sessions Current number of active non-expired sessions.\n",
        );
        out.push_str("# TYPE metabase_rs_active_sessions gauge\n");
        out.push_str(&format!("metabase_rs_active_sessions {active_sessions}\n"));

        out.push_str(
            "# HELP metabase_rs_sandbox_denials_total Total RBAC and sandbox query denials.\n",
        );
        out.push_str("# TYPE metabase_rs_sandbox_denials_total counter\n");
        out.push_str(&format!(
            "metabase_rs_sandbox_denials_total {}\n",
            self.sandbox_denials.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP metabase_rs_auth_failures_total Total authentication and session failures.\n",
        );
        out.push_str("# TYPE metabase_rs_auth_failures_total counter\n");
        out.push_str(&format!(
            "metabase_rs_auth_failures_total {}\n",
            self.auth_failures.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP metabase_rs_csv_uploads_total Total CSV analytical table uploads.\n");
        out.push_str("# TYPE metabase_rs_csv_uploads_total counter\n");
        out.push_str(&format!(
            "metabase_rs_csv_uploads_total{{status=\"ok\"}} {}\n",
            self.csv_uploads_ok.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "metabase_rs_csv_uploads_total{{status=\"rejected\"}} {}\n",
            self.csv_uploads_rejected.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP metabase_rs_xray_dashboards_total Total X-Ray auto-dashboards generated.\n",
        );
        out.push_str("# TYPE metabase_rs_xray_dashboards_total counter\n");
        out.push_str(&format!(
            "metabase_rs_xray_dashboards_total {}\n",
            self.xray_dashboards.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP metabase_rs_pivot_queries_total Total server-side pivot queries executed.\n",
        );
        out.push_str("# TYPE metabase_rs_pivot_queries_total counter\n");
        out.push_str(&format!(
            "metabase_rs_pivot_queries_total {}\n",
            self.pivot_queries.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP metabase_rs_query_duration_seconds Histogram of dataset query execution latencies in seconds.\n",
        );
        out.push_str("# TYPE metabase_rs_query_duration_seconds histogram\n");
        for (idx, &bound) in QUERY_LATENCY_BUCKETS_SECS.iter().enumerate() {
            let count = self
                .query_duration_buckets
                .get(idx)
                .map(|c| c.load(Ordering::Relaxed))
                .unwrap_or(0);
            out.push_str(&format!(
                "metabase_rs_query_duration_seconds_bucket{{le=\"{bound}\"}} {count}\n"
            ));
        }
        out.push_str(&format!(
            "metabase_rs_query_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
            self.query_duration_inf.load(Ordering::Relaxed)
        ));
        let sum_secs = (self.query_duration_sum_us.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        out.push_str(&format!(
            "metabase_rs_query_duration_seconds_sum {sum_secs:.6}\n"
        ));
        out.push_str(&format!(
            "metabase_rs_query_duration_seconds_count {}\n",
            self.query_duration_count.load(Ordering::Relaxed)
        ));

        out
    }
}

fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Collapse numeric path segments (e.g. `/api/dashboard/42` -> `/api/dashboard/:id`) and JWT
/// embed tokens (`/api/embed/dashboard/<jwt>` -> `/api/embed/dashboard/:jwt`) to prevent secret
/// leakage and keep Prometheus label cardinality strictly bounded.
pub fn normalize_route_label(path: &str) -> String {
    let trimmed = path.split('?').next().unwrap_or(path);
    if trimmed == "/" {
        return "/".to_string();
    }
    let raw_parts: Vec<&str> = trimmed.trim_matches('/').split('/').collect();
    let is_embed_resource = raw_parts.first() == Some(&"api")
        && raw_parts.get(1) == Some(&"embed")
        && matches!(raw_parts.get(2), Some(&"dashboard" | &"card"));
    let is_dataset_cancel = raw_parts.first() == Some(&"api")
        && raw_parts.get(1) == Some(&"dataset")
        && raw_parts.get(2) == Some(&"cancel");
    let parts: Vec<&str> = raw_parts
        .iter()
        .enumerate()
        .map(|(idx, &seg)| {
            if is_embed_resource && idx == 3 {
                ":jwt"
            } else if is_dataset_cancel && idx == 3 {
                ":query_id"
            } else if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                ":id"
            } else {
                seg
            }
        })
        .collect();
    format!("/{}", parts.join("/"))
}
