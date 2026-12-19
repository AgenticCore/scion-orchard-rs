use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::ledger::read_all_rows;
use orchard_core::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use crate::util::list_all_refs;

pub const MAX_CONNECTIONS: usize = 512;

fn max_connections_from_env() -> usize {
    std::env::var("ORCHARD_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(1, 8192))
        .unwrap_or(MAX_CONNECTIONS)
}

fn http_workers_from_env() -> usize {
    std::env::var("ORCHARD_HTTP_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(4, 512))
        .unwrap_or(64)
}

type HttpJob = Box<dyn FnOnce() + Send + 'static>;

struct HttpWorkerPool {
    tx: std::sync::mpsc::SyncSender<HttpJob>,
}

impl HttpWorkerPool {
    fn new(workers: usize, queue_cap: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<HttpJob>(queue_cap.max(workers));
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..workers {
            let rx_c = Arc::clone(&rx);
            thread::spawn(move || loop {
                let job = match rx_c.lock() {
                    Ok(guard) => guard.recv(),
                    Err(_) => break,
                };
                match job {
                    Ok(f) => f(),
                    Err(_) => break,
                }
            });
        }
        Self { tx }
    }

    fn try_execute<F: FnOnce() + Send + 'static>(&self, f: F) -> bool {
        self.tx.try_send(Box::new(f)).is_ok()
    }
}
pub const MAX_HEADER_LINES: usize = 64;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const SOCKET_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub url: String,
    pub pin: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLimits {
    pub max_body_bytes: usize,
    pub max_log_page: usize,
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub timeout_secs: u64,
    pub protocol: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerStatus {
    pub store: String,
    pub logs: usize,
    pub objects: usize,
    pub refs: usize,
}

pub fn default_limits() -> ServerLimits {
    ServerLimits {
        max_body_bytes: 64 * 1024 * 1024,
        max_log_page: 500,
        max_connections: MAX_CONNECTIONS,
        max_header_bytes: MAX_HEADER_BYTES,
        timeout_secs: SOCKET_TIMEOUT_SECS,
        protocol: "http/1.1",
    }
}

pub fn server_limits() -> ServerLimits {
    default_limits()
}

pub fn server_status(store: &Store) -> Result<ServerStatus> {
    let logs = store.records.logs()?.len();
    let objects = store.files.list()?.len();
    let refs = list_all_refs(&store.records)?.len();
    Ok(ServerStatus {
        store: store.id.clone(),
        logs,
        objects,
        refs,
    })
}

pub fn remotes_file(store_dir: &Path) -> PathBuf {
    store_dir.join("remotes.json")
}

pub fn load_remotes(store_dir: &Path) -> Result<Vec<RemoteEntry>> {
    let p = remotes_file(store_dir);
    if !p.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(&p)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let list: Vec<RemoteEntry> = serde_json::from_str(&raw).unwrap_or_default();
    Ok(list)
}

pub fn save_remotes(store_dir: &Path, list: &[RemoteEntry]) -> Result<()> {
    let raw = serde_json::to_string_pretty(list)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    std::fs::write(remotes_file(store_dir), format!("{raw}\n"))
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(())
}

pub fn remote_add(
    store_dir: &Path,
    name: &str,
    url: &str,
    pin: Option<&str>,
) -> Result<RemoteEntry> {
    if name.is_empty() || url.is_empty() {
        return fail(ErrorCode::Usage, "remote name and url are required");
    }
    let mut list = load_remotes(store_dir)?;
    list.retain(|r| r.name != name);
    let entry = RemoteEntry {
        name: name.to_string(),
        url: url.to_string(),
        pin: pin.map(|s| s.to_string()),
    };
    list.push(entry.clone());
    save_remotes(store_dir, &list)?;
    Ok(entry)
}

pub fn remote_remove(store_dir: &Path, name: &str) -> Result<bool> {
    let mut list = load_remotes(store_dir)?;
    let before = list.len();
    list.retain(|r| r.name != name);
    save_remotes(store_dir, &list)?;
    Ok(list.len() < before)
}

pub fn server_status_json(store_dir: &Path) -> Result<JsonValue> {
    let store = Store::open(store_dir, true)?;
    let refs = list_all_refs(&store.records)?;
    let logs = store.records.logs()?;
    Ok(json!({
        "ok": true,
        "id": store.id,
        "name": store.genesis.name,
        "class": store.genesis.cls,
        "refs": refs.len(),
        "logs": logs,
    }))
}

pub fn start_server(store_dir: &Path, host: &str, port: u16) -> Result<String> {
    start_http_server(store_dir, host, port, None)
}

/// Starts a multithreaded HTTP/1.1 Orchard server with bounded concurrency, socket timeouts,
/// header size limits, log-page caps, and optional bearer-token auth (`ORCHARD_SERVER_TOKEN`).
pub fn start_http_server(
    store_dir: &Path,
    host: &str,
    port: u16,
    max_requests: Option<usize>,
) -> Result<String> {
    let _ = Store::open(store_dir, true)?;
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);

    let active = Arc::new(AtomicUsize::new(0));
    let max_conns = max_connections_from_env();
    let pool = if max_requests.is_none() {
        Some(HttpWorkerPool::new(http_workers_from_env(), max_conns))
    } else {
        None
    };
    let token = std::env::var("ORCHARD_SERVER_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    let mut served = 0usize;
    for mut stream in listener.incoming().flatten() {
        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
        if cur > max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = write_http_json(
                &mut stream,
                503,
                &json!({ "ok": false, "error": "server overloaded" }),
            );
            continue;
        }
        let sdir = store_dir.to_path_buf();
        let act = Arc::clone(&active);
        let tok = token.clone();
        if let Some(ref p) = pool {
            if !p.try_execute(move || {
                let _ = handle_http_conn(stream, &sdir, tok.as_deref(), None, false);
                act.fetch_sub(1, Ordering::SeqCst);
            }) {
                active.fetch_sub(1, Ordering::SeqCst);
            }
        } else {
            let handle = thread::spawn(move || {
                let _ = handle_http_conn(stream, &sdir, tok.as_deref(), None, false);
                act.fetch_sub(1, Ordering::SeqCst);
            });
            let _ = handle.join();
        }
        served += 1;
        if let Some(limit) = max_requests {
            if served >= limit {
                break;
            }
        }
    }
    Ok(local)
}

pub fn start_server_background(
    store_dir: &Path,
    host: &str,
    port: u16,
) -> Result<(String, thread::JoinHandle<()>)> {
    start_server_background_with_token(store_dir, host, port, None)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

fn is_allowed_origin(origin: &str) -> bool {
    let o = origin.trim();
    if o.starts_with("http://127.0.0.1")
        || o.starts_with("http://localhost")
        || o.starts_with("https://127.0.0.1")
        || o.starts_with("https://localhost")
    {
        return true;
    }
    if let Ok(allowed) = std::env::var("ORCHARD_ALLOWED_ORIGINS") {
        for item in allowed.split(',') {
            if !item.trim().is_empty() && item.trim() == o {
                return true;
            }
        }
    }
    false
}

struct IpRateLimiter {
    limit_per_min: usize,
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl IpRateLimiter {
    fn new(limit_per_min: usize) -> Self {
        Self {
            limit_per_min,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        if self.limit_per_min == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.limit_per_min {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub fn start_server_background_with_token(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
) -> Result<(String, thread::JoinHandle<()>)> {
    let limit = std::env::var("ORCHARD_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(300);
    start_server_background_with_limit(store_dir, host, port, token, limit)
}

pub fn start_server_background_with_limit(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
    rate_limit_per_min: usize,
) -> Result<(String, thread::JoinHandle<()>)> {
    start_server_background_with_jwt(store_dir, host, port, token, None, rate_limit_per_min, false)
}

pub fn start_server_background_with_jwt(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
    jwt_cfg: Option<crate::auth::JwtVerifierConfig>,
    rate_limit_per_min: usize,
    require_tls_header: bool,
) -> Result<(String, thread::JoinHandle<()>)> {
    let allow_insecure = std::env::var("ORCHARD_ALLOW_INSECURE_PUBLIC").as_deref() == Ok("1");
    if !is_loopback_host(host) && token.is_none() && jwt_cfg.is_none() && !allow_insecure {
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "refusing to bind non-loopback host '{host}' without ORCHARD_SERVER_TOKEN (put behind TLS reverse proxy or set ORCHARD_ALLOW_INSECURE_PUBLIC=1)"
            ),
        );
    }
    let _ = Store::open(store_dir, true)?;
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);
    let sdir = store_dir.to_path_buf();
    let active = Arc::new(AtomicUsize::new(0));
    let limiter = Arc::new(IpRateLimiter::new(rate_limit_per_min));
    let max_conns = max_connections_from_env();
    let pool = HttpWorkerPool::new(http_workers_from_env(), max_conns);
    let handle = thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            if let Ok(peer) = stream.peer_addr() {
                if !limiter.allow(peer.ip()) {
                    let _ = write_http_json(
                        &mut stream,
                        429,
                        &json!({ "ok": false, "error": "rate limit exceeded" }),
                    );
                    continue;
                }
            }
            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
            if cur > max_conns {
                active.fetch_sub(1, Ordering::SeqCst);
                let _ = write_http_json(
                    &mut stream,
                    503,
                    &json!({ "ok": false, "error": "server overloaded" }),
                );
                continue;
            }
            let sd = sdir.clone();
            let act = Arc::clone(&active);
            let tok = token.clone();
            let jcfg = jwt_cfg.clone();
            if !pool.try_execute(move || {
                let _ = handle_http_conn(stream, &sd, tok.as_deref(), jcfg.as_ref(), require_tls_header);
                act.fetch_sub(1, Ordering::SeqCst);
            }) {
                active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    });
    Ok((local, handle))
}


/// Lock-free Prometheus-compatible HTTP server telemetry counters.
pub struct ServerMetrics {
    pub requests_total: AtomicU64,
    pub denied_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub inflight: AtomicUsize,
    pub started_at: Instant,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            denied_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            inflight: AtomicUsize::new(0),
            started_at: Instant::now(),
        }
    }

    pub fn render_prometheus(&self) -> String {
        let reqs = self.requests_total.load(Ordering::Relaxed);
        let denied = self.denied_total.load(Ordering::Relaxed);
        let limited = self.rate_limited_total.load(Ordering::Relaxed);
        let inflight = self.inflight.load(Ordering::Relaxed);
        let uptime = self.started_at.elapsed().as_secs();
        format!(
            "# HELP orchard_http_requests_total Total HTTP requests handled.\n\
             # TYPE orchard_http_requests_total counter\n\
             orchard_http_requests_total {reqs}\n\
             # HELP orchard_http_denied_total Total HTTP requests rejected (401/403/426).\n\
             # TYPE orchard_http_denied_total counter\n\
             orchard_http_denied_total {denied}\n\
             # HELP orchard_http_rate_limited_total Total HTTP requests rejected with 429.\n\
             # TYPE orchard_http_rate_limited_total counter\n\
             orchard_http_rate_limited_total {limited}\n\
             # HELP orchard_http_inflight_requests Current in-flight HTTP requests.\n\
             # TYPE orchard_http_inflight_requests gauge\n\
             orchard_http_inflight_requests {inflight}\n\
             # HELP orchard_uptime_seconds Server uptime in seconds.\n\
             # TYPE orchard_uptime_seconds gauge\n\
             orchard_uptime_seconds {uptime}\n"
        )
    }
}

/// Managed server handle supporting graceful shutdown and in-flight request draining.
pub struct ServerHandle {
    pub addr: String,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ServerMetrics>,
    join: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn metrics(&self) -> &Arc<ServerMetrics> {
        &self.metrics
    }

    /// Signals graceful shutdown, stops accepting new connections, and drains in-flight requests
    /// up to `drain_timeout`.
    pub fn stop_and_drain(mut self, drain_timeout: Duration) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
        let deadline = Instant::now() + drain_timeout;
        while self.metrics.inflight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn emit_siem_access_log(
    access_log_path: Option<&Path>,
    method: &str,
    path: &str,
    status: u16,
    client_ip: &str,
    elapsed_ms: u128,
    denied_reason: Option<&str>,
) {
    let env_path = std::env::var("ORCHARD_ACCESS_LOG").ok();
    let target = access_log_path
        .map(|p| p.to_path_buf())
        .or_else(|| env_path.filter(|v| !v.trim().is_empty()).map(PathBuf::from));
    let Some(log_path) = target else {
        return;
    };
    let line = json!({
        "ts_ms": orchard_core::ledger::now_ms(),
        "component": "orchard-server",
        "method": method,
        "path": path,
        "status": status,
        "client_ip": client_ip,
        "duration_ms": elapsed_ms,
        "denied_reason": denied_reason,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn write_http_text(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) -> Result<()> {
    let reason = match status {
        200 => "OK",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let _ = stream.flush();
    Ok(())
}

/// Starts a managed HTTP server with graceful shutdown, Prometheus `/metrics`,
/// and structured SIEM JSONL access logging.
#[allow(clippy::too_many_arguments)]
pub fn start_server_managed(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
    jwt_cfg: Option<crate::auth::JwtVerifierConfig>,
    rate_limit_per_min: usize,
    require_tls_header: bool,
    access_log_path: Option<PathBuf>,
) -> Result<ServerHandle> {
    let allow_insecure = std::env::var("ORCHARD_ALLOW_INSECURE_PUBLIC").as_deref() == Ok("1");
    if !is_loopback_host(host) && token.is_none() && jwt_cfg.is_none() && !allow_insecure {
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "refusing to bind non-loopback host '{host}' without ORCHARD_SERVER_TOKEN"
            ),
        );
    }
    let _ = Store::open(store_dir, true)?;
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let _ = listener.set_nonblocking(true);
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);
    let sdir = store_dir.to_path_buf();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let metrics = Arc::new(ServerMetrics::new());
    let metrics_bg = Arc::clone(&metrics);
    let limiter = Arc::new(IpRateLimiter::new(rate_limit_per_min));
    let max_conns = max_connections_from_env();
    let pool = HttpWorkerPool::new(http_workers_from_env(), max_conns);
    let join = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let peer_ip_str = peer.ip().to_string();
                    if !limiter.allow(peer.ip()) {
                        metrics_bg.rate_limited_total.fetch_add(1, Ordering::Relaxed);
                        emit_siem_access_log(
                            access_log_path.as_deref(),
                            "?",
                            "?",
                            429,
                            &peer_ip_str,
                            0,
                            Some("rate_limit_exceeded"),
                        );
                        let _ = write_http_json(
                            &mut stream,
                            429,
                            &json!({ "ok": false, "error": "rate limit exceeded" }),
                        );
                        continue;
                    }
                    let cur = metrics_bg.inflight.fetch_add(1, Ordering::SeqCst) + 1;
                    if cur > max_conns {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                        let _ = write_http_json(
                            &mut stream,
                            503,
                            &json!({ "ok": false, "error": "server overloaded" }),
                        );
                        continue;
                    }
                    let sd = sdir.clone();
                    let met = Arc::clone(&metrics_bg);
                    let tok = token.clone();
                    let jcfg = jwt_cfg.clone();
                    let logp = access_log_path.clone();
                    if !pool.try_execute(move || {
                        let _ = handle_http_conn_obs(
                            stream,
                            &sd,
                            tok.as_deref(),
                            jcfg.as_ref(),
                            require_tls_header,
                            Some(&met),
                            logp.as_deref(),
                        );
                        met.inflight.fetch_sub(1, Ordering::SeqCst);
                    }) {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });
    Ok(ServerHandle {
        addr: local,
        shutdown,
        metrics,
        join: Some(join),
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn log_debug(method: &str, path: &str, status: u16, elapsed_ms: u128) {
    if std::env::var("ORCHARD_DEBUG").as_deref() == Ok("1") {
        eprintln!(
            "{}",
            json!({
                "component": "orchard-server",
                "method": method,
                "path": path,
                "status": status,
                "ms": elapsed_ms
            })
        );
    }
}

fn handle_http_conn(
    stream: TcpStream,
    store_dir: &Path,
    expected_token: Option<&str>,
    jwt_cfg: Option<&crate::auth::JwtVerifierConfig>,
    require_tls_header: bool,
) -> Result<()> {
    handle_http_conn_obs(stream, store_dir, expected_token, jwt_cfg, require_tls_header, None, None)
}

fn handle_http_conn_obs(
    mut stream: TcpStream,
    store_dir: &Path,
    expected_token: Option<&str>,
    jwt_cfg: Option<&crate::auth::JwtVerifierConfig>,
    require_tls_header: bool,
    metrics: Option<&ServerMetrics>,
    access_log_path: Option<&Path>,
) -> Result<()> {
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    if let Some(m) = metrics {
        m.requests_total.fetch_add(1, Ordering::Relaxed);
    }
    let started = Instant::now();
    let timeout = Duration::from_secs(SOCKET_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?,
    );
    let mut req_line = String::new();
    let n0 = reader.read_line(&mut req_line).unwrap_or(0);
    if n0 == 0 {
        return Ok(());
    }
    if n0 > 4096 {
        log_debug("?", "?", 431, started.elapsed().as_millis());
        return write_http_json(
            &mut stream,
            431,
            &json!({ "ok": false, "error": "request line too large" }),
        );
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        log_debug("?", "?", 400, started.elapsed().as_millis());
        return write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "bad request" }));
    }
    let method = parts[0];
    let raw_target = parts[1];

    // Bounded header drain + auth & origin capture
    let mut auth_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut forwarded_proto: Option<String> = None;
    let mut header_bytes = n0;
    let mut header_lines = 0usize;
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).unwrap_or(0);
        if n == 0 || h.trim().is_empty() {
            break;
        }
        header_lines += 1;
        header_bytes += n;
        if header_lines > MAX_HEADER_LINES || header_bytes > MAX_HEADER_BYTES {
            log_debug(method, raw_target, 431, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                431,
                &json!({ "ok": false, "error": "headers exceed server limit" }),
            );
        }
        if let Some((k, v)) = h.split_once(':') {
            let kn = k.trim();
            if kn.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            } else if kn.eq_ignore_ascii_case("origin") {
                origin_header = Some(v.trim().to_string());
            } else if kn.eq_ignore_ascii_case("x-forwarded-proto") {
                forwarded_proto = Some(v.trim().to_ascii_lowercase());
            }
        }
    }

    if let Some(ref origin) = origin_header {
        if !is_allowed_origin(origin) {
            log_debug(method, raw_target, 403, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                403,
                &json!({ "ok": false, "error": "cross-origin request blocked" }),
            );
        }
    }

    if method != "GET" {
        log_debug(method, raw_target, 405, started.elapsed().as_millis());
        return write_http_json(
            &mut stream,
            405,
            &json!({ "ok": false, "error": "method not allowed" }),
        );
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let qmap = parse_query(query);

    let tls_required = require_tls_header || std::env::var("ORCHARD_REQUIRE_TLS").as_deref() == Ok("1");
    if tls_required && path != "/health" && path != "/metrics" && forwarded_proto.as_deref() != Some("https") {
        if let Some(m) = metrics {
            m.denied_total.fetch_add(1, Ordering::Relaxed);
        }
        emit_siem_access_log(access_log_path, method, path, 426, &peer_ip, started.elapsed().as_millis(), Some("tls_required"));
        log_debug(method, path, 426, started.elapsed().as_millis());
        return write_http_json(
            &mut stream,
            426,
            &json!({ "ok": false, "error": "HTTPS required (missing X-Forwarded-Proto: https)" }),
        );
    }

    // Enforce bearer-token or EdDSA JWT authentication when configured (liveness /health remains open)
    if path != "/health" && (expected_token.is_some() || jwt_cfg.is_some()) {
        let mut ok_auth = false;
        if let Some(ref hdr) = auth_header {
            if let Some(tok) = expected_token {
                let expected_val = format!("Bearer {tok}");
                if constant_time_eq(hdr.as_bytes(), expected_val.as_bytes()) {
                    ok_auth = true;
                }
            }
            if !ok_auth {
                if let (Some(jcfg), Some(bearer)) = (jwt_cfg, hdr.strip_prefix("Bearer ")) {
                    let now_secs = orchard_core::ledger::now_ms() / 1000;
                    if crate::auth::verify_eddsa_jwt(bearer.trim(), jcfg, now_secs).is_ok() {
                        ok_auth = true;
                    }
                }
            }
        }
        if !ok_auth {
            if let Some(m) = metrics {
                m.denied_total.fetch_add(1, Ordering::Relaxed);
            }
            emit_siem_access_log(access_log_path, method, path, 401, &peer_ip, started.elapsed().as_millis(), Some("unauthorized"));
            log_debug(method, path, 401, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                401,
                &json!({ "ok": false, "error": "unauthorized" }),
            );
        }
    }

    let limits = default_limits();
    let status = match path {
        "/metrics" => {
            let body = metrics
                .map(|m| m.render_prometheus())
                .unwrap_or_else(|| ServerMetrics::new().render_prometheus());
            write_http_text(&mut stream, 200, "text/plain; version=0.0.4", &body)?;
            200
        }
        "/health" | "/status" => match server_status_json(store_dir) {
            Ok(v) => {
                write_http_json(&mut stream, 200, &v)?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/refs" => match Store::open(store_dir, true).and_then(|s| list_all_refs(&s.records)) {
            Ok(refs) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "refs": refs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/logs" => match Store::open(store_dir, true).and_then(|s| s.records.logs()) {
            Ok(logs) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "logs": logs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/objects" => match Store::open(store_dir, true).and_then(|s| s.files.list()) {
            Ok(objs) => {
                let ids: Vec<String> = objs.into_iter().map(|(id, _)| id).collect();
                write_http_json(&mut stream, 200, &json!({ "ok": true, "objects": ids }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        p if p.starts_with("/log/") => {
            let log_name = &p[5..];
            if orchard_core::records::check_name(log_name).is_err() {
                write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "invalid log name" }))?;
                log_debug(method, path, 400, started.elapsed().as_millis());
                return Ok(());
            }
            let after = qmap
                .get("after")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let req_limit = qmap
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(limits.max_log_page)
                .clamp(1, limits.max_log_page);
            match Store::open(store_dir, true).and_then(|s| read_all_rows(&s, log_name)) {
                Ok(rows) => {
                    let matching: Vec<_> = rows.into_iter().filter(|r| r.seq > after).collect();
                    let has_more = matching.len() > req_limit;
                    let page: Vec<_> = matching
                        .into_iter()
                        .take(req_limit)
                        .map(|r| {
                            json!({
                                "seq": r.seq,
                                "key": r.key,
                                "body_hex": hex::encode(&r.body),
                            })
                        })
                        .collect();
                    write_http_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "log": log_name,
                            "rows": page,
                            "has_more": has_more,
                            "limit": req_limit,
                        }),
                    )?;
                    200
                }
                Err(e) => {
                    write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                    500
                }
            }
        }
        p if p.starts_with("/content/") => {
            let cid = &p[9..];
            if !orchard_core::hash::is_id(cid, Some(orchard_core::hash::Domain::Content)) {
                write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "invalid content id" }))?;
                log_debug(method, path, 400, started.elapsed().as_millis());
                return Ok(());
            }
            match Store::open(store_dir, true).and_then(|s| content::get_bytes(&s.files, cid)) {
                Ok(Some(bytes)) => {
                    if bytes.len() > limits.max_body_bytes {
                        write_http_json(
                            &mut stream,
                            413,
                            &json!({ "ok": false, "error": "content exceeds max_body_bytes" }),
                        )?;
                        413
                    } else {
                        write_http_bytes(&mut stream, 200, &bytes)?;
                        200
                    }
                }
                Ok(None) => {
                    write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "not found" }))?;
                    404
                }
                Err(e) => {
                    write_http_json(&mut stream, 400, &json!({ "ok": false, "error": e.message }))?;
                    400
                }
            }
        }
        _ => {
            write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "not found" }))?;
            404
        }
    };
    emit_siem_access_log(access_log_path, method, path, status, &peer_ip, started.elapsed().as_millis(), None);
    log_debug(method, path, status, started.elapsed().as_millis());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        426 => "426 Upgrade Required",
        429 => "429 Too Many Requests",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        413 => "413 Payload Too Large",
        431 => "431 Request Header Fields Too Large",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

fn write_http_json(stream: &mut TcpStream, code: u16, val: &JsonValue) -> Result<()> {
    let body = serde_json::to_string(val)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status_text(code),
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(())
}

fn write_http_bytes(stream: &mut TcpStream, code: u16, body: &[u8]) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_text(code),
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    stream
        .write_all(body)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(())
}

/// Minimal HTTP/1.1 GET client over std::net::TcpStream with socket timeouts and optional bearer token.
pub fn http_get(url: &str) -> Result<Vec<u8>> {
    let token = std::env::var("ORCHARD_SERVER_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let (status, body) = http_request("GET", url, token.as_deref())?;
    if status != 200 {
        return fail(
            if status == 401 {
                ErrorCode::NotAllowed
            } else {
                ErrorCode::Offline
            },
            format!("HTTP {status} from {url}"),
        );
    }
    Ok(body)
}

/// Low-level HTTP/1.1 request helper returning `(status_code, body_bytes)`.
pub fn http_request(method: &str, url: &str, bearer_token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "only http:// URLs supported in std client"))?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Offline, format!("cannot connect to {host_port}: {e}")))?;
    let timeout = Duration::from_secs(SOCKET_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let auth_line = match bearer_token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_line}Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Offline, e.to_string()))?;

    let max_resp = (default_limits().max_body_bytes + 64 * 1024) as u64;
    let mut raw = Vec::new();
    let mut limited = std::io::Read::take(stream, max_resp + 1);
    std::io::Read::read_to_end(&mut limited, &mut raw)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Offline, e.to_string()))?;
    if raw.len() as u64 > max_resp {
        return fail(ErrorCode::TooBig, "HTTP response exceeded max_body_bytes limit");
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Offline, "malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, raw[split + 4..].to_vec()))
}

/// Configuration for the hierarchical multi-store node router (`--nodes-root`),
/// routing `/node/<company/dept/team/project>/<endpoint>` strictly to the authorized store cell.
pub struct NodeRouterConfig {
    pub nodes_root: PathBuf,
    pub issuer: String,
    pub audience: String,
    pub auth: Arc<crate::auth::HotReloadAuthState>,
    pub rate_limit_per_min: usize,
    pub require_tls_header: bool,
    pub access_log_path: Option<PathBuf>,
}

/// Resolves a hierarchical node path (e.g. `acme/hands/video-project`) under `nodes_root`
/// and verifies that the caller's JWT scopes authorize that exact node (or an ancestor prefix
/// `node:<prefix>/*` or `orchard:admin`). Blocks traversal and cross-branch ("Hands vs. Legs") bleed.
pub fn resolve_scoped_node_store(
    nodes_root: &Path,
    node_path: &str,
    claims: &crate::auth::JwtClaims,
) -> Result<PathBuf> {
    let segs = orchard_core::paths::split_path(node_path)?;
    if segs.is_empty() {
        return fail(ErrorCode::BadPath, "empty node path");
    }
    let normalized = segs.join("/");
    let authorized = claims.scope.split_whitespace().any(|sc| {
        if sc == "orchard:admin" {
            return true;
        }
        if let Some(target) = sc.strip_prefix("node:") {
            if target == normalized {
                return true;
            }
            if let Some(prefix) = target.strip_suffix("/*") {
                if normalized == prefix || normalized.starts_with(&format!("{prefix}/")) {
                    return true;
                }
            }
        }
        false
    });
    if !authorized {
        return fail(
            ErrorCode::NotAllowed,
            format!("token scope does not authorize node '{normalized}'"),
        );
    }
    let root_canon = std::fs::canonicalize(nodes_root).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::NoStore,
            format!("invalid nodes_root: {e}"),
        )
    })?;
    let candidate = root_canon.join(&normalized);
    let cand_canon = std::fs::canonicalize(&candidate).map_err(|_| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::NoStore,
            format!("node store '{normalized}' not found"),
        )
    })?;
    if !cand_canon.starts_with(&root_canon) {
        return fail(ErrorCode::BadPath, "node store escapes nodes_root boundary");
    }
    Ok(cand_canon)
}

/// Starts a managed hierarchical node router serving multiple isolated Orchard stores under
/// `cfg.nodes_root` with hot-reloading JWKS/`jti` auth, strict branch isolation, `/metrics`,
/// SIEM JSONL access logging, and graceful shutdown.
pub fn start_node_router_managed(
    host: &str,
    port: u16,
    cfg: NodeRouterConfig,
) -> Result<ServerHandle> {
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let _ = listener.set_nonblocking(true);
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let metrics = Arc::new(ServerMetrics::new());
    let metrics_bg = Arc::clone(&metrics);
    let limiter = Arc::new(IpRateLimiter::new(cfg.rate_limit_per_min));
    let cfg_arc = Arc::new(cfg);

    let max_conns = max_connections_from_env();
    let pool = HttpWorkerPool::new(http_workers_from_env(), max_conns);
    let join = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let peer_ip_str = peer.ip().to_string();
                    if !limiter.allow(peer.ip()) {
                        metrics_bg.rate_limited_total.fetch_add(1, Ordering::Relaxed);
                        emit_siem_access_log(
                            cfg_arc.access_log_path.as_deref(),
                            "?",
                            "?",
                            429,
                            &peer_ip_str,
                            0,
                            Some("rate_limit_exceeded"),
                        );
                        let _ = write_http_json(
                            &mut stream,
                            429,
                            &json!({ "ok": false, "error": "rate limit exceeded" }),
                        );
                        continue;
                    }
                    let cur = metrics_bg.inflight.fetch_add(1, Ordering::SeqCst) + 1;
                    if cur > max_conns {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                        let _ = write_http_json(
                            &mut stream,
                            503,
                            &json!({ "ok": false, "error": "server overloaded" }),
                        );
                        continue;
                    }
                    let met = Arc::clone(&metrics_bg);
                    let c = Arc::clone(&cfg_arc);
                    if !pool.try_execute(move || {
                        let _ = handle_node_router_conn(stream, &c, &met);
                        met.inflight.fetch_sub(1, Ordering::SeqCst);
                    }) {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServerHandle {
        addr: local,
        shutdown,
        metrics,
        join: Some(join),
    })
}

fn handle_node_router_conn(
    mut stream: TcpStream,
    cfg: &NodeRouterConfig,
    metrics: &ServerMetrics,
) -> Result<()> {
    let started = Instant::now();
    let timeout = Duration::from_secs(SOCKET_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?,
    );
    let mut req_line = String::new();
    let n0 = reader.read_line(&mut req_line).unwrap_or(0);
    if n0 == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "bad request" }));
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, _query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let mut auth_header: Option<String> = None;
    let mut forwarded_proto: Option<String> = None;
    let mut total_hdr = n0;
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        total_hdr += n;
        if total_hdr > MAX_HEADER_BYTES {
            return write_http_json(&mut stream, 431, &json!({ "ok": false, "error": "headers too large" }));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("x-forwarded-proto") {
                forwarded_proto = Some(v.trim().to_ascii_lowercase());
            }
        }
    }

    if path == "/health" {
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 200, &peer_ip, started.elapsed().as_millis(), None);
        return write_http_json(&mut stream, 200, &json!({ "ok": true, "mode": "node-router" }));
    }
    if path == "/metrics" {
        let body = metrics.render_prometheus();
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 200, &peer_ip, started.elapsed().as_millis(), None);
        return write_http_text(&mut stream, 200, "text/plain; version=0.0.4", &body);
    }

    let tls_required = cfg.require_tls_header || std::env::var("ORCHARD_REQUIRE_TLS").as_deref() == Ok("1");
    if tls_required && forwarded_proto.as_deref() != Some("https") {
        metrics.denied_total.fetch_add(1, Ordering::Relaxed);
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 426, &peer_ip, started.elapsed().as_millis(), Some("tls_required"));
        return write_http_json(&mut stream, 426, &json!({ "ok": false, "error": "HTTPS required" }));
    }

    let bearer = auth_header
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = bearer else {
        metrics.denied_total.fetch_add(1, Ordering::Relaxed);
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 401, &peer_ip, started.elapsed().as_millis(), Some("missing_bearer"));
        return write_http_json(&mut stream, 401, &json!({ "ok": false, "error": "unauthorized" }));
    };

    let now_secs = orchard_core::ledger::now_ms() / 1000;
    let claims = match cfg.auth.verify_bearer(token, &cfg.issuer, &cfg.audience, None, now_secs) {
        Ok(c) => c,
        Err(e) => {
            metrics.denied_total.fetch_add(1, Ordering::Relaxed);
            emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 401, &peer_ip, started.elapsed().as_millis(), Some(&e.message));
            return write_http_json(&mut stream, 401, &json!({ "ok": false, "error": e.message }));
        }
    };

    // Expect `/node/<node_path>/<endpoint>` where `<endpoint>` is one of status|refs|logs|objects
    let Some(rest) = path.strip_prefix("/node/") else {
        return write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "expected /node/<path>/<endpoint>" }));
    };
    let Some((node_path, endpoint)) = rest.rsplit_once('/') else {
        return write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "missing node endpoint" }));
    };

    let store_dir = match resolve_scoped_node_store(&cfg.nodes_root, node_path, &claims) {
        Ok(d) => d,
        Err(e) => {
            let code = match e.code {
                ErrorCode::NotAllowed => 403,
                ErrorCode::BadPath => 400,
                ErrorCode::NoStore => 404,
                _ => 403,
            };
            metrics.denied_total.fetch_add(1, Ordering::Relaxed);
            emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, code, &peer_ip, started.elapsed().as_millis(), Some(&e.message));
            return write_http_json(&mut stream, code, &json!({ "ok": false, "error": e.message }));
        }
    };

    let status = match endpoint {
        "status" => match server_status_json(&store_dir) {
            Ok(v) => {
                write_http_json(&mut stream, 200, &v)?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "refs" => match Store::open(&store_dir, true).and_then(|st| list_all_refs(&st.records)) {
            Ok(refs) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "refs": refs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "logs" => match Store::open(&store_dir, true).and_then(|st| st.records.logs()) {
            Ok(logs) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "logs": logs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "objects" => match Store::open(&store_dir, true).and_then(|st| st.files.list()) {
            Ok(objs) => {
                let ids: Vec<String> = objs.into_iter().map(|(id, _)| id).collect();
                write_http_json(&mut stream, 200, &json!({ "ok": true, "objects": ids }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        _ => {
            write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "unknown node endpoint" }))?;
            404
        }
    };
    emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, status, &peer_ip, started.elapsed().as_millis(), None);
    Ok(())
}
