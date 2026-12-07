use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::error::{AetherError, Result};

static READY: AtomicBool = AtomicBool::new(false);
static ACTIVE_CONNS: AtomicU64 = AtomicU64::new(0);
static TOTAL_CONNS: AtomicU64 = AtomicU64::new(0);
static RECONNECTS: AtomicU64 = AtomicU64::new(0);
static UDP_PACKETS_UP: AtomicU64 = AtomicU64::new(0);
static UDP_PACKETS_DOWN: AtomicU64 = AtomicU64::new(0);
static RELOADS: AtomicU64 = AtomicU64::new(0);
static PROCESS_START: OnceLock<Instant> = OnceLock::new();

const MAX_HTTP_REQ_BYTES: usize = 8192;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNS: usize = 32;

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AetherProfile {
    pub bind: Option<String>,
    pub http_proxy: Option<String>,
    pub protocol: Option<String>,
    pub scan: Option<String>,
    pub ip: Option<String>,
    pub peer: Option<String>,
    pub h2: Option<bool>,
    pub masque_sni: Option<String>,
    pub ech: Option<String>,
    pub dns: Option<String>,
    pub stats: Option<bool>,
    pub stats_secs: Option<u64>,
    pub log_level: Option<String>,
    pub api_listen: Option<String>,
    pub api_token: Option<String>,
    pub routes_file: Option<String>,
    pub route_direct: Option<String>,
    pub route_block: Option<String>,
    pub upstream: Option<String>,
    #[serde(default)]
    pub extra: HashMap<String, String>,
}

impl AetherProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        if trimmed.starts_with('{') {
            serde_json::from_str(trimmed)
                .map_err(|e| AetherError::Other(format!("invalid json profile: {e}")))
        } else {
            toml::from_str(trimmed)
                .map_err(|e| AetherError::Other(format!("invalid toml profile: {e}")))
        }
    }

    pub fn to_env_pairs(&self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        fn push_opt(pairs: &mut Vec<(String, String)>, key: &str, val: &Option<String>) {
            if let Some(v) = val {
                if !v.trim().is_empty() {
                    pairs.push((key.to_string(), v.trim().to_string()));
                }
            }
        }
        fn push_bool(pairs: &mut Vec<(String, String)>, key: &str, val: Option<bool>) {
            if let Some(b) = val {
                pairs.push((key.to_string(), if b { "1" } else { "0" }.to_string()));
            }
        }

        push_opt(&mut pairs, "AETHER_SOCKS", &self.bind);
        push_opt(&mut pairs, "AETHER_HTTP_PROXY", &self.http_proxy);
        push_opt(&mut pairs, "AETHER_PROTOCOL", &self.protocol);
        push_opt(&mut pairs, "AETHER_SCAN", &self.scan);
        push_opt(&mut pairs, "AETHER_IP", &self.ip);
        push_opt(&mut pairs, "AETHER_PEER", &self.peer);
        push_bool(&mut pairs, "AETHER_MASQUE_HTTP2", self.h2);
        push_opt(&mut pairs, "AETHER_MASQUE_SNI", &self.masque_sni);
        push_opt(&mut pairs, "AETHER_ECH", &self.ech);
        push_opt(&mut pairs, "AETHER_DNS", &self.dns);
        push_bool(&mut pairs, "AETHER_STATS", self.stats);
        if let Some(secs) = self.stats_secs {
            pairs.push(("AETHER_STATS_SECS".to_string(), secs.to_string()));
        }
        push_opt(&mut pairs, "AETHER_LOG_LEVEL", &self.log_level);
        push_opt(&mut pairs, "AETHER_API_LISTEN", &self.api_listen);
        push_opt(&mut pairs, "AETHER_API_TOKEN", &self.api_token);
        push_opt(&mut pairs, "AETHER_ROUTES_FILE", &self.routes_file);
        push_opt(&mut pairs, "AETHER_ROUTE_DIRECT", &self.route_direct);
        push_opt(&mut pairs, "AETHER_ROUTE_BLOCK", &self.route_block);
        push_opt(&mut pairs, "AETHER_UPSTREAM", &self.upstream);

        let mut extra_keys: Vec<&String> = self.extra.keys().collect();
        extra_keys.sort();
        for key in extra_keys {
            if let Some(val) = self.extra.get(key) {
                pairs.push((key.clone(), val.clone()));
            }
        }
        pairs
    }

    pub fn apply(&self, overwrite: bool) -> usize {
        let mut applied = 0usize;
        for (key, val) in self.to_env_pairs() {
            let already_set = crate::settings::var(&key)
                .map(|existing| !existing.trim().is_empty())
                .unwrap_or(false);
            if overwrite || !already_set {
                crate::settings::set(&key, &val);
                applied += 1;
            }
        }
        applied
    }
}

pub fn apply_profile_str(raw: &str, overwrite: bool) -> Result<usize> {
    let profile = AetherProfile::parse(raw)?;
    Ok(profile.apply(overwrite))
}

pub fn apply_profile_from_env() -> Result<usize> {
    let path = match crate::settings::var("AETHER_PROFILE_FILE") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => return Ok(0),
    };
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| AetherError::Other(format!("cannot read profile {path}: {e}")))?;
    let count = apply_profile_str(&raw, false)?;
    log::info!("[+] loaded profile {path} ({count} setting(s) applied)");
    Ok(count)
}

pub fn reload() -> Result<u64> {
    if let Ok(path) = crate::settings::var("AETHER_PROFILE_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let raw = std::fs::read_to_string(trimmed)
                .map_err(|e| AetherError::Other(format!("cannot reload profile {trimmed}: {e}")))?;
            let _ = apply_profile_str(&raw, true)?;
        }
    }
    crate::socks::reload_routes();
    Ok(RELOADS.fetch_add(1, Ordering::Relaxed) + 1)
}

pub struct ReadyGuard;

impl ReadyGuard {
    pub fn acquire() -> Self {
        mark_ready(true);
        Self
    }
}

impl Drop for ReadyGuard {
    fn drop(&mut self) {
        mark_ready(false);
    }
}

pub fn mark_ready(ready: bool) {
    let _ = PROCESS_START.get_or_init(Instant::now);
    READY.store(ready, Ordering::Release);
}

pub fn is_ready() -> bool {
    READY.load(Ordering::Acquire)
}

pub fn inc_active_conns() {
    ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
    TOTAL_CONNS.fetch_add(1, Ordering::Relaxed);
}

pub fn dec_active_conns() {
    let mut cur = ACTIVE_CONNS.load(Ordering::Relaxed);
    while cur > 0 {
        match ACTIVE_CONNS.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

pub fn inc_reconnects() {
    RECONNECTS.fetch_add(1, Ordering::Relaxed);
}

pub fn add_udp_up(packets: u64) {
    UDP_PACKETS_UP.fetch_add(packets, Ordering::Relaxed);
}

pub fn add_udp_down(packets: u64) {
    UDP_PACKETS_DOWN.fetch_add(packets, Ordering::Relaxed);
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub version: &'static str,
    pub ready: bool,
    pub uptime_secs: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub active_connections: u64,
    pub total_connections: u64,
    pub reconnects: u64,
    pub udp_packets_up: u64,
    pub udp_packets_down: u64,
    pub reloads: u64,
    pub protocol: String,
    pub bind: String,
}

impl TelemetrySnapshot {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}))
    }

    pub fn to_prometheus(&self) -> String {
        let ready = u8::from(self.ready);
        format!(
            "# HELP aether_ready Whether the local proxy listener is ready (1 or 0).\n\
             # TYPE aether_ready gauge\n\
             aether_ready {ready}\n\
             # HELP aether_uptime_seconds Process uptime in seconds.\n\
             # TYPE aether_uptime_seconds gauge\n\
             aether_uptime_seconds {}\n\
             # HELP aether_bytes_up_total Total bytes sent through the tunnel.\n\
             # TYPE aether_bytes_up_total counter\n\
             aether_bytes_up_total {}\n\
             # HELP aether_bytes_down_total Total bytes received through the tunnel.\n\
             # TYPE aether_bytes_down_total counter\n\
             aether_bytes_down_total {}\n\
             # HELP aether_active_connections Current active proxy connections.\n\
             # TYPE aether_active_connections gauge\n\
             aether_active_connections {}\n\
             # HELP aether_connections_total Total accepted proxy connections.\n\
             # TYPE aether_connections_total counter\n\
             aether_connections_total {}\n\
             # HELP aether_reconnects_total Total tunnel reconnect cycles.\n\
             # TYPE aether_reconnects_total counter\n\
             aether_reconnects_total {}\n\
             # HELP aether_udp_packets_up_total Total outbound UDP datagrams.\n\
             # TYPE aether_udp_packets_up_total counter\n\
             aether_udp_packets_up_total {}\n\
             # HELP aether_udp_packets_down_total Total inbound UDP datagrams.\n\
             # TYPE aether_udp_packets_down_total counter\n\
             aether_udp_packets_down_total {}\n\
             # HELP aether_reloads_total Total configuration reload calls.\n\
             # TYPE aether_reloads_total counter\n\
             aether_reloads_total {}\n",
            self.uptime_secs,
            self.bytes_up,
            self.bytes_down,
            self.active_connections,
            self.total_connections,
            self.reconnects,
            self.udp_packets_up,
            self.udp_packets_down,
            self.reloads,
        )
    }
}

pub fn snapshot() -> TelemetrySnapshot {
    let stats = crate::stats::snapshot();
    let started = PROCESS_START.get_or_init(Instant::now);
    let uptime_secs = stats.uptime.as_secs().max(started.elapsed().as_secs());
    let protocol = crate::settings::var("AETHER_PROTOCOL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "masque".to_string());
    let bind = crate::settings::var("AETHER_SOCKS")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:1819".to_string());

    TelemetrySnapshot {
        version: env!("CARGO_PKG_VERSION"),
        ready: is_ready(),
        uptime_secs,
        bytes_up: stats.up,
        bytes_down: stats.down,
        active_connections: ACTIVE_CONNS.load(Ordering::Relaxed),
        total_connections: TOTAL_CONNS.load(Ordering::Relaxed),
        reconnects: RECONNECTS.load(Ordering::Relaxed),
        udp_packets_up: UDP_PACKETS_UP.load(Ordering::Relaxed),
        udp_packets_down: UDP_PACKETS_DOWN.load(Ordering::Relaxed),
        reloads: RELOADS.load(Ordering::Relaxed),
        protocol,
        bind,
    }
}

pub fn api_configured() -> bool {
    crate::settings::var("AETHER_API_LISTEN")
        .ok()
        .map(|raw| {
            let trimmed = raw.trim();
            !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("off")
        })
        .unwrap_or(false)
}

pub async fn bind_and_spawn_from_env() -> Result<Option<tokio::task::AbortHandle>> {
    let Ok(raw) = crate::settings::var("AETHER_API_LISTEN") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let addr: SocketAddr = trimmed
        .parse()
        .map_err(|e| AetherError::Other(format!("invalid --api-listen '{trimmed}': {e}")))?;
    let token = crate::settings::var("AETHER_API_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    if !addr.ip().is_loopback() && token.is_none() {
        log::warn!(
            "[-] control api bound to non-loopback {addr} without --api-token; set AETHER_API_TOKEN"
        );
    }

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| AetherError::Other(format!("control api failed to bind {addr}: {e}")))?;
    let bound = listener.local_addr().unwrap_or(addr);
    log::info!("[+] control api listening on http://{bound}");

    let handle = tokio::spawn(async move {
        serve_listener(listener, token).await;
    });
    Ok(Some(handle.abort_handle()))
}

pub async fn serve_listener(listener: TcpListener, token: Option<String>) {
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
            break;
        };
        let (stream, _peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                drop(permit);
                log::warn!("[-] control api accept failed: {e}; retrying");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let token = token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_connection(stream, token.as_deref()).await;
        });
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn authorized(headers: &str, expected: Option<&str>) -> bool {
    let Some(secret) = expected else {
        return true;
    };
    for line in headers.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let val = value.trim();
                if let Some((scheme, bearer)) = val.split_once(char::is_whitespace) {
                    if scheme.eq_ignore_ascii_case("bearer")
                        && ct_eq(bearer.trim().as_bytes(), secret.as_bytes())
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

async fn handle_connection(mut stream: TcpStream, token: Option<&str>) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let read_res = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HTTP_REQ_BYTES {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    if read_res.is_err() || buf.is_empty() {
        return Ok(());
    }

    let text = String::from_utf8_lossy(&buf);
    let Some(request_line) = text.lines().next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    if path != "/healthz" && !authorized(&text, token) {
        let body = "{\"error\":\"unauthorized\"}\n";
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\n\
             WWW-Authenticate: Bearer\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            body.len()
        );
        let _ = tokio::time::timeout(HTTP_WRITE_TIMEOUT, stream.write_all(resp.as_bytes())).await;
        return Ok(());
    }

    let (status, content_type, body) = match (method, path) {
        ("GET", "/healthz") => (
            "200 OK",
            "application/json",
            serde_json::json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
            })
            .to_string(),
        ),
        ("GET", "/readyz") => {
            let ready = is_ready();
            let status = if ready {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            (
                status,
                "application/json",
                serde_json::json!({
                    "ready": ready,
                    "version": env!("CARGO_PKG_VERSION"),
                })
                .to_string(),
            )
        }
        ("GET", "/status") => (
            "200 OK",
            "application/json",
            snapshot().to_json().to_string(),
        ),
        ("GET", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            snapshot().to_prometheus(),
        ),
        ("POST", "/reload") => match reload() {
            Ok(reloads) => (
                "200 OK",
                "application/json",
                serde_json::json!({ "ok": true, "reloads": reloads }).to_string(),
            ),
            Err(e) => (
                "500 Internal Server Error",
                "application/json",
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        },
        (_, "/healthz" | "/readyz" | "/status" | "/metrics" | "/reload") => (
            "405 Method Not Allowed",
            "application/json",
            "{\"error\":\"method not allowed\"}".to_string(),
        ),
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_string(),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(HTTP_WRITE_TIMEOUT, stream.write_all(response.as_bytes())).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn http_call(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[test]
    fn profile_parses_toml_and_json_and_respects_overwrite_flag() {
        let toml_raw = r#"
bind = "127.0.0.1:1999"
protocol = "masque"
h2 = true
stats = true
stats_secs = 30
[extra]
AETHER_CONTROL_PROFILE_TEST_KEY = "from_toml"
"#;
        let parsed = AetherProfile::parse(toml_raw).unwrap();
        assert_eq!(parsed.bind.as_deref(), Some("127.0.0.1:1999"));
        assert_eq!(parsed.h2, Some(true));
        assert_eq!(parsed.stats_secs, Some(30));

        let json_raw =
            r#"{"bind":"127.0.0.1:2000","extra":{"AETHER_CONTROL_PROFILE_TEST_KEY":"from_json"}}"#;
        let json_parsed = AetherProfile::parse(json_raw).unwrap();
        assert_eq!(json_parsed.bind.as_deref(), Some("127.0.0.1:2000"));

        let extra_only_toml =
            AetherProfile::parse("[extra]\nAETHER_CONTROL_PROFILE_TEST_KEY = \"from_toml\"\n")
                .unwrap();
        let extra_only_json =
            AetherProfile::parse(r#"{"extra":{"AETHER_CONTROL_PROFILE_TEST_KEY":"from_json"}}"#)
                .unwrap();

        crate::settings::set("AETHER_CONTROL_PROFILE_TEST_KEY", "from_cli");
        extra_only_toml.apply(false);
        assert_eq!(
            crate::settings::var("AETHER_CONTROL_PROFILE_TEST_KEY").as_deref(),
            Ok("from_cli")
        );
        extra_only_json.apply(true);
        assert_eq!(
            crate::settings::var("AETHER_CONTROL_PROFILE_TEST_KEY").as_deref(),
            Ok("from_json")
        );
        crate::settings::remove("AETHER_CONTROL_PROFILE_TEST_KEY");

        assert!(AetherProfile::parse("unknown_typo_field = true\n").is_err());
        assert!(AetherProfile::parse(r#"{"unknown_typo_field":true}"#).is_err());
    }

    #[tokio::test]
    async fn control_http_api_serves_health_metrics_status_reload_and_enforces_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve_listener(listener, Some("s3cret-token".to_string())));

        let ready_guard = ReadyGuard::acquire();
        assert!(is_ready());
        inc_active_conns();
        inc_reconnects();
        add_udp_up(3);
        add_udp_down(5);

        let health = http_call(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
        assert!(health.contains("\"status\":\"ok\""));

        let unauth = http_call(addr, "GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"), "{unauth}");
        let (unauth_head, unauth_body) = unauth.split_once("\r\n\r\n").unwrap();
        assert!(
            unauth_head.contains(&format!("Content-Length: {}", unauth_body.len())),
            "{unauth_head}"
        );

        let smuggled = http_call(
            addr,
            "GET /status HTTP/1.1\r\nHost: localhost\r\n\r\nAuthorization: Bearer s3cret-token\r\n",
        )
        .await;
        assert!(
            smuggled.starts_with("HTTP/1.1 401 Unauthorized"),
            "body must not satisfy header auth: {smuggled}"
        );

        let status = http_call(
            addr,
            "GET /status HTTP/1.1\r\nHost: localhost\r\nAuthorization: BEARER s3cret-token\r\n\r\n",
        )
        .await;
        assert!(status.starts_with("HTTP/1.1 200 OK"), "{status}");
        assert!(status.contains("\"ready\":true"));

        let metrics = http_call(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cret-token\r\n\r\n",
        )
        .await;
        assert!(metrics.starts_with("HTTP/1.1 200 OK"), "{metrics}");
        assert!(metrics.contains("aether_bytes_up_total "));
        assert!(metrics.contains("aether_reconnects_total "));
        assert!(metrics.contains("aether_udp_packets_up_total "));

        let reloaded = http_call(
            addr,
            "POST /reload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cret-token\r\n\r\n",
        )
        .await;
        assert!(reloaded.starts_with("HTTP/1.1 200 OK"), "{reloaded}");
        assert!(reloaded.contains("\"ok\":true"));

        drop(ready_guard);
        assert!(!is_ready());
        let not_ready = http_call(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cret-token\r\n\r\n",
        )
        .await;
        assert!(
            not_ready.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{not_ready}"
        );

        dec_active_conns();
        task.abort();
    }
}
