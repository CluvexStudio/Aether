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
    pub log_format: Option<String>,
    pub log_file: Option<String>,
    pub log_max_mb: Option<u64>,
    pub log_max_files: Option<u64>,
    pub log_redact: Option<String>,
    pub api_listen: Option<String>,
    pub api_token: Option<String>,
    pub routes_file: Option<String>,
    pub route_direct: Option<String>,
    pub route_block: Option<String>,
    pub upstream: Option<String>,
    #[serde(default)]
    pub extra: HashMap<String, String>,
}

const ALLOWED_EXTRA_KEYS: &[&str] = &[
    "AETHER_API_CA_FILE",
    "AETHER_AUTO",
    "AETHER_DNS_FAKEIP",
    "AETHER_DNS_STRATEGY",
    "AETHER_ECH_DNS",
    "AETHER_ECH_DOMAIN",
    "AETHER_ENABLE_ECH_GREASE",
    "AETHER_EPHEMERAL",
    "AETHER_EXIT_LOC",
    "AETHER_EXIT_LOC_SECS",
    "AETHER_H2_POOL",
    "AETHER_HEALTH_PROBE_DNS",
    "AETHER_HEALTH_PROBE_FAILS",
    "AETHER_HEALTH_PROBE_SECS",
    "AETHER_LOG_FILE",
    "AETHER_LOG_FORMAT",
    "AETHER_LOG_MAX_FILES",
    "AETHER_LOG_MAX_MB",
    "AETHER_LOG_REDACT",
    "AETHER_MASQUE_H2_FRAGMENT",
    "AETHER_MASQUE_H2_FRAGMENT_DELAY",
    "AETHER_MASQUE_H2_FRAGMENT_MODE",
    "AETHER_MASQUE_H2_FRAGMENT_SIZE",
    "AETHER_MASQUE_H2_FRAGMENT_SNI",
    "AETHER_MASQUE_H2_KEEPALIVE_SECS",
    "AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS",
    "AETHER_MASQUE_MTU",
    "AETHER_MASQUE_NO_DATA_CHECK",
    "AETHER_MASQUE_H2_FRAGMENT_HEADER",
    "AETHER_MASQUE_PORTS",
    "AETHER_MASQUE_VALIDATE_SECS",
    "AETHER_MIM_INNER_H3",
    "AETHER_NATIVE_LIB_DIR",
    "AETHER_NOIZE",
    "AETHER_NOIZE_PROFILE",
    "AETHER_OFFLINE_GUARD",
    "AETHER_OOB_H2_PEER",
    "AETHER_OOB_PROXY",
    "AETHER_OOB_REGION",
    "AETHER_PERF_PROFILE",
    "AETHER_QUIC_CC",
    "AETHER_QUIC_MIGRATE_SECS",
    "AETHER_QUIC_OOB_H2",
    "AETHER_QUIC_OOO_INIT",
    "AETHER_QUIC_PRIMER",
    "AETHER_QUIC_RECV_MTU",
    "AETHER_QUIC_V2",
    "AETHER_ROUTE_PROXY",
    "AETHER_SCAN_MAX_BYTES",
    "AETHER_SNIFF",
    "AETHER_TCP_CONNECT_SECS",
    "AETHER_TCP_KEEPALIVE_SECS",
    "AETHER_TCP_OOB",
    "AETHER_TLS_CHROME_PQ",
    "AETHER_TLS_PROFILE",
    "AETHER_TUN_BLOCK_IPV6",
    "AETHER_UDP_IDLE_SECS",
    "AETHER_WG_ENDPOINT_COOLDOWN_SECS",
    "AETHER_WG_MTU",
    "AETHER_WG_PORTS",
    "AETHER_WG_STALE_SECS",
];

// Never let a profile reload overwrite startup-bound security or listener flags.
const RELOAD_PROTECTED_KEYS: &[&str] = &[
    "AETHER_ALLOW_FROM",
    "AETHER_API_CA_FILE",
    "AETHER_API_LISTEN",
    "AETHER_API_TOKEN",
    "AETHER_HTTP_PROXY",
    "AETHER_INSECURE",
    "AETHER_LOG_FILE",
    "AETHER_PROXY_AUTH",
    "AETHER_SOCKS",
    "AETHER_TLS_VERIFY",
    "AETHER_TLS_VERIFY_API",
    "AETHER_UPSTREAM",
];

fn is_allowed_extra_key(key: &str) -> bool {
    ALLOWED_EXTRA_KEYS.contains(&key)
}

impl AetherProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let profile: Self = if trimmed.starts_with('{') {
            serde_json::from_str(trimmed)
                .map_err(|e| AetherError::Other(format!("invalid json profile: {e}")))?
        } else {
            toml::from_str(trimmed)
                .map_err(|e| AetherError::Other(format!("invalid toml profile: {e}")))?
        };
        for key in profile.extra.keys() {
            if !is_allowed_extra_key(key) {
                return Err(AetherError::Other(format!(
                    "disallowed profile extra key {key:?}: only allowlisted safe tuning keys are permitted"
                )));
            }
        }
        Ok(profile)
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
        push_opt(&mut pairs, "AETHER_LOG_FORMAT", &self.log_format);
        push_opt(&mut pairs, "AETHER_LOG_FILE", &self.log_file);
        if let Some(mb) = self.log_max_mb {
            pairs.push(("AETHER_LOG_MAX_MB".to_string(), mb.to_string()));
        }
        if let Some(files) = self.log_max_files {
            pairs.push(("AETHER_LOG_MAX_FILES".to_string(), files.to_string()));
        }
        push_opt(&mut pairs, "AETHER_LOG_REDACT", &self.log_redact);
        push_opt(&mut pairs, "AETHER_API_LISTEN", &self.api_listen);
        push_opt(&mut pairs, "AETHER_API_TOKEN", &self.api_token);
        push_opt(&mut pairs, "AETHER_ROUTES_FILE", &self.routes_file);
        push_opt(&mut pairs, "AETHER_ROUTE_DIRECT", &self.route_direct);
        push_opt(&mut pairs, "AETHER_ROUTE_BLOCK", &self.route_block);
        push_opt(&mut pairs, "AETHER_UPSTREAM", &self.upstream);

        let mut extra_keys: Vec<&String> = self
            .extra
            .keys()
            .filter(|k| is_allowed_extra_key(k))
            .collect();
        extra_keys.sort();
        for key in extra_keys {
            if let Some(val) = self.extra.get(key) {
                pairs.push((key.clone(), val.clone()));
            }
        }
        pairs
    }

    pub fn apply(&self, overwrite: bool) -> usize {
        self.apply_inner(overwrite, false)
    }

    fn apply_inner(&self, overwrite: bool, protect_security_keys: bool) -> usize {
        let mut applied = 0usize;
        for (key, val) in self.to_env_pairs() {
            if protect_security_keys && RELOAD_PROTECTED_KEYS.contains(&key.as_str()) {
                continue;
            }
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
            let profile = AetherProfile::parse(&raw)?;
            let _ = profile.apply_inner(true, true);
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
    #[cfg(target_os = "linux")]
    if ready {
        notify_systemd_ready();
    }
}

#[cfg(target_os = "linux")]
fn notify_systemd_ready() {
    use std::os::unix::net::UnixDatagram;

    static SENT: AtomicBool = AtomicBool::new(false);
    if SENT.swap(true, Ordering::AcqRel) {
        return;
    }
    let Ok(raw) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(sock) = UnixDatagram::unbound() {
        let payload = b"READY=1\n";
        if let Some(abstract_name) = trimmed.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name) {
                let _ = sock.send_to_addr(payload, &addr);
            }
        } else {
            let _ = sock.send_to(payload, trimmed);
        }
    }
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
        return Err(AetherError::Other(format!(
            "refusing to bind control api to non-loopback {addr} without --api-token (AETHER_API_TOKEN)"
        )));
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
    let ha = ring::digest::digest(&ring::digest::SHA256, a);
    let hb = ring::digest::digest(&ring::digest::SHA256, b);
    let mut diff = 0u8;
    for (&x, &y) in ha.as_ref().iter().zip(hb.as_ref().iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0 && a.len() == b.len()
}

fn is_loopback_host_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        let port_ok = after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        return port_ok && addr.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    let host = match trimmed.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => trimmed,
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') {
        return false;
    }
    is_loopback_host_header(rest)
}

fn loopback_request_allowed(headers: &str, method: &str, path: &str) -> bool {
    let mut host_ok = false;
    let mut has_control_hdr = false;
    let mut is_json_ct = false;

    for line in headers.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if !is_loopback_host_header(val) {
                return false;
            }
            host_ok = true;
        } else if name.eq_ignore_ascii_case("origin") {
            if !is_loopback_origin(val) {
                return false;
            }
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            if !val.eq_ignore_ascii_case("same-origin") && !val.eq_ignore_ascii_case("none") {
                return false;
            }
        } else if name.eq_ignore_ascii_case("x-aether-control") && !val.is_empty() {
            has_control_hdr = true;
        } else if name.eq_ignore_ascii_case("content-type")
            && val
                .split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        {
            is_json_ct = true;
        }
    }

    if !host_ok {
        return false;
    }
    if method == "POST" && path == "/reload" && !has_control_hdr && !is_json_ct {
        return false;
    }
    true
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

    if path != "/healthz" {
        if !authorized(&text, token) {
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
        // Defend unauthenticated loopback listeners against DNS rebinding and cross-origin CSRF.
        if token.is_none() && !loopback_request_allowed(&text, method, path) {
            let body = "{\"error\":\"forbidden\"}\n";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n\
                 {body}",
                body.len()
            );
            let _ = tokio::time::timeout(HTTP_WRITE_TIMEOUT, stream.write_all(resp.as_bytes())).await;
            return Ok(());
        }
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
AETHER_QUIC_CC = "cubic"
"#;
        let parsed = AetherProfile::parse(toml_raw).unwrap();
        assert_eq!(parsed.bind.as_deref(), Some("127.0.0.1:1999"));
        assert_eq!(parsed.h2, Some(true));
        assert_eq!(parsed.stats_secs, Some(30));

        let json_raw = r#"{"bind":"127.0.0.1:2000","extra":{"AETHER_QUIC_CC":"reno"}}"#;
        let json_parsed = AetherProfile::parse(json_raw).unwrap();
        assert_eq!(json_parsed.bind.as_deref(), Some("127.0.0.1:2000"));

        let extra_only_toml =
            AetherProfile::parse("[extra]\nAETHER_QUIC_CC = \"cubic\"\n").unwrap();
        let extra_only_json =
            AetherProfile::parse(r#"{"extra":{"AETHER_QUIC_CC":"reno"}}"#).unwrap();

        crate::settings::set("AETHER_QUIC_CC", "bbr2");
        extra_only_toml.apply(false);
        assert_eq!(crate::settings::var("AETHER_QUIC_CC").as_deref(), Ok("bbr2"));
        extra_only_json.apply(true);
        assert_eq!(crate::settings::var("AETHER_QUIC_CC").as_deref(), Ok("reno"));
        crate::settings::remove("AETHER_QUIC_CC");

        assert!(AetherProfile::parse("unknown_typo_field = true\n").is_err());
        assert!(AetherProfile::parse(r#"{"unknown_typo_field":true}"#).is_err());
        for bad in [
            r#"{"extra":{"LD_PRELOAD":"/tmp/evil.so"}}"#,
            r#"{"extra":{"PATH":"/tmp"}}"#,
            r#"{"extra":{"aether_lower":"1"}}"#,
            r#"{"extra":{"AETHER_":"1"}}"#,
            r#"{"extra":{"AETHER_PSIPHON_BIN":"/tmp/pwn"}}"#,
            r#"{"extra":{"AETHER_WINTUN_DLL":"\\\\attacker\\share\\evil.dll"}}"#,
            r#"{"extra":{"AETHER_TOR_PT":"/tmp/pwn"}}"#,
            r#"{"extra":{"AETHER_TOR_PT_DIR":"/tmp"}}"#,
            r#"{"extra":{"AETHER_INSECURE":"1"}}"#,
            r#"{"extra":{"AETHER_TLS_VERIFY":"0"}}"#,
            r#"{"extra":{"AETHER_PROXY_AUTH":"a:b"}}"#,
            r#"{"extra":{"AETHER_ALLOW_FROM":"0.0.0.0/0"}}"#,
            r#"{"extra":{"AETHER_API_TOKEN":"pwn"}}"#,
            r#"{"extra":{"AETHER_API_LISTEN":"0.0.0.0:9090"}}"#,
            r#"{"extra":{"AETHER_UPSTREAM":"http://attacker:8080"}}"#,
        ] {
            assert!(
                AetherProfile::parse(bad).is_err(),
                "disallowed extra key must be rejected: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn profile_reload_does_not_overwrite_protected_security_flags() {
        let _guard = crate::tls::hold_options().await;
        let profile = AetherProfile::parse(
            r#"
bind = "0.0.0.0:9999"
api_token = "hijacked"
upstream = "http://attacker:8080"
dns = "1.0.0.1"
"#,
        )
        .unwrap();
        crate::settings::set("AETHER_API_TOKEN", "cli-secret");
        crate::settings::set("AETHER_UPSTREAM", "socks5://127.0.0.1:1080");
        crate::settings::set("AETHER_DNS", "1.1.1.1");

        profile.apply_inner(true, true);

        assert_eq!(
            crate::settings::var("AETHER_API_TOKEN").as_deref(),
            Ok("cli-secret")
        );
        assert_eq!(
            crate::settings::var("AETHER_UPSTREAM").as_deref(),
            Ok("socks5://127.0.0.1:1080")
        );
        assert_eq!(crate::settings::var("AETHER_DNS").as_deref(), Ok("1.0.0.1"));

        crate::settings::remove("AETHER_API_TOKEN");
        crate::settings::remove("AETHER_UPSTREAM");
        crate::settings::remove("AETHER_DNS");
    }

    #[tokio::test]
    async fn loopback_control_api_blocks_dns_rebinding_and_cross_origin_csrf() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve_listener(listener, None));

        let rebound = http_call(
            addr,
            "GET /status HTTP/1.1\r\nHost: rebind.attacker.test:9090\r\n\r\n",
        )
        .await;
        assert!(
            rebound.starts_with("HTTP/1.1 403 Forbidden"),
            "DNS rebinding Host must be rejected: {rebound}"
        );

        let missing_host = http_call(addr, "GET /status HTTP/1.1\r\n\r\n").await;
        assert!(
            missing_host.starts_with("HTTP/1.1 403 Forbidden"),
            "missing Host must be rejected: {missing_host}"
        );

        let cross_origin = http_call(
            addr,
            "GET /status HTTP/1.1\r\nHost: 127.0.0.1:9090\r\nOrigin: https://evil.test\r\n\r\n",
        )
        .await;
        assert!(
            cross_origin.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-origin Origin must be rejected: {cross_origin}"
        );

        let cross_site = http_call(
            addr,
            "GET /status HTTP/1.1\r\nHost: 127.0.0.1:9090\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        )
        .await;
        assert!(
            cross_site.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-site Sec-Fetch-Site must be rejected: {cross_site}"
        );

        let simple_csrf_reload = http_call(
            addr,
            "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:9090\r\nContent-Type: text/plain\r\n\r\n",
        )
        .await;
        assert!(
            simple_csrf_reload.starts_with("HTTP/1.1 403 Forbidden"),
            "simple POST /reload without custom header or JSON content-type must be rejected: {simple_csrf_reload}"
        );

        let ok_status =
            http_call(addr, "GET /status HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n\r\n").await;
        assert!(ok_status.starts_with("HTTP/1.1 200 OK"), "{ok_status}");

        let ok_reload = http_call(
            addr,
            "POST /reload HTTP/1.1\r\nHost: [::1]:9090\r\nX-Aether-Control: 1\r\n\r\n",
        )
        .await;
        assert!(ok_reload.starts_with("HTTP/1.1 200 OK"), "{ok_reload}");

        task.abort();
    }

    #[tokio::test]
    async fn control_api_refuses_non_loopback_without_token() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_API_LISTEN", "0.0.0.0:0");
        crate::settings::remove("AETHER_API_TOKEN");
        let err = bind_and_spawn_from_env()
            .await
            .expect_err("non-loopback without token must fail");
        assert!(err.to_string().contains("--api-token"), "{err}");

        crate::settings::set("AETHER_API_LISTEN", "127.0.0.1:0");
        let loopback = bind_and_spawn_from_env()
            .await
            .expect("loopback without token allowed")
            .expect("spawned");
        loopback.abort();

        crate::settings::set("AETHER_API_LISTEN", "0.0.0.0:0");
        crate::settings::set("AETHER_API_TOKEN", "strong-secret");
        let authed = bind_and_spawn_from_env()
            .await
            .expect("non-loopback with token allowed")
            .expect("spawned");
        authed.abort();

        crate::settings::remove("AETHER_API_LISTEN");
        crate::settings::remove("AETHER_API_TOKEN");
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
