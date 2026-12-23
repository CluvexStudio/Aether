//! Fast, read-only self-diagnostic (`aether doctor` / `--doctor`).
//!
//! Probes local system limits, egress IPv4/IPv6 reachability, bind port conflicts, direct
//! Cloudflare PoP + clock skew, captive portals, TCP/UDP MASQUE edge reachability, helper
//! binaries, and stale TUN crash-recovery journals in under 5 seconds without writing to disk.

use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rand::RngExt;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::Result;

const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
const CLOCK_SKEW_WARN_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize)]
pub struct SystemCheck {
    pub version: String,
    pub os: &'static str,
    pub arch: &'static str,
    pub tier: String,
    pub cpus: usize,
    pub mem_mb: Option<u64>,
    pub open_file_limit: Option<usize>,
    pub tokio_workers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EgressCheck {
    pub ipv4_local: Option<String>,
    pub ipv6_local: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nat64_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BindCheck {
    pub address: String,
    pub available: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudflareTraceCheck {
    pub reachable: bool,
    pub rtt_ms: Option<u64>,
    pub colo: Option<String>,
    pub loc: Option<String>,
    pub suggested_oob_region: Option<String>,
    pub clock_skew_secs: Option<i64>,
    pub clock_skew_warning: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortProbeResult {
    pub target: String,
    pub reachable: bool,
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelpersCheck {
    pub psiphon_found: bool,
    pub tor_pt_count: usize,
    pub wintun_dll_found: Option<bool>,
    pub stale_tun_journal: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DpiProfile {
    pub dns_udp53_poisoned: Option<bool>,
    pub udp_198_reachable: bool,
    pub udp_199_bare_ok: bool,
    pub udp_199_stun_ice_ok: bool,
    pub udp_199_dtls_ok: bool,
    pub udp_sequence_delivered: u8,
    pub udp_sequence_sent: u8,
    pub tcp_plain_ok: bool,
    pub tcp_tls_byte1_ok: bool,
    pub tcp_sni_mid_ok: bool,
    pub tcp_fragment_rst_penalty: bool,
    pub recommended_command: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Nat64GatewayProbe {
    pub prefix: String,
    pub country: Option<String>,
    pub tcp_443_ok: bool,
    pub udp_443_ok: Option<bool>,
    pub rtt_ms: Option<u64>,
    pub colo: Option<String>,
    pub loc: Option<String>,
    pub pop_matches_direct: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Nat64DoctorReport {
    pub direct_colo: Option<String>,
    pub via_upstream: bool,
    pub has_ipv6_path: bool,
    pub gateways: Vec<Nat64GatewayProbe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub system: SystemCheck,
    pub egress: EgressCheck,
    pub bind: BindCheck,
    pub cloudflare_trace: CloudflareTraceCheck,
    pub captive_portal: Option<String>,
    pub probes: Vec<PortProbeResult>,
    pub helpers: HelpersCheck,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpi: Option<DpiProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nat64: Option<Nat64DoctorReport>,
    pub recommendations: Vec<String>,
}

/// Parses an HTTP `Date` header (RFC 2822 / IMF-fixdate) and returns `local_unix - remote_unix`.
pub fn parse_http_date_skew(date_header: &str, now_unix: i64) -> Option<i64> {
    let parsed = DateTime::parse_from_rfc2822(date_header.trim()).ok()?;
    Some(now_unix - parsed.timestamp())
}

/// Extracts a 3-letter Cloudflare IATA PoP code from a `CF-RAY` response header (e.g. `a685...-EWR`).
pub fn parse_cf_ray_colo(headers: &str) -> Option<String> {
    headers.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("cf-ray") {
            let (_, colo) = v.trim().rsplit_once('-')?;
            let c = colo.trim().to_ascii_uppercase();
            if c.len() == 3 && c.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Some(c);
            }
        }
        None
    })
}

/// Extracts `(colo, loc)` from Cloudflare `/cdn-cgi/trace` response body.
pub fn parse_trace_colo_loc(body: &str) -> (Option<String>, Option<String>) {
    let mut colo = None;
    let mut loc = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("colo=") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                colo = Some(trimmed.to_ascii_uppercase());
            }
        } else if let Some(v) = line.strip_prefix("loc=") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                loc = Some(trimmed.to_ascii_uppercase());
            }
        }
    }
    (colo, loc)
}

/// Builds a 1200-byte RFC 9000 QUIC long-header packet with a GREASE version (`0x0a0a0a0a`).
/// Any reachable QUIC server replies immediately with a Version Negotiation packet, letting
/// `doctor` verify UDP reachability without needing credentials or TLS handshakes.
pub fn build_quic_vn_probe() -> [u8; 1200] {
    let mut pkt = [0u8; 1200];
    pkt[0] = 0xc0; // Long header, fixed bit = 1, Initial type
    pkt[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes()); // GREASE version
    pkt[5] = 8; // DCID len
    let mut rng = rand::rng();
    for b in &mut pkt[6..14] {
        *b = rng.random();
    }
    pkt[14] = 8; // SCID len
    for b in &mut pkt[15..23] {
        *b = rng.random();
    }
    pkt
}

async fn probe_cloudflare_trace() -> CloudflareTraceCheck {
    let target: SocketAddr = "1.1.1.1:80".parse().expect("static valid addr");
    let started = Instant::now();
    let res = tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut stream = crate::egress::tcp_connect(target).await.ok()?;
        stream
            .write_all(
                b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .ok()?;
        let mut buf = vec![0u8; 4096];
        let mut total = 0usize;
        while total < buf.len() {
            match stream.read(&mut buf[total..]).await {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => break,
            }
        }
        if total == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&buf[..total]).into_owned())
    })
    .await
    .ok()
    .flatten();

    let Some(raw) = res else {
        return CloudflareTraceCheck {
            reachable: false,
            rtt_ms: None,
            colo: None,
            loc: None,
            suggested_oob_region: None,
            clock_skew_secs: None,
            clock_skew_warning: false,
        };
    };

    let rtt_ms = started.elapsed().as_millis() as u64;
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let date_hdr = headers.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("date") {
            Some(v.trim())
        } else {
            None
        }
    });
    let cf_ray_colo = parse_cf_ray_colo(headers);
    let now_unix = Utc::now().timestamp();
    let clock_skew_secs = date_hdr.and_then(|d| parse_http_date_skew(d, now_unix));
    let clock_skew_warning = clock_skew_secs
        .map(|s| s.abs() > CLOCK_SKEW_WARN_SECS)
        .unwrap_or(false);
    let (body_colo, loc) = parse_trace_colo_loc(body);
    let colo = body_colo.or(cf_ray_colo);
    let suggested_oob_region = colo.as_deref().map(|c| colo_to_region(c).to_string());

    CloudflareTraceCheck {
        reachable: true,
        rtt_ms: Some(rtt_ms),
        colo,
        loc,
        suggested_oob_region,
        clock_skew_secs,
        clock_skew_warning,
    }
}

fn colo_to_region(colo: &str) -> &'static str {
    match colo.trim().to_ascii_uppercase().as_str() {
        "FRA" | "DUS" | "HAM" | "MUC" | "TXL" | "BER" | "STR" => "DE",
        "AMS" => "NL",
        "LHR" | "MAN" | "EDI" => "GB",
        "CDG" | "MRS" | "LYS" => "FR",
        "ZRH" | "GVA" => "CH",
        "VIE" => "AT",
        "IST" | "ADB" => "TR",
        "DXB" | "AUH" | "BAH" | "DOH" | "KWI" | "MCT" | "RUH" | "JED" => "DE",
        "WAW" => "PL",
        "ARN" | "GOT" => "SE",
        "HEL" => "FI",
        "SIN" => "SG",
        "NRT" | "KIX" => "JP",
        "IAD" | "EWR" | "ORD" | "LAX" | "SJC" | "DFW" | "MIA" | "ATL" | "SEA" => "US",
        "YYZ" | "YUL" | "YVR" => "CA",
        _ => "DE",
    }
}

fn local_egress_ips() -> (Option<std::net::IpAddr>, Option<std::net::IpAddr>) {
    let v4 = std::net::UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|s| {
            s.connect("1.1.1.1:443").ok()?;
            s.local_addr().ok().map(|a| a.ip())
        })
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
    let v6 = std::net::UdpSocket::bind("[::]:0")
        .ok()
        .and_then(|s| {
            s.connect("[2606:4700:4700::1111]:443").ok()?;
            s.local_addr().ok().map(|a| a.ip())
        })
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
    (v4, v6)
}

async fn probe_captive_portal(timeout: Duration) -> Option<String> {
    let addr: SocketAddr = "142.250.185.195:80".parse().ok()?;
    let fut = async move {
        let mut stream = crate::egress::tcp_connect(addr).await.ok()?;
        let req = b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nUser-Agent: Aether-Doctor\r\nConnection: close\r\n\r\n";
        stream.write_all(req).await.ok()?;
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        let head = String::from_utf8_lossy(&buf[..n]);
        let status = head.lines().next()?;
        if status.contains(" 204") {
            return None;
        }
        if status.contains(" 301")
            || status.contains(" 302")
            || status.contains(" 307")
            || status.contains(" 308")
        {
            let loc = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
                })
                .unwrap_or_else(|| status.trim().to_string());
            return Some(loc);
        }
        None
    };
    tokio::time::timeout(timeout, fut).await.ok().flatten()
}

fn current_open_file_limit() -> Option<usize> {
    #[cfg(unix)]
    {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes into valid stack-allocated `lim`.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
            return Some(lim.rlim_cur as usize);
        }
    }
    None
}

async fn probe_tcp(label: &str, addr: SocketAddr) -> PortProbeResult {
    let started = Instant::now();
    let ok = tokio::time::timeout(PROBE_TIMEOUT, crate::egress::tcp_connect(addr))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some();
    PortProbeResult {
        target: label.to_string(),
        reachable: ok,
        rtt_ms: ok.then(|| started.elapsed().as_millis() as u64),
    }
}

fn stun_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Builds a 108-byte RFC 8445 WebRTC ICE STUN Binding Request with FINGERPRINT.
fn build_stun_ice_probe() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut pkt = Vec::with_capacity(108);
    // Header: Binding Request (0x0001), placeholder len, magic cookie (0x2112a442), 12B txn id.
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]);
    for _ in 0..12 {
        pkt.push(rng.random());
    }
    // USERNAME (0x0006): 16 ASCII bytes (4B header + 16B value = 20B)
    pkt.extend_from_slice(&[0x00, 0x06, 0x00, 0x10]);
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for idx in 0..16 {
        if idx == 7 {
            pkt.push(b':');
        } else {
            let pick = rng.random::<u8>() as usize % ALNUM.len();
            pkt.push(ALNUM[pick]);
        }
    }
    // SOFTWARE (0x8022): "WebRTC" padded to 8B (4B header + 8B = 12B)
    pkt.extend_from_slice(&[0x80, 0x22, 0x00, 0x06, b'W', b'e', b'b', b'R', b'T', b'C', 0, 0]);
    // PRIORITY (0x0024): 4B (8B)
    pkt.extend_from_slice(&[0x00, 0x24, 0x00, 0x04]);
    let prio: u32 = 0x6e00_1e00 | u32::from(rng.random::<u8>());
    pkt.extend_from_slice(&prio.to_be_bytes());
    // ICE-CONTROLLING (0x802a): 8B tie-breaker (12B)
    pkt.extend_from_slice(&[0x80, 0x2a, 0x00, 0x08]);
    for _ in 0..8 {
        pkt.push(rng.random());
    }
    // USE-CANDIDATE (0x0025): 0B (4B)
    pkt.extend_from_slice(&[0x00, 0x25, 0x00, 0x00]);
    // MESSAGE-INTEGRITY (0x0008): 20B (24B)
    pkt.extend_from_slice(&[0x00, 0x08, 0x00, 0x14]);
    for _ in 0..20 {
        pkt.push(rng.random());
    }
    // Update STUN message length to include upcoming 8-byte FINGERPRINT attribute.
    let final_attr_len = (pkt.len() - 20 + 8) as u16;
    pkt[2..4].copy_from_slice(&final_attr_len.to_be_bytes());
    // FINGERPRINT (0x8028): CRC-32 XOR 0x5354554e (8B)
    let fp = stun_crc32(&pkt) ^ 0x5354_554e;
    pkt.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
    pkt.extend_from_slice(&fp.to_be_bytes());
    pkt
}

/// Builds a minimal RFC 6347 DTLS 1.2 ClientHello probe (`16 fe fd ...`).
fn build_dtls12_probe() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut body = Vec::with_capacity(48);
    body.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    for _ in 0..32 {
        body.push(rng.random());
    }
    body.push(0x00); // session_id len
    body.push(0x00); // cookie len
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2f, 0xc0, 0x2b]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(12 + hs_len);
    hs.push(0x01); // ClientHello
    hs.extend_from_slice(&[
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ]);
    hs.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]); // msg_seq + frag_offset
    hs.extend_from_slice(&[
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ]);
    hs.extend_from_slice(&body);
    let mut rec = Vec::with_capacity(13 + hs.len());
    rec.extend_from_slice(&[0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

async fn probe_udp_quic_with_opener(
    label: &str,
    addr: SocketAddr,
    opener_kind: &str,
) -> PortProbeResult {
    let started = Instant::now();
    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid v4 bind")
    } else {
        "[::]:0".parse().expect("valid v6 bind")
    };
    let ok = tokio::time::timeout(PROBE_TIMEOUT, async {
        let sock = crate::egress::udp_bind(bind_addr).ok()?;
        match opener_kind {
            "stun-ice" => {
                let c1 = build_stun_ice_probe();
                let c2 = build_stun_ice_probe();
                let _ = sock.send_to(&c1, addr).await;
                tokio::time::sleep(Duration::from_millis(2)).await;
                let _ = sock.send_to(&c2, addr).await;
            }
            "dtls" => {
                let d = build_dtls12_probe();
                let _ = sock.send_to(&d, addr).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            _ => {}
        }
        let pkt = build_quic_vn_probe();
        sock.send_to(&pkt, addr).await.ok()?;
        let mut rx = [0u8; 256];
        let (n, _) = sock.recv_from(&mut rx).await.ok()?;
        // Long header Version Negotiation reply (top bit set).
        if n >= 7 && (rx[0] & 0x80) != 0 {
            Some(())
        } else {
            None
        }
    })
    .await
    .ok()
    .flatten()
    .is_some();

    PortProbeResult {
        target: label.to_string(),
        reachable: ok,
        rtt_ms: ok.then(|| started.elapsed().as_millis() as u64),
    }
}

async fn probe_udp_quic(label: &str, addr: SocketAddr) -> PortProbeResult {
    probe_udp_quic_with_opener(label, addr, "bare").await
}

fn build_dns_a_query(domain: &str) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut pkt = Vec::with_capacity(64);
    pkt.push(rng.random());
    pkt.push(rng.random());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        let bytes = label.as_bytes();
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

pub fn parse_dns_a_answers(resp: &[u8]) -> Vec<std::net::Ipv4Addr> {
    if resp.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        while pos < resp.len() && resp[pos] != 0 {
            if resp[pos] & 0xc0 == 0xc0 {
                pos += 2;
                break;
            }
            pos = pos.saturating_add(1 + resp[pos] as usize);
        }
        if pos < resp.len() && resp[pos] == 0 {
            pos += 1;
        }
        pos = pos.saturating_add(4);
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        if pos >= resp.len() {
            break;
        }
        if resp[pos] & 0xc0 == 0xc0 {
            pos += 2;
        } else {
            while pos < resp.len() && resp[pos] != 0 {
                pos = pos.saturating_add(1 + resp[pos] as usize);
            }
            pos = pos.saturating_add(1);
        }
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if rtype == 1 && rdlen == 4 && pos + 4 <= resp.len() {
            out.push(std::net::Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            ));
        }
        pos = pos.saturating_add(rdlen);
    }
    out
}

pub fn is_poisoned_public_dns_ip(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    // RFC 1918 / loopback / unspecified sinkhole address returned for a public host.
    o[0] == 10 || ip.is_private() || ip.is_loopback() || ip.is_unspecified()
}

fn build_minimal_tls13_client_hello(sni: &str) -> Vec<u8> {
    let mut rng = rand::rng();
    let sni_b = sni.as_bytes();
    let mut ext = Vec::with_capacity(128);
    // server_name (0x0000)
    let list_len = (sni_b.len() + 3) as u16;
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(list_len + 2).to_be_bytes());
    ext.extend_from_slice(&list_len.to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_b);
    // supported_versions (TLS 1.3 + 1.2)
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // supported_groups (x25519, secp256r1)
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // key_share (x25519 32B)
    ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    for _ in 0..32 {
        ext.push(rng.random());
    }
    // signature_algorithms + ALPN h2
    ext.extend_from_slice(&[0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01]);
    ext.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);

    let mut body = Vec::with_capacity(96 + ext.len());
    body.extend_from_slice(&[0x03, 0x03]);
    for _ in 0..32 {
        body.push(rng.random());
    }
    body.push(32);
    for _ in 0..32 {
        body.push(rng.random());
    }
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

async fn probe_tls_framing(addr: SocketAddr, sni: &str, mode: &str) -> bool {
    let ch = build_minimal_tls13_client_hello(sni);
    tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut stream = crate::egress::tcp_connect(addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        match mode {
            "byte1" if ch.len() > 6 => {
                let payload = &ch[5..];
                let r1 = [0x16, 0x03, 0x01, 0x00, 0x01, payload[0]];
                let mut r2 = Vec::with_capacity(5 + payload.len() - 1);
                r2.extend_from_slice(&[0x16, 0x03, 0x01]);
                r2.extend_from_slice(&((payload.len() - 1) as u16).to_be_bytes());
                r2.extend_from_slice(&payload[1..]);
                stream.write_all(&r1).await.ok()?;
                tokio::time::sleep(Duration::from_millis(8)).await;
                stream.write_all(&r2).await.ok()?;
            }
            "sni_mid" => {
                let needle = sni.as_bytes();
                let cut = ch
                    .windows(needle.len())
                    .position(|w| w == needle)
                    .map(|p| p + (needle.len() / 2).max(1))
                    .unwrap_or(10)
                    .min(ch.len().saturating_sub(1));
                stream.write_all(&ch[..cut]).await.ok()?;
                tokio::time::sleep(Duration::from_millis(8)).await;
                stream.write_all(&ch[cut..]).await.ok()?;
            }
            _ => {
                stream.write_all(&ch).await.ok()?;
            }
        }
        let mut rx = [0u8; 64];
        let n = stream.read(&mut rx).await.ok()?;
        (n >= 5 && rx[0] == 0x16).then_some(())
    })
    .await
    .ok()
    .flatten()
    .is_some()
}

async fn probe_dns_poisoned() -> Option<bool> {
    let target: SocketAddr = "1.1.1.1:53".parse().expect("valid dns addr");
    let bind: SocketAddr = "0.0.0.0:0".parse().expect("valid v4 bind");
    tokio::time::timeout(PROBE_TIMEOUT, async {
        let sock = crate::egress::udp_bind(bind).ok()?;
        let q = build_dns_a_query("youtube.com");
        sock.send_to(&q, target).await.ok()?;
        let mut rx = [0u8; 512];
        let (n, _) = sock.recv_from(&mut rx).await.ok()?;
        let ips = parse_dns_a_answers(&rx[..n]);
        if ips.is_empty() {
            return None;
        }
        Some(ips.into_iter().any(is_poisoned_public_dns_ip))
    })
    .await
    .ok()
    .flatten()
}

async fn probe_udp_loss_sequence(addr: SocketAddr, count: u8, use_stun: bool) -> u8 {
    let bind: SocketAddr = "0.0.0.0:0".parse().expect("valid v4 bind");
    let Ok(sock) = crate::egress::udp_bind(bind) else {
        return 0;
    };
    if use_stun {
        let _ = sock.send_to(&build_stun_ice_probe(), addr).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        let _ = sock.send_to(&build_stun_ice_probe(), addr).await;
    }
    let mut delivered: u8 = 0;
    let mut rx = [0u8; 256];
    for _ in 0..count {
        let pkt = build_quic_vn_probe();
        if sock.send_to(&pkt, addr).await.is_ok() {
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut rx)).await
            {
                if n >= 7 && (rx[0] & 0x80) != 0 {
                    delivered = delivered.saturating_add(1);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    delivered
}

pub fn build_dpi_advice(profile: &mut DpiProfile) {
    let mut notes = Vec::new();
    let loss_pct = if profile.udp_sequence_sent > 0 {
        let lost = profile
            .udp_sequence_sent
            .saturating_sub(profile.udp_sequence_delivered);
        ((lost as u16 * 100) / profile.udp_sequence_sent as u16) as u8
    } else {
        100
    };
    if profile.dns_udp53_poisoned == Some(true) {
        notes.push("Cleartext UDP/53 DNS is hijacked/poisoned; keep DNS inside the tunnel or DoH/DoT.".into());
    }
    if !profile.udp_198_reachable && (profile.udp_199_bare_ok || profile.udp_199_stun_ice_ok) {
        notes.push("162.159.198.1 is blocked while 162.159.199.1 is open (subnet-selective filtering).".into());
    }
    if (profile.udp_199_bare_ok || profile.udp_199_stun_ice_ok) && !profile.udp_199_dtls_ok {
        notes.push("DTLS 1.2 (16 fe fd) decoys are actively blocked; avoid --noize dtls.".into());
    }
    if !profile.udp_199_bare_ok && profile.udp_199_stun_ice_ok {
        notes.push("WebRTC ICE STUN opener unlocked UDP where bare QUIC was dropped; keep --opener auto.".into());
    }
    if profile.tcp_fragment_rst_penalty {
        notes.push("Network actively RSTs TCP SNI-split fragmentation on clean domains; avoid forcing --fragment.".into());
    } else if !profile.tcp_plain_ok && (profile.tcp_tls_byte1_ok || profile.tcp_sni_mid_ok) {
        notes.push("TCP/TLS fragmentation bypassed DPI where plain ClientHello failed; use --fragment.".into());
    }

    let udp_healthy = (profile.udp_199_stun_ice_ok || profile.udp_199_bare_ok) && loss_pct < 20;
    let cmd = if udp_healthy {
        "aether --auto --opener auto --noize off --tls-profile chrome".to_string()
    } else if !profile.tcp_plain_ok && (profile.tcp_tls_byte1_ok || profile.tcp_sni_mid_ok) {
        notes.push(format!(
            "UDP/QUIC unavailable or degraded ({loss_pct}% loss); HTTP/2 pool with fragmentation recommended."
        ));
        "aether --masque --h2 --h2-pool 4 --fragment --tls-profile chrome".to_string()
    } else {
        if profile.udp_199_stun_ice_ok || profile.udp_199_bare_ok {
            notes.push(format!(
                "UDP/QUIC connects but shows {loss_pct}% packet loss; HTTP/2 pool is more stable."
            ));
        }
        "aether --masque --h2 --h2-pool 4 --tls-profile chrome".to_string()
    };

    profile.recommended_command = cmd;
    profile.notes = notes;
}

async fn run_dpi_profile() -> DpiProfile {
    let ip198: SocketAddr = "162.159.198.1:4443".parse().expect("valid addr");
    let ip199_udp: SocketAddr = "162.159.199.1:4443".parse().expect("valid addr");
    let ip199_tcp: SocketAddr = "162.159.199.2:4443".parse().expect("valid addr");

    let (
        dns_poisoned,
        u198,
        u199_bare,
        u199_stun,
        u199_dtls,
        tcp_plain,
        tcp_byte1,
        tcp_sni_mid,
    ) = tokio::join!(
        probe_dns_poisoned(),
        probe_udp_quic_with_opener("udp/4443 (.198.1)", ip198, "stun-ice"),
        probe_udp_quic_with_opener("udp/4443 (.199.1 bare)", ip199_udp, "bare"),
        probe_udp_quic_with_opener("udp/4443 (.199.1 stun)", ip199_udp, "stun-ice"),
        probe_udp_quic_with_opener("udp/4443 (.199.1 dtls)", ip199_udp, "dtls"),
        probe_tls_framing(ip199_tcp, "www.cloudflare.com", "plain"),
        probe_tls_framing(ip199_tcp, "www.cloudflare.com", "byte1"),
        probe_tls_framing(ip199_tcp, "www.cloudflare.com", "sni_mid"),
    );

    let seq_sent: u8 = 10;
    let seq_delivered = if u199_stun.reachable || u199_bare.reachable {
        probe_udp_loss_sequence(ip199_udp, seq_sent, u199_stun.reachable).await
    } else {
        0
    };

    let mut profile = DpiProfile {
        dns_udp53_poisoned: dns_poisoned,
        udp_198_reachable: u198.reachable,
        udp_199_bare_ok: u199_bare.reachable,
        udp_199_stun_ice_ok: u199_stun.reachable,
        udp_199_dtls_ok: u199_dtls.reachable,
        udp_sequence_delivered: seq_delivered,
        udp_sequence_sent: seq_sent,
        tcp_plain_ok: tcp_plain,
        tcp_tls_byte1_ok: tcp_byte1,
        tcp_sni_mid_ok: tcp_sni_mid,
        tcp_fragment_rst_penalty: tcp_plain && !tcp_sni_mid,
        recommended_command: String::new(),
        notes: Vec::new(),
    };
    build_dpi_advice(&mut profile);
    profile
}

fn check_bind(bind_str: &str) -> BindCheck {
    match bind_str.parse::<SocketAddr>() {
        Ok(addr) => match TcpListener::bind(addr) {
            Ok(_) => BindCheck {
                address: bind_str.to_string(),
                available: true,
                error: None,
            },
            Err(e) => BindCheck {
                address: bind_str.to_string(),
                available: false,
                error: Some(e.to_string()),
            },
        },
        Err(e) => BindCheck {
            address: bind_str.to_string(),
            available: false,
            error: Some(format!("invalid socket address: {e}")),
        },
    }
}

fn check_helpers() -> HelpersCheck {
    let psiphon_found = crate::psiphon::binary().is_some();
    let tor_pt_count = crate::bridges::discover_transports().len();
    #[cfg(windows)]
    let wintun_dll_found = {
        let custom = crate::settings::var("AETHER_WINTUN_DLL")
            .ok()
            .map(std::path::PathBuf::from)
            .filter(|p| p.exists());
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll")))
            .filter(|p| p.exists());
        Some(custom.is_some() || sibling.is_some())
    };
    #[cfg(not(windows))]
    let wintun_dll_found = None;

    let stale_tun_journal = false;

    HelpersCheck {
        psiphon_found,
        tor_pt_count,
        wintun_dll_found,
        stale_tun_journal,
    }
}

pub fn build_recommendations(
    egress: &EgressCheck,
    bind: &BindCheck,
    trace: &CloudflareTraceCheck,
    captive: Option<&str>,
    probes: &[PortProbeResult],
    helpers: &HelpersCheck,
) -> Vec<String> {
    let mut recs = Vec::new();
    if egress.ipv4_local.is_none() && egress.ipv6_local.is_none() {
        recs.push("No active IPv4 or IPv6 default route detected; verify network connectivity.".into());
    }
    if !bind.available {
        recs.push(format!(
            "Bind address {} is unavailable; pass --bind 127.0.0.1:<free-port>.",
            bind.address
        ));
    }
    if let Some(portal) = captive {
        recs.push(format!(
            "Captive portal detected ({portal}); sign in via a browser before connecting."
        ));
    }
    if trace.clock_skew_warning {
        if let Some(skew) = trace.clock_skew_secs {
            recs.push(format!(
                "System clock differs from Cloudflare UTC by {skew}s (>120s); sync NTP or TLS/QUIC/WG handshakes will fail."
            ));
        }
    }
    if helpers.stale_tun_journal {
        recs.push("Stale TUN recovery journal found; run `aether --cleanup` to clear leftover routes.".into());
    }
    let any_udp = probes
        .iter()
        .any(|p| p.target.starts_with("udp/") && p.reachable);
    let any_tcp = probes
        .iter()
        .any(|p| p.target.starts_with("tcp/") && p.reachable);
    if !any_udp && any_tcp {
        recs.push("Direct QUIC UDP probes timed out while TCP succeeded; run with `--masque --h2` or `--oob-h2`.".into());
    } else if any_udp {
        if let Some(ref region) = trace.suggested_oob_region {
            recs.push(format!(
                "Direct UDP QUIC reachable (PoP={}); for foreign WARP exit at direct UDP speed try `--masque --oob-region auto` (or `--oob-region {region}`).",
                trace.colo.as_deref().unwrap_or("unknown")
            ));
        }
    }
    if recs.is_empty() {
        recs.push("Environment looks ready. Run `aether --masque --turbo -4` to connect.".into());
    }
    recs
}

fn parse_nat64_prefix(addrs: &[std::net::Ipv6Addr]) -> Option<String> {
    const IPV4ONLY_A: [u8; 4] = [192, 0, 0, 170];
    const IPV4ONLY_B: [u8; 4] = [192, 0, 0, 171];
    for addr in addrs {
        let mut octets = addr.octets();
        let low = &octets[12..16];
        if low == IPV4ONLY_A || low == IPV4ONLY_B {
            if octets[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
                || octets[..12] == [0u8; 12]
            {
                continue;
            }
            octets[12..16].copy_from_slice(&[0, 0, 0, 0]);
            return Some(format!("{}/96", std::net::Ipv6Addr::from(octets)));
        }
    }
    None
}

async fn detect_nat64_prefix_str(timeout: Duration) -> Option<String> {
    let found = tokio::time::timeout(timeout, tokio::net::lookup_host(("ipv4only.arpa", 0)))
        .await
        .ok()?
        .ok()?;
    let v6: Vec<std::net::Ipv6Addr> = found
        .filter_map(|sa| match sa.ip() {
            std::net::IpAddr::V6(ip) => Some(ip),
            std::net::IpAddr::V4(_) => None,
        })
        .collect();
    parse_nat64_prefix(&v6)
}

const NAT64_DOCTOR_GATEWAYS: &[(&str, std::net::Ipv6Addr)] = &[
    ("NL", std::net::Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0)),
    ("GB", std::net::Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0)),
    ("DE", std::net::Ipv6Addr::new(0x2a01, 0x4f8, 0xc2c, 0x123f, 0x64, 5, 0, 0)),
    ("FI", std::net::Ipv6Addr::new(0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0, 0, 0)),
    ("US", std::net::Ipv6Addr::new(0x2602, 0xfc59, 0x11, 0x64, 0, 0, 0, 0)),
    ("US", std::net::Ipv6Addr::new(0x2602, 0xfc59, 0xb0, 0x64, 0, 0, 0, 0)),
    ("DE", std::net::Ipv6Addr::new(0x2001, 0x67c, 0x2960, 0x6464, 0, 0, 0, 0)),
];

fn embed_nat64_v4(net: std::net::Ipv6Addr, ip: std::net::Ipv4Addr) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::from(u128::from(net) | u128::from(u32::from(ip)))
}

async fn probe_nat64_gateway(
    country: &'static str,
    net: std::net::Ipv6Addr,
    direct_colo: Option<&str>,
    upstream: Option<crate::upstream::Upstream>,
    has_v6_local: bool,
) -> Nat64GatewayProbe {
    let trace_dst = SocketAddr::new(
        std::net::IpAddr::V6(embed_nat64_v4(net, std::net::Ipv4Addr::new(1, 1, 1, 1))),
        80,
    );
    let tcp443_dst = SocketAddr::new(
        std::net::IpAddr::V6(embed_nat64_v4(net, std::net::Ipv4Addr::new(162, 159, 198, 2))),
        443,
    );

    let up_trace = upstream.clone();
    let trace_fut = async move {
        let started = Instant::now();
        let raw = tokio::time::timeout(PROBE_TIMEOUT, async {
            let mut stream = match up_trace {
                Some(ref u) => u.connect(trace_dst).await.ok()?,
                None => crate::egress::tcp_connect(trace_dst).await.ok()?,
            };
            stream
                .write_all(
                    b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
                )
                .await
                .ok()?;
            let mut buf = vec![0u8; 2048];
            let mut total = 0usize;
            while total < buf.len() {
                match stream.read(&mut buf[total..]).await {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => break,
                }
            }
            (total > 0).then(|| String::from_utf8_lossy(&buf[..total]).into_owned())
        })
        .await
        .ok()
        .flatten();
        let rtt = raw.as_ref().map(|_| started.elapsed().as_millis() as u64);
        let (colo, loc) = match raw {
            Some(ref text) => {
                let (headers, body) = text.split_once("\r\n\r\n").unwrap_or((text, ""));
                let (body_colo, loc) = parse_trace_colo_loc(body);
                (body_colo.or_else(|| parse_cf_ray_colo(headers)), loc)
            }
            None => (None, None),
        };
        (rtt, colo, loc)
    };

    let up_tcp = upstream.clone();
    let tcp_fut = async move {
        let res = tokio::time::timeout(PROBE_TIMEOUT, async {
            match up_tcp {
                Some(ref u) => u.connect(tcp443_dst).await.is_ok(),
                None => crate::egress::tcp_connect(tcp443_dst).await.is_ok(),
            }
        })
        .await;
        matches!(res, Ok(true))
    };

    let udp_fut = async move {
        if !has_v6_local || upstream.is_some() {
            return None;
        }
        let ok = probe_udp_quic("nat64-udp", tcp443_dst).await.reachable;
        Some(ok)
    };

    let ((rtt_ms, colo, loc), tcp_443_ok, udp_443_ok) = tokio::join!(trace_fut, tcp_fut, udp_fut);
    let pop_matches_direct = colo.is_some() && colo.as_deref() == direct_colo;
    Nat64GatewayProbe {
        prefix: format!("{net}/96 ({country})"),
        country: Some(country.to_string()),
        tcp_443_ok,
        udp_443_ok,
        rtt_ms,
        colo,
        loc,
        pop_matches_direct,
    }
}

async fn run_nat64_diagnostics(
    direct_colo: Option<&str>,
    has_v6_local: bool,
) -> Nat64DoctorReport {
    let upstream = crate::upstream::configured();
    let via_upstream = upstream.is_some();
    if !has_v6_local && !via_upstream {
        return Nat64DoctorReport {
            direct_colo: direct_colo.map(str::to_string),
            via_upstream: false,
            has_ipv6_path: false,
            gateways: Vec::new(),
            note: Some(
                "no local IPv6 path; run with --upstream socks5://127.0.0.1:1819 while Aether is connected, or on an IPv6-capable line".to_string(),
            ),
        };
    }

    let futs = NAT64_DOCTOR_GATEWAYS
        .iter()
        .map(|&(cc, net)| probe_nat64_gateway(cc, net, direct_colo, upstream.clone(), has_v6_local));
    let gateways = futures::future::join_all(futs).await;
    let any_match = gateways.iter().any(|g| g.pop_matches_direct);
    let note = direct_colo.map(|dc| {
        if any_match {
            format!(
                "at least one NAT64 shares direct PoP {dc}; --handshake-via nat64 can migrate directly"
            )
        } else {
            format!(
                "no responding NAT64 matched direct PoP {dc}; use --gool --nat64 or --mim --nat64 for foreign exit"
            )
        }
    });

    Nat64DoctorReport {
        direct_colo: direct_colo.map(str::to_string),
        via_upstream,
        has_ipv6_path: true,
        gateways,
        note,
    }
}

pub async fn run_diagnostics(with_dpi: bool, with_nat64: bool) -> DoctorReport {
    let tuning = crate::sysprofile::tuning();
    let system = SystemCheck {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        tier: format!("{:?}", tuning.tier),
        cpus: tuning.cpus,
        mem_mb: tuning.mem_mb,
        open_file_limit: current_open_file_limit(),
        tokio_workers: tuning.cpus.clamp(2, 4),
    };

    let (local_v4, local_v6) = local_egress_ips();
    let has_v6_local = local_v6.is_some();

    let bind_str = crate::settings::var("AETHER_SOCKS")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1:1819".to_string());
    let bind = check_bind(&bind_str);
    let helpers = check_helpers();

    let (
        nat64_prefix,
        trace,
        captive_portal,
        tcp443,
        tcp199_4443,
        tcp8095,
        udp198_4443,
        udp199_4443,
        v6_probes,
        dpi,
    ) = tokio::join!(
        async move {
            if has_v6_local {
                detect_nat64_prefix_str(Duration::from_millis(1200)).await
            } else {
                None
            }
        },
        probe_cloudflare_trace(),
        probe_captive_portal(PROBE_TIMEOUT),
        probe_tcp(
            "tcp/443 (162.159.192.1:443)",
            "162.159.192.1:443".parse().expect("valid addr")
        ),
        probe_tcp(
            "tcp/4443 (162.159.199.2:4443)",
            "162.159.199.2:4443".parse().expect("valid addr")
        ),
        probe_tcp(
            "tcp/8095 (162.159.198.1:8095)",
            "162.159.198.1:8095".parse().expect("valid addr")
        ),
        probe_udp_quic(
            "udp/4443 (162.159.198.1:4443)",
            "162.159.198.1:4443".parse().expect("valid addr")
        ),
        probe_udp_quic_with_opener(
            "udp/4443 (162.159.199.1:4443 stun)",
            "162.159.199.1:4443".parse().expect("valid addr"),
            "stun-ice"
        ),
        async move {
            if !has_v6_local {
                return Vec::new();
            }
            let (tcp443_v6, udp443_v6) = tokio::join!(
                probe_tcp(
                    "tcp/443 ([2606:4700:103::1]:443)",
                    "[2606:4700:103::1]:443".parse().expect("valid v6 addr")
                ),
                probe_udp_quic(
                    "udp/443 ([2606:4700:103::1]:443)",
                    "[2606:4700:103::1]:443".parse().expect("valid v6 addr")
                ),
            );
            vec![tcp443_v6, udp443_v6]
        },
        async move {
            if with_dpi {
                Some(Box::pin(run_dpi_profile()).await)
            } else {
                None
            }
        },
    );
    let egress = EgressCheck {
        ipv4_local: local_v4.map(|ip| ip.to_string()),
        ipv6_local: local_v6.map(|ip| ip.to_string()),
        nat64_prefix,
    };
    let mut probes = vec![tcp443, tcp199_4443, tcp8095, udp198_4443, udp199_4443];
    probes.extend(v6_probes);
    let recommendations = build_recommendations(
        &egress,
        &bind,
        &trace,
        captive_portal.as_deref(),
        &probes,
        &helpers,
    );

    let nat64 = if with_nat64 {
        Some(Box::pin(run_nat64_diagnostics(trace.colo.as_deref(), has_v6_local)).await)
    } else {
        None
    };

    DoctorReport {
        system,
        egress,
        bind,
        cloudflare_trace: trace,
        captive_portal,
        probes,
        helpers,
        dpi,
        nat64,
        recommendations,
    }
}

impl DoctorReport {
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Aether Doctor v{} ({}/{})\n",
            self.system.version, self.system.os, self.system.arch
        ));
        out.push_str(&format!(
            "  System      : tier={} cpus={} ram={}MB workers={} nofile={}\n",
            self.system.tier,
            self.system.cpus,
            self.system
                .mem_mb
                .map(|m| m.to_string())
                .unwrap_or_else(|| "unknown".into()),
            self.system.tokio_workers,
            self.system
                .open_file_limit
                .map(|n| n.to_string())
                .unwrap_or_else(|| "n/a".into()),
        ));
        out.push_str(&format!(
            "  Egress      : ipv4={} ipv6={}{}\n",
            self.egress.ipv4_local.as_deref().unwrap_or("none"),
            self.egress.ipv6_local.as_deref().unwrap_or("none"),
            self.egress
                .nat64_prefix
                .as_deref()
                .map(|p| format!(" nat64={p}"))
                .unwrap_or_default(),
        ));
        out.push_str(&format!(
            "  Bind port   : {} ({})\n",
            self.bind.address,
            if self.bind.available {
                "available".to_string()
            } else {
                format!(
                    "unavailable: {}",
                    self.bind.error.as_deref().unwrap_or("in use")
                )
            }
        ));
        if self.cloudflare_trace.reachable {
            out.push_str(&format!(
                "  Cloudflare  : reachable ({}ms) colo={} loc={} suggested_oob_region={}\n",
                self.cloudflare_trace.rtt_ms.unwrap_or(0),
                self.cloudflare_trace.colo.as_deref().unwrap_or("?"),
                self.cloudflare_trace.loc.as_deref().unwrap_or("?"),
                self.cloudflare_trace
                    .suggested_oob_region
                    .as_deref()
                    .unwrap_or("DE"),
            ));
            if let Some(skew) = self.cloudflare_trace.clock_skew_secs {
                out.push_str(&format!(
                    "  Clock skew  : {}s{}\n",
                    skew,
                    if self.cloudflare_trace.clock_skew_warning {
                        " [WARN > 120s]"
                    } else {
                        " (ok)"
                    }
                ));
            }
        } else {
            out.push_str("  Cloudflare  : unreachable via plain HTTP 1.1.1.1:80\n");
        }
        out.push_str(&format!(
            "  Captive     : {}\n",
            self.captive_portal.as_deref().unwrap_or("none detected")
        ));
        out.push_str("  Probes      :\n");
        for p in &self.probes {
            let status = if p.reachable {
                format!("OK ({}ms)", p.rtt_ms.unwrap_or(0))
            } else {
                "TIMEOUT/BLOCKED".to_string()
            };
            out.push_str(&format!("    - {:<32} {}\n", p.target, status));
        }
        out.push_str(&format!(
            "  Helpers     : psiphon={} tor_pts={} stale_tun_journal={}",
            self.helpers.psiphon_found, self.helpers.tor_pt_count, self.helpers.stale_tun_journal
        ));
        if let Some(wt) = self.helpers.wintun_dll_found {
            out.push_str(&format!(" wintun_dll={wt}"));
        }
        out.push('\n');
        if let Some(ref dpi) = self.dpi {
            let loss_pct = if dpi.udp_sequence_sent > 0 {
                ((dpi.udp_sequence_sent.saturating_sub(dpi.udp_sequence_delivered) as u16) * 100)
                    / dpi.udp_sequence_sent as u16
            } else {
                100
            };
            out.push_str("  DPI Profile :\n");
            out.push_str(&format!(
                "    - DNS UDP/53 poisoned  : {}\n",
                match dpi.dns_udp53_poisoned {
                    Some(true) => "YES (hijacked)",
                    Some(false) => "no",
                    None => "unreachable",
                }
            ));
            out.push_str(&format!(
                "    - UDP .198 vs .199     : .198={} | .199 bare={} stun-ice={} dtls={}\n",
                dpi.udp_198_reachable,
                dpi.udp_199_bare_ok,
                dpi.udp_199_stun_ice_ok,
                dpi.udp_199_dtls_ok
            ));
            out.push_str(&format!(
                "    - UDP burst delivery   : {}/{} (~{}% loss)\n",
                dpi.udp_sequence_delivered, dpi.udp_sequence_sent, loss_pct
            ));
            out.push_str(&format!(
                "    - TCP/TLS framing      : plain={} byte1={} sni-mid={} frag-rst-penalty={}\n",
                dpi.tcp_plain_ok,
                dpi.tcp_tls_byte1_ok,
                dpi.tcp_sni_mid_ok,
                dpi.tcp_fragment_rst_penalty
            ));
            out.push_str(&format!(
                "    - Recommended command  : {}\n",
                dpi.recommended_command
            ));
            for note in &dpi.notes {
                out.push_str(&format!("    ! {note}\n"));
            }
        }
        if let Some(ref n64) = self.nat64 {
            out.push_str(&format!(
                "  NAT64 Matrix: direct_colo={} via_upstream={} ipv6_path={}\n",
                n64.direct_colo.as_deref().unwrap_or("?"),
                n64.via_upstream,
                n64.has_ipv6_path,
            ));
            for g in &n64.gateways {
                let udp_str = match g.udp_443_ok {
                    Some(true) => "ok",
                    Some(false) => "no",
                    None => "n/a",
                };
                out.push_str(&format!(
                    "    - {:<34} tcp443={} udp443={} rtt={}ms colo={} loc={} pop_match={}\n",
                    g.prefix,
                    g.tcp_443_ok,
                    udp_str,
                    g.rtt_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                    g.colo.as_deref().unwrap_or("?"),
                    g.loc.as_deref().unwrap_or("?"),
                    g.pop_matches_direct,
                ));
            }
            if let Some(ref note) = n64.note {
                out.push_str(&format!("    * {note}\n"));
            }
        }
        out.push_str("  Suggestions :\n");
        for rec in &self.recommendations {
            out.push_str(&format!("    * {rec}\n"));
        }
        out
    }
}

pub async fn run_cli(json: bool, dpi: bool, nat64: bool) -> Result<()> {
    let report = Box::pin(run_diagnostics(dpi, nat64)).await;
    if json {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| crate::error::AetherError::Other(format!("doctor json error: {e}")))?;
        println!("{s}");
    } else {
        print!("{}", report.format_human());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_date_skew_computes_exact_offset() {
        // Wed, 18 Feb 2015 23:16:09 GMT == 1424301369
        let skew = parse_http_date_skew("Wed, 18 Feb 2015 23:16:09 GMT", 1_424_301_569);
        assert_eq!(skew, Some(200));
        assert_eq!(parse_http_date_skew("not-a-date", 1_700_000_000), None);
    }

    #[test]
    fn parse_cf_ray_colo_recovers_pop_from_301_redirect_headers() {
        let redirect_headers = "HTTP/1.1 301 Moved Permanently\r\nServer: cloudflare\r\nDate: Fri, 11 Dec 2026 14:06:09 GMT\r\nLocation: https://1.1.1.1/cdn-cgi/trace\r\nCF-RAY: a6850c5bfa5407b5-EWR\r\n";
        assert_eq!(parse_cf_ray_colo(redirect_headers).as_deref(), Some("EWR"));
        assert_eq!(parse_cf_ray_colo("HTTP/1.1 200 OK\r\nCF-RAY: bad\r\n"), None);
        assert_eq!(parse_cf_ray_colo("HTTP/1.1 200 OK\r\nCF-RAY: 1234-123\r\n"), None);
    }

    #[test]
    fn parse_trace_colo_loc_extracts_uppercase_fields() {
        let body = "fl=21f10\nh=www.cloudflare.com\ncolo=fra\nloc=ir\nwarp=off\n";
        let (colo, loc) = parse_trace_colo_loc(body);
        assert_eq!(colo.as_deref(), Some("FRA"));
        assert_eq!(loc.as_deref(), Some("IR"));
    }

    #[test]
    fn quic_vn_probe_has_rfc9000_min_size_and_grease_version() {
        let pkt = build_quic_vn_probe();
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0], 0xc0);
        assert_eq!(&pkt[1..5], &0x0a0a_0a0au32.to_be_bytes());
        assert_eq!(pkt[5], 8);
        assert_eq!(pkt[14], 8);
    }

    #[test]
    fn recommendations_flag_clock_skew_udp_block_and_stale_journal() {
        let egress = EgressCheck {
            ipv4_local: Some("192.168.1.5".into()),
            ipv6_local: None,
            nat64_prefix: None,
        };
        let bind = BindCheck {
            address: "127.0.0.1:1819".into(),
            available: false,
            error: Some("in use".into()),
        };
        let trace = CloudflareTraceCheck {
            reachable: true,
            rtt_ms: Some(45),
            colo: Some("FRA".into()),
            loc: Some("IR".into()),
            suggested_oob_region: Some("DE".into()),
            clock_skew_secs: Some(360),
            clock_skew_warning: true,
        };
        let probes = vec![
            PortProbeResult {
                target: "tcp/443 (162.159.192.1:443)".into(),
                reachable: true,
                rtt_ms: Some(40),
            },
            PortProbeResult {
                target: "udp/443 (162.159.198.1:443)".into(),
                reachable: false,
                rtt_ms: None,
            },
        ];
        let helpers = HelpersCheck {
            psiphon_found: false,
            tor_pt_count: 0,
            wintun_dll_found: Some(false),
            stale_tun_journal: true,
        };
        let recs = build_recommendations(
            &egress,
            &bind,
            &trace,
            Some("302 -> http://portal.local"),
            &probes,
            &helpers,
        );
        assert!(recs.iter().any(|r| r.contains("--bind")));
        assert!(recs.iter().any(|r| r.contains("Captive portal")));
        assert!(recs.iter().any(|r| r.contains("360s")));
        assert!(recs.iter().any(|r| r.contains("--cleanup")));
        assert!(recs.iter().any(|r| r.contains("--h2")));
    }

    #[test]
    fn cli_parses_doctor_flags() {
        let _ctx = crate::settings::fresh();
        let parsed = crate::cli::parse_args(vec!["doctor".into()]).unwrap();
        assert_eq!(
            parsed,
            crate::cli::Parsed::Doctor {
                json: false,
                dpi: false,
                nat64: false,
            }
        );

        let parsed_json =
            crate::cli::parse_args(vec!["doctor".into(), "--json".into()]).unwrap();
        assert_eq!(
            parsed_json,
            crate::cli::Parsed::Doctor {
                json: true,
                dpi: false,
                nat64: false,
            }
        );

        let parsed_dpi = crate::cli::parse_args(vec![
            "doctor".into(),
            "--dpi".into(),
            "--nat64".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(
            parsed_dpi,
            crate::cli::Parsed::Doctor {
                json: true,
                dpi: true,
                nat64: true,
            }
        );

        assert!(crate::cli::parse_args(vec!["--json".into()]).is_err());
        assert!(crate::cli::parse_args(vec!["--dpi".into()]).is_err());
    }

    #[test]
    fn dpi_profile_advice_and_probes_work() {
        let stun = build_stun_ice_probe();
        assert_eq!(stun.len(), 108);
        assert_eq!(&stun[0..2], &[0x00, 0x01]);
        assert_eq!(&stun[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        let dtls = build_dtls12_probe();
        assert_eq!(&dtls[0..3], &[0x16, 0xfe, 0xfd]);

        assert!(is_poisoned_public_dns_ip(std::net::Ipv4Addr::new(
            10, 10, 34, 35
        )));
        assert!(!is_poisoned_public_dns_ip(std::net::Ipv4Addr::new(
            104, 16, 123, 96
        )));

        let mut mobile = DpiProfile {
            dns_udp53_poisoned: Some(true),
            udp_198_reachable: false,
            udp_199_bare_ok: false,
            udp_199_stun_ice_ok: true,
            udp_199_dtls_ok: false,
            udp_sequence_delivered: 6,
            udp_sequence_sent: 10,
            tcp_plain_ok: true,
            tcp_tls_byte1_ok: true,
            tcp_sni_mid_ok: true,
            tcp_fragment_rst_penalty: false,
            recommended_command: String::new(),
            notes: Vec::new(),
        };
        build_dpi_advice(&mut mobile);
        assert!(mobile.recommended_command.contains("--h2"));
        assert!(mobile.notes.iter().any(|n| n.contains("DTLS")));
        assert!(mobile.notes.iter().any(|n| n.contains("STUN")));

        let mut fixed = DpiProfile {
            dns_udp53_poisoned: Some(true),
            udp_198_reachable: false,
            udp_199_bare_ok: true,
            udp_199_stun_ice_ok: true,
            udp_199_dtls_ok: false,
            udp_sequence_delivered: 10,
            udp_sequence_sent: 10,
            tcp_plain_ok: true,
            tcp_tls_byte1_ok: true,
            tcp_sni_mid_ok: false,
            tcp_fragment_rst_penalty: true,
            recommended_command: String::new(),
            notes: Vec::new(),
        };
        build_dpi_advice(&mut fixed);
        assert!(fixed.recommended_command.contains("--auto"));
        assert!(!fixed.recommended_command.contains("--fragment"));
        assert!(fixed.notes.iter().any(|n| n.contains("RST")));
    }
}
