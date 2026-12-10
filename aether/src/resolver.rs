use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use boring::ssl::{ConnectConfiguration, SslConnector, SslContextBuilder, SslMethod, SslVerifyMode};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::error::{AetherError, Result};
use crate::netstack::{StackHandle, TcpConn, UdpSender};
use crate::socks::SocksError;
use crate::tls::{Fingerprint, ALPN_H2_HTTP1};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_OPT: u16 = 41;

const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

const EDNS_UDP_PAYLOAD: u16 = 1232;
const MIN_POSITIVE_TTL: Duration = Duration::from_secs(30);
const MAX_POSITIVE_TTL: Duration = Duration::from_secs(3600);
const MIN_NEGATIVE_TTL: Duration = Duration::from_secs(15);
const MAX_NEGATIVE_TTL: Duration = Duration::from_secs(120);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(60);
const STALE_GRACE_WINDOW: Duration = Duration::from_secs(300);
const HEDGE_DELAY: Duration = Duration::from_millis(250);
const PER_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2500);
const RESOLVER_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_POINTER_JUMPS: usize = 16;

static STAT_HITS: AtomicU64 = AtomicU64::new(0);
static STAT_MISSES: AtomicU64 = AtomicU64::new(0);
static STAT_STALE: AtomicU64 = AtomicU64::new(0);
static STAT_FAILOVERS: AtomicU64 = AtomicU64::new(0);
static STAT_RTT_SUM_US: AtomicU64 = AtomicU64::new(0);
static STAT_RTT_SAMPLES: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsStats {
    pub hits: u64,
    pub misses: u64,
    pub stale_hits: u64,
    pub failovers: u64,
    pub avg_rtt_ms: u64,
}

impl DnsStats {
    pub fn total(&self) -> u64 {
        self.hits + self.misses + self.stale_hits
    }
}

pub fn stats_snapshot() -> DnsStats {
    let samples = STAT_RTT_SAMPLES.load(Ordering::Relaxed);
    let avg_rtt_ms = STAT_RTT_SUM_US
        .load(Ordering::Relaxed)
        .checked_div(samples)
        .unwrap_or(0)
        / 1000;
    DnsStats {
        hits: STAT_HITS.load(Ordering::Relaxed),
        misses: STAT_MISSES.load(Ordering::Relaxed),
        stale_hits: STAT_STALE.load(Ordering::Relaxed),
        failovers: STAT_FAILOVERS.load(Ordering::Relaxed),
        avg_rtt_ms,
    }
}

fn record_rtt(elapsed: Duration) {
    STAT_RTT_SUM_US.fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
    STAT_RTT_SAMPLES.fetch_add(1, Ordering::Relaxed);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsStrategy {
    PreferV4,
    PreferV6,
    Dual,
    V4Only,
    V6Only,
}

impl DnsStrategy {
    pub fn from_env() -> Self {
        match crate::settings::var("AETHER_DNS_STRATEGY")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "prefer-v6" | "prefer_v6" | "v6-first" => Self::PreferV6,
            "dual" | "parallel" | "both" => Self::Dual,
            "v4-only" | "v4_only" | "ipv4" | "v4" => Self::V4Only,
            "v6-only" | "v6_only" | "ipv6" | "v6" => Self::V6Only,
            _ => Self::PreferV4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolverSpec {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls {
        addr: SocketAddr,
        sni: String,
    },
    Https {
        addr: SocketAddr,
        host: String,
        port: u16,
        sni: String,
        path: String,
    },
}

impl ResolverSpec {
    pub fn key(&self) -> String {
        match self {
            Self::Udp(a) => format!("udp://{a}"),
            Self::Tcp(a) => format!("tcp://{a}"),
            Self::Tls { addr, sni } => format!("tls://{addr}@{sni}"),
            Self::Https {
                addr, host, path, ..
            } => format!("https://{host}{path}@{addr}"),
        }
    }

    pub fn parse_one(raw: &str) -> Option<Self> {
        let entry = raw.trim();
        if entry.is_empty() {
            return None;
        }
        if let Some(rest) = strip_prefix_ci(entry, "udp://") {
            let addr = parse_socket_or_ip(rest.trim_end_matches('/'), 53)?;
            return Some(Self::Udp(addr));
        }
        if let Some(rest) = strip_prefix_ci(entry, "tcp://") {
            let addr = parse_socket_or_ip(rest.trim_end_matches('/'), 53)?;
            return Some(Self::Tcp(addr));
        }
        if let Some(rest) = strip_prefix_ci(entry, "tls://") {
            let mut parts = rest.split('@');
            let target = parts.next()?.trim().trim_end_matches('/');
            let addr = parse_socket_or_ip(target, 853)?;
            let mut sni = default_sni_for_ip(addr.ip()).unwrap_or_else(|| addr.ip().to_string());
            for param in parts {
                if let Some((k, v)) = param.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("sni") && crate::dns::valid_domain(v.trim()) {
                        sni = v.trim().to_string();
                    }
                }
            }
            return Some(Self::Tls { addr, sni });
        }
        if strip_prefix_ci(entry, "https://").is_some() {
            let mut parts = entry.split('@');
            let url_str = parts.next()?.trim();
            let parsed = reqwest::Url::parse(url_str).ok()?;
            let host = parsed
                .host_str()?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let port = parsed.port_or_known_default().unwrap_or(443);
            let path = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => {
                    let p = parsed.path();
                    if p.is_empty() || p == "/" {
                        "/dns-query".to_string()
                    } else {
                        p.to_string()
                    }
                }
            };
            let mut addr_override: Option<IpAddr> = host.parse::<IpAddr>().ok();
            let mut sni = host.clone();
            for param in parts {
                if let Some((k, v)) = param.split_once('=') {
                    let val = v.trim().trim_start_matches('[').trim_end_matches(']');
                    if k.trim().eq_ignore_ascii_case("address") {
                        if let Ok(ip) = val.parse::<IpAddr>() {
                            addr_override = Some(ip);
                        }
                    } else if k.trim().eq_ignore_ascii_case("sni") && crate::dns::valid_domain(val)
                    {
                        sni = val.to_string();
                    }
                }
            }
            let ip = addr_override.or_else(|| well_known_doh_ip(&host))?;
            return Some(Self::Https {
                addr: SocketAddr::new(ip, port),
                host,
                port,
                sni,
                path,
            });
        }
        parse_socket_or_ip(entry, 53).map(Self::Udp)
    }

    pub fn parse_list(configured: &str) -> Vec<Self> {
        let mut out = Vec::new();
        for token in configured.split([',', ' ', ';']) {
            if let Some(spec) = Self::parse_one(token) {
                if !out.contains(&spec) {
                    out.push(spec);
                }
            }
        }
        out
    }

    pub fn configured_list() -> Vec<Self> {
        let raw = crate::settings::var("AETHER_DNS").unwrap_or_default();
        let mut list = Self::parse_list(&raw);
        if list.is_empty() {
            list.push(Self::Udp("1.1.1.1:53".parse().unwrap()));
            list.push(Self::Udp("1.0.0.1:53".parse().unwrap()));
        }
        list
    }

    pub fn udp_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Udp(a) => Some(*a),
            Self::Tcp(a) | Self::Tls { addr: a, .. } | Self::Https { addr: a, .. } => Some(*a),
        }
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_socket_or_ip(text: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    let bare = text.strip_prefix('[')?.strip_suffix(']')?;
    bare.parse::<Ipv6Addr>()
        .ok()
        .map(|v6| SocketAddr::new(IpAddr::V6(v6), default_port))
}

fn default_sni_for_ip(ip: IpAddr) -> Option<String> {
    match ip.to_string().as_str() {
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" | "2606:4700:4700::1001" => {
            Some("cloudflare-dns.com".into())
        }
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" | "2001:4860:4860::8844" => {
            Some("dns.google".into())
        }
        "9.9.9.9" | "149.112.112.112" => Some("dns.quad9.net".into()),
        _ => None,
    }
}

fn well_known_doh_ip(host: &str) -> Option<IpAddr> {
    match host.to_ascii_lowercase().as_str() {
        "cloudflare-dns.com" | "one.one.one.one" | "mozilla.cloudflare-dns.com" => {
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        }
        "dns.google" => Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        "dns.quad9.net" => Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
        "dns.adguard-dns.com" => Some(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14))),
        _ => None,
    }
}

pub fn normalize_domain(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn build_query_edns(name: &str, qtype: u16) -> (Vec<u8>, u16) {
    let mut q = Vec::with_capacity(48 + name.len());
    let id: u16 = rand::random();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]);
    q.extend_from_slice(&[0x00, 0x01]);
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    q.extend_from_slice(&[0x00, 0x01]);
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        let clipped = &label.as_bytes()[..label.len().min(63)];
        q.push(clipped.len() as u8);
        q.extend_from_slice(clipped);
    }
    q.push(0x00);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x01]);

    q.push(0x00);
    q.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    q.extend_from_slice(&EDNS_UDP_PAYLOAD.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    q.extend_from_slice(&[0x00, 0x00]);
    (q, id)
}

pub fn skip_name_checked(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = *buf.get(pos)?;
        let tag = len & 0xc0;
        if tag == 0xc0 {
            let next = pos.checked_add(2)?;
            if next > buf.len() {
                return None;
            }
            return Some(next);
        }
        if tag != 0 {
            return None;
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos = pos.checked_add(1 + len as usize)?;
        if pos > buf.len() {
            return None;
        }
    }
}

pub fn decode_name_checked(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = *buf.get(pos)?;
        let tag = len & 0xc0;
        if tag == 0xc0 {
            let b2 = *buf.get(pos + 1)?;
            let ptr = (((len & 0x3f) as usize) << 8) | (b2 as usize);
            if ptr >= buf.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return None;
            }
            pos = ptr;
            continue;
        }
        if tag != 0 {
            return None;
        }
        if len == 0 {
            let consumed = end_pos.unwrap_or(pos + 1);
            return Some((labels.join(".").to_ascii_lowercase(), consumed));
        }
        let next = pos.checked_add(1 + len as usize)?;
        if next > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..next]).into_owned());
        pos = next;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireReply {
    Records { ips: Vec<IpAddr>, ttl: Duration },
    NoData { ttl: Duration },
    NxDomain { ttl: Duration },
    Truncated,
    ServerError(u8),
}

#[cfg(test)]
pub fn wire_rcode(resp: &[u8]) -> Option<u8> {
    resp.get(3).map(|flags| flags & 0x0f)
}

#[cfg(test)]
pub fn parse_first_ip(resp: &[u8], qtype: u16) -> Option<IpAddr> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name_checked(resp, pos)?;
        pos = pos.checked_add(4)?;
    }
    for _ in 0..an {
        pos = skip_name_checked(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return None;
        }
        if rclass == 1 && rtype == qtype {
            if qtype == QTYPE_A && rdlen == 4 {
                return Some(IpAddr::V4(Ipv4Addr::new(
                    resp[pos],
                    resp[pos + 1],
                    resp[pos + 2],
                    resp[pos + 3],
                )));
            }
            if qtype == QTYPE_AAAA && rdlen == 16 {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&resp[pos..pos + 16]);
                return Some(IpAddr::V6(Ipv6Addr::from(oct)));
            }
        }
        pos += rdlen;
    }
    None
}

pub fn parse_wire_reply(
    msg: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> Option<WireReply> {
    if msg.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != expected_id {
        return None;
    }
    if msg[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    if qd != 1 {
        return None;
    }
    let (qname, mut pos) = decode_name_checked(msg, 12)?;
    if pos + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let qclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
    pos += 4;

    let norm_expected = normalize_domain(expected_name);
    if qname != norm_expected || qtype != expected_qtype || qclass != 1 {
        return None;
    }

    if msg[2] & 0x02 != 0 {
        return Some(WireReply::Truncated);
    }

    let rcode = msg[3] & 0x0f;
    if matches!(
        rcode,
        RCODE_FORMERR | RCODE_SERVFAIL | RCODE_NOTIMP | RCODE_REFUSED
    ) {
        return Some(WireReply::ServerError(rcode));
    }

    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;

    let mut cnames: HashMap<String, (String, u32)> = HashMap::new();
    let mut addr_records: Vec<(String, u32, IpAddr)> = Vec::new();

    for _ in 0..an {
        let (rname, next_pos) = decode_name_checked(msg, pos)?;
        pos = next_pos;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rttl = u32::from_be_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        let rdata_end = pos.checked_add(rdlen)?;
        if rdata_end > msg.len() {
            return None;
        }
        if rclass == 1 && !rname.is_empty() {
            if rtype == QTYPE_CNAME {
                if let Some((target, _)) = decode_name_checked(msg, pos) {
                    if !target.is_empty() {
                        cnames.entry(rname).or_insert((target, rttl));
                    }
                }
            } else if rtype == expected_qtype {
                if expected_qtype == QTYPE_A && rdlen == 4 {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        msg[pos],
                        msg[pos + 1],
                        msg[pos + 2],
                        msg[pos + 3],
                    ));
                    addr_records.push((rname, rttl, ip));
                } else if expected_qtype == QTYPE_AAAA && rdlen == 16 {
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&msg[pos..pos + 16]);
                    addr_records.push((rname, rttl, IpAddr::V6(Ipv6Addr::from(oct))));
                }
            }
        }
        pos = rdata_end;
    }

    // Follow CNAME chain regardless of record order and fold CNAME TTLs into the answer TTL.
    let mut allowed_names: HashSet<String> = HashSet::new();
    let mut min_cname_ttl: Option<u32> = None;
    let mut cur = norm_expected;
    for _ in 0..=MAX_POINTER_JUMPS {
        if !allowed_names.insert(cur.clone()) {
            break;
        }
        if let Some((next, cttl)) = cnames.get(&cur) {
            min_cname_ttl = Some(min_cname_ttl.map_or(*cttl, |prev| prev.min(*cttl)));
            cur = next.clone();
        } else {
            break;
        }
    }

    let mut ips: Vec<IpAddr> = Vec::new();
    let mut min_ttl_secs: Option<u32> = min_cname_ttl;
    for (rname, rttl, ip) in addr_records {
        if allowed_names.contains(&rname) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
            min_ttl_secs = Some(min_ttl_secs.map_or(rttl, |prev| prev.min(rttl)));
        }
    }

    if !ips.is_empty() {
        let ttl = Duration::from_secs(min_ttl_secs.unwrap_or(60) as u64)
            .clamp(MIN_POSITIVE_TTL, MAX_POSITIVE_TTL);
        return Some(WireReply::Records { ips, ttl });
    }

    let neg_ttl = parse_soa_min_ttl(msg, pos, ns)
        .map(|s| Duration::from_secs(s as u64).clamp(MIN_NEGATIVE_TTL, MAX_NEGATIVE_TTL))
        .unwrap_or(DEFAULT_NEGATIVE_TTL);

    if rcode == RCODE_NXDOMAIN {
        Some(WireReply::NxDomain { ttl: neg_ttl })
    } else if rcode == RCODE_NOERROR {
        Some(WireReply::NoData { ttl: neg_ttl })
    } else {
        Some(WireReply::ServerError(rcode))
    }
}

fn parse_soa_min_ttl(msg: &[u8], mut pos: usize, ns_count: usize) -> Option<u32> {
    for _ in 0..ns_count {
        pos = skip_name_checked(msg, pos)?;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rttl = u32::from_be_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        let end = pos.checked_add(rdlen)?;
        if end > msg.len() {
            return None;
        }
        if rtype == QTYPE_SOA {
            let p1 = skip_name_checked(msg, pos)?;
            let p2 = skip_name_checked(msg, p1)?;
            if p2 + 20 <= end {
                let minimum =
                    u32::from_be_bytes([msg[p2 + 16], msg[p2 + 17], msg[p2 + 18], msg[p2 + 19]]);
                return Some(rttl.min(minimum));
            }
            return Some(rttl);
        }
        pos = end;
    }
    None
}

pub fn is_local_domain(domain: &str) -> bool {
    let norm = normalize_domain(domain);
    if !norm.contains('.') {
        return true;
    }
    matches!(
        norm.rsplit('.').next(),
        Some("local" | "lan" | "home" | "arpa" | "internal" | "localhost" | "homearpa")
    )
}

pub fn is_poisoned_public_ip(domain: &str, ip: IpAddr) -> bool {
    if is_local_domain(domain) {
        return false;
    }
    // Reject censorship sinkholes and unspecified answers while keeping private LAN addresses
    // reachable for explicitly configured --route-direct internal domains.
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 10 && o[1] == 10 && o[2] == 34) || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_poisoned_public_ip(domain, IpAddr::V4(v4));
            }
            v6.is_unspecified()
        }
    }
}

pub fn filter_direct_addrs(domain: &str, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut clean = Vec::with_capacity(addrs.len());
    let mut blocked = 0usize;
    for addr in addrs {
        if is_poisoned_public_ip(domain, addr.ip()) {
            blocked += 1;
        } else {
            clean.push(addr);
        }
    }
    if blocked > 0 {
        log::warn!(
            "[-] dns anti-poisoning dropped {blocked} sinkhole address(es) for {domain}"
        );
    }
    clean
}

struct PendingEntry {
    token: u64,
    qname: String,
    tx: oneshot::Sender<Vec<u8>>,
}

type PendingMap = Arc<Mutex<HashMap<(SocketAddr, u16), PendingEntry>>>;

pub struct MuxUdp {
    sender: UdpSender,
    pending: PendingMap,
    next_token: AtomicU64,
    reader: tokio::task::AbortHandle,
}

struct PendingGuard {
    pending: PendingMap,
    key: (SocketAddr, u16),
    token: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if map.get(&self.key).is_some_and(|e| e.token == self.token) {
            map.remove(&self.key);
        }
    }
}

impl MuxUdp {
    pub async fn open(stack: &StackHandle) -> Result<Self> {
        let udp = stack.open_udp().await?;
        let (sender, mut from_stack) = udp.into_split();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_reader = Arc::clone(&pending);
        let reader = tokio::spawn(async move {
            while let Some((from, payload)) = from_stack.recv().await {
                if payload.len() < 12 || (payload[2] & 0x80) == 0 {
                    continue;
                }
                let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
                let Some((qname, _)) = decode_name_checked(&payload, 12) else {
                    continue;
                };
                let waiter = {
                    let mut map = pending_reader
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if map.get(&(from, tx_id)).is_some_and(|e| e.qname == qname) {
                        map.remove(&(from, tx_id)).map(|e| e.tx)
                    } else {
                        None
                    }
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(payload);
                }
            }
            pending_reader
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        })
        .abort_handle();
        Ok(Self {
            sender,
            pending,
            next_token: AtomicU64::new(1),
            reader,
        })
    }

    pub async fn exchange(
        &self,
        server: SocketAddr,
        mut query: Vec<u8>,
        expected_name: &str,
        timeout: Duration,
    ) -> Result<(Vec<u8>, u16)> {
        if query.len() < 12 {
            return Err(AetherError::from(SocksError::DnsTimeout));
        }
        let (tx, rx) = oneshot::channel();
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let qname = normalize_domain(expected_name);
        let id = {
            let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let start: u16 = rand::random();
            let mut chosen = None;
            for step in 0..=u16::MAX {
                let cand = start.wrapping_add(step);
                if !map.contains_key(&(server, cand)) {
                    chosen = Some(cand);
                    break;
                }
            }
            let Some(id) = chosen else {
                return Err(AetherError::from(SocksError::DnsTimeoutFrom(server)));
            };
            map.insert((server, id), PendingEntry { token, qname, tx });
            id
        };
        query[0..2].copy_from_slice(&id.to_be_bytes());
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            key: (server, id),
            token,
        };
        self.sender.send_to(server, query).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok((reply, id)),
            Ok(Err(_)) => Err(AetherError::from(SocksError::DnsClosed)),
            Err(_) => Err(AetherError::from(SocksError::DnsTimeoutFrom(server))),
        }
    }
}

impl Drop for MuxUdp {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

tokio::task_local! {
    static TASK_MUX: Arc<MuxUdp>;
}

pub async fn with_mux<F: Future>(mux: Arc<MuxUdp>, fut: F) -> F::Output {
    TASK_MUX.scope(mux, fut).await
}

pub(crate) fn current_mux() -> Option<Arc<MuxUdp>> {
    TASK_MUX.try_with(Arc::clone).ok()
}

type ReservePermitFuture = Pin<
    Box<
        dyn Future<Output = std::result::Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

struct TunnelTcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    pending_permit: Option<ReservePermitFuture>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    writer_task: tokio::task::AbortHandle,
}

impl TunnelTcpStream {
    fn new(conn: TcpConn) -> Self {
        let (sender, rx) = conn.into_split();
        let (tx, mut w_rx) = mpsc::channel::<Vec<u8>>(64);
        let writer_task = tokio::spawn(async move {
            while let Some(chunk) = w_rx.recv().await {
                if sender.send(chunk).await.is_err() {
                    break;
                }
            }
            sender.close().await;
        })
        .abort_handle();
        Self {
            rx,
            tx,
            pending_permit: None,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
            writer_task,
        }
    }
}

impl Drop for TunnelTcpStream {
    fn drop(&mut self) {
        self.writer_task.abort();
    }
}

impl AsyncRead for TunnelTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.read_pos += take;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(chunk)) => {
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.read_buf = chunk;
                    self.read_pos = take;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for TunnelTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_permit.is_none() {
            let needs_wait = match self.tx.try_reserve() {
                Ok(permit) => {
                    permit.send(buf.to_vec());
                    return Poll::Ready(Ok(buf.len()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tunnel tcp closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => true,
            };
            if needs_wait {
                self.pending_permit = Some(Box::pin(self.tx.clone().reserve_owned()));
            }
        }
        let fut = self.pending_permit.as_mut().expect("pending_permit set");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.pending_permit = None;
                permit.send(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(_)) => {
                self.pending_permit = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "tunnel tcp closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn exchange_tcp_over_stack(
    stack: &StackHandle,
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let conn = stack.open_tcp(server).await?;
        let mut stream = TunnelTcpStream::new(conn);
        let len = (query.len() as u16).to_be_bytes();
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(query);
        stream.write_all(&framed).await?;
        let mut rlen = [0u8; 2];
        stream.read_exact(&mut rlen).await?;
        let size = u16::from_be_bytes(rlen) as usize;
        let mut resp = vec![0u8; size];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    })
    .await
    .map_err(|_| AetherError::from(SocksError::DnsTimeoutFrom(server)))?
}

#[cfg(windows)]
fn cached_windows_roots() -> &'static [Vec<u8>] {
    use std::ffi::{c_char, c_void, CStr};
    use std::sync::OnceLock;

    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const CERT_STORE_PROV_SYSTEM_W: *const c_void = 10usize as *const c_void;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 1 << 16;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 0x0000_4000;
    const CRYPT_E_NOT_FOUND: u32 = 0x8009_2004;
    const OID_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
    const OID_ANY_EKU: &str = "2.5.29.37.0";

    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        p_cert_info: *const c_void,
        h_cert_store: *const c_void,
    }

    #[repr(C)]
    struct CertEnhkeyUsage {
        c_usage_identifier: u32,
        rgpsz_usage_identifier: *const *const c_char,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenStore(
            lpsz_store_provider: *const c_void,
            dw_msg_and_cert_encoding_type: u32,
            h_crypt_prov: usize,
            dw_flags: u32,
            pv_para: *const c_void,
        ) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            h_cert_store: *mut c_void,
            p_prev_cert_context: *const CertContext,
        ) -> *const CertContext;
        fn CertGetEnhancedKeyUsage(
            p_cert_context: *const CertContext,
            dw_flags: u32,
            p_usage: *mut CertEnhkeyUsage,
            pcb_usage: *mut u32,
        ) -> i32;
        fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn SetLastError(dw_err_code: u32);
    }

    fn allows_server_auth(ctx: *const CertContext) -> bool {
        let mut needed: u32 = 0;
        unsafe { SetLastError(0) };
        if unsafe { CertGetEnhancedKeyUsage(ctx, 0, std::ptr::null_mut(), &mut needed) } == 0 {
            return unsafe { GetLastError() } == CRYPT_E_NOT_FOUND;
        }
        if needed < std::mem::size_of::<CertEnhkeyUsage>() as u32 {
            return false;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let usage_ptr = buf.as_mut_ptr().cast::<CertEnhkeyUsage>();
        unsafe { SetLastError(0) };
        if unsafe { CertGetEnhancedKeyUsage(ctx, 0, usage_ptr, &mut needed) } == 0 {
            return unsafe { GetLastError() } == CRYPT_E_NOT_FOUND;
        }
        let usage = unsafe { &*usage_ptr };
        if usage.c_usage_identifier == 0 {
            return unsafe { GetLastError() } == CRYPT_E_NOT_FOUND;
        }
        if usage.rgpsz_usage_identifier.is_null() {
            return false;
        }
        let oids = unsafe {
            std::slice::from_raw_parts(
                usage.rgpsz_usage_identifier,
                usage.c_usage_identifier as usize,
            )
        };
        oids.iter().any(|&p| {
            !p.is_null()
                && unsafe { CStr::from_ptr(p) }
                    .to_str()
                    .is_ok_and(|s| s == OID_SERVER_AUTH || s == OID_ANY_EKU)
        })
    }

    static ROOTS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let store_name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_CURRENT_USER
                    | CERT_STORE_READONLY_FLAG
                    | CERT_STORE_OPEN_EXISTING_FLAG,
                store_name.as_ptr().cast::<c_void>(),
            )
        };
        if store.is_null() {
            return Vec::new();
        }
        let mut ders = Vec::new();
        let mut prev: *const CertContext = std::ptr::null();
        loop {
            let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
            if ctx.is_null() {
                break;
            }
            let c = unsafe { &*ctx };
            if (c.dw_cert_encoding_type & X509_ASN_ENCODING) != 0
                && !c.pb_cert_encoded.is_null()
                && c.cb_cert_encoded > 0
                && allows_server_auth(ctx)
            {
                let bytes = unsafe {
                    std::slice::from_raw_parts(c.pb_cert_encoded, c.cb_cert_encoded as usize)
                };
                ders.push(bytes.to_vec());
            }
            prev = ctx;
        }
        unsafe {
            CertCloseStore(store, 0);
        }
        ders
    })
}

fn load_os_roots(builder: &mut SslContextBuilder) -> Result<()> {
    #[cfg(windows)]
    {
        let mut added = 0usize;
        let store = builder.cert_store_mut();
        for der in cached_windows_roots() {
            if let Ok(cert) = boring::x509::X509::from_der(der) {
                if store.add_cert(cert).is_ok() {
                    added += 1;
                }
            }
        }
        if added == 0 {
            return Err(AetherError::Tls(
                "failed to load root CA certificates from Windows ROOT store".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() && builder.set_ca_file(trimmed).is_ok() {
                return Ok(());
            }
        }
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-bundle.crt",
        ] {
            if std::path::Path::new(path).is_file() && builder.set_ca_file(path).is_ok() {
                return Ok(());
            }
        }
        for dir in [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ] {
            let p = std::path::Path::new(dir);
            if p.is_dir() && builder.load_verify_locations(None, Some(p)).is_ok() {
                return Ok(());
            }
        }
        builder
            .set_default_verify_paths()
            .map_err(|e| AetherError::Tls(format!("load OS root CAs: {e}")))
    }
}

fn configure_tls_client(sni: &str, alpn: &[u8]) -> Result<ConnectConfiguration> {
    let fp = Fingerprint::configured();
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;
    fp.apply(&mut builder, alpn)?;
    let verify = !crate::settings::flag("AETHER_INSECURE");
    if verify {
        load_os_roots(&mut builder)?;
        builder.set_verify(SslVerifyMode::PEER);
    }
    let mut cfg = builder
        .build()
        .configure()
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    fp.prepare(&mut cfg, alpn)?;
    if verify {
        if let Ok(ip) = sni.parse::<IpAddr>() {
            cfg.set_use_server_name_indication(false);
            cfg.param_mut()
                .set_ip(ip)
                .map_err(|e| AetherError::Tls(e.to_string()))?;
        } else {
            cfg.set_verify_hostname(true);
        }
    }
    Ok(cfg)
}

pub(crate) fn format_doh_authority(host: &str, port: u16) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let formatted = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    if port == 443 {
        formatted
    } else {
        format!("{formatted}:{port}")
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn exchange_dot_over_stack(
    stack: &StackHandle,
    server: SocketAddr,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let conn = stack.open_tcp(server).await?;
        let stream = TunnelTcpStream::new(conn);
        let cfg = configure_tls_client(sni, b"\x03dot")?;
        let mut tls = tokio_boring::connect(cfg, sni, stream)
            .await
            .map_err(|e| AetherError::Tls(format!("dot {server}: {e}")))?;
        let len = (query.len() as u16).to_be_bytes();
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(query);
        tls.write_all(&framed).await?;
        let mut rlen = [0u8; 2];
        tls.read_exact(&mut rlen).await?;
        let size = u16::from_be_bytes(rlen) as usize;
        let mut resp = vec![0u8; size];
        tls.read_exact(&mut resp).await?;
        Ok(resp)
    })
    .await
    .map_err(|_| AetherError::from(SocksError::DnsTimeoutFrom(server)))?
}

struct DohTarget<'a> {
    addr: SocketAddr,
    host: &'a str,
    port: u16,
    sni: &'a str,
    path: &'a str,
}

async fn exchange_doh_http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut tls: S,
    authority: &str,
    path: &str,
    doh_q: &[u8],
) -> Result<Vec<u8>> {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        doh_q.len()
    );
    tls.write_all(req.as_bytes()).await?;
    tls.write_all(doh_q).await?;
    tls.flush().await?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while raw.len() < 73_728 {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AetherError::Api("doh http/1.1 malformed response".into()))?;
    let head_str = String::from_utf8_lossy(&raw[..head_end]);
    let status: u16 = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AetherError::Api("doh http/1.1 missing status".into()))?;
    if !(200..300).contains(&status) {
        return Err(AetherError::Api(format!("doh status {status}")));
    }
    let body = &raw[head_end + 4..];
    let is_chunked = head_str.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    if is_chunked {
        let mut decoded = Vec::new();
        let mut p = 0usize;
        while p < body.len() {
            let Some(eol) = body[p..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_hex = std::str::from_utf8(&body[p..p + eol])
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let sz = usize::from_str_radix(size_hex, 16)
                .map_err(|_| AetherError::Api("doh invalid chunk size".into()))?;
            p += eol + 2;
            if sz == 0 {
                break;
            }
            if p + sz > body.len() || decoded.len() + sz > 65_535 {
                break;
            }
            decoded.extend_from_slice(&body[p..p + sz]);
            p = (p + sz + 2).min(body.len());
        }
        return Ok(decoded);
    }
    Ok(body[..body.len().min(65_535)].to_vec())
}

async fn exchange_doh_over_stack(
    stack: &StackHandle,
    target: DohTarget<'_>,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let server = target.addr;
    tokio::time::timeout(timeout, async {
        let conn = stack.open_tcp(server).await?;
        let stream = TunnelTcpStream::new(conn);
        let cfg = configure_tls_client(target.sni, ALPN_H2_HTTP1)?;
        let tls = tokio_boring::connect(cfg, target.sni, stream)
            .await
            .map_err(|e| AetherError::Tls(format!("doh {server}: {e}")))?;

        let mut doh_q = query.to_vec();
        if doh_q.len() >= 2 {
            doh_q[0] = 0;
            doh_q[1] = 0;
        }
        let authority = format_doh_authority(target.host, target.port);
        let mut out = if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
            let (client, h2_conn) = h2::client::handshake(tls)
                .await
                .map_err(|e| AetherError::Api(format!("doh h2 handshake: {e}")))?;
            let _driver = AbortOnDrop(
                tokio::spawn(async move {
                    let _ = h2_conn.await;
                })
                .abort_handle(),
            );
            let mut client = client
                .ready()
                .await
                .map_err(|e| AetherError::Api(format!("doh h2 ready: {e}")))?;
            let req = http::Request::builder()
                .method("POST")
                .uri(format!("https://{authority}{}", target.path))
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .header("content-length", doh_q.len())
                .body(())
                .map_err(|e| AetherError::Api(format!("doh request: {e}")))?;
            let (resp_fut, mut send_stream) = client
                .send_request(req, false)
                .map_err(|e| AetherError::Api(format!("doh send: {e}")))?;
            send_stream
                .send_data(Bytes::from(doh_q), true)
                .map_err(|e| AetherError::Api(format!("doh body: {e}")))?;
            let (parts, mut body) = resp_fut
                .await
                .map_err(|e| AetherError::Api(format!("doh answer: {e}")))?
                .into_parts();
            if !(200..300).contains(&parts.status.as_u16()) {
                return Err(AetherError::Api(format!("doh status {}", parts.status)));
            }
            let mut buf = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|e| AetherError::Api(format!("doh read: {e}")))?;
                let _ = body.flow_control().release_capacity(chunk.len());
                buf.extend_from_slice(&chunk);
                if buf.len() > 65_535 {
                    break;
                }
            }
            buf
        } else {
            exchange_doh_http1(tls, &authority, target.path, &doh_q).await?
        };
        if out.len() >= 2 && query.len() >= 2 {
            out[0] = query[0];
            out[1] = query[1];
        }
        Ok(out)
    })
    .await
    .map_err(|_| AetherError::from(SocksError::DnsTimeoutFrom(server)))?
}

async fn exchange_udp_oneshot(
    stack: &StackHandle,
    server: SocketAddr,
    query: Vec<u8>,
    name: &str,
    id: u16,
    timeout: Duration,
) -> Result<(Vec<u8>, u16)> {
    if let Some(mux) = current_mux() {
        return mux.exchange(server, query, name, timeout).await;
    }
    let udp = stack.open_udp().await?;
    let (sender, mut from_stack) = udp.into_split();
    let res = async {
        sender.send_to(server, query).await?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, from_stack.recv()).await {
                Ok(Some((from, data))) => {
                    if from == server
                        && data.len() >= 12
                        && (data[2] & 0x80) != 0
                        && u16::from_be_bytes([data[0], data[1]]) == id
                    {
                        return Ok((data, id));
                    }
                }
                Ok(None) => return Err(AetherError::from(SocksError::DnsClosed)),
                Err(_) => return Err(AetherError::from(SocksError::DnsTimeoutFrom(server))),
            }
        }
    }
    .await;
    sender.close().await;
    res
}

async fn exchange_single(
    stack: &StackHandle,
    spec: &ResolverSpec,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<WireReply> {
    let (query, orig_id) = build_query_edns(name, qtype);
    let (raw, used_id) = match spec {
        ResolverSpec::Udp(addr) => {
            exchange_udp_oneshot(stack, *addr, query.clone(), name, orig_id, timeout).await?
        }
        ResolverSpec::Tcp(addr) => (
            exchange_tcp_over_stack(stack, *addr, &query, timeout).await?,
            orig_id,
        ),
        ResolverSpec::Tls { addr, sni } => (
            exchange_dot_over_stack(stack, *addr, sni, &query, timeout).await?,
            orig_id,
        ),
        ResolverSpec::Https {
            addr,
            host,
            port,
            sni,
            path,
        } => (
            exchange_doh_over_stack(
                stack,
                DohTarget {
                    addr: *addr,
                    host,
                    port: *port,
                    sni,
                    path,
                },
                &query,
                timeout,
            )
            .await?,
            orig_id,
        ),
    };
    match parse_wire_reply(&raw, used_id, name, qtype) {
        Some(WireReply::Truncated) => {
            if let ResolverSpec::Udp(addr) = spec {
                let tcp_raw = exchange_tcp_over_stack(stack, *addr, &query, timeout).await?;
                parse_wire_reply(&tcp_raw, orig_id, name, qtype)
                    .ok_or_else(|| AetherError::from(SocksError::DnsTimeoutFrom(*addr)))
            } else {
                Err(AetherError::from(SocksError::DnsTimeout))
            }
        }
        Some(reply) => Ok(reply),
        None => Err(AetherError::from(SocksError::DnsTimeout)),
    }
}

pub(crate) async fn forward_wire_query_global(
    stack: &StackHandle,
    raw_query: &[u8],
    qid: u16,
    qname: &str,
    qtype: u16,
    total_timeout: Duration,
) -> Option<Vec<u8>> {
    let specs = ResolverSpec::configured_list();
    let deadline = tokio::time::Instant::now() + total_timeout;
    for (idx, spec) in specs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let per = if idx + 1 < specs.len() {
            remaining.min(Duration::from_secs(2))
        } else {
            remaining
        };
        let outcome = match spec {
            ResolverSpec::Udp(addr) => {
                match exchange_udp_oneshot(stack, *addr, raw_query.to_vec(), qname, qid, per).await
                {
                    Ok((mut resp, used_id)) => {
                        if !crate::dns::response_matches(&resp, used_id, qname, qtype) {
                            continue;
                        }
                        if resp.len() >= 12 && (resp[2] & 0x02) != 0 {
                            match exchange_tcp_over_stack(stack, *addr, raw_query, per).await {
                                Ok(tcp_resp)
                                    if crate::dns::response_matches(&tcp_resp, qid, qname, qtype) =>
                                {
                                    return Some(tcp_resp);
                                }
                                _ => {}
                            }
                        }
                        resp[0..2].copy_from_slice(&qid.to_be_bytes());
                        return Some(resp);
                    }
                    Err(_) => continue,
                }
            }
            ResolverSpec::Tcp(addr) => exchange_tcp_over_stack(stack, *addr, raw_query, per).await,
            ResolverSpec::Tls { addr, sni } => {
                exchange_dot_over_stack(stack, *addr, sni, raw_query, per).await
            }
            ResolverSpec::Https {
                addr,
                host,
                port,
                sni,
                path,
            } => {
                exchange_doh_over_stack(
                    stack,
                    DohTarget {
                        addr: *addr,
                        host,
                        port: *port,
                        sni,
                        path,
                    },
                    raw_query,
                    per,
                )
                .await
            }
        };
        if let Ok(resp) = outcome {
            if crate::dns::response_matches(&resp, qid, qname, qtype) {
                return Some(resp);
            }
        }
    }
    None
}

#[derive(Debug, Default)]
struct ResolverHealth {
    ewma_ms: Option<f64>,
    failures: u32,
    cooldown_until: Option<Instant>,
}

impl ResolverHealth {
    fn record_ok(&mut self, rtt: Duration) {
        let ms = rtt.as_secs_f64() * 1000.0;
        self.ewma_ms = Some(match self.ewma_ms {
            None => ms,
            Some(prev) => prev * 0.7 + ms * 0.3,
        });
        self.failures = 0;
        self.cooldown_until = None;
    }

    fn record_fail(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= 3 {
            self.cooldown_until = Some(now + RESOLVER_COOLDOWN);
        }
    }

    fn sort_key(&self, now: Instant) -> (u8, u64) {
        let resting = self.cooldown_until.is_some_and(|until| until > now);
        let tier = if resting {
            2
        } else if self.failures > 0 {
            1
        } else {
            0
        };
        let latency = self
            .ewma_ms
            .unwrap_or(if self.failures > 0 { 10_000.0 } else { 0.0 });
        (tier, (latency * 10.0) as u64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NegativeKind {
    NxDomain,
    NoRecord,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    negative: Option<NegativeKind>,
    fresh_until: Instant,
    stale_until: Instant,
    last_used: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    strategy: DnsStrategy,
}

#[derive(Debug, Clone)]
enum FlightOutcome {
    Found(Vec<IpAddr>),
    NxDomain,
    NoRecord,
    Failed(String),
}

enum CacheLookup {
    FreshFound(Vec<IpAddr>),
    FreshNegative(NegativeKind),
    StaleFound(Vec<IpAddr>),
    Miss,
}

pub struct DnsEngine {
    cache: Mutex<HashMap<CacheKey, CacheEntry>>,
    flights: Mutex<HashMap<CacheKey, broadcast::Sender<FlightOutcome>>>,
    health: Mutex<HashMap<String, ResolverHealth>>,
    tick: AtomicU64,
    capacity: usize,
}

impl DnsEngine {
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
            tick: AtomicU64::new(1),
            capacity: capacity.max(64),
        }
    }

    pub fn tier_capacity() -> usize {
        match crate::sysprofile::tuning().tier {
            crate::sysprofile::Tier::Low => 512,
            crate::sysprofile::Tier::Medium => 2048,
            crate::sysprofile::Tier::High => 8192,
        }
    }

    pub fn clear_cache(&self) {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn cache_disabled() -> bool {
        crate::settings::flag("AETHER_DNS_NO_CACHE")
    }

    fn stale_disabled() -> bool {
        crate::settings::flag("AETHER_DNS_NO_STALE")
    }

    pub fn lookup_cached(&self, name: &str, strategy: DnsStrategy) -> Option<Vec<IpAddr>> {
        if Self::cache_disabled() {
            return None;
        }
        let key = CacheKey {
            name: normalize_domain(name),
            strategy,
        };
        match self.probe_cache(&key, Instant::now()) {
            CacheLookup::FreshFound(ips) => {
                STAT_HITS.fetch_add(1, Ordering::Relaxed);
                Some(ips)
            }
            CacheLookup::StaleFound(ips) => {
                STAT_STALE.fetch_add(1, Ordering::Relaxed);
                Some(ips)
            }
            _ => None,
        }
    }

    fn probe_cache(&self, key: &CacheKey, now: Instant) -> CacheLookup {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        let Some(entry) = cache.get_mut(key) else {
            return CacheLookup::Miss;
        };
        if now < entry.fresh_until {
            entry.last_used = tick;
            return match entry.negative {
                Some(neg) => CacheLookup::FreshNegative(neg),
                None => CacheLookup::FreshFound(entry.ips.clone()),
            };
        }
        if !Self::stale_disabled() && entry.negative.is_none() && now < entry.stale_until {
            entry.last_used = tick;
            return CacheLookup::StaleFound(entry.ips.clone());
        }
        cache.remove(key);
        CacheLookup::Miss
    }

    fn store_cache(
        &self,
        key: CacheKey,
        ips: Vec<IpAddr>,
        negative: Option<NegativeKind>,
        ttl: Duration,
        now: Instant,
    ) {
        if Self::cache_disabled() {
            return;
        }
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= self.capacity && !cache.contains_key(&key) {
            cache.retain(|_, v| now < v.stale_until);
            if cache.len() >= self.capacity {
                if let Some(victim) = cache
                    .iter()
                    .min_by_key(|(_, v)| v.last_used)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&victim);
                }
            }
        }
        let fresh_until = now + ttl;
        let stale_until = if negative.is_some() {
            fresh_until
        } else {
            fresh_until + STALE_GRACE_WINDOW
        };
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        cache.insert(
            key,
            CacheEntry {
                ips,
                negative,
                fresh_until,
                stale_until,
                last_used: tick,
            },
        );
    }

    fn ordered_resolvers(&self, resolvers: &[ResolverSpec]) -> Vec<ResolverSpec> {
        let now = Instant::now();
        let health = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        let mut indexed: Vec<(usize, (u8, u64))> = resolvers
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                let score = health
                    .get(&r.key())
                    .map(|h| h.sort_key(now))
                    .unwrap_or((0, 0));
                (idx, score)
            })
            .collect();
        indexed.sort_by_key(|(idx, score)| (*score, *idx));
        indexed
            .into_iter()
            .map(|(idx, _)| resolvers[idx].clone())
            .collect()
    }

    fn note_ok(&self, spec: &ResolverSpec, rtt: Duration) {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(spec.key())
            .or_default()
            .record_ok(rtt);
    }

    fn note_fail(&self, spec: &ResolverSpec) {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(spec.key())
            .or_default()
            .record_fail(Instant::now());
    }

    async fn query_qtype_hedged(
        &self,
        stack: &StackHandle,
        resolvers: &[ResolverSpec],
        name: &str,
        qtype: u16,
    ) -> Result<WireReply> {
        let ordered = self.ordered_resolvers(resolvers);
        if ordered.is_empty() {
            return Err(AetherError::from(SocksError::DnsTimeout));
        }

        let mut last_err = AetherError::from(SocksError::DnsTimeout);
        let mut idx = 0usize;
        while idx < ordered.len() {
            let primary = &ordered[idx];
            let t0 = Instant::now();
            let p_fut = exchange_single(stack, primary, name, qtype, PER_ATTEMPT_TIMEOUT);
            tokio::pin!(p_fut);

            let can_hedge = idx + 1 < ordered.len()
                && !matches!(primary, ResolverSpec::Tls { .. } | ResolverSpec::Https { .. });

            let first_result = if can_hedge {
                tokio::select! {
                    biased;
                    res = &mut p_fut => Some(res),
                    _ = tokio::time::sleep(HEDGE_DELAY) => None,
                }
            } else {
                Some(p_fut.as_mut().await)
            };

            if let Some(res) = first_result {
                match res {
                    Ok(WireReply::ServerError(rc)) => {
                        self.note_fail(primary);
                        STAT_FAILOVERS.fetch_add(1, Ordering::Relaxed);
                        last_err = AetherError::Other(format!("dns rcode {rc}"));
                        idx += 1;
                        continue;
                    }
                    Ok(valid) => {
                        let rtt = t0.elapsed();
                        self.note_ok(primary, rtt);
                        record_rtt(rtt);
                        return Ok(valid);
                    }
                    Err(e) => {
                        self.note_fail(primary);
                        STAT_FAILOVERS.fetch_add(1, Ordering::Relaxed);
                        last_err = e;
                        idx += 1;
                        continue;
                    }
                }
            }

            let secondary = &ordered[idx + 1];
            let t1 = Instant::now();
            let s_fut = exchange_single(stack, secondary, name, qtype, PER_ATTEMPT_TIMEOUT);
            tokio::pin!(s_fut);

            let mut p_done = false;
            let mut s_done = false;
            while !p_done || !s_done {
                let (which, res) = tokio::select! {
                    res = &mut p_fut, if !p_done => { p_done = true; (0usize, res) }
                    res = &mut s_fut, if !s_done => { s_done = true; (1usize, res) }
                };
                let used = if which == 0 { primary } else { secondary };
                let started = if which == 0 { t0 } else { t1 };
                match res {
                    Ok(WireReply::ServerError(rc)) => {
                        self.note_fail(used);
                        STAT_FAILOVERS.fetch_add(1, Ordering::Relaxed);
                        last_err = AetherError::Other(format!("dns rcode {rc}"));
                    }
                    Ok(valid) => {
                        let rtt = started.elapsed();
                        self.note_ok(used, rtt);
                        record_rtt(rtt);
                        if which == 1 {
                            STAT_FAILOVERS.fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(valid);
                    }
                    Err(e) => {
                        self.note_fail(used);
                        last_err = e;
                    }
                }
            }
            idx += 2;
        }
        Err(last_err)
    }

    async fn resolve_one_qtype(
        &self,
        stack: &StackHandle,
        resolvers: &[ResolverSpec],
        name: &str,
        qtype: u16,
    ) -> Result<(Vec<IpAddr>, Option<NegativeKind>, Duration)> {
        match self.query_qtype_hedged(stack, resolvers, name, qtype).await? {
            WireReply::Records { ips, ttl } => Ok((ips, None, ttl)),
            WireReply::NxDomain { ttl } => Ok((Vec::new(), Some(NegativeKind::NxDomain), ttl)),
            WireReply::NoData { ttl } => Ok((Vec::new(), Some(NegativeKind::NoRecord), ttl)),
            _ => Err(AetherError::from(SocksError::DnsTimeout)),
        }
    }

    async fn resolve_prefer(
        &self,
        stack: &StackHandle,
        resolvers: &[ResolverSpec],
        name: &str,
        first: u16,
        second: u16,
    ) -> Result<(Vec<IpAddr>, Option<NegativeKind>, Duration)> {
        match self.resolve_one_qtype(stack, resolvers, name, first).await? {
            (_, Some(NegativeKind::NoRecord), _) => {
                self.resolve_one_qtype(stack, resolvers, name, second).await
            }
            other => Ok(other),
        }
    }

    async fn resolve_network(
        &self,
        stack: &StackHandle,
        resolvers: &[ResolverSpec],
        name: &str,
        strategy: DnsStrategy,
    ) -> Result<(Vec<IpAddr>, Option<NegativeKind>, Duration)> {
        match strategy {
            DnsStrategy::V4Only => self.resolve_one_qtype(stack, resolvers, name, QTYPE_A).await,
            DnsStrategy::V6Only => {
                self.resolve_one_qtype(stack, resolvers, name, QTYPE_AAAA)
                    .await
            }
            DnsStrategy::PreferV4 => {
                self.resolve_prefer(stack, resolvers, name, QTYPE_A, QTYPE_AAAA)
                    .await
            }
            DnsStrategy::PreferV6 => {
                self.resolve_prefer(stack, resolvers, name, QTYPE_AAAA, QTYPE_A)
                    .await
            }
            DnsStrategy::Dual => {
                let (r4, r6) = tokio::join!(
                    self.query_qtype_hedged(stack, resolvers, name, QTYPE_A),
                    self.query_qtype_hedged(stack, resolvers, name, QTYPE_AAAA),
                );
                let mut v4s = Vec::new();
                let mut v6s = Vec::new();
                let mut ttl = MAX_POSITIVE_TTL;
                let mut nx_count = 0u8;
                let mut ok_count = 0u8;
                let mut neg_ttl = DEFAULT_NEGATIVE_TTL;
                let mut last_err: Option<AetherError> = None;

                for (res, target) in [(r4, &mut v4s), (r6, &mut v6s)] {
                    match res {
                        Ok(WireReply::Records { ips, ttl: t }) => {
                            ok_count += 1;
                            *target = ips;
                            ttl = ttl.min(t);
                        }
                        Ok(WireReply::NxDomain { ttl: t }) => {
                            ok_count += 1;
                            nx_count += 1;
                            neg_ttl = neg_ttl.min(t);
                        }
                        Ok(WireReply::NoData { ttl: t }) => {
                            ok_count += 1;
                            neg_ttl = neg_ttl.min(t);
                        }
                        Ok(_) => {
                            last_err = Some(AetherError::from(SocksError::DnsTimeout));
                        }
                        Err(e) => {
                            last_err = Some(e);
                        }
                    }
                }
                let combined = interleave_ips(&v4s, &v6s);
                if !combined.is_empty() {
                    return Ok((combined, None, ttl));
                }
                if ok_count < 2 {
                    return Err(last_err.unwrap_or_else(|| AetherError::from(SocksError::DnsTimeout)));
                }
                if nx_count > 0 {
                    return Ok((Vec::new(), Some(NegativeKind::NxDomain), neg_ttl));
                }
                Ok((Vec::new(), Some(NegativeKind::NoRecord), neg_ttl))
            }
        }
    }

    fn finish_flight(
        &self,
        guard: FlightGuard,
        result: Result<(Vec<IpAddr>, Option<NegativeKind>, Duration)>,
    ) -> FlightOutcome {
        let outcome = match result {
            Ok((ips, None, ttl)) if !ips.is_empty() => {
                self.store_cache(guard.key.clone(), ips.clone(), None, ttl, Instant::now());
                FlightOutcome::Found(ips)
            }
            Ok((_, Some(NegativeKind::NxDomain), ttl)) => {
                self.store_cache(
                    guard.key.clone(),
                    Vec::new(),
                    Some(NegativeKind::NxDomain),
                    ttl,
                    Instant::now(),
                );
                FlightOutcome::NxDomain
            }
            Ok((_, _, ttl)) => {
                self.store_cache(
                    guard.key.clone(),
                    Vec::new(),
                    Some(NegativeKind::NoRecord),
                    ttl,
                    Instant::now(),
                );
                FlightOutcome::NoRecord
            }
            Err(e) => FlightOutcome::Failed(e.to_string()),
        };
        guard.complete(outcome.clone());
        outcome
    }

    pub async fn resolve_all(
        self: &Arc<Self>,
        stack: &StackHandle,
        name: &str,
        strategy: DnsStrategy,
        resolvers: &[ResolverSpec],
    ) -> Result<Vec<IpAddr>> {
        let norm = normalize_domain(name);
        if let Ok(ip) = norm.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let key = CacheKey {
            name: norm.clone(),
            strategy,
        };

        if !Self::cache_disabled() {
            match self.probe_cache(&key, Instant::now()) {
                CacheLookup::FreshFound(ips) => {
                    STAT_HITS.fetch_add(1, Ordering::Relaxed);
                    return Ok(ips);
                }
                CacheLookup::FreshNegative(NegativeKind::NxDomain) => {
                    STAT_HITS.fetch_add(1, Ordering::Relaxed);
                    return Err(AetherError::from(SocksError::NoSuchName(name.to_string())));
                }
                CacheLookup::FreshNegative(NegativeKind::NoRecord) => {
                    STAT_HITS.fetch_add(1, Ordering::Relaxed);
                    return Err(AetherError::from(SocksError::NoRecord(name.to_string())));
                }
                CacheLookup::StaleFound(ips) => {
                    STAT_STALE.fetch_add(1, Ordering::Relaxed);
                    self.spawn_prefetch(stack.clone(), norm, strategy, resolvers.to_vec());
                    return Ok(ips);
                }
                CacheLookup::Miss => {}
            }
        }

        let (guard_opt, mut rx) = {
            let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = flights.get(&key) {
                (None, Some(existing.subscribe()))
            } else {
                let (tx, _) = broadcast::channel(4);
                flights.insert(key.clone(), tx.clone());
                (
                    Some(FlightGuard {
                        engine: Arc::clone(self),
                        key: key.clone(),
                        tx: Some(tx),
                    }),
                    None,
                )
            }
        };

        let Some(guard) = guard_opt else {
            if let Some(mut waiter) = rx.take() {
                if let Ok(outcome) = waiter.recv().await {
                    return outcome_to_result(outcome, name);
                }
            }
            return self
                .resolve_direct_no_flight(stack, &norm, strategy, resolvers)
                .await;
        };

        STAT_MISSES.fetch_add(1, Ordering::Relaxed);
        let result = self
            .resolve_network(stack, resolvers, &norm, strategy)
            .await;
        let outcome = self.finish_flight(guard, result);
        outcome_to_result(outcome, name)
    }

    async fn resolve_direct_no_flight(
        &self,
        stack: &StackHandle,
        norm: &str,
        strategy: DnsStrategy,
        resolvers: &[ResolverSpec],
    ) -> Result<Vec<IpAddr>> {
        match self
            .resolve_network(stack, resolvers, norm, strategy)
            .await?
        {
            (ips, None, _) if !ips.is_empty() => Ok(ips),
            (_, Some(NegativeKind::NxDomain), _) => {
                Err(AetherError::from(SocksError::NoSuchName(norm.to_string())))
            }
            _ => Err(AetherError::from(SocksError::NoRecord(norm.to_string()))),
        }
    }

    fn spawn_prefetch(
        self: &Arc<Self>,
        stack: StackHandle,
        norm: String,
        strategy: DnsStrategy,
        resolvers: Vec<ResolverSpec>,
    ) {
        let key = CacheKey {
            name: norm.clone(),
            strategy,
        };
        let guard = {
            let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
            if flights.contains_key(&key) {
                return;
            }
            let (tx, _) = broadcast::channel(4);
            flights.insert(key.clone(), tx.clone());
            FlightGuard {
                engine: Arc::clone(self),
                key,
                tx: Some(tx),
            }
        };
        let engine = Arc::clone(self);
        let mux = current_mux();
        tokio::spawn(async move {
            let work = async {
                let res = engine
                    .resolve_network(&stack, &resolvers, &norm, strategy)
                    .await;
                let _ = engine.finish_flight(guard, res);
            };
            match mux {
                Some(m) => with_mux(m, work).await,
                None => work.await,
            }
        });
    }
}

/// Ensures the in-flight single-flight entry is always removed even if the leader future is
/// cancelled or panics, waking waiting followers immediately.
struct FlightGuard {
    engine: Arc<DnsEngine>,
    key: CacheKey,
    tx: Option<broadcast::Sender<FlightOutcome>>,
}

impl FlightGuard {
    fn complete(mut self, outcome: FlightOutcome) {
        self.engine
            .flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(outcome);
        }
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.engine
                .flights
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.key);
        }
    }
}

fn outcome_to_result(outcome: FlightOutcome, original_name: &str) -> Result<Vec<IpAddr>> {
    match outcome {
        FlightOutcome::Found(ips) => Ok(ips),
        FlightOutcome::NxDomain => Err(AetherError::from(SocksError::NoSuchName(
            original_name.to_string(),
        ))),
        FlightOutcome::NoRecord => Err(AetherError::from(SocksError::NoRecord(
            original_name.to_string(),
        ))),
        FlightOutcome::Failed(msg) => Err(AetherError::Other(msg)),
    }
}

pub fn interleave_ips(first: &[IpAddr], second: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(first.len() + second.len());
    let max_len = first.len().max(second.len());
    for i in 0..max_len {
        if let Some(&ip) = first.get(i) {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if let Some(&ip) = second.get(i) {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

static GLOBAL_ENGINE: LazyLock<Arc<DnsEngine>> =
    LazyLock::new(|| Arc::new(DnsEngine::new(DnsEngine::tier_capacity())));

pub fn lookup_cached_global(stack: &StackHandle, name: &str) -> Option<Vec<IpAddr>> {
    if DnsEngine::cache_disabled() {
        return None;
    }
    let strategy = DnsStrategy::from_env();
    let norm = normalize_domain(name);
    let key = CacheKey {
        name: norm.clone(),
        strategy,
    };
    match GLOBAL_ENGINE.probe_cache(&key, Instant::now()) {
        CacheLookup::FreshFound(ips) => {
            STAT_HITS.fetch_add(1, Ordering::Relaxed);
            Some(ips)
        }
        CacheLookup::StaleFound(ips) => {
            STAT_STALE.fetch_add(1, Ordering::Relaxed);
            GLOBAL_ENGINE.spawn_prefetch(
                stack.clone(),
                norm,
                strategy,
                ResolverSpec::configured_list(),
            );
            Some(ips)
        }
        _ => None,
    }
}

pub async fn resolve_all_global(stack: &StackHandle, name: &str) -> Result<Vec<IpAddr>> {
    let strategy = DnsStrategy::from_env();
    let resolvers = ResolverSpec::configured_list();
    GLOBAL_ENGINE
        .resolve_all(stack, name, strategy, &resolvers)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
    use std::sync::atomic::AtomicUsize;

    fn make_reply(
        id: u16,
        name: &str,
        qtype: u16,
        rcode: u8,
        tc: bool,
        answers: &[(&str, u16, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.push(0x81 | if tc { 0x02 } else { 0x00 });
        msg.push(0x80 | (rcode & 0x0f));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for (rname, rtype, ttl, rdata) in answers {
            if !rname.is_empty() {
                for label in rname.split('.') {
                    msg.push(label.len() as u8);
                    msg.extend_from_slice(label.as_bytes());
                }
            }
            msg.push(0);
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&ttl.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in name.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn resolver_spec_parses_udp_tcp_dot_doh_and_defaults() {
        let list = ResolverSpec::parse_list(
            "1.1.1.1, tcp://8.8.8.8:5353, tls://1.1.1.1@sni=one.one.one.one, https://cloudflare-dns.com/dns-query@address=1.0.0.1@sni=chatgpt.com",
        );
        assert_eq!(list.len(), 4);
        assert_eq!(list[0], ResolverSpec::Udp("1.1.1.1:53".parse().unwrap()));
        assert_eq!(list[1], ResolverSpec::Tcp("8.8.8.8:5353".parse().unwrap()));
        assert_eq!(
            list[2],
            ResolverSpec::Tls {
                addr: "1.1.1.1:853".parse().unwrap(),
                sni: "one.one.one.one".into(),
            }
        );
        assert_eq!(
            list[3],
            ResolverSpec::Https {
                addr: "1.0.0.1:443".parse().unwrap(),
                host: "cloudflare-dns.com".into(),
                port: 443,
                sni: "chatgpt.com".into(),
                path: "/dns-query".into(),
            }
        );
    }

    #[test]
    fn wire_codec_handles_edns0_cname_multi_ip_tc_and_servfail() {
        let (q, id) = build_query_edns("Example.COM.", QTYPE_A);
        assert_eq!(u16::from_be_bytes([q[0], q[1]]), id);
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1);

        let reply = make_reply(
            id,
            "example.com",
            QTYPE_A,
            RCODE_NOERROR,
            false,
            &[
                (
                    "example.com",
                    QTYPE_CNAME,
                    300,
                    encode_name("edge.cdn.example"),
                ),
                ("edge.cdn.example", QTYPE_A, 120, vec![93, 184, 216, 34]),
                ("edge.cdn.example", QTYPE_A, 90, vec![93, 184, 216, 35]),
                ("unrelated.evil", QTYPE_A, 60, vec![6, 6, 6, 6]),
            ],
        );
        assert_eq!(
            parse_wire_reply(&reply, id, "example.com", QTYPE_A),
            Some(WireReply::Records {
                ips: vec![
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)),
                ],
                ttl: Duration::from_secs(90),
            })
        );

        let trunc = make_reply(id, "example.com", QTYPE_A, RCODE_NOERROR, true, &[]);
        assert_eq!(
            parse_wire_reply(&trunc, id, "example.com", QTYPE_A),
            Some(WireReply::Truncated)
        );

        let sf = make_reply(id, "example.com", QTYPE_A, RCODE_SERVFAIL, false, &[]);
        assert_eq!(
            parse_wire_reply(&sf, id, "example.com", QTYPE_A),
            Some(WireReply::ServerError(RCODE_SERVFAIL))
        );
    }

    #[test]
    fn anti_poisoning_blocks_sinkholes_and_allows_local_and_private_direct_hosts() {
        assert!(is_poisoned_public_ip(
            "youtube.com",
            "10.10.34.35".parse().unwrap()
        ));
        assert!(is_poisoned_public_ip(
            "twitter.com",
            "0.0.0.0".parse().unwrap()
        ));
        assert!(!is_poisoned_public_ip(
            "youtube.com",
            "142.250.74.78".parse().unwrap()
        ));
        assert!(!is_poisoned_public_ip(
            "corp.internal.company.com",
            "192.168.1.50".parse().unwrap()
        ));
        assert!(!is_poisoned_public_ip(
            "printer.local",
            "192.168.1.50".parse().unwrap()
        ));
        assert!(!is_poisoned_public_ip(
            "router",
            "10.0.0.1".parse().unwrap()
        ));

        let filtered = filter_direct_addrs(
            "example.com",
            vec![
                "10.10.34.36:443".parse().unwrap(),
                "93.184.216.34:443".parse().unwrap(),
            ],
        );
        assert_eq!(filtered, vec!["93.184.216.34:443".parse().unwrap()]);
    }

    #[test]
    fn wire_codec_handles_out_of_order_cname_ttl_root_rejection_health_and_doh_ipv6() {
        // A record before CNAME + shorter CNAME TTL + spoofed root-name RR.
        let reply = make_reply(
            0x2233,
            "alias.example",
            QTYPE_A,
            RCODE_NOERROR,
            false,
            &[
                ("target.example", QTYPE_A, 300, vec![93, 184, 216, 34]),
                (
                    "alias.example",
                    QTYPE_CNAME,
                    45,
                    encode_name("target.example"),
                ),
                ("", QTYPE_A, 60, vec![6, 6, 6, 6]),
            ],
        );
        assert_eq!(
            parse_wire_reply(&reply, 0x2233, "alias.example", QTYPE_A),
            Some(WireReply::Records {
                ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                ttl: Duration::from_secs(45),
            })
        );

        // Dead resolver coming off cooldown must stay ranked behind a healthy resolver.
        let now = Instant::now();
        let mut dead = ResolverHealth::default();
        dead.record_fail(now);
        dead.record_fail(now);
        dead.record_fail(now);
        let mut healthy = ResolverHealth::default();
        healthy.record_ok(Duration::from_millis(80));
        let after_cooldown = now + RESOLVER_COOLDOWN + Duration::from_secs(1);
        assert!(
            healthy.sort_key(after_cooldown) < dead.sort_key(after_cooldown),
            "healthy resolver must outrank never-succeeded dead resolver after cooldown"
        );

        // DoH IPv6 authority formatting brackets raw IPv6 literals.
        assert_eq!(
            format_doh_authority("2606:4700:4700::1111", 443),
            "[2606:4700:4700::1111]"
        );
        assert_eq!(
            format_doh_authority("2606:4700:4700::1111", 8443),
            "[2606:4700:4700::1111]:8443"
        );
        assert_eq!(format_doh_authority("cloudflare-dns.com", 443), "cloudflare-dns.com");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn single_flight_leader_cancellation_and_dual_errors_do_not_deadlock_or_poison_cache() {
        let (_to_stack, stack_in) = mpsc::channel(32);
        let (stack_out, _from_stack) = mpsc::channel(32);
        let stack = crate::netstack::spawn(
            "172.16.0.2",
            "2606:4700:110:8a36::1",
            1280,
            stack_in,
            stack_out,
        )
        .unwrap();
        let engine = Arc::new(DnsEngine::new(64));
        let resolvers = vec![ResolverSpec::Udp("1.1.1.1:53".parse().unwrap())];

        // Start a leader flight and abort it immediately; the flights map must be cleaned up.
        let eng_l = Arc::clone(&engine);
        let st_l = stack.clone();
        let res_l = resolvers.clone();
        let leader = tokio::spawn(async move {
            let _ = eng_l
                .resolve_all(&st_l, "cancel.example", DnsStrategy::PreferV4, &res_l)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        leader.abort();
        let _ = leader.await;
        assert!(
            engine
                .flights
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "aborted single-flight leader must clean up flights entry via Drop guard"
        );

        // Dual strategy when both A and AAAA time out must return Err and not cache NoRecord.
        let err = engine
            .resolve_network(&stack, &[], "dual-err.example", DnsStrategy::Dual)
            .await;
        assert!(err.is_err(), "Dual failure must return Err, not NoRecord");
    }

    #[test]
    fn cache_lru_ttl_negative_and_serve_stale_work() {
        let engine = DnsEngine::new(64);
        let now = Instant::now();
        let key = CacheKey {
            name: "cached.example".into(),
            strategy: DnsStrategy::PreferV4,
        };
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        engine.store_cache(key.clone(), vec![ip], None, Duration::from_secs(60), now);

        assert!(matches!(
            engine.probe_cache(&key, now + Duration::from_secs(30)),
            CacheLookup::FreshFound(v) if v == vec![ip]
        ));
        assert!(matches!(
            engine.probe_cache(&key, now + Duration::from_secs(90)),
            CacheLookup::StaleFound(v) if v == vec![ip]
        ));
        assert!(matches!(
            engine.probe_cache(&key, now + Duration::from_secs(400)),
            CacheLookup::Miss
        ));

        let neg_key = CacheKey {
            name: "missing.example".into(),
            strategy: DnsStrategy::PreferV4,
        };
        engine.store_cache(
            neg_key.clone(),
            Vec::new(),
            Some(NegativeKind::NxDomain),
            Duration::from_secs(45),
            now,
        );
        assert!(matches!(
            engine.probe_cache(&neg_key, now + Duration::from_secs(10)),
            CacheLookup::FreshNegative(NegativeKind::NxDomain)
        ));
        assert!(matches!(
            engine.probe_cache(&neg_key, now + Duration::from_secs(50)),
            CacheLookup::Miss
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn single_flight_hedged_failover_and_mux_udp_work_end_to_end() {
        let (to_stack, stack_in) = mpsc::channel(256);
        let (stack_out, mut from_stack) = mpsc::channel(256);
        let stack = crate::netstack::spawn(
            "172.16.0.2",
            "2606:4700:110:8a36::1",
            1280,
            stack_in,
            stack_out,
        )
        .unwrap();

        let queries_seen = Arc::new(AtomicUsize::new(0));
        let queries_bg = Arc::clone(&queries_seen);
        tokio::spawn(async move {
            let caps = ChecksumCapabilities::default();
            while let Some(pkt) = from_stack.recv().await {
                let Ok(ip) = Ipv4Packet::new_checked(&pkt[..]) else {
                    continue;
                };
                let Ok(ip_repr) = Ipv4Repr::parse(&ip, &caps) else {
                    continue;
                };
                if ip_repr.next_header != IpProtocol::Udp {
                    continue;
                }
                let src = IpAddress::Ipv4(ip_repr.src_addr);
                let dst = IpAddress::Ipv4(ip_repr.dst_addr);
                let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                    continue;
                };
                let Ok(udp_repr) = UdpRepr::parse(&udp, &src, &dst, &caps) else {
                    continue;
                };
                let query = udp.payload();
                let Some((name, end_q)) = decode_name_checked(query, 12) else {
                    continue;
                };
                if end_q + 2 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[end_q], query[end_q + 1]]);
                let id = u16::from_be_bytes([query[0], query[1]]);
                queries_bg.fetch_add(1, Ordering::SeqCst);

                let dst_ip = ip_repr.dst_addr;
                let reply = if dst_ip == Ipv4Addr::new(1, 1, 1, 1) && name == "failover.example" {
                    make_reply(id, &name, qtype, RCODE_SERVFAIL, false, &[])
                } else if dst_ip == Ipv4Addr::new(1, 1, 1, 1) && name == "slow.example" {
                    continue;
                } else {
                    make_reply(
                        id,
                        &name,
                        qtype,
                        RCODE_NOERROR,
                        false,
                        &[
                            (&name, QTYPE_A, 120, vec![93, 184, 216, 34]),
                            (&name, QTYPE_A, 120, vec![93, 184, 216, 35]),
                        ],
                    )
                };

                let out_udp = UdpRepr {
                    src_port: 53,
                    dst_port: udp_repr.src_port,
                };
                let out_ip = Ipv4Repr {
                    src_addr: ip_repr.dst_addr,
                    dst_addr: ip_repr.src_addr,
                    next_header: IpProtocol::Udp,
                    payload_len: 8 + reply.len(),
                    hop_limit: 64,
                };
                let mut buf = vec![0u8; out_ip.buffer_len() + out_ip.payload_len];
                let mut packet = Ipv4Packet::new_unchecked(&mut buf[..]);
                out_ip.emit(&mut packet, &caps);
                let mut datagram = UdpPacket::new_unchecked(packet.payload_mut());
                out_udp.emit(
                    &mut datagram,
                    &dst,
                    &src,
                    reply.len(),
                    |b| b.copy_from_slice(&reply),
                    &caps,
                );
                let _ = to_stack.send(buf).await;
            }
        });

        let engine = Arc::new(DnsEngine::new(256));
        let resolvers = vec![
            ResolverSpec::Udp("1.1.1.1:53".parse().unwrap()),
            ResolverSpec::Udp("1.0.0.1:53".parse().unwrap()),
        ];
        let mux = Arc::new(MuxUdp::open(&stack).await.unwrap());

        let mut tasks = Vec::new();
        for _ in 0..24 {
            let eng = Arc::clone(&engine);
            let st = stack.clone();
            let res = resolvers.clone();
            let m = Arc::clone(&mux);
            tasks.push(tokio::spawn(with_mux(m, async move {
                eng.resolve_all(&st, "herd.example", DnsStrategy::PreferV4, &res)
                    .await
                    .unwrap()
            })));
        }
        for t in tasks {
            let ips = t.await.unwrap();
            assert_eq!(ips.len(), 2);
        }
        assert_eq!(
            queries_seen.load(Ordering::SeqCst),
            1,
            "24 concurrent queries must coalesce into 1 wire DNS query"
        );

        let failover_ips = with_mux(
            Arc::clone(&mux),
            engine.resolve_all(
                &stack,
                "failover.example",
                DnsStrategy::PreferV4,
                &resolvers,
            ),
        )
        .await
        .unwrap();
        assert_eq!(failover_ips[0], IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));

        let t0 = Instant::now();
        let hedged_ips = with_mux(
            Arc::clone(&mux),
            engine.resolve_all(&stack, "slow.example", DnsStrategy::PreferV4, &resolvers),
        )
        .await
        .unwrap();
        assert_eq!(hedged_ips[0], IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "hedged failover must beat 5s timeout, took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn dns_wire_parser_fuzz_5000_inputs_never_panics() {
        let mut state: u64 = 0xd450_f00d_1122_3344;
        for _ in 0..5_000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = ((state >> 32) as usize) % 256;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                buf.push((state >> 48) as u8);
            }
            let _ = skip_name_checked(&buf, 0);
            let _ = decode_name_checked(&buf, 0);
            let _ = parse_wire_reply(&buf, 0x1234, "fuzz.example", QTYPE_A);
        }

        let loop_pkt = vec![0xc0, 0x00];
        assert!(decode_name_checked(&loop_pkt, 0).is_none());
    }
}
