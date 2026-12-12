use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::error::AetherError;
use crate::netstack::StackHandle;

const DEFAULT_PROBE_INTERVAL_SECS: u64 = 20;
const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 5;
const FAST_PROBE_TIMEOUT_SECS: u64 = 3;
const FAST_PROBE_RETRY_SECS: u64 = 1;
const DEFAULT_PROBE_MAX_FAILS: u32 = 3;
const DEFAULT_BACKOFF_MAX_SECS: u64 = 15;
const DEFAULT_COOLDOWN_SECS: u64 = 300;
const SIZE_PROBE_MAX_PAYLOAD_BYTES: usize = 1120;
const SIZE_PROBE_MIN_PAYLOAD_BYTES: usize = 512;
const SIZE_PROBE_ACTIVE_RX_THRESHOLD: u64 = 20;
const WAN_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const OFFLINE_ROUTE_POLL: Duration = Duration::from_secs(1);
const OFFLINE_WAN_POLL: Duration = Duration::from_secs(3);
const MAX_WAN_OFFLINE_POLLS_BEFORE_YIELD: u32 = 5;

#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    base: Duration,
    max: Duration,
    attempts: u32,
}

impl ReconnectBackoff {
    pub fn new(base: Duration) -> Self {
        let max = Duration::from_secs(DEFAULT_BACKOFF_MAX_SECS).max(base);
        Self {
            base,
            max,
            attempts: 0,
        }
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempts.min(4);
        self.attempts = self.attempts.saturating_add(1);
        let raw = self.base.saturating_mul(1u32 << shift).min(self.max);
        let jitter_range = (raw.as_millis() as u64 / 5).max(1);
        let jitter = rand::random::<u64>() % jitter_range;
        if raw >= self.max {
            // Preserve jitter at the cap so reconnect storms remain desynchronized.
            let floor = self.max.saturating_sub(Duration::from_millis(jitter_range));
            floor.saturating_add(Duration::from_millis(jitter))
        } else {
            raw.saturating_add(Duration::from_millis(jitter))
                .min(self.max)
        }
    }
}

#[derive(Debug, Default)]
pub struct PeerCooldown {
    entries: HashMap<IpAddr, Instant>,
    ttl: Duration,
}

impl PeerCooldown {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
        }
    }

    pub fn from_env() -> Self {
        let secs = crate::settings::var("AETHER_WG_ENDPOINT_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.min(86_400))
            .unwrap_or(DEFAULT_COOLDOWN_SECS);
        Self::new(Duration::from_secs(secs))
    }

    pub fn ban(&mut self, ip: IpAddr) {
        self.entries.insert(ip, Instant::now() + self.ttl);
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, until| *until > now);
    }

    pub fn active_set(&mut self) -> HashSet<IpAddr> {
        self.prune();
        self.entries.keys().copied().collect()
    }

    pub fn is_banned(&mut self, ip: IpAddr) -> bool {
        self.prune();
        self.entries.contains_key(&ip)
    }
}

fn probe_interval() -> Option<Duration> {
    let raw = crate::settings::var("AETHER_HEALTH_PROBE_SECS").ok();
    match raw {
        Some(v) => {
            let t = v.trim();
            if t.is_empty() {
                return Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS));
            }
            if t == "0" || t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("false") {
                return None;
            }
            match t.parse::<u64>() {
                Ok(secs) => Some(Duration::from_secs(secs.clamp(3, 600))),
                Err(_) => {
                    log::warn!(
                        "[-] ignoring invalid AETHER_HEALTH_PROBE_SECS={t:?}; using default {DEFAULT_PROBE_INTERVAL_SECS}s"
                    );
                    Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS))
                }
            }
        }
        None => Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS)),
    }
}

fn probe_max_fails() -> u32 {
    crate::settings::var("AETHER_HEALTH_PROBE_FAILS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(10))
        .unwrap_or(DEFAULT_PROBE_MAX_FAILS)
}

fn addr_matches_stack(addr: SocketAddr, stack: &StackHandle) -> bool {
    (addr.is_ipv4() && stack.has_v4()) || (addr.is_ipv6() && stack.has_v6())
}

fn probe_server(stack: &StackHandle) -> SocketAddr {
    if let Ok(raw) = crate::settings::var("AETHER_HEALTH_PROBE_DNS") {
        let trimmed = raw.trim();
        let parsed = trimmed
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| trimmed.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)));
        if let Some(addr) = parsed.filter(|a| addr_matches_stack(*a, stack)) {
            return addr;
        }
    }
    if let Ok(raw) = crate::settings::var("AETHER_DNS") {
        for tok in raw.split([',', ';', ' ']) {
            let s = tok.trim().strip_prefix("udp://").unwrap_or(tok.trim());
            let parsed = s
                .parse::<SocketAddr>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)));
            if let Some(addr) = parsed.filter(|a| addr_matches_stack(*a, stack)) {
                return addr;
            }
        }
    }
    if !stack.has_v4() && stack.has_v6() {
        "[2606:4700:4700::1111]:53"
            .parse()
            .expect("valid static IPv6 probe address")
    } else {
        "1.1.1.1:53".parse().expect("valid static probe address")
    }
}

pub(crate) fn size_probe_payload_len(mtu: usize, is_v6: bool) -> Option<usize> {
    // Keep inner IP+UDP headers (48B IPv6 / 28B IPv4) plus 48B headroom safely under MTU.
    let overhead = if is_v6 { 96 } else { 76 };
    let len = mtu
        .saturating_sub(overhead)
        .min(SIZE_PROBE_MAX_PAYLOAD_BYTES);
    (len >= SIZE_PROBE_MIN_PAYLOAD_BYTES).then_some(len)
}

async fn probe_dataplane_query(
    stack: &StackHandle,
    server: SocketAddr,
    query: Vec<u8>,
    txid: u16,
    timeout: Duration,
) -> bool {
    let Ok(udp) = stack.open_udp().await else {
        return false;
    };
    let (sender, mut rx) = udp.into_split();
    let ok = tokio::time::timeout(timeout, async {
        if sender.send_to(server, query).await.is_err() {
            return false;
        }
        while let Some((from, data)) = rx.recv().await {
            if from == server
                && data.len() >= 12
                && u16::from_be_bytes([data[0], data[1]]) == txid
                && (data[2] & 0x80) != 0
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    sender.close().await;
    ok
}

async fn probe_dataplane_once(stack: &StackHandle, server: SocketAddr, timeout: Duration) -> bool {
    let (query, txid) = crate::dns::build_query("cloudflare.com", 1);
    Box::pin(probe_dataplane_query(stack, server, query, txid, timeout)).await
}

async fn probe_dataplane_sized(
    stack: &StackHandle,
    server: SocketAddr,
    payload_len: usize,
    timeout: Duration,
) -> bool {
    let (query, txid) = crate::dns::build_padded_query("cloudflare.com", 1, payload_len);
    Box::pin(probe_dataplane_query(stack, server, query, txid, timeout)).await
}

pub async fn watch_dataplane(stack: &StackHandle) -> AetherError {
    let Some(interval) = probe_interval() else {
        return std::future::pending().await;
    };
    let max_fails = probe_max_fails();
    let idle_timeout = Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS);
    let fast_timeout = Duration::from_secs(FAST_PROBE_TIMEOUT_SECS);
    let mut consecutive_fails: u32 = 0;
    let mut consecutive_size_fails: u32 = 0;
    let mut last_rx = stack.rx_packets();
    let mut last_large_rx = stack.rx_large_packets();

    loop {
        let wait = if consecutive_fails > 0 || consecutive_size_fails > 0 {
            Duration::from_secs(FAST_PROBE_RETRY_SECS).min(interval)
        } else {
            interval
        };
        let nudged = tokio::select! {
            _ = tokio::time::sleep(wait) => false,
            _ = stack.notified_stall(), if consecutive_fails == 0 && consecutive_size_fails == 0 => true,
        };

        let now_rx = stack.rx_packets();
        let now_large_rx = stack.rx_large_packets();
        if now_large_rx > last_large_rx {
            consecutive_size_fails = 0;
        }

        let server = probe_server(stack);
        let timeout = if nudged || consecutive_fails > 0 || consecutive_size_fails > 0 {
            fast_timeout
        } else {
            idle_timeout
        };

        if consecutive_size_fails > 0 {
            if let Some(payload_len) = size_probe_payload_len(stack.mtu(), server.is_ipv6()) {
                if probe_dataplane_sized(stack, server, payload_len, timeout).await
                    || stack.rx_large_packets() > last_large_rx
                {
                    last_rx = stack.rx_packets();
                    last_large_rx = stack.rx_large_packets();
                    consecutive_fails = 0;
                    consecutive_size_fails = 0;
                } else {
                    consecutive_size_fails = consecutive_size_fails.saturating_add(1);
                    log::debug!(
                        "[watchdog] {payload_len}B size probe to {server} missed ({consecutive_size_fails}/{max_fails})"
                    );
                    if consecutive_size_fails >= max_fails {
                        log::warn!(
                            "[-] data-plane size-throttling / PMTU blackhole detected ({consecutive_size_fails} consecutive {payload_len}B probe misses to {server}); reconnecting"
                        );
                        return AetherError::Other(format!(
                            "data-plane size-throttling / PMTU blackhole detected after {consecutive_size_fails} missed {payload_len}B probes"
                        ));
                    }
                }
                continue;
            }
            consecutive_size_fails = 0;
        }

        if nudged {
            // Multiple client connects stalled with zero RX or zero large-packet RX progress;
            // anchor markers to now and verify immediately rather than sleeping a full cycle.
            last_rx = now_rx;
            last_large_rx = now_large_rx;
            log::debug!("[watchdog] connect stall detected; running immediate data-plane probe");
        } else if now_rx > last_rx {
            let rx_delta = now_rx.saturating_sub(last_rx);
            last_rx = now_rx;
            consecutive_fails = 0;
            if now_large_rx > last_large_rx {
                last_large_rx = now_large_rx;
                continue;
            }
            // Active small-packet traffic with zero large packets across the interval may indicate
            // DPI size-throttling (or a pure upload); verify with one EDNS0-padded DNS probe.
            if rx_delta >= SIZE_PROBE_ACTIVE_RX_THRESHOLD {
                if let Some(payload_len) = size_probe_payload_len(stack.mtu(), server.is_ipv6()) {
                    if probe_dataplane_sized(stack, server, payload_len, fast_timeout).await
                        || stack.rx_large_packets() > last_large_rx
                    {
                        last_rx = stack.rx_packets();
                        last_large_rx = stack.rx_large_packets();
                        consecutive_size_fails = 0;
                    } else {
                        consecutive_size_fails = 1;
                        log::debug!(
                            "[watchdog] {payload_len}B size probe to {server} missed (1/{max_fails}) while small RX flowed"
                        );
                        if consecutive_size_fails >= max_fails {
                            log::warn!(
                                "[-] data-plane size-throttling / PMTU blackhole detected ({consecutive_size_fails} consecutive {payload_len}B probe misses to {server}); reconnecting"
                            );
                            return AetherError::Other(format!(
                                "data-plane size-throttling / PMTU blackhole detected after {consecutive_size_fails} missed {payload_len}B probes"
                            ));
                        }
                    }
                }
            }
            continue;
        }

        if probe_dataplane_once(stack, server, timeout).await {
            last_rx = stack.rx_packets();
            consecutive_fails = 0;
            if nudged && stack.rx_large_packets() == last_large_rx {
                if let Some(payload_len) = size_probe_payload_len(stack.mtu(), server.is_ipv6()) {
                    if probe_dataplane_sized(stack, server, payload_len, fast_timeout).await
                        || stack.rx_large_packets() > last_large_rx
                    {
                        last_rx = stack.rx_packets();
                        last_large_rx = stack.rx_large_packets();
                        consecutive_size_fails = 0;
                    } else {
                        consecutive_size_fails = 1;
                        log::debug!(
                            "[watchdog] small probe succeeded but {payload_len}B size probe to {server} missed (1/{max_fails})"
                        );
                        if consecutive_size_fails >= max_fails {
                            log::warn!(
                                "[-] data-plane size-throttling / PMTU blackhole detected ({consecutive_size_fails} consecutive {payload_len}B probe misses to {server}); reconnecting"
                            );
                            return AetherError::Other(format!(
                                "data-plane size-throttling / PMTU blackhole detected after {consecutive_size_fails} missed {payload_len}B probes"
                            ));
                        }
                    }
                }
            } else {
                last_large_rx = stack.rx_large_packets();
            }
        } else {
            let after_rx = stack.rx_packets();
            if after_rx > last_rx {
                // Live user traffic arrived during the probe window; do not treat a single
                // dropped UDP DNS probe as a tunnel blackhole.
                last_rx = after_rx;
                last_large_rx = stack.rx_large_packets();
                consecutive_fails = 0;
                continue;
            }
            consecutive_fails = consecutive_fails.saturating_add(1);
            log::debug!(
                "[watchdog] data-plane probe to {server} missed ({consecutive_fails}/{max_fails})"
            );
            if consecutive_fails >= max_fails {
                log::warn!(
                    "[-] data-plane blackhole detected ({consecutive_fails} consecutive probe misses to {server}); reconnecting"
                );
                return AetherError::Other(format!(
                    "data-plane blackhole detected after {consecutive_fails} missed probes"
                ));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkState {
    Online,
    NoRoute,
    WanOffline,
}

fn offline_guard_enabled() -> bool {
    match crate::settings::var("AETHER_OFFLINE_GUARD") {
        Ok(v) => {
            let t = v.trim().to_ascii_lowercase();
            !matches!(t.as_str(), "0" | "false" | "off" | "no")
        }
        Err(_) => true,
    }
}

fn probe_local_route(bind: SocketAddr, target: SocketAddr) -> bool {
    let Ok(sock) = std::net::UdpSocket::bind(bind) else {
        return false;
    };
    if sock.connect(target).is_err() {
        return false;
    }
    sock.local_addr()
        .map(|a| !a.ip().is_unspecified() && !a.ip().is_loopback())
        .unwrap_or(false)
}

fn local_route_families(peer: Option<IpAddr>) -> (bool, bool) {
    let v4_target = match peer {
        Some(IpAddr::V4(v4)) if !v4.is_loopback() => SocketAddr::new(IpAddr::V4(v4), 443),
        _ => "1.1.1.1:443".parse().unwrap(),
    };
    let v6_target = match peer {
        Some(IpAddr::V6(v6)) if !v6.is_loopback() => SocketAddr::new(IpAddr::V6(v6), 443),
        _ => "[2606:4700:4700::1111]:443".parse().unwrap(),
    };
    (
        probe_local_route("0.0.0.0:0".parse().unwrap(), v4_target),
        probe_local_route("[::]:0".parse().unwrap(), v6_target),
    )
}

pub(crate) fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_loopback()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub(crate) fn dns_reply_proves_wan(server: IpAddr, txid: u16, data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([data[0], data[1]]) != txid {
        return false;
    }
    if (data[2] & 0x80) == 0 {
        return false;
    }
    if is_lan_ip(server) {
        let rcode = data[3] & 0x0f;
        matches!(rcode, 0 | 3)
    } else {
        true
    }
}

#[cfg(unix)]
fn parse_resolv_conf(contents: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(raw) = parts.next() else {
            continue;
        };
        let clean = raw.split('%').next().unwrap_or(raw);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !ip.is_unspecified() && !ip.is_loopback() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(target_os = "android")]
fn android_property_dns_servers() -> Vec<IpAddr> {
    use std::ffi::CStr;

    extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
    }

    let mut out = Vec::new();
    for key in [b"net.dns1\0", b"net.dns2\0", b"net.dns3\0", b"net.dns4\0"] {
        let mut buf = [0u8; 92];
        // SAFETY: `key` is NUL-terminated and `buf` is 92 bytes (`PROP_VALUE_MAX`), as required by Bionic `__system_property_get`.
        let len = unsafe {
            __system_property_get(key.as_ptr().cast(), buf.as_mut_ptr().cast())
        };
        if len > 0 {
            if let Ok(text) = CStr::from_bytes_until_nul(&buf).map(|c| c.to_string_lossy()) {
                let clean = text.trim().split('%').next().unwrap_or("");
                if let Ok(ip) = clean.parse::<IpAddr>() {
                    if !ip.is_unspecified() && !ip.is_loopback() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn system_dns_servers() -> Vec<IpAddr> {
    #[allow(unused_mut)]
    let mut out = match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(text) => parse_resolv_conf(&text),
        Err(_) => Vec::new(),
    };
    #[cfg(target_os = "android")]
    {
        for ip in android_property_dns_servers() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(windows)]
fn system_dns_servers() -> Vec<IpAddr> {
    use std::ffi::c_void;

    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    #[repr(C)]
    struct IpAddrString {
        next: *const IpAddrString,
        ip_address: [u8; 16],
        ip_mask: [u8; 16],
        context: u32,
    }

    #[repr(C)]
    struct FixedInfo {
        host_name: [u8; 132],
        domain_name: [u8; 132],
        current_dns_server: *const IpAddrString,
        dns_server_list: IpAddrString,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetNetworkParams(fixed_info: *mut c_void, out_buf_len: *mut u32) -> u32;
    }

    let mut len: u32 = 0;
    // SAFETY: Querying required buffer length with a null output pointer is documented by `GetNetworkParams`.
    let first = unsafe { GetNetworkParams(std::ptr::null_mut(), &mut len) };
    if first != ERROR_BUFFER_OVERFLOW || len < std::mem::size_of::<FixedInfo>() as u32 {
        return Vec::new();
    }
    let words = (len as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    // SAFETY: `buf` is `usize`-aligned (sufficient for `FixedInfo` pointers) and sized to at least `len` bytes.
    let rc = unsafe { GetNetworkParams(buf.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    // SAFETY: `GetNetworkParams` returned `ERROR_SUCCESS` and populated `FixedInfo` in aligned `buf`.
    let info = unsafe { &*(buf.as_ptr().cast::<FixedInfo>()) };
    let mut cur: *const IpAddrString = &info.dns_server_list;
    for _ in 0..16 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `cur` is non-null and points into the linked list inside `buf` populated by `GetNetworkParams`.
        let node = unsafe { &*cur };
        let nul = node
            .ip_address
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(node.ip_address.len());
        if let Ok(s) = std::str::from_utf8(&node.ip_address[..nul]) {
            if let Ok(ip) = s.trim().parse::<IpAddr>() {
                if !ip.is_unspecified() && !ip.is_loopback() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        cur = node.next;
    }
    out
}

#[cfg(not(any(unix, windows)))]
fn system_dns_servers() -> Vec<IpAddr> {
    Vec::new()
}

fn wan_probe_targets(has_v4: bool, has_v6: bool) -> Vec<IpAddr> {
    let mut targets: Vec<IpAddr> = Vec::new();
    for ip in system_dns_servers() {
        let family_ok = (ip.is_ipv4() && has_v4) || (ip.is_ipv6() && has_v6);
        if family_ok && !targets.contains(&ip) && targets.len() < 3 {
            targets.push(ip);
        }
    }
    if has_v4 {
        for raw in ["8.8.8.8", "9.9.9.9", "223.5.5.5"] {
            if let Ok(ip) = raw.parse::<IpAddr>() {
                if !targets.contains(&ip) {
                    targets.push(ip);
                }
            }
        }
    }
    if has_v6 {
        for raw in ["2001:4860:4860::8888", "2620:fe::fe"] {
            if let Ok(ip) = raw.parse::<IpAddr>() {
                if !targets.contains(&ip) {
                    targets.push(ip);
                }
            }
        }
    }
    targets
}

async fn probe_single_wan_dns(server: IpAddr, timeout: Duration) -> bool {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let Ok(sock) = crate::egress::udp_bind(bind) else {
        return false;
    };
    let label = format!("a{:08x}.digicert.com", rand::random::<u32>());
    let (query, txid) = crate::dns::build_query(&label, 1);
    let target = SocketAddr::new(server, 53);
    if sock.send_to(&query, target).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if from.ip() == server && dns_reply_proves_wan(server, txid, &buf[..n]) {
                    return true;
                }
            }
            _ => return false,
        }
    }
}

pub async fn classify_network_state(peer: Option<IpAddr>) -> NetworkState {
    if !offline_guard_enabled()
        || peer.is_some_and(|ip| ip.is_loopback())
        || crate::upstream::configured().is_some()
    {
        return NetworkState::Online;
    }

    let (has_v4, has_v6) = local_route_families(peer);
    if !has_v4 && !has_v6 {
        return NetworkState::NoRoute;
    }

    let targets = wan_probe_targets(has_v4, has_v6);
    if targets.is_empty() {
        return NetworkState::NoRoute;
    }

    let mut set = tokio::task::JoinSet::new();
    for server in targets {
        set.spawn(probe_single_wan_dns(server, WAN_PROBE_TIMEOUT));
    }
    while let Some(res) = set.join_next().await {
        if matches!(res, Ok(true)) {
            set.abort_all();
            return NetworkState::Online;
        }
    }
    NetworkState::WanOffline
}

pub async fn wait_if_network_offline(peer: Option<IpAddr>) -> bool {
    let initial = classify_network_state(peer).await;
    if initial == NetworkState::Online {
        return false;
    }

    match initial {
        NetworkState::NoRoute => {
            log::warn!(
                "[-] network offline (no default route); pausing reconnect and preserving active peer"
            );
        }
        NetworkState::WanOffline => {
            log::warn!(
                "[-] network offline (local link up, WAN/DNS unreachable); pausing reconnect and preserving active peer"
            );
        }
        NetworkState::Online => return false,
    }

    let mut wan_polls: u32 = if initial == NetworkState::WanOffline {
        1
    } else {
        0
    };
    let mut last_state = initial;

    loop {
        let sleep_for = match last_state {
            NetworkState::NoRoute => OFFLINE_ROUTE_POLL,
            NetworkState::WanOffline => OFFLINE_WAN_POLL,
            NetworkState::Online => break,
        };
        tokio::time::sleep(sleep_for).await;

        let state = classify_network_state(peer).await;
        match state {
            NetworkState::Online => {
                log::info!("[+] network connectivity restored; resuming on preserved peer");
                return true;
            }
            NetworkState::NoRoute => {
                if last_state != NetworkState::NoRoute {
                    log::warn!("[-] local network route lost; waiting for interface");
                }
                wan_polls = 0;
                last_state = NetworkState::NoRoute;
            }
            NetworkState::WanOffline => {
                wan_polls = wan_polls.saturating_add(1);
                last_state = NetworkState::WanOffline;
                if wan_polls >= MAX_WAN_OFFLINE_POLLS_BEFORE_YIELD {
                    log::info!(
                        "[*] WAN DNS probes silent after {wan_polls} checks while route is up; attempting single preserved-peer retry"
                    );
                    return true;
                }
            }
        }
    }
    true
}

/// Parses an HTTP response from a captive-portal connectivity probe (`/generate_204`).
/// Returns `Some(reason)` when a captive portal redirect (`3xx`) or HTTP `511` is detected,
/// or `None` on a clean `204 No Content` response.
pub fn parse_captive_portal_response(raw: &str) -> Option<String> {
    let first = raw.lines().next()?.trim();
    let mut parts = first.split_whitespace();
    let _proto = parts.next()?;
    let code: u16 = parts.next()?.parse().ok()?;
    if code == 204 {
        return None;
    }
    if code == 511 {
        return Some("HTTP 511 Network Authentication Required".to_string());
    }
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        let loc = raw
            .lines()
            .skip(1)
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("location")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_else(|| "unknown".to_string());
        return Some(format!("HTTP {code} redirect to {loc}"));
    }
    None
}

/// Probes `connectivitycheck.gstatic.com:80/generate_204` directly to detect Wi-Fi captive portals.
pub async fn detect_captive_portal(timeout: Duration) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let probe = async {
        let mut addrs = tokio::net::lookup_host("connectivitycheck.gstatic.com:80")
            .await
            .ok()?;
        let target = addrs.find(|a| a.is_ipv4()).or_else(|| addrs.next())?;
        let mut stream = crate::egress::tcp_connect(target).await.ok()?;
        stream
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .ok()?;
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        parse_captive_portal_response(&text)
    };
    tokio::time::timeout(timeout, probe).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_interval_and_ipv6_only_probe_server_defaults() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "invalid");
        assert_eq!(
            probe_interval(),
            Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS))
        );
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "");
        assert_eq!(
            probe_interval(),
            Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS))
        );
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "0");
        assert_eq!(probe_interval(), None);
        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");

        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let (out, _from) = tokio::sync::mpsc::channel(4);
        let v6_stack = crate::netstack::spawn("", "2606:4700:110::1", 1280, rx, out).unwrap();
        assert!(probe_server(&v6_stack).is_ipv6());
    }

    #[test]
    fn reconnect_backoff_grows_bounded_and_resets() {
        let mut bo = ReconnectBackoff::new(Duration::from_secs(1));
        let d1 = bo.next_delay();
        let d2 = bo.next_delay();
        let d3 = bo.next_delay();
        assert!(d1 >= Duration::from_secs(1) && d1 <= Duration::from_secs(15));
        assert!(d2 >= Duration::from_secs(2) && d2 <= Duration::from_secs(15));
        assert!(d3 >= Duration::from_secs(4) && d3 <= Duration::from_secs(15));
        for _ in 0..10 {
            assert!(bo.next_delay() <= Duration::from_secs(15));
        }
        bo.reset();
        let reset = bo.next_delay();
        assert!(reset < Duration::from_secs(2));
    }

    #[test]
    fn peer_cooldown_bans_and_expires() {
        let mut cd = PeerCooldown::new(Duration::from_millis(40));
        let ip: IpAddr = "162.159.199.2".parse().unwrap();
        assert!(!cd.is_banned(ip));
        cd.ban(ip);
        assert!(cd.is_banned(ip));
        assert!(cd.active_set().contains(&ip));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!cd.is_banned(ip));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_detects_silent_blackhole_quickly() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "3");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "1");

        let (_to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        // Direct-route or sibling-tunnel stats traffic must not mask a blackhole on this stack.
        let noise = tokio::spawn(async {
            loop {
                crate::stats::add_down(4096);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });

        let started = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(12), watch_dataplane(&stack))
            .await
            .expect("watchdog must fire within timeout");
        noise.abort();
        assert!(err.to_string().contains("blackhole"));
        assert!(started.elapsed() < Duration::from_secs(10));

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_ignores_probe_miss_when_live_rx_arrives() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "3");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "1");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        // Inject one inbound IPv4 packet while the probe is in flight (around t=4s),
        // keeping `to_stack` open so netstack stays alive for the test window.
        let to_stack_feeder = to_stack.clone();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            let mut pkt = vec![0u8; 28];
            pkt[0] = 0x45;
            pkt[3] = 28;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[1, 1, 1, 1]);
            pkt[16..20].copy_from_slice(&[172, 16, 0, 2]);
            let _ = to_stack_feeder.send(pkt).await;
        });

        let fired = tokio::time::timeout(Duration::from_secs(9), watch_dataplane(&stack)).await;
        drop(to_stack);
        feeder.abort();
        assert!(
            fired.is_err(),
            "watchdog must not kill the tunnel when live RX traffic arrived during the probe"
        );

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_wakes_immediately_on_stall_nudge() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "60");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "2");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[3] = 28;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[1, 1, 1, 1]);
        pkt[16..20].copy_from_slice(&[172, 16, 0, 2]);
        let _ = to_stack.send(pkt).await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let nudger_stack = stack.clone();
        let nudger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            for _ in 0..4 {
                nudger_stack.report_connect_stall();
            }
        });

        let started = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(12), watch_dataplane(&stack))
            .await
            .expect("watchdog must wake on stall nudge instead of sleeping 60s");
        nudger.abort();
        drop(to_stack);
        assert!(err.to_string().contains("blackhole"));
        assert!(started.elapsed() < Duration::from_secs(10));

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }

    #[test]
    fn dns_reply_proves_wan_distinguishes_lan_servfail_from_online() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        let pub_dns: IpAddr = "8.8.8.8".parse().unwrap();
        let make_hdr = |txid: u16, qr: bool, rcode: u8| -> [u8; 12] {
            let mut b = [0u8; 12];
            b[0..2].copy_from_slice(&txid.to_be_bytes());
            b[2] = if qr { 0x81 } else { 0x01 };
            b[3] = rcode & 0x0f;
            b
        };

        assert!(is_lan_ip(lan));
        assert!(!is_lan_ip(pub_dns));
        assert!(!dns_reply_proves_wan(lan, 0x1234, &make_hdr(0x1234, true, 2)));
        assert!(!dns_reply_proves_wan(lan, 0x1234, &make_hdr(0x1234, true, 5)));
        assert!(dns_reply_proves_wan(lan, 0x1234, &make_hdr(0x1234, true, 0)));
        assert!(dns_reply_proves_wan(lan, 0x1234, &make_hdr(0x1234, true, 3)));
        assert!(dns_reply_proves_wan(pub_dns, 0x1234, &make_hdr(0x1234, true, 5)));
        assert!(!dns_reply_proves_wan(pub_dns, 0x1234, &make_hdr(0x9999, true, 0)));
        assert!(!dns_reply_proves_wan(pub_dns, 0x1234, &make_hdr(0x1234, false, 0)));
    }

    #[tokio::test]
    async fn offline_guard_bypasses_loopback_and_respects_disable_flag() {
        let _guard = crate::tls::hold_options().await;
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(classify_network_state(Some(lo)).await, NetworkState::Online);
        assert!(!wait_if_network_offline(Some(lo)).await);

        crate::settings::set("AETHER_OFFLINE_GUARD", "0");
        assert_eq!(classify_network_state(None).await, NetworkState::Online);
        crate::settings::remove("AETHER_OFFLINE_GUARD");
    }

    #[test]
    fn captive_portal_parser_detects_redirects_and_511_but_clears_204() {
        assert_eq!(
            parse_captive_portal_response("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
            None
        );
        let redir = parse_captive_portal_response(
            "HTTP/1.1 302 Found\r\nLocation: http://portal.hotel.local/login\r\n\r\n",
        )
        .expect("302 portal");
        assert!(redir.contains("302") && redir.contains("portal.hotel.local"));
        let auth = parse_captive_portal_response(
            "HTTP/1.1 511 Network Authentication Required\r\n\r\n",
        )
        .expect("511 portal");
        assert!(auth.contains("511"));
    }

    #[test]
    fn size_probe_payload_len_respects_mtu_bounds() {
        assert_eq!(size_probe_payload_len(1350, false), Some(1120));
        assert_eq!(size_probe_payload_len(1280, true), Some(1120));
        assert_eq!(size_probe_payload_len(1150, false), Some(1074));
        assert_eq!(size_probe_payload_len(576, false), None);
    }

    fn test_ipv4_checksum(hdr: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < hdr.len() {
            sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
            i += 2;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn test_build_ipv4_udp(
        src: std::net::Ipv4Addr,
        sp: u16,
        dst: std::net::Ipv4Addr,
        dp: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let csum = test_ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&sp.to_be_bytes());
        pkt[22..24].copy_from_slice(&dp.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    fn test_parse_ipv4_udp(
        pkt: &[u8],
    ) -> Option<(std::net::Ipv4Addr, u16, std::net::Ipv4Addr, u16, &[u8])> {
        if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 {
            return None;
        }
        let src = std::net::Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst = std::net::Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let sp = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dp = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
        if udp_len < 8 || pkt.len() < ihl + udp_len {
            return None;
        }
        Some((src, sp, dst, dp, &pkt[ihl + 8..ihl + udp_len]))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_detects_size_throttling_while_small_probes_pass() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "60");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "2");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(32);
        let (stack_out, mut from_stack) = tokio::sync::mpsc::channel(32);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        // Simulate DPI that lets small packets (< 400B) pass cleanly while dropping large packets.
        let reply_tx = to_stack.clone();
        let dpi_mock = tokio::spawn(async move {
            while let Some(pkt) = from_stack.recv().await {
                if pkt.len() >= 400 {
                    continue; // Size-based DPI blackhole!
                }
                if let Some((src, sp, dst, dp, payload)) = test_parse_ipv4_udp(&pkt) {
                    if dp == 53 && payload.len() >= 12 {
                        let mut resp = payload[..12].to_vec();
                        resp[2] = 0x81;
                        resp[3] = 0x80;
                        let ip = test_build_ipv4_udp(dst, dp, src, sp, &resp);
                        let _ = reply_tx.send(ip).await;
                    }
                }
            }
        });

        // Feed tiny RX packets while reporting connect stalls (large RX stays at 0).
        let nudger_stack = stack.clone();
        let tiny_tx = to_stack.clone();
        let nudger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            for _ in 0..4 {
                let tiny = test_build_ipv4_udp(
                    std::net::Ipv4Addr::new(1, 1, 1, 1),
                    53,
                    std::net::Ipv4Addr::new(172, 16, 0, 2),
                    55555,
                    &[0u8; 16],
                );
                let _ = tiny_tx.send(tiny).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                nudger_stack.report_connect_stall();
            }
        });

        let started = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(14), watch_dataplane(&stack))
            .await
            .expect("watchdog must detect size-throttling while small packets still pass");
        nudger.abort();
        dpi_mock.abort();
        drop(to_stack);
        assert!(
            err.to_string().contains("size-throttling"),
            "unexpected error: {err}"
        );
        assert!(started.elapsed() < Duration::from_secs(12));

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_size_probe_passes_on_healthy_upload_without_false_positive() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "3");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "2");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(64);
        let (stack_out, mut from_stack) = tokio::sync::mpsc::channel(64);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        let large_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let large_seen_c = large_seen.clone();
        let reply_tx = to_stack.clone();
        let healthy_mock = tokio::spawn(async move {
            while let Some(pkt) = from_stack.recv().await {
                if pkt.len() >= 1000 {
                    large_seen_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                if let Some((src, sp, dst, dp, payload)) = test_parse_ipv4_udp(&pkt) {
                    if dp == 53 && payload.len() >= 12 {
                        let mut resp = payload[..12].to_vec();
                        resp[2] = 0x81;
                        resp[3] = 0x80;
                        let ip = test_build_ipv4_udp(dst, dp, src, sp, &resp);
                        let _ = reply_tx.send(ip).await;
                    }
                }
            }
        });

        // Simulate pure upload (25 tiny ACKs, 0 large RX packets) AFTER watch_dataplane starts
        // so rx_delta >= 20 is guaranteed inside the 3s probe window on every OS scheduler.
        let ack_tx = to_stack.clone();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            for _ in 0..25 {
                let ack = test_build_ipv4_udp(
                    std::net::Ipv4Addr::new(1, 1, 1, 1),
                    443,
                    std::net::Ipv4Addr::new(172, 16, 0, 2),
                    55555,
                    &[0u8; 16],
                );
                let _ = ack_tx.send(ack).await;
            }
        });

        // Watchdog must probe with an EDNS0-padded packet, receive the reply, and stay alive.
        let res = tokio::time::timeout(Duration::from_secs(5), watch_dataplane(&stack)).await;
        feeder.abort();
        healthy_mock.abort();
        drop(to_stack);
        assert!(res.is_err(), "healthy tunnel must not trigger reconnect");
        assert!(
            large_seen.load(std::sync::atomic::Ordering::Relaxed) >= 1,
            "expected at least one large EDNS0 probe on small-only active traffic"
        );

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }
}
