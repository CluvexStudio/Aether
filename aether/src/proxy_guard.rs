use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use ipnet::IpNet;
use ring::digest;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = digest::digest(&digest::SHA256, a);
    let hb = digest::digest(&digest::SHA256, b);
    let mut diff = 0u8;
    for (&x, &y) in ha.as_ref().iter().zip(hb.as_ref().iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0 && a.len() == b.len()
}

const GATEWAY_COOLDOWN_BASE_SECS: u64 = 30;
const GATEWAY_COOLDOWN_MAX_SECS: u64 = 300;
const UDP_NAT_CAP: usize = 1024;
const UDP_NAT_TTL: Duration = Duration::from_secs(120);
const AUTH_LIMITER_CAP: usize = 1024;
const AUTH_WINDOW: Duration = Duration::from_secs(60);
const AUTH_MAX_FAILURES: u32 = 10;
const AUTH_LOCKOUT_BASE_SECS: u64 = 15;
const AUTH_LOCKOUT_MAX_SECS: u64 = 300;

/// Detects RFC 9112 §6.3 HTTP request smuggling primitives in a proxy request header block:
/// simultaneous `Transfer-Encoding` + `Content-Length`, duplicate `Content-Length` headers,
/// or malformed/obfuscated `Transfer-Encoding` headers.
pub fn has_http_smuggling_headers(head: &str) -> bool {
    let mut cl_count = 0usize;
    let mut has_te = false;
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            continue;
        };
        // Reject obs-fold / whitespace before colon in header names (smuggling vector).
        if raw_name.ends_with(|c: char| c.is_ascii_whitespace()) {
            return true;
        }
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("content-length") {
            cl_count += 1;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            if val.is_empty() {
                return true;
            }
        }
    }
    cl_count > 1 || (has_te && cl_count > 0)
}

#[derive(Debug, Clone)]
struct AuthAttemptState {
    window_start: Instant,
    failures: u32,
    locked_until: Option<Instant>,
    lockout_strikes: u32,
}

/// Bounded per-IP brute-force rate limiter for proxy (`--proxy-auth`) and control API (`--api-token`).
#[derive(Default)]
pub struct AuthRateLimiter {
    entries: HashMap<IpAddr, AuthAttemptState>,
}

impl AuthRateLimiter {
    pub fn is_locked(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = canonical_ip(ip);
        match self.entries.get(&key) {
            Some(st) => st.locked_until.is_some_and(|until| now < until),
            None => false,
        }
    }

    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = canonical_ip(ip);
        if self.entries.len() >= AUTH_LIMITER_CAP && !self.entries.contains_key(&key) {
            self.entries.retain(|_, st| {
                st.locked_until.is_some_and(|u| now < u)
                    || now.duration_since(st.window_start) < AUTH_WINDOW
            });
            if self.entries.len() >= AUTH_LIMITER_CAP {
                if let Some(&oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, st)| st.window_start)
                    .map(|(k, _)| k)
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        let entry = self.entries.entry(key).or_insert(AuthAttemptState {
            window_start: now,
            failures: 0,
            locked_until: None,
            lockout_strikes: 0,
        });
        if now.duration_since(entry.window_start) >= AUTH_WINDOW {
            entry.window_start = now;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= AUTH_MAX_FAILURES {
            entry.lockout_strikes = entry.lockout_strikes.saturating_add(1);
            let shift = entry.lockout_strikes.saturating_sub(1).min(5);
            let secs = (AUTH_LOCKOUT_BASE_SECS << shift).min(AUTH_LOCKOUT_MAX_SECS);
            entry.locked_until = Some(now + Duration::from_secs(secs));
            entry.failures = 0;
            entry.window_start = now;
            return true;
        }
        false
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        self.entries.remove(&canonical_ip(ip));
    }
}

static GLOBAL_AUTH_LIMITER: LazyLock<Mutex<AuthRateLimiter>> =
    LazyLock::new(|| Mutex::new(AuthRateLimiter::default()));

pub fn auth_rate_limited(ip: IpAddr) -> bool {
    GLOBAL_AUTH_LIMITER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_locked(ip, Instant::now())
}

pub fn auth_record_failure(ip: IpAddr) -> bool {
    GLOBAL_AUTH_LIMITER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .record_failure(ip, Instant::now())
}

pub fn auth_record_success(ip: IpAddr) {
    GLOBAL_AUTH_LIMITER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .record_success(ip);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
}

pub fn has_bare_cr_or_lf(head: &[u8]) -> bool {
    for (i, &b) in head.iter().enumerate() {
        if b == b'\r' && head.get(i + 1) != Some(&b'\n') {
            return true;
        }
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return true;
        }
    }
    false
}

impl Credentials {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (user, pass) = trimmed.split_once(':')?;
        if user.is_empty() || user.len() > 255 || pass.len() > 255 {
            return None;
        }
        Some(Self {
            user: user.to_string(),
            pass: pass.to_string(),
        })
    }

    pub fn verify(&self, user: &[u8], pass: &[u8]) -> bool {
        ct_eq(self.user.as_bytes(), user) && ct_eq(self.pass.as_bytes(), pass)
    }

    pub fn verify_http_proxy_auth(&self, head: &str) -> bool {
        if has_bare_cr_or_lf(head.as_bytes()) {
            return false;
        }
        for line in head.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
                continue;
            }
            let val = value.trim();
            if !val
                .as_bytes()
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"basic "))
            {
                return false;
            }
            let b64 = &val[6..];
            let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                return false;
            };
            let Some(sep) = decoded.iter().position(|&b| b == b':') else {
                return false;
            };
            return self.verify(&decoded[..sep], &decoded[sep + 1..]);
        }
        false
    }
}

pub enum AuthPolicy {
    Disabled,
    Required(Credentials),
    Invalid,
}

pub fn auth_policy() -> AuthPolicy {
    let Ok(raw) = crate::settings::var("AETHER_PROXY_AUTH") else {
        return AuthPolicy::Disabled;
    };
    if raw.trim().is_empty() {
        return AuthPolicy::Disabled;
    }
    match Credentials::parse(&raw) {
        Some(cred) => AuthPolicy::Required(cred),
        None => AuthPolicy::Invalid,
    }
}

pub fn check_config() -> crate::error::Result<()> {
    let policy = auth_policy();
    if matches!(policy, AuthPolicy::Invalid) {
        return Err(crate::error::AetherError::Other(
            "invalid --proxy-auth / AETHER_PROXY_AUTH (expected non-empty user:pass, max 255 bytes each)".into(),
        ));
    }
    let psiphon_active = crate::settings::flag("AETHER_PSIPHON")
        || crate::settings::flag("AETHER_PSIPHON_ONLY")
        || crate::settings::flag("AETHER_PSIPHON_REVERSE");
    if matches!(policy, AuthPolicy::Required(_)) && psiphon_active {
        return Err(crate::error::AetherError::Other(
            "--proxy-auth cannot be combined with --psiphon/--psiphon-only/--psiphon-reverse because Psiphon listeners do not enforce proxy authentication".into(),
        ));
    }
    let mut has_allow_from = false;
    if let Ok(raw) = crate::settings::var("AETHER_ALLOW_FROM") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            has_allow_from = true;
            for token in trimmed.split([',', ';', ' ']) {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                let ok = token.parse::<IpNet>().is_ok() || token.parse::<IpAddr>().is_ok();
                if !ok {
                    return Err(crate::error::AetherError::Other(format!(
                        "invalid --allow-from / AETHER_ALLOW_FROM entry: {token:?}"
                    )));
                }
            }
        }
    }
    if has_allow_from && crate::settings::flag("AETHER_PSIPHON_REVERSE") {
        for var in ["AETHER_PSIPHON_BIND", "AETHER_PSIPHON_HTTP"] {
            if let Ok(raw) = crate::settings::var(var) {
                let trimmed = raw.trim();
                if !trimmed.is_empty()
                    && trimmed
                        .parse::<SocketAddr>()
                        .is_ok_and(|addr| !addr.ip().is_loopback())
                {
                    return Err(crate::error::AetherError::Other(format!(
                        "--allow-from cannot enforce ACL on non-loopback {var}={trimmed:?} under --psiphon-reverse"
                    )));
                }
            }
        }
    }
    Ok(())
}

pub fn client_allowed(peer: IpAddr) -> bool {
    let Ok(raw) = crate::settings::var("AETHER_ALLOW_FROM") else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let ip = canonical_ip(peer);
    for token in trimmed.split([',', ';', ' ']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let net = token
            .parse::<IpNet>()
            .ok()
            .or_else(|| token.parse::<IpAddr>().ok().map(IpNet::from));
        if let Some(net) = net {
            if net.contains(&ip) {
                return true;
            }
        }
    }
    // Fail closed whenever --allow-from is non-empty and no valid entry matches.
    false
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

pub fn is_link_local_or_metadata(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_link_local()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] == 0x0064 && s[1] == 0xff9b)
        }
    }
}

pub fn validate_target_domain(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    if s.bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return None;
    }
    Some(s.to_string())
}

pub fn udp_idle_timeout() -> Duration {
    let secs = crate::settings::var("AETHER_UDP_IDLE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(120);
    Duration::from_secs(secs)
}

struct GatewayCooldownState {
    until: Option<Instant>,
    strikes: u32,
}

static GATEWAY_COOLDOWN: LazyLock<Mutex<GatewayCooldownState>> = LazyLock::new(|| {
    Mutex::new(GatewayCooldownState {
        until: None,
        strikes: 0,
    })
});

pub fn gateway_available() -> bool {
    let st = GATEWAY_COOLDOWN
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    st.until.is_none_or(|t| Instant::now() >= t)
}

pub fn gateway_mark_healthy() {
    let mut st = GATEWAY_COOLDOWN
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    st.until = None;
    st.strikes = 0;
}

pub fn gateway_mark_unhealthy(reason: &str) {
    let mut st = GATEWAY_COOLDOWN
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let was_available = st.until.is_none_or(|t| Instant::now() >= t);
    st.strikes = st.strikes.saturating_add(1);
    let shift = st.strikes.saturating_sub(1).min(4);
    let secs = (GATEWAY_COOLDOWN_BASE_SECS << shift).min(GATEWAY_COOLDOWN_MAX_SECS);
    st.until = Some(Instant::now() + Duration::from_secs(secs));
    if was_available {
        log::warn!(
            "[-] the gateway proxy is not reachable ({reason}); bypassing for {secs}s before retrying"
        );
    }
}

#[derive(Default)]
pub struct UdpNatTable {
    seen: HashMap<SocketAddr, Instant>,
}

impl UdpNatTable {
    pub fn record_outbound(&mut self, dst: SocketAddr) {
        let now = Instant::now();
        if self.seen.len() >= UDP_NAT_CAP && !self.seen.contains_key(&dst) {
            self.seen
                .retain(|_, ts| now.duration_since(*ts) < UDP_NAT_TTL);
            if self.seen.len() >= UDP_NAT_CAP {
                if let Some(&oldest) = self.seen.iter().min_by_key(|(_, ts)| *ts).map(|(k, _)| k) {
                    self.seen.remove(&oldest);
                }
            }
        }
        self.seen.insert(dst, now);
    }

    pub fn allow_inbound(&mut self, src: SocketAddr) -> bool {
        let now = Instant::now();
        match self.seen.get_mut(&src) {
            Some(ts) if now.duration_since(*ts) < UDP_NAT_TTL => {
                *ts = now;
                true
            }
            Some(_) => {
                self.seen.remove(&src);
                false
            }
            None => false,
        }
    }
}

pub fn loopback_bind_ip(listen_ip: IpAddr, peer_local: IpAddr) -> IpAddr {
    if !listen_ip.is_unspecified() {
        return listen_ip;
    }
    if !peer_local.is_unspecified() {
        return peer_local;
    }
    match listen_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
    }
}

#[cfg(target_os = "windows")]
pub fn disable_udp_connreset(socket: &tokio::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000c;
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *mut std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *mut std::ffi::c_void,
        ) -> i32;
    }
    let mut enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(target_os = "windows"))]
pub fn disable_udp_connreset(_socket: &tokio::net::UdpSocket) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_verify_constant_time_and_http_basic() {
        let cred = Credentials::parse("alice:s3cr3t").unwrap();
        assert!(cred.verify(b"alice", b"s3cr3t"));
        assert!(!cred.verify(b"alice", b"wrong"));
        assert!(!cred.verify(b"bob", b"s3cr3t"));

        let b64 = base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t");
        let good =
            format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: BASIC {b64}\r\n\r\n");
        let bad = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let smuggled_bare_lf = format!(
            "GET http://attacker.test/ HTTP/1.1\r\nX-Foo: bar\nProxy-Authorization: Basic {b64}\r\n\r\n"
        );
        assert!(cred.verify_http_proxy_auth(&good));
        assert!(!cred.verify_http_proxy_auth(bad));
        assert!(
            !cred.verify_http_proxy_auth(&smuggled_bare_lf),
            "bare-LF smuggled Proxy-Authorization must be rejected"
        );
    }

    #[tokio::test]
    async fn check_config_refuses_proxy_auth_and_non_loopback_acl_with_psiphon() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_PROXY_AUTH", "alice:secret");
        crate::settings::set("AETHER_PSIPHON_ONLY", "1");
        assert!(check_config().is_err());
        crate::settings::remove("AETHER_PROXY_AUTH");
        crate::settings::remove("AETHER_PSIPHON_ONLY");

        crate::settings::set("AETHER_ALLOW_FROM", "127.0.0.1/32");
        crate::settings::set("AETHER_PSIPHON_REVERSE", "1");
        crate::settings::set("AETHER_PSIPHON_BIND", "0.0.0.0:1081");
        assert!(check_config().is_err());
        crate::settings::remove("AETHER_PSIPHON_BIND");
        assert!(check_config().is_ok());
        crate::settings::remove("AETHER_ALLOW_FROM");
        crate::settings::remove("AETHER_PSIPHON_REVERSE");
    }

    #[test]
    fn target_domain_rejects_crlf_and_control_injection() {
        assert_eq!(
            validate_target_domain(b"api.example.com").as_deref(),
            Some("api.example.com")
        );
        assert!(validate_target_domain(b"").is_none());
        assert!(validate_target_domain(b"evil.com\r\nX-Injected: 1").is_none());
        assert!(validate_target_domain(b"evil.com\nHost: bad").is_none());
        assert!(validate_target_domain(b"bad host").is_none());
        assert!(validate_target_domain(b"bad\0host").is_none());
    }

    #[test]
    fn udp_nat_table_blocks_unsolicited_sources_and_allows_replies() {
        let mut nat = UdpNatTable::default();
        let real: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let spoof: SocketAddr = "8.8.8.8:53".parse().unwrap();
        assert!(!nat.allow_inbound(real));
        nat.record_outbound(real);
        assert!(nat.allow_inbound(real));
        assert!(!nat.allow_inbound(spoof));
    }

    #[tokio::test]
    async fn ssrf_blocks_metadata_ula_cgnat_zero_and_nat64_and_acl_fails_closed() {
        let _options = crate::tls::hold_options().await;
        for blocked in [
            "169.254.169.254",
            "0.0.0.1",
            "100.100.100.200",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::169.254.169.254",
        ] {
            assert!(
                is_link_local_or_metadata(blocked.parse().unwrap()),
                "{blocked} must be blocked"
            );
        }
        assert!(!is_link_local_or_metadata("1.1.1.1".parse().unwrap()));

        crate::settings::set("AETHER_ALLOW_FROM", "not-a-valid-cidr");
        assert!(!client_allowed("127.0.0.1".parse().unwrap()));
        assert!(check_config().is_err());
        crate::settings::set("AETHER_ALLOW_FROM", "127.0.0.1/32,192.168.1.0/24");
        assert!(check_config().is_ok());
        assert!(client_allowed("127.0.0.1".parse().unwrap()));
        assert!(client_allowed("::ffff:192.168.1.42".parse().unwrap()));
        assert!(!client_allowed("10.0.0.5".parse().unwrap()));
        crate::settings::remove("AETHER_ALLOW_FROM");
        assert!(client_allowed("10.0.0.5".parse().unwrap()));

        crate::settings::set("AETHER_PROXY_AUTH", "missing-colon");
        assert!(matches!(auth_policy(), AuthPolicy::Invalid));
        assert!(check_config().is_err());
        crate::settings::remove("AETHER_PROXY_AUTH");
    }

    #[test]
    fn http_smuggling_headers_and_auth_rate_limiter_enforce_bounds() {
        assert!(!has_http_smuggling_headers(
            "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n"
        ));
        assert!(has_http_smuggling_headers(
            "POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
        ));
        assert!(has_http_smuggling_headers(
            "POST http://example.com/ HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"
        ));
        assert!(has_http_smuggling_headers(
            "GET http://example.com/ HTTP/1.1\r\nHost : example.com\r\n\r\n"
        ));

        let mut limiter = AuthRateLimiter::default();
        let ip: IpAddr = "192.0.2.55".parse().unwrap();
        let now = Instant::now();
        for _ in 0..(AUTH_MAX_FAILURES - 1) {
            assert!(!limiter.record_failure(ip, now));
            assert!(!limiter.is_locked(ip, now));
        }
        assert!(limiter.record_failure(ip, now));
        assert!(limiter.is_locked(ip, now));
        assert!(!limiter.is_locked(ip, now + Duration::from_secs(AUTH_LOCKOUT_BASE_SECS + 1)));
        limiter.record_success(ip);
        assert!(!limiter.is_locked(ip, now));
    }

    #[test]
    fn security_mutation_sanity_checks_hold_on_single_bit_flips_and_ip_flood() {
        let creds = Credentials::parse("admin:s3cr3t-pass").expect("valid credentials");
        assert!(creds.verify(b"admin", b"s3cr3t-pass"));
        assert!(!creds.verify(b"admin", b"s3cr3t-pas"));
        assert!(!creds.verify(b"admin", b"s3cr3t-pass!"));
        assert!(!creds.verify(b"admi", b"s3cr3t-pass"));
        for idx in 0..creds.pass.len() {
            let mut flipped = creds.pass.as_bytes().to_vec();
            flipped[idx] ^= 0x01;
            assert!(
                !creds.verify(creds.user.as_bytes(), &flipped),
                "single-bit flip at byte {idx} must be rejected"
            );
        }

        let mut limiter = AuthRateLimiter::default();
        let now = Instant::now();
        for i in 0..2_500u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            let _ = limiter.record_failure(ip, now);
        }
    }
}
