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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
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
        for line in head.split('\n').map(|l| l.trim_end_matches('\r')).skip(1) {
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
    if matches!(auth_policy(), AuthPolicy::Invalid) {
        return Err(crate::error::AetherError::Other(
            "invalid --proxy-auth / AETHER_PROXY_AUTH (expected non-empty user:pass, max 255 bytes each)".into(),
        ));
    }
    if let Ok(raw) = crate::settings::var("AETHER_ALLOW_FROM") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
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
        assert!(cred.verify_http_proxy_auth(&good));
        assert!(!cred.verify_http_proxy_auth(bad));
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

    #[test]
    fn ssrf_blocks_metadata_ula_cgnat_zero_and_nat64_and_acl_fails_closed() {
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
}
