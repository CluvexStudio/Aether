use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::error::{AetherError, Result};
use crate::netstack::StackHandle;
use crate::routing::{Action, Host, RuleSet};
use crate::socks::SocksError;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_HTTPS: u16 = 65;

const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;

const DEFAULT_FAKEIP_BASE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
const DEFAULT_FAKEIP_PREFIX: u8 = 15;
const DEFAULT_FAKEIP_V6_BASE: u128 = 0xfc00_0000_0000_0000_0000_0000_0000_0000;
const DEFAULT_FAKEIP_V6_MASK: u128 = !0u128 << (128 - 18);
const FAKEIP_TTL_SECS: u32 = 60;
const REAL_REPLY_TTL_SECS: u32 = 120;
const FORWARD_TIMEOUT: Duration = Duration::from_secs(4);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(windows)]
fn disable_udp_connreset(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000c;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u8,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut u8,
            lp_completion_routine: *mut u8,
        ) -> i32;
    }
    let mut enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        WSAIoctl(
            sock.as_raw_socket() as usize,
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

#[cfg(not(windows))]
fn disable_udp_connreset(_sock: &UdpSocket) {}

/// Decodes an uncompressed DNS question name starting at `start`.
/// Rejects compression pointers so the question slice can be safely echoed and referenced by
/// `[0xc0, 0x0c]` in synthetic responses.
fn decode_qname_uncompressed(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = *buf.get(pos)?;
        if (len & 0xc0) != 0 {
            return None;
        }
        if len == 0 {
            if labels.is_empty() {
                return None;
            }
            let domain = labels.join(".").to_ascii_lowercase();
            // Reject control chars, CRLF, whitespace, or >253-byte names before Fake-IP/gateway use.
            if !crate::dns::valid_domain(&domain) {
                return None;
            }
            return Some((domain, pos + 1));
        }
        let next = pos.checked_add(1 + len as usize)?;
        if next > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..next]).into_owned());
        pos = next;
    }
}

struct FakeIpEntry {
    domain: String,
    gen: u64,
}

struct FakeIpState {
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, FakeIpEntry>,
    order: VecDeque<(Ipv4Addr, u64)>,
    clock: u64,
    next_offset: u32,
}

impl FakeIpState {
    fn touch(&mut self, ip: Ipv4Addr, capacity: usize) {
        self.clock = self.clock.wrapping_add(1);
        let g = self.clock;
        if let Some(entry) = self.ip_to_domain.get_mut(&ip) {
            entry.gen = g;
            self.order.push_back((ip, g));
            if self.order.len() > capacity.saturating_mul(4).max(64) {
                self.order
                    .retain(|(cand, cg)| self.ip_to_domain.get(cand).is_some_and(|e| e.gen == *cg));
            }
        }
    }
}

pub struct FakeIpPool {
    network: u32,
    mask: u32,
    usable: u32,
    capacity: usize,
    state: Mutex<FakeIpState>,
}

impl FakeIpPool {
    pub fn new(base: Ipv4Addr, prefix_len: u8, capacity: usize) -> Option<Self> {
        if !(12..=28).contains(&prefix_len) {
            return None;
        }
        let mask = u32::MAX << (32 - prefix_len);
        let network = u32::from(base) & mask;
        let total = 1u32 << (32 - prefix_len);
        let usable = total.saturating_sub(2);
        if usable < 2 {
            return None;
        }
        let cap = capacity.max(16).min(usable as usize);
        // Randomize starting offset per process epoch so restarting Aether avoids colliding
        // with stale OS/browser DNS cache entries from a previous session.
        let epoch_offset = 1 + (rand::random::<u32>() % usable);
        Some(Self {
            network,
            mask,
            usable,
            capacity: cap,
            state: Mutex::new(FakeIpState {
                domain_to_ip: HashMap::new(),
                ip_to_domain: HashMap::new(),
                order: VecDeque::new(),
                clock: 0,
                next_offset: epoch_offset,
            }),
        })
    }

    pub fn parse_cidr(raw: &str) -> Option<(Ipv4Addr, u8)> {
        let (ip_str, prefix_str) = raw.trim().split_once('/')?;
        let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        if !(12..=28).contains(&prefix) {
            return None;
        }
        Some((ip, prefix))
    }

    pub fn tier_capacity() -> usize {
        match crate::sysprofile::tuning().tier {
            crate::sysprofile::Tier::Low => 2048,
            crate::sysprofile::Tier::Medium => 8192,
            crate::sysprofile::Tier::High => 32_768,
        }
    }

    fn v4_to_fake_v6(&self, v4: Ipv4Addr) -> Ipv6Addr {
        let offset = u32::from(v4).saturating_sub(self.network) as u128;
        Ipv6Addr::from(DEFAULT_FAKEIP_V6_BASE | offset)
    }

    fn fake_v6_to_v4(&self, v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let raw = u128::from(v6);
        if (raw & DEFAULT_FAKEIP_V6_MASK) != DEFAULT_FAKEIP_V6_BASE {
            return None;
        }
        let offset = raw & !DEFAULT_FAKEIP_V6_MASK;
        if offset == 0 || offset > self.usable as u128 {
            return None;
        }
        Some(Ipv4Addr::from(self.network.wrapping_add(offset as u32)))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => (u32::from(v4) & self.mask) == self.network,
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    (u32::from(v4) & self.mask) == self.network
                } else {
                    self.fake_v6_to_v4(v6).is_some()
                }
            }
        }
    }

    pub fn assign_v6(&self, domain: &str) -> Ipv6Addr {
        let v4 = self.assign(domain);
        self.v4_to_fake_v6(v4)
    }

    pub fn assign(&self, domain: &str) -> Ipv4Addr {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&existing) = st.domain_to_ip.get(&norm) {
            st.touch(existing, self.capacity);
            return existing;
        }
        let ip = if st.ip_to_domain.len() >= self.capacity {
            let mut evicted = None;
            while let Some((cand, cg)) = st.order.pop_front() {
                if st.ip_to_domain.get(&cand).is_some_and(|e| e.gen == cg) {
                    evicted = Some(cand);
                    break;
                }
            }
            let recycled = evicted.unwrap_or_else(|| Ipv4Addr::from(self.network + 1));
            if let Some(old) = st.ip_to_domain.remove(&recycled) {
                st.domain_to_ip.remove(&old.domain);
            }
            recycled
        } else {
            let offset = st.next_offset;
            st.next_offset = if offset >= self.usable { 1 } else { offset + 1 };
            let candidate = Ipv4Addr::from(self.network + offset);
            if let Some(old) = st.ip_to_domain.remove(&candidate) {
                st.domain_to_ip.remove(&old.domain);
            }
            candidate
        };
        st.clock = st.clock.wrapping_add(1);
        let g = st.clock;
        st.domain_to_ip.insert(norm.clone(), ip);
        st.ip_to_domain.insert(ip, FakeIpEntry { domain: norm, gen: g });
        st.order.push_back((ip, g));
        ip
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        let v4 = match ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().or_else(|| self.fake_v6_to_v4(v6))?,
        };
        if (u32::from(v4) & self.mask) != self.network {
            return None;
        }
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let domain = st.ip_to_domain.get(&v4)?.domain.clone();
        st.touch(v4, self.capacity);
        Some(domain)
    }
}

static GLOBAL_FAKEIP: LazyLock<FakeIpPool> = LazyLock::new(|| {
    let (base, prefix) = crate::settings::var("AETHER_DNS_FAKEIP_CIDR")
        .ok()
        .and_then(|v| FakeIpPool::parse_cidr(&v))
        .unwrap_or((DEFAULT_FAKEIP_BASE, DEFAULT_FAKEIP_PREFIX));
    FakeIpPool::new(base, prefix, FakeIpPool::tier_capacity()).unwrap_or_else(|| {
        FakeIpPool::new(DEFAULT_FAKEIP_BASE, DEFAULT_FAKEIP_PREFIX, 4096).unwrap()
    })
});

pub fn fakeip_enabled() -> bool {
    crate::settings::flag("AETHER_DNS_FAKEIP")
}

pub fn fakeip_pool() -> &'static FakeIpPool {
    &GLOBAL_FAKEIP
}

pub fn fakeip_lookup(ip: IpAddr) -> Option<String> {
    if !fakeip_enabled() {
        return None;
    }
    GLOBAL_FAKEIP.lookup_domain(ip)
}

pub fn dns_listen_addr() -> Option<SocketAddr> {
    let raw = crate::settings::var("AETHER_DNS_LISTEN").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<SocketAddr>() {
        Ok(addr) => Some(addr),
        Err(_) => {
            log::warn!("[-] ignoring unparsable --dns-listen address: {trimmed}");
            None
        }
    }
}

pub struct BoundDnsListener {
    pub addr: SocketAddr,
    pub udp: Arc<UdpSocket>,
    pub tcp: TcpListener,
}

impl BoundDnsListener {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let udp = UdpSocket::bind(addr).await.map_err(|e| {
            AetherError::from(SocksError::Bind {
                kind: "local dns udp".into(),
                listen: addr,
                reason: e.to_string(),
            })
        })?;
        disable_udp_connreset(&udp);
        let bound = udp.local_addr()?;
        let tcp = TcpListener::bind(bound).await.map_err(|e| {
            AetherError::from(SocksError::Bind {
                kind: "local dns tcp".into(),
                listen: bound,
                reason: e.to_string(),
            })
        })?;
        Ok(Self {
            addr: bound,
            udp: Arc::new(udp),
            tcp,
        })
    }

    pub async fn bind_from_env() -> Result<Option<Self>> {
        match dns_listen_addr() {
            Some(addr) => Ok(Some(Self::bind(addr).await?)),
            None => Ok(None),
        }
    }
}

struct ParsedQuestion {
    id: u16,
    rd: bool,
    qname: String,
    qtype: u16,
    qclass: u16,
    question_end: usize,
}

fn parse_question(req: &[u8]) -> Option<ParsedQuestion> {
    if req.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([req[0], req[1]]);
    if req[2] & 0x80 != 0 {
        return None;
    }
    let rd = req[2] & 0x01 != 0;
    let qd = u16::from_be_bytes([req[4], req[5]]);
    if qd != 1 {
        return None;
    }
    let (qname, pos) = decode_qname_uncompressed(req, 12)?;
    if pos + 4 > req.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
    let qclass = u16::from_be_bytes([req[pos + 2], req[pos + 3]]);
    Some(ParsedQuestion {
        id,
        rd,
        qname,
        qtype,
        qclass,
        question_end: pos + 4,
    })
}

fn build_response(
    req: &[u8],
    q: &ParsedQuestion,
    rcode: u8,
    answers: &[(u16, u32, Vec<u8>)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + answers.len() * 32);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.push(0x80 | if q.rd { 0x01 } else { 0x00 });
    out.push(0x80 | (rcode & 0x0f));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&req[12..q.question_end]);
    for (rtype, ttl, rdata) in answers {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

fn build_formerr(req: &[u8]) -> Vec<u8> {
    let id = if req.len() >= 2 {
        [req[0], req[1]]
    } else {
        [0, 0]
    };
    vec![id[0], id[1], 0x80, RCODE_FORMERR, 0, 0, 0, 0, 0, 0, 0, 0]
}

fn is_poisoned_direct(domain: &str, ip: IpAddr) -> bool {
    crate::resolver::is_poisoned_public_ip(domain, ip)
}

async fn forward_raw_over_tunnel(
    stack: &StackHandle,
    req: &[u8],
    q: &ParsedQuestion,
) -> Option<Vec<u8>> {
    crate::resolver::forward_wire_query_global(stack, req, q.id, &q.qname, q.qtype, FORWARD_TIMEOUT)
        .await
}

async fn answer_query(
    req: &[u8],
    stack: &StackHandle,
    rules: &RuleSet,
    fakeip: Option<&FakeIpPool>,
) -> Vec<u8> {
    let Some(q) = parse_question(req) else {
        return build_formerr(req);
    };
    if q.qclass != 1 {
        return build_response(req, &q, RCODE_NOERROR, &[]);
    }

    match rules.decide(Host::Domain(&q.qname), 53) {
        Action::Block => {
            return build_response(req, &q, RCODE_NXDOMAIN, &[]);
        }
        Action::Direct => {
            if !matches!(q.qtype, QTYPE_A | QTYPE_AAAA) {
                return build_response(req, &q, RCODE_NOERROR, &[]);
            }
            return match tokio::net::lookup_host((q.qname.as_str(), 0)).await {
                Ok(found) => {
                    let mut recs = Vec::new();
                    for addr in found {
                        if is_poisoned_direct(&q.qname, addr.ip()) {
                            continue;
                        }
                        match (q.qtype, addr.ip()) {
                            (QTYPE_A, IpAddr::V4(v4)) => {
                                recs.push((QTYPE_A, REAL_REPLY_TTL_SECS, v4.octets().to_vec()));
                            }
                            (QTYPE_AAAA, IpAddr::V6(v6)) => {
                                recs.push((QTYPE_AAAA, REAL_REPLY_TTL_SECS, v6.octets().to_vec()));
                            }
                            _ => {}
                        }
                    }
                    build_response(req, &q, RCODE_NOERROR, &recs)
                }
                Err(_) => build_response(req, &q, RCODE_SERVFAIL, &[]),
            };
        }
        Action::Proxy => {}
    }

    if let Some(pool) = fakeip {
        if q.qtype == QTYPE_A {
            let fake = pool.assign(&q.qname);
            return build_response(
                req,
                &q,
                RCODE_NOERROR,
                &[(QTYPE_A, FAKEIP_TTL_SECS, fake.octets().to_vec())],
            );
        }
        if q.qtype == QTYPE_AAAA {
            let fake_v6 = pool.assign_v6(&q.qname);
            return build_response(
                req,
                &q,
                RCODE_NOERROR,
                &[(QTYPE_AAAA, FAKEIP_TTL_SECS, fake_v6.octets().to_vec())],
            );
        }
        if q.qtype == QTYPE_HTTPS {
            return build_response(req, &q, RCODE_NOERROR, &[]);
        }
    }

    if q.qtype == QTYPE_A {
        match crate::socks::dns_resolve(stack, &q.qname).await {
            Ok(IpAddr::V4(v4)) => {
                return build_response(
                    req,
                    &q,
                    RCODE_NOERROR,
                    &[(QTYPE_A, REAL_REPLY_TTL_SECS, v4.octets().to_vec())],
                );
            }
            Err(AetherError::Socks(SocksError::NoSuchName(_))) => {
                return build_response(req, &q, RCODE_NXDOMAIN, &[]);
            }
            Err(AetherError::Socks(SocksError::NoRecord(_))) => {
                return build_response(req, &q, RCODE_NOERROR, &[]);
            }
            Ok(IpAddr::V6(_)) | Err(_) => {}
        }
    }

    match forward_raw_over_tunnel(stack, req, &q).await {
        Some(raw) => raw,
        None => build_response(req, &q, RCODE_SERVFAIL, &[]),
    }
}

async fn handle_tcp_dns_client(
    mut stream: TcpStream,
    stack: StackHandle,
    rules: Arc<RuleSet>,
    use_fakeip: bool,
) {
    let mut len_buf = [0u8; 2];
    while tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if !(12..=4096).contains(&qlen) {
            break;
        }
        let mut req = vec![0u8; qlen];
        if !tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut req))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            break;
        }
        let fakeip = use_fakeip.then_some(fakeip_pool());
        let resp = answer_query(&req, &stack, &rules, fakeip).await;
        let Ok(rlen) = u16::try_from(resp.len()) else {
            break;
        };
        let mut framed = Vec::with_capacity(2 + resp.len());
        framed.extend_from_slice(&rlen.to_be_bytes());
        framed.extend_from_slice(&resp);
        if !tokio::time::timeout(TCP_IO_TIMEOUT, stream.write_all(&framed))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            break;
        }
    }
}

fn dns_client_allowed(peer: IpAddr) -> bool {
    let Ok(raw) = crate::settings::var("AETHER_ALLOW_FROM") else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let ip = match peer {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    for token in trimmed.split([',', ';', ' ']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let net = token
            .parse::<ipnet::IpNet>()
            .ok()
            .or_else(|| token.parse::<IpAddr>().ok().map(ipnet::IpNet::from));
        if net.is_some_and(|n| n.contains(&ip)) {
            return true;
        }
    }
    false
}

pub async fn serve(listener: &BoundDnsListener, stack: StackHandle) -> Result<()> {
    let use_fakeip = fakeip_enabled();
    crate::socks::warn_if_world_reachable("local dns", listener.addr);
    log::info!(
        "[+] local dns server listening on {} (udp+tcp, fakeip={})",
        listener.addr,
        if use_fakeip { "on" } else { "off" }
    );
    let rules = Arc::new(RuleSet::from_env());
    let udp_limit = Arc::new(Semaphore::new(256));
    let tcp_limit = Arc::new(Semaphore::new(64));
    let mut udp_buf = vec![0u8; 4096];

    loop {
        tokio::select! {
            r = listener.udp.recv_from(&mut udp_buf) => {
                let (n, peer) = match r {
                    Ok(v) => v,
                    Err(e) if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                    ) => continue,
                    Err(e) => {
                        log::debug!("[dns] udp recv error: {e}");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                if n < 12 || !dns_client_allowed(peer.ip()) {
                    continue;
                }
                let Ok(permit) = Arc::clone(&udp_limit).try_acquire_owned() else {
                    continue;
                };
                let packet = udp_buf[..n].to_vec();
                let udp = Arc::clone(&listener.udp);
                let st = stack.clone();
                let rl = Arc::clone(&rules);
                tokio::spawn(async move {
                    let _permit = permit;
                    let fakeip = use_fakeip.then_some(fakeip_pool());
                    let resp = answer_query(&packet, &st, &rl, fakeip).await;
                    let _ = udp.send_to(&resp, peer).await;
                });
            }
            accepted = listener.tcp.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        log::debug!("[dns] tcp accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if !dns_client_allowed(peer.ip()) {
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&tcp_limit).try_acquire_owned() else {
                    continue;
                };
                let st = stack.clone();
                let rl = Arc::clone(&rules);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tcp_dns_client(stream, st, rl, use_fakeip).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_pool_assigns_deterministically_evicts_true_lru_and_reverse_looks_up() {
        let pool = FakeIpPool::new(Ipv4Addr::new(198, 18, 0, 0), 24, 16).unwrap();
        let ip_hot = pool.assign("Example.COM.");
        let ip_hot_again = pool.assign("example.com");
        assert_eq!(ip_hot, ip_hot_again);
        let ip_cold = pool.assign("cold.example");
        assert!(pool.contains(IpAddr::V4(ip_hot)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip_hot)).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            pool.lookup_domain(IpAddr::V6(ip_hot.to_ipv6_mapped()))
                .as_deref(),
            Some("example.com")
        );
        assert!(pool.lookup_domain("1.1.1.1".parse().unwrap()).is_none());

        // Fill remaining 14 slots, then touch ip_hot before triggering 1 eviction:
        // ip_cold must be evicted while ip_hot stays mapped to example.com.
        for idx in 0..14 {
            let _ = pool.assign(&format!("fill-{idx}.example"));
        }
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip_hot)).as_deref(),
            Some("example.com")
        );
        let recycled = pool.assign("newcomer.example");
        assert_eq!(recycled, ip_cold, "least-recently-used entry must be evicted");
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip_hot)).as_deref(),
            Some("example.com"),
            "recently accessed domain must not be evicted"
        );

        assert_eq!(
            FakeIpPool::parse_cidr("198.18.0.0/15"),
            Some((Ipv4Addr::new(198, 18, 0, 0), 15))
        );
        assert!(FakeIpPool::parse_cidr("198.18.0.0/8").is_none());
        assert!(FakeIpPool::parse_cidr("not-a-cidr").is_none());
    }

    #[test]
    fn question_parser_rejects_empty_qname_and_compression_pointers_and_private_direct_allowed() {
        // Empty root QNAME (0x00)
        let empty_q = [0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        assert!(parse_question(&empty_q).is_none());

        // Compressed QNAME pointer in question section (0xc0 0x0c)
        let ptr_q = [0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1];
        assert!(parse_question(&ptr_q).is_none());

        // Legitimate private IP on --route-direct must not be treated as poisoned,
        // while 10.10.34.x sinkhole and 0.0.0.0 are rejected.
        assert!(!is_poisoned_direct("corp.internal", "192.168.1.50".parse().unwrap()));
        assert!(!is_poisoned_direct("intranet.example", "10.0.0.5".parse().unwrap()));
        assert!(is_poisoned_direct("blocked.example", "10.10.34.35".parse().unwrap()));
        assert!(is_poisoned_direct("blocked.example", "0.0.0.0".parse().unwrap()));

        // QNAME labels with CRLF/HTTP injection or >253 total length must be rejected.
        let bad_label = b"evil.com\r\nX-Injected: 1";
        let mut crlf_q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        crlf_q.push(bad_label.len() as u8);
        crlf_q.extend_from_slice(bad_label);
        crlf_q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(
            parse_question(&crlf_q).is_none(),
            "CRLF-injected QNAME must be rejected before Fake-IP allocation"
        );

        let mut long_q = vec![0x12, 0x35, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..5 {
            long_q.push(60);
            long_q.extend_from_slice(&[b'a'; 60]);
        }
        long_q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(
            parse_question(&long_q).is_none(),
            "QNAME exceeding 253 bytes must be rejected"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_dns_enforces_allow_from_acl_on_udp_and_tcp() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_DNS_FAKEIP", "1");
        crate::settings::set("AETHER_ALLOW_FROM", "10.99.0.0/16");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(8);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(8);
        let stack = crate::netstack::spawn(
            "172.16.0.2",
            "2606:4700:110:8a36::1",
            1280,
            stack_in,
            stack_out,
        )
        .unwrap();
        let _keep = to_stack;

        let listener = BoundDnsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.addr;
        let server_task = tokio::spawn(async move {
            let _ = serve(&listener, stack).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (q, _) = crate::dns::build_query("denied.example.com", QTYPE_A);
        client.send_to(&q, addr).await.unwrap();
        let mut buf = [0u8; 256];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), client.recv_from(&mut buf))
                .await
                .is_err(),
            "unauthorized UDP client must be dropped by AETHER_ALLOW_FROM"
        );

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let mut framed = Vec::with_capacity(2 + q.len());
        framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q);
        let _ = tcp.write_all(&framed).await;
        let mut rbuf = [0u8; 2];
        let tcp_res = tokio::time::timeout(Duration::from_millis(300), tcp.read_exact(&mut rbuf)).await;
        assert!(
            matches!(tcp_res, Ok(Err(_)) | Err(_)),
            "unauthorized TCP client must be closed by AETHER_ALLOW_FROM"
        );

        server_task.abort();
        crate::settings::remove("AETHER_DNS_FAKEIP");
        crate::settings::remove("AETHER_ALLOW_FROM");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_dns_server_serves_udp_and_tcp_fakeip_https_and_block_rules() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_DNS_FAKEIP", "1");
        crate::settings::set("AETHER_ROUTE_BLOCK", "blocked.test");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn(
            "172.16.0.2",
            "2606:4700:110:8a36::1",
            1280,
            stack_in,
            stack_out,
        )
        .unwrap();
        let _keep = to_stack;

        let listener = BoundDnsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.addr;
        let server_task = tokio::spawn(async move {
            let _ = serve(&listener, stack).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (q_fake, id_fake) = crate::dns::build_query("service.example.com", QTYPE_A);
        client.send_to(&q_fake, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), id_fake);
        assert_eq!(buf[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        let assigned = Ipv4Addr::new(buf[n - 4], buf[n - 3], buf[n - 2], buf[n - 1]);
        assert!(fakeip_pool().contains(IpAddr::V4(assigned)));
        assert_eq!(
            fakeip_lookup(IpAddr::V4(assigned)).as_deref(),
            Some("service.example.com")
        );

        // AAAA under Fake-IP returns a synthetic fc00::/18 FakeIPv6 that reverse-maps cleanly.
        let (q_aaaa, id_aaaa) = crate::dns::build_query("service.example.com", QTYPE_AAAA);
        client.send_to(&q_aaaa, addr).await.unwrap();
        let (n_6, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), id_aaaa);
        assert_eq!(buf[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        let mut v6_octets = [0u8; 16];
        v6_octets.copy_from_slice(&buf[n_6 - 16..n_6]);
        let assigned_v6 = Ipv6Addr::from(v6_octets);
        assert!(fakeip_pool().contains(IpAddr::V6(assigned_v6)));
        assert_eq!(
            fakeip_lookup(IpAddr::V6(assigned_v6)).as_deref(),
            Some("service.example.com")
        );

        // HTTPS (type 65) under Fake-IP returns empty NOERROR rather than leaking real hints.
        let (q_https, id_https) = crate::dns::build_query("service.example.com", QTYPE_HTTPS);
        client.send_to(&q_https, addr).await.unwrap();
        let (n_h, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n_h >= 12);
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), id_https);
        assert_eq!(buf[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let (q_block, id_block) = crate::dns::build_query("ads.blocked.test", QTYPE_A);
        let mut framed = Vec::with_capacity(2 + q_block.len());
        framed.extend_from_slice(&(q_block.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q_block);
        tcp.write_all(&framed).await.unwrap();
        let mut rlen = [0u8; 2];
        tcp.read_exact(&mut rlen).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(rlen) as usize];
        tcp.read_exact(&mut resp).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), id_block);
        assert_eq!(resp[3] & 0x0f, RCODE_NXDOMAIN);

        server_task.abort();
        crate::settings::remove("AETHER_DNS_FAKEIP");
        crate::settings::remove("AETHER_ROUTE_BLOCK");
    }

    #[tokio::test]
    async fn cli_flags_and_question_parser_fuzz_5000_inputs_never_panic() {
        let _options = crate::tls::hold_options().await;
        assert_eq!(
            crate::cli::parse_args(vec![
                "--dns-listen".into(),
                "127.0.0.1:5353".into(),
                "--dns-fakeip".into(),
                "--dns-fakeip-cidr".into(),
                "198.18.0.0/15".into(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(dns_listen_addr(), Some("127.0.0.1:5353".parse().unwrap()));
        assert!(fakeip_enabled());
        crate::settings::remove("AETHER_DNS_LISTEN");
        crate::settings::remove("AETHER_DNS_FAKEIP");
        crate::settings::remove("AETHER_DNS_FAKEIP_CIDR");

        let mut state: u64 = 0x57c6_5000_dead_beef;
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
            let _ = parse_question(&buf);
        }
    }
}
