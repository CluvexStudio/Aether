use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use octets::OctetsMut;
use parking_lot::Mutex;
use quiche::h3;
use quiche::h3::NameValue;
use rand::{Rng, RngExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::consts;
use crate::error::{AetherError, Result};
use crate::masque::{self, CapsuleParser};
use crate::masque_h2::{self, H2TunnelConfig};
use crate::opener::KeptOpen;
use crate::quic::{self, AssignedAddr, Control, Internals, TunnelConfig};
use crate::tls::{self, TlsParams};
use crate::upstream::Upstream;

const H2_STARTUP_TIMEOUT: Duration = Duration::from_secs(12);
const OUTER_STARTUP_TIMEOUT: Duration = Duration::from_secs(12);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MIGRATE_TIMEOUT: Duration = Duration::from_secs(10);
const MIGRATE_TRY: Duration = Duration::from_millis(1600);
const SETTLE_TIME: Duration = Duration::from_millis(1200);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const BOOTSTRAP_BUDGET: Duration = Duration::from_secs(120);
const MAX_NET_BATCH: usize = 64;
const MAX_OUTBOUND_BATCH: usize = 64;
const MAX_PENDING_OUTBOUND: usize = 256;
const MAX_PENDING_INBOUND: usize = 512;
const BACKPRESSURE_WAKE: Duration = Duration::from_millis(2);

fn jittered_pad_target(max_dgram: usize) -> usize {
    let hi = max_dgram.saturating_sub(4).min(1150);
    let lo = hi.saturating_sub(64).max(1060.min(hi));
    if hi > lo {
        rand::rng().random_range(lo..=hi)
    } else {
        hi
    }
}

struct ReaderSlot {
    handle: tokio::task::JoinHandle<()>,
    _detour: crate::upstream::DetourGuard,
}

impl Drop for ReaderSlot {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn spawn_direct_reader(
    sock: Arc<UdpSocket>,
    actual_local: SocketAddr,
    net_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut transient_errors = 0u32;
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, observed)) => {
                    transient_errors = 0;
                    let from = crate::upstream::real_source(actual_local, observed);
                    if net_tx.send((from, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                    let mut drained = 1usize;
                    while drained < MAX_NET_BATCH {
                        match sock.try_recv_from(&mut buf) {
                            Ok((n2, obs2)) => {
                                let from2 = crate::upstream::real_source(actual_local, obs2);
                                if net_tx.send((from2, buf[..n2].to_vec())).await.is_err() {
                                    return;
                                }
                                drained += 1;
                            }
                            Err(_) => break,
                        }
                    }
                }
                Err(e)
                    if crate::egress::is_transient_socket_error(&e)
                        && transient_errors < crate::egress::MAX_TRANSIENT_RECV_ERRORS =>
                {
                    transient_errors += 1;
                    tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                }
                Err(_) => break,
            }
        }
    })
}

#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    #[error("--handshake-via: {0} is neither a two-letter region such as DE, nor nat64, nor a socks5:// or http:// proxy")]
    BadValue(String),
    #[error("--handshake-via: the proxy URL could not be read")]
    BadProxy,
    #[error("--handshake-via nat64: takes countries such as DE,NL,FI,GB or IPv6 /96 prefixes, not '{0}'")]
    BadNat64(String),
    #[error("--handshake-via nat64: none of the configured NAT64 gateways are accepted by --exit-loc")]
    NoMatchingNat64,
    #[error("--handshake-via hands an HTTP/3 connection over to this line, so it does not work with --h2, --tor-reverse or --psiphon-reverse")]
    NeedsHttp3,
    #[error("--handshake-via hands an HTTP/3 connection over to this line, and {0} has none; use it with --masque, --gool or --mim")]
    NoHttp3Hop(String),
    #[error("--handshake-via with a proxy does not combine with --upstream, which the helper would be dialled around")]
    ProxyWithUpstream,
    #[error("--handshake-via with a region starts psiphon there: {0}")]
    NoPsiphon(String),
    #[error("--handshake-via needs an IPv4 gateway, and {0} is IPv6")]
    Ipv6Peer(SocketAddr),
    #[error("--handshake-via needs IPv4 gateways, so it does not work with -6")]
    Ipv6Only,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Via {
    Region(String),
    Proxy(String),
    Nat64(Vec<crate::nat64::Prefix>),
}

impl std::fmt::Display for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Via::Region(code) => f.write_str(code),
            Via::Proxy(_) => f.write_str("the proxy"),
            Via::Nat64(_) => f.write_str("a NAT64"),
        }
    }
}

fn parse(value: &str) -> std::result::Result<Option<Via>, HandoffError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let (word, spec) = value.split_once(':').unwrap_or((value, ""));
    if word.eq_ignore_ascii_case("nat64") && !spec.starts_with("//") {
        return crate::nat64::for_handshake(spec)
            .map(|prefixes| Some(Via::Nat64(prefixes)))
            .map_err(|_| HandoffError::BadNat64(spec.to_string()));
    }
    if value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(Some(Via::Region(value.to_ascii_uppercase())));
    }
    if Upstream::parse(value).is_ok() {
        return Ok(Some(Via::Proxy(value.to_string())));
    }
    if value.contains("://") || value.contains('@') {
        return Err(HandoffError::BadProxy);
    }
    Err(HandoffError::BadValue(value.to_string()))
}

pub(crate) fn via() -> Option<Via> {
    parse(&crate::settings::var("AETHER_HANDSHAKE_VIA").unwrap_or_default())
        .ok()
        .flatten()
}

pub(crate) fn enabled_for_hop(outer_hop: bool) -> bool {
    outer_hop && via().is_some()
}

pub(crate) fn takes(peer: &SocketAddr) -> bool {
    peer.is_ipv4() || via().is_none()
}

pub(crate) fn startup_budget(default: Duration) -> Duration {
    let helper = match via() {
        Some(Via::Region(_)) => crate::psiphon::ready_timeout(),
        Some(Via::Proxy(_) | Via::Nat64(_)) => Duration::ZERO,
        None => return default,
    };
    default.max(helper + BOOTSTRAP_BUDGET) + backoff()
}

pub(crate) fn check_setting() -> Result<()> {
    let Some(via) = parse(&crate::settings::var("AETHER_HANDSHAKE_VIA").unwrap_or_default())?
    else {
        return Ok(());
    };
    if masque_h2::enabled() {
        return Err(HandoffError::NeedsHttp3.into());
    }
    match &via {
        Via::Proxy(_) if crate::upstream::configured().is_some() => {
            return Err(HandoffError::ProxyWithUpstream.into());
        }
        Via::Region(_) if crate::psiphon::binary().is_none() => {
            return Err(HandoffError::NoPsiphon(crate::psiphon::install_hint()).into());
        }
        Via::Region(code)
            if crate::settings::var("AETHER_EXIT_LOC").is_err() && !crate::nat64::named()? =>
        {
            crate::settings::set("AETHER_EXIT_LOC", code);
        }
        _ => {}
    }
    let named = crate::settings::var("AETHER_PEER")
        .ok()
        .and_then(|peer| peer.trim().parse::<SocketAddr>().ok());
    let outer = crate::modes::endpoints::mim_endpoints_from_env()?.outer;
    if let Some(peer) = named.into_iter().chain(outer).find(SocketAddr::is_ipv6) {
        return Err(HandoffError::Ipv6Peer(peer).into());
    }
    let ip = crate::settings::var("AETHER_IP").unwrap_or_default();
    if crate::prober::IpScan::parse(&ip) == crate::prober::IpScan::V6 {
        return Err(HandoffError::Ipv6Only.into());
    }
    crate::settings::set("AETHER_IP", "v4");
    if crate::settings::var("AETHER_MASQUE_HTTP2").is_err() {
        crate::settings::set("AETHER_MASQUE_HTTP2", "0");
    }
    Ok(())
}

pub(crate) fn check_protocol(label: &str, carries_masque: bool) -> Result<()> {
    if via().is_none() {
        return Ok(());
    }
    if !carries_masque {
        return Err(HandoffError::NoHttp3Hop(label.to_string()).into());
    }
    if crate::tor::mode() == crate::tor::Mode::Reverse
        || crate::psiphon::mode() == crate::psiphon::Mode::Reverse
    {
        return Err(HandoffError::NeedsHttp3.into());
    }
    Ok(())
}

struct Helper {
    upstream: Upstream,
    psiphon: crate::psiphon::Running,
    carrier: Option<Carrier>,
}

impl Helper {
    fn alive(&mut self) -> bool {
        self.psiphon.alive()
            && self
                .carrier
                .as_ref()
                .is_none_or(|carrier| !carrier.tunnel.is_finished())
    }
}

struct Carrier {
    url: String,
    stack: crate::netstack::StackHandle,
    tunnel: tokio::task::AbortHandle,
    _ctrl: mpsc::Sender<Control>,
    _tasks: crate::relay::TaskGuard,
}

fn helper_slot() -> &'static tokio::sync::Mutex<Option<Helper>> {
    static SLOT: std::sync::OnceLock<tokio::sync::Mutex<Option<Helper>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| tokio::sync::Mutex::new(None))
}

pub(crate) struct Session(());

pub(crate) fn session() -> Session {
    Session(())
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut held) = helper_slot().try_lock() {
            held.take();
        }
    }
}

static FAILURES: AtomicU32 = AtomicU32::new(0);
static BEFORE_THE_MOVE: AtomicU32 = AtomicU32::new(0);
static LAST_BOOTSTRAP: Mutex<Option<SocketAddr>> = Mutex::new(None);

pub(crate) fn forget() {
    FAILURES.store(0, Ordering::Relaxed);
    BEFORE_THE_MOVE.store(0, Ordering::Relaxed);
    *LAST_BOOTSTRAP.lock() = None;
}

pub(crate) async fn exit_refused() {
    if via().is_some() {
        let before = BEFORE_THE_MOVE.load(Ordering::Relaxed);
        FAILURES.store(before.saturating_add(1), Ordering::Relaxed);
        helper_slot().lock().await.take();
    }
}

fn backoff() -> Duration {
    match FAILURES.load(Ordering::Relaxed) {
        0 => Duration::ZERO,
        failures => Duration::from_secs(5u64 << (failures - 1).min(4)).min(MAX_BACKOFF),
    }
}

async fn wait_before_retry(via: &Via) {
    let wait = backoff();
    if wait.is_zero() {
        return;
    }
    if FAILURES.load(Ordering::Relaxed) == 2 {
        log::warn!(
            "[-] [handoff] two tries through {via} came to nothing; the helper may reach another Cloudflare node than this line does, or leave from another country than asked, and another region may work"
        );
    }
    log::info!("[*] [handoff] trying again in {}s", wait.as_secs());
    tokio::time::sleep(wait).await;
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    let id: u16 = rand::rng().random();
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let mut ucsum = ip_checksum(&pseudo);
    if ucsum == 0 {
        ucsum = 0xffff;
    }
    pkt[26..28].copy_from_slice(&ucsum.to_be_bytes());
    pkt
}

fn parse_ipv4_udp(pkt: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, &[u8])> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    if udp_len < 8 || pkt.len() < ihl + udp_len {
        return None;
    }
    Some((
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        &pkt[ihl + 8..ihl + udp_len],
    ))
}

fn build_padded_dns_probe(local_v4: Ipv4Addr, target_ip_len: usize) -> Vec<u8> {
    let mut dns = Vec::with_capacity(target_ip_len);
    let tx_id: u16 = rand::rng().random();
    dns.extend_from_slice(&tx_id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    dns.push(10);
    dns.extend_from_slice(b"cloudflare");
    dns.push(3);
    dns.extend_from_slice(b"com");
    dns.push(0);
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let min_opt_overhead = 15usize;
    let max_udp_payload = target_ip_len.saturating_sub(28);
    let pad_bytes = max_udp_payload.saturating_sub(dns.len() + min_opt_overhead);
    let rdlen = (4 + pad_bytes) as u16;
    dns.push(0x00);
    dns.extend_from_slice(&41u16.to_be_bytes());
    dns.extend_from_slice(&1232u16.to_be_bytes());
    dns.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    dns.extend_from_slice(&rdlen.to_be_bytes());
    dns.extend_from_slice(&12u16.to_be_bytes());
    dns.extend_from_slice(&(pad_bytes as u16).to_be_bytes());
    dns.resize(dns.len() + pad_bytes, 0);

    let src_port = 40_000 + (rand::rng().random::<u16>() % 20_000);
    build_ipv4_udp(local_v4, src_port, Ipv4Addr::new(1, 1, 1, 1), 53, &dns)
}

fn encode_ip_datagram_into(stream_id: u64, ip_packet: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let qsid = masque::quarter_stream_id(stream_id);
    let ctx = consts::CONNECT_IP_CONTEXT_ID;
    let total = octets::varint_len(qsid) + octets::varint_len(ctx) + ip_packet.len();
    out.resize(total, 0);
    let mut b = OctetsMut::with_slice(out);
    b.put_varint(qsid)
        .map_err(|e| AetherError::Masque(format!("dgram encode: {e:?}")))?;
    b.put_varint(ctx)
        .map_err(|e| AetherError::Masque(format!("dgram encode: {e:?}")))?;
    b.put_bytes(ip_packet)
        .map_err(|e| AetherError::Masque(format!("dgram encode: {e:?}")))?;
    Ok(())
}

async fn bind_direct_udp(peer: SocketAddr) -> Result<UdpSocket> {
    quic::bind_udp_fast(quic::bind_addr_for(&peer)).await
}

struct BootstrapH2 {
    _carrier: Option<Carrier>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Control>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl BootstrapH2 {
    async fn close_gracefully(mut self) {
        let _ = self.ctrl_tx.try_send(Control::Close);
        let _ = tokio::time::timeout(Duration::from_millis(250), &mut self.task).await;
        self.task.abort();
    }
}

impl Drop for BootstrapH2 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct BootstrapUdp {
    _carrier: Option<Carrier>,
    tunnel: crate::netstack::UdpConn,
    target: SocketAddr,
}

impl BootstrapUdp {
    async fn close_gracefully(self) {
        self.tunnel.close().await;
    }
}

enum BootstrapLink {
    H2(BootstrapH2),
    RawUdp(BootstrapUdp),
}

impl BootstrapLink {
    fn max_tx_len(&self, datagram: usize) -> usize {
        match self {
            Self::H2(_) => datagram,
            // IPv6 (40B) + UDP (8B) inside a 1280B carrier MTU leaves 1232B per QUIC packet.
            Self::RawUdp(_) => datagram.min(1232),
        }
    }

    async fn send_quic(
        &self,
        local_ipv4: Ipv4Addr,
        inner_port: u16,
        peer_v4: Ipv4Addr,
        peer_port: u16,
        payload: &[u8],
    ) -> bool {
        match self {
            Self::H2(h2) => {
                let ip_pkt = build_ipv4_udp(local_ipv4, inner_port, peer_v4, peer_port, payload);
                h2.outbound_tx.send(ip_pkt).await.is_ok()
            }
            Self::RawUdp(udp) => udp
                .tunnel
                .send_to(udp.target, payload.to_vec())
                .await
                .is_ok(),
        }
    }

    async fn recv_quic(
        &mut self,
        peer_v4: Ipv4Addr,
        peer_port: u16,
        inner_port: u16,
    ) -> Option<Vec<u8>> {
        match self {
            Self::H2(h2) => loop {
                let ip_pkt = h2.inbound_rx.recv().await?;
                if let Some((src, sp, _, dp, payload)) = parse_ipv4_udp(&ip_pkt) {
                    if src == peer_v4 && sp == peer_port && dp == inner_port {
                        return Some(payload.to_vec());
                    }
                }
            },
            Self::RawUdp(udp) => loop {
                let (src, payload) = udp.tunnel.from_stack.recv().await?;
                if src == udp.target {
                    return Some(payload);
                }
            },
        }
    }

    async fn close_gracefully(self) {
        match self {
            Self::H2(h2) => h2.close_gracefully().await,
            Self::RawUdp(udp) => udp.close_gracefully().await,
        }
    }
}

async fn open_carrier(cfg: &TunnelConfig) -> Result<Carrier> {
    let mut tasks = crate::relay::TaskGuard::new();
    let (chans, internals) = quic::channels();
    let quic::Channels {
        outbound_tx,
        inbound_rx,
        ctrl_tx,
    } = chans;
    let (outer_ready_tx, outer_ready_rx) = oneshot::channel();
    let outer_cfg = TunnelConfig {
        peer: cfg.peer,
        sni: cfg.sni.clone(),
        authority: cfg.authority.clone(),
        path: cfg.path.clone(),
        cert_pem: cfg.cert_pem.clone(),
        key_pem: cfg.key_pem.clone(),
        ech_config_list: cfg.ech_config_list.clone(),
        noize: cfg.noize.clone(),
        local_ipv4: cfg.local_ipv4,
        quiet: true,
        max_datagram: cfg.max_datagram,
        opener: cfg.opener,
    };
    let stack = crate::netstack::spawn(
        &format!("{}/32", cfg.local_ipv4),
        "2606:4700:110::2/128",
        1280,
        inbound_rx,
        outbound_tx,
    )?;
    let (addr_tx, mut addr_rx) = mpsc::channel::<AssignedAddr>(8);
    let bridge_stack = stack.clone();
    let addr_task = tokio::spawn(async move {
        while let Some(a) = addr_rx.recv().await {
            match a.ip {
                IpAddr::V4(v4) => {
                    let _ = bridge_stack.set_addrs(Some((v4, a.prefix)), None).await;
                }
                IpAddr::V6(v6) => {
                    let _ = bridge_stack.set_addrs(None, Some((v6, a.prefix))).await;
                }
            }
        }
    });
    tasks.push(addr_task.abort_handle());
    let outer_task = tokio::spawn(quic::run(
        outer_cfg,
        internals,
        Some(addr_tx),
        Some(outer_ready_tx),
    ));
    let tunnel = outer_task.abort_handle();
    tasks.push(outer_task.abort_handle());
    tokio::time::timeout(OUTER_STARTUP_TIMEOUT, outer_ready_rx)
        .await
        .map_err(|_| {
            AetherError::Masque(format!(
                "handoff: the tunnel to {} that psiphon would start through timed out",
                cfg.peer
            ))
        })?
        .map_err(|_| {
            AetherError::Masque(format!(
                "handoff: the tunnel to {} that psiphon would start through carried no data",
                cfg.peer
            ))
        })?;
    let listener = crate::socks::bind_listener(
        "handoff socks5",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "--handshake-via",
    )
    .await?;
    let outer_addr = listener.local_addr()?;
    let served = stack.clone();
    let socks_task = tokio::spawn(async move {
        let _ = crate::socks::serve_own(listener, served).await;
    });
    tasks.push(socks_task.abort_handle());
    Ok(Carrier {
        url: format!("socks5://{outer_addr}"),
        stack,
        tunnel,
        _ctrl: ctrl_tx,
        _tasks: tasks,
    })
}

async fn open_region_helper(cfg: &TunnelConfig, region: &str) -> Result<Helper> {
    let (psiphon_upstream, carrier) = match crate::upstream::configured() {
        Some(existing) => (Some(existing.psiphon_url()), None),
        None => match open_carrier(cfg).await {
            Ok(carrier) => (Some(carrier.url.clone()), Some(carrier)),
            Err(error) => {
                log::warn!("[-] {error}; psiphon starts straight from this line instead");
                (None, None)
            }
        },
    };

    let base = crate::settings::var("AETHER_CONFIG").unwrap_or_else(|_| "aether.toml".to_string());
    let state = crate::psiphon::state_dir(&base).join("handshake");
    log::info!("[*] [handoff] starting psiphon in {region} for the handshake");
    let running = crate::psiphon::start_for_region(&state, psiphon_upstream, region).await?;
    let address = crate::socks::dialable(running.socks);
    let upstream = Upstream::parse(&format!("socks5://{address}"))?;
    log::info!("[+] [handoff] psiphon in {region} is up on {address}");
    Ok(Helper {
        upstream,
        psiphon: running,
        carrier,
    })
}

async fn helper_upstream(cfg: &TunnelConfig, via: &Via) -> Result<Upstream> {
    match via {
        Via::Nat64(_) => Err(AetherError::Masque(
            "handoff: a NAT64 is not a helper to dial".into(),
        )),
        Via::Proxy(raw) => Upstream::parse(raw),
        Via::Region(region) => {
            let mut held = helper_slot().lock().await;
            if let Some(helper) = held.as_mut() {
                if helper.alive() {
                    return Ok(helper.upstream.clone());
                }
                log::warn!("[-] [handoff] psiphon in {region} is gone; starting another");
                held.take();
            }
            let helper = open_region_helper(cfg, region).await?;
            let upstream = helper.upstream.clone();
            *held = Some(helper);
            Ok(upstream)
        }
    }
}

struct Route {
    upstream: Option<Upstream>,
    candidates: Vec<SocketAddr>,
    carrier: Option<Carrier>,
}

fn edge_candidates(peer: IpAddr, ports: &[u16]) -> Vec<SocketAddr> {
    let fallback: IpAddr = "162.159.199.2".parse().expect("a static edge");
    let mut candidates = Vec::new();
    for &port in ports {
        for ip in [peer, fallback] {
            let candidate = SocketAddr::new(ip, port);
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

fn nat64_candidates(
    prefixes: &[crate::nat64::Prefix],
    peer: Ipv4Addr,
    turn: usize,
) -> Vec<SocketAddr> {
    let mut prefixes = prefixes.to_vec();
    if !prefixes.is_empty() {
        let len = prefixes.len();
        prefixes.rotate_left(turn % len);
    }
    let edges = edge_candidates(IpAddr::V4(peer), &[443]);
    prefixes
        .iter()
        .flat_map(|prefix| {
            edges.iter().filter_map(|edge| match edge.ip() {
                IpAddr::V4(ip) => Some(SocketAddr::new(IpAddr::V6(prefix.embed(ip)), edge.port())),
                IpAddr::V6(_) => None,
            })
        })
        .collect()
}

fn promote_last_bootstrap(last: Option<SocketAddr>, mut planned: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if let Some(saved) = last {
        if let Some(pos) = planned.iter().position(|&c| c == saved) {
            let item = planned.remove(pos);
            planned.insert(0, item);
        }
    }
    planned
}

async fn answering_nat64(
    stack: &crate::netstack::StackHandle,
    prefixes: Vec<crate::nat64::Prefix>,
) -> Vec<crate::nat64::Prefix> {
    let probes = prefixes
        .iter()
        .map(|prefix| crate::nat64::answers(stack, prefix));
    let answers = futures::future::join_all(probes).await;
    prefixes
        .into_iter()
        .zip(answers)
        .filter_map(|(prefix, answered)| {
            if !answered {
                log::info!("[-] [handoff] the NAT64 {prefix} does not answer, leaving it out");
            }
            answered.then_some(prefix)
        })
        .collect()
}

async fn answering_nat64_udp(
    stack: &crate::netstack::StackHandle,
    prefixes: Vec<crate::nat64::Prefix>,
    target_v4: Ipv4Addr,
    port: u16,
) -> Vec<crate::nat64::Prefix> {
    let probes = prefixes
        .iter()
        .map(|prefix| crate::nat64::answers_udp(stack, prefix, target_v4, port));
    let answers = futures::future::join_all(probes).await;
    prefixes
        .into_iter()
        .zip(answers)
        .filter_map(|(prefix, answered)| {
            if !answered {
                log::info!(
                    "[-] [handoff] the NAT64 {prefix} does not answer UDP, leaving it out"
                );
            }
            answered.then_some(prefix)
        })
        .collect()
}

async fn nat64_route(cfg: &TunnelConfig, prefixes: &[crate::nat64::Prefix]) -> Result<Route> {
    let IpAddr::V4(peer) = cfg.peer.ip() else {
        return Err(HandoffError::Ipv6Peer(cfg.peer).into());
    };
    let mut prefixes = prefixes.to_vec();
    if let Some(policy) = crate::exitloc::Policy::from_env() {
        prefixes.retain(|prefix| prefix.country().is_none_or(|code| policy.accepts(code)));
        if prefixes.is_empty() {
            return Err(HandoffError::NoMatchingNat64.into());
        }
    }

    let (upstream, carrier) = match crate::upstream::configured() {
        Some(existing) => (Some(existing), None),
        None => match open_carrier(cfg).await {
            Ok(carrier) => {
                prefixes = answering_nat64(&carrier.stack, prefixes).await;
                (Some(Upstream::parse(&carrier.url)?), Some(carrier))
            }
            Err(error) => {
                log::warn!("[-] {error}; dialling the NAT64 straight from this line instead");
                (None, None)
            }
        },
    };
    if prefixes.is_empty() {
        return Err(AetherError::Masque(
            "handoff: no NAT64 answers from here".into(),
        ));
    }
    let turn = FAILURES.load(Ordering::Relaxed) as usize;
    Ok(Route {
        upstream,
        candidates: nat64_candidates(&prefixes, peer, turn),
        carrier,
    })
}

async fn open_bootstrap_nat64_udp(
    cfg: &TunnelConfig,
    prefixes: &[crate::nat64::Prefix],
) -> Result<BootstrapUdp> {
    let IpAddr::V4(peer_v4) = cfg.peer.ip() else {
        return Err(HandoffError::Ipv6Peer(cfg.peer).into());
    };
    let mut prefixes = prefixes.to_vec();
    if let Some(policy) = crate::exitloc::Policy::from_env() {
        prefixes.retain(|prefix| prefix.country().is_none_or(|code| policy.accepts(code)));
        if prefixes.is_empty() {
            return Err(HandoffError::NoMatchingNat64.into());
        }
    }

    let carrier = open_carrier(cfg).await?;
    prefixes = answering_nat64_udp(&carrier.stack, prefixes, peer_v4, cfg.peer.port()).await;
    if prefixes.is_empty() {
        return Err(AetherError::Masque(
            "handoff: no NAT64 gateway answers UDP from here".into(),
        ));
    }

    let turn = FAILURES.load(Ordering::Relaxed) as usize;
    let len = prefixes.len();
    prefixes.rotate_left(turn % len);
    let mut targets: Vec<SocketAddr> = prefixes
        .iter()
        .map(|prefix| SocketAddr::new(IpAddr::V6(prefix.embed(peer_v4)), cfg.peer.port()))
        .collect();
    targets = promote_last_bootstrap(*LAST_BOOTSTRAP.lock(), targets);
    let target = targets[0];
    let tunnel = carrier.stack.open_udp().await?;
    *LAST_BOOTSTRAP.lock() = Some(target);
    quic::log_or_debug(
        cfg.quiet,
        format!("[handoff] raw-UDP NAT64 bootstrap via {target} (no middle H2 tunnel)"),
    );
    Ok(BootstrapUdp {
        _carrier: Some(carrier),
        tunnel,
        target,
    })
}

async fn open_bootstrap_h2(cfg: &TunnelConfig, via: &Via) -> Result<BootstrapH2> {
    let mut route = match via {
        Via::Nat64(prefixes) => nat64_route(cfg, prefixes).await?,
        _ => Route {
            upstream: Some(helper_upstream(cfg, via).await?),
            candidates: edge_candidates(cfg.peer.ip(), &[443, 8443, 4443, 8095]),
            carrier: None,
        },
    };
    let candidates =
        promote_last_bootstrap(*LAST_BOOTSTRAP.lock(), std::mem::take(&mut route.candidates));

    let mut last_err = AetherError::Masque("handoff: no bootstrap tunnel came up".into());
    for (idx, h2_peer) in candidates.into_iter().enumerate() {
        let (chans, internals) = quic::channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let h2_cfg = H2TunnelConfig {
            peer: h2_peer,
            sni: cfg.sni.clone(),
            authority: cfg.authority.clone(),
            path: cfg.path.clone(),
            cert_pem: cfg.cert_pem.clone(),
            key_pem: cfg.key_pem.clone(),
            local_ipv4: cfg.local_ipv4,
            quiet: true,
            pin_endpoint: true,
            expected_pins: consts::MASQUE_PINS,
            ech_config_list: cfg.ech_config_list.clone(),
        };
        let run = masque_h2::run(h2_cfg, internals, None, Some(ready_tx));
        let task = match route.upstream.clone() {
            Some(upstream) => tokio::spawn(crate::upstream::through(upstream, run)),
            None => tokio::spawn(run),
        };
        let mut bootstrap = BootstrapH2 {
            _carrier: None,
            outbound_tx: chans.outbound_tx,
            inbound_rx: chans.inbound_rx,
            ctrl_tx: chans.ctrl_tx,
            task,
        };
        let failed = match tokio::time::timeout(H2_STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(())) => {
                *LAST_BOOTSTRAP.lock() = Some(h2_peer);
                bootstrap._carrier = route.carrier.take();
                return Ok(bootstrap);
            }
            Ok(Err(_)) => {
                let ended = Duration::from_millis(250);
                match tokio::time::timeout(ended, &mut bootstrap.task).await {
                    Ok(Ok(Err(e))) => format!("failed: {e}"),
                    _ => "ended before it was up".to_string(),
                }
            }
            Err(_) => "timed out".to_string(),
        };
        last_err = AetherError::Masque(format!(
            "handoff: the bootstrap tunnel to {h2_peer} {failed}"
        ));
        if idx == 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    if matches!(via, Via::Region(_)) {
        helper_slot().lock().await.take();
    }
    Err(last_err)
}

fn poll_h3(
    conn: &mut quiche::Connection,
    h3c: &mut h3::Connection,
    req_stream: u64,
    capsules: &mut CapsuleParser,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    quiet: bool,
    body: &mut [u8],
) -> Result<bool> {
    let mut got_200 = false;
    loop {
        match h3c.poll(conn) {
            Ok((stream_id, h3::Event::Headers { list, .. })) => {
                for h in &list {
                    if h.name() == b":status" {
                        let status = String::from_utf8_lossy(h.value()).to_string();
                        quic::log_or_debug(quiet, format!("[handoff] connect-ip status: {status}"));
                        if stream_id == req_stream {
                            if status.starts_with('2') {
                                got_200 = true;
                            } else {
                                return Err(AetherError::Masque(format!(
                                    "the edge refused connect-ip with status {status}"
                                )));
                            }
                        }
                    }
                }
            }
            Ok((stream_id, h3::Event::Data)) => {
                if stream_id != req_stream {
                    continue;
                }
                while let Ok(n) = h3c.recv_body(conn, stream_id, body) {
                    if n == 0 {
                        break;
                    }
                    capsules.push(&body[..n]);
                }
                quic::drain_capsules(capsules, addr_tx);
            }
            Ok((stream_id, h3::Event::Finished)) if stream_id == req_stream => {
                return Err(AetherError::Masque(
                    "the edge closed the connect-ip stream".into(),
                ));
            }
            Ok((stream_id, h3::Event::Reset(code))) if stream_id == req_stream => {
                return Err(AetherError::Masque(format!(
                    "the edge reset the connect-ip stream (code 0x{code:x})"
                )));
            }
            Ok(_) => {}
            Err(h3::Error::Done) => break,
            Err(e) => return Err(AetherError::H3(e)),
        }
    }
    Ok(got_200)
}

fn drain_pending_outbound(
    conn: &mut quiche::Connection,
    req_stream: u64,
    pending: &mut VecDeque<Vec<u8>>,
    enc_buf: &mut Vec<u8>,
) {
    while let Some(ip_packet) = pending.pop_front() {
        if encode_ip_datagram_into(req_stream, &ip_packet, enc_buf).is_err() {
            continue;
        }
        match conn.dgram_send(enc_buf) {
            Ok(()) => {}
            Err(quiche::Error::Done) => {
                pending.push_front(ip_packet);
                break;
            }
            Err(_) => {}
        }
    }
}

fn drain_pending_inbound(
    pending: &mut VecDeque<Vec<u8>>,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
) -> bool {
    while let Some(pkt) = pending.pop_front() {
        match inbound_tx.try_send(pkt) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(returned)) => {
                pending.push_front(returned);
                return true;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                pending.clear();
                return false;
            }
        }
    }
    false
}

fn drain_datagrams(
    conn: &mut quiche::Connection,
    req_stream: u64,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    pending_inbound: &mut VecDeque<Vec<u8>>,
    buf: &mut [u8],
) -> bool {
    let mut delivered = false;
    let mut backpressured = drain_pending_inbound(pending_inbound, inbound_tx);

    while pending_inbound.len() < MAX_PENDING_INBOUND {
        match conn.dgram_recv(buf) {
            Ok(n) => {
                if let Ok(Some(ip_packet)) = masque::decode_ip_datagram(&buf[..n], req_stream) {
                    delivered = true;
                    if backpressured {
                        pending_inbound.push_back(ip_packet);
                        continue;
                    }
                    match inbound_tx.try_send(ip_packet) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(returned)) => {
                            pending_inbound.push_back(returned);
                            backpressured = true;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return delivered,
                    }
                }
            }
            Err(quiche::Error::Done) | Err(_) => break,
        }
    }
    delivered
}

async fn flush_direct(
    conn: &mut quiche::Connection,
    sock: &Arc<UdpSocket>,
    active_local: SocketAddr,
    out: &mut [u8],
    kept: &mut KeptOpen,
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                let to = crate::upstream::relay_target(active_local, send_info.to);
                kept.before_packet(sock, to).await;
                sock.send_to(&out[..write], to).await?;
                total += write;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(total)
}

pub(crate) async fn run(
    mut cfg: TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let Some(via) = via() else {
        return quic::run(cfg, internals, addr_tx, ready_tx).await;
    };
    if cfg.peer.is_ipv6() {
        return Err(HandoffError::Ipv6Peer(cfg.peer).into());
    }
    if crate::upstream::configured().is_some_and(|u| u.kind == crate::upstream::Kind::Http) {
        return Err(AetherError::from(
            crate::upstream::UpstreamError::UdpNeedsSocks5,
        ));
    }
    wait_before_retry(&via).await;
    let mut migrated = false;
    let bootstrap_res = match &via {
        Via::Nat64(prefixes) if crate::upstream::configured().is_none() => {
            match Box::pin(open_bootstrap_nat64_udp(&cfg, prefixes)).await {
                Ok(udp) => Ok(BootstrapLink::RawUdp(udp)),
                Err(e) => {
                    log::info!(
                        "[-] [handoff] raw-UDP NAT64 bootstrap unavailable ({e}); falling back to H2 bootstrap"
                    );
                    Box::pin(open_bootstrap_h2(&cfg, &via))
                        .await
                        .map(BootstrapLink::H2)
                }
            }
        }
        _ => Box::pin(open_bootstrap_h2(&cfg, &via))
            .await
            .map(BootstrapLink::H2),
    };
    let outcome = match bootstrap_res {
        Ok(bootstrap) => {
            if cfg.ech_config_list.is_some() {
                if let Some(fresh) = tls::session_ech() {
                    cfg.ech_config_list = Some(fresh);
                }
            }
            Box::pin(run_with_bootstrap(
                cfg,
                internals,
                addr_tx,
                ready_tx,
                bootstrap,
                &mut migrated,
            ))
            .await
        }
        Err(e) => Err(e),
    };
    if !migrated {
        FAILURES.fetch_add(1, Ordering::Relaxed);
        if matches!(via, Via::Nat64(_)) {
            *LAST_BOOTSTRAP.lock() = None;
        }
    }
    outcome
}

async fn run_with_bootstrap(
    cfg: TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
    mut bootstrap: BootstrapLink,
    migrated: &mut bool,
) -> Result<()> {
    let peer = cfg.peer;
    let peer_v4 = match peer.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => {
            return Err(AetherError::Masque(
                "handoff: the gateway must be IPv4".into(),
            ));
        }
    };
    let peer_port = peer.port();
    let quiet = cfg.quiet;
    let inner_port: u16 = 40_000 + (rand::rng().random::<u16>() % 20_000);
    let logical_local = SocketAddr::V4(SocketAddrV4::new(cfg.local_ipv4, inner_port));

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &cfg.cert_pem,
        key_pem: &cfg.key_pem,
        pin_endpoint: true,
        expected_pins: consts::MASQUE_PINS,
    })?;
    let datagram = cfg.datagram_budget();
    config.set_max_send_udp_payload_size(datagram);
    config.set_max_recv_udp_payload_size(datagram);
    config.set_disable_active_migration(false);

    let mut current_ech = cfg.ech_config_list.clone();
    let mut ech_retried = false;

    let open_conn =
        |config: &mut quiche::Config, ech: Option<&[u8]>| -> Result<quiche::Connection> {
            let mut scid_bytes = [0u8; 16];
            rand::rng().fill_bytes(&mut scid_bytes);
            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
            let mut c = quiche::connect(Some(&cfg.sni), &scid, logical_local, peer, config)?;
            tls::prepare_quic(&mut c)?;
            if let Some(e) = ech {
                tls::inject_ech(&mut c, e)?;
            }
            Ok(c)
        };
    let mut conn = open_conn(&mut config, current_ech.as_deref())?;

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;
    let mut connect_200 = false;
    let mut capsules = CapsuleParser::new();
    let mut h3_body_buf = vec![0u8; 65535];
    let mut tx_out_buf = vec![0u8; datagram];
    let mut dgram_buf = vec![0u8; 65535];
    let mut enc_buf = Vec::with_capacity(datagram);

    let bootstrap_tx_cap = bootstrap.max_tx_len(datagram);
    let hs_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    while Instant::now() < hs_deadline && !connect_200 {
        while let Ok((w, _)) = conn.send(&mut tx_out_buf[..bootstrap_tx_cap]) {
            if !bootstrap
                .send_quic(cfg.local_ipv4, inner_port, peer_v4, peer_port, &tx_out_buf[..w])
                .await
            {
                bootstrap.close_gracefully().await;
                return Err(AetherError::Masque(
                    "handoff: the bootstrap link closed during the quic handshake".into(),
                ));
            }
        }

        let wait = conn
            .timeout()
            .unwrap_or(Duration::from_millis(30))
            .min(Duration::from_millis(50));
        match tokio::time::timeout(wait, bootstrap.recv_quic(peer_v4, peer_port, inner_port)).await
        {
            Ok(Some(mut payload)) => {
                let _ = conn.recv(
                    &mut payload,
                    quiche::RecvInfo {
                        from: peer,
                        to: logical_local,
                    },
                );
            }
            Ok(None) => {
                return Err(AetherError::Masque(
                    "handoff: the bootstrap link closed before connect-ip".into(),
                ));
            }
            Err(_) => {
                conn.on_timeout();
            }
        }

        if conn.is_established() && h3_conn.is_none() {
            if cfg.ech_config_list.is_some() && !tls::ech_accepted(&mut conn) {
                return Err(AetherError::Ech("the handshake went without ECH".into()));
            }
            quic::log_or_debug(
                quiet,
                "[handoff] quic handshake done through the helper".to_string(),
            );
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&cfg.authority, &cfg.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            req_stream = Some(sid);
            h3_conn = Some(h3c);
        }

        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            if poll_h3(
                &mut conn,
                h3c,
                sid,
                &mut capsules,
                &addr_tx,
                quiet,
                &mut h3_body_buf,
            )? {
                connect_200 = true;
            }
        }

        if (conn.is_draining() || conn.is_closed())
            && !ech_retried
            && current_ech.is_some()
            && tls::ech_rejected(&conn)
        {
            if let Some(retry) = tls::extract_ech_retry_configs(&mut conn) {
                log::warn!(
                    "[handoff] ech_required: retrying the handshake with the server's retry_configs ({} bytes)",
                    retry.len()
                );
                tls::adopt_ech_retry(&retry);
                ech_retried = true;
                current_ech = Some(retry);
                conn = open_conn(&mut config, current_ech.as_deref())?;
                h3_conn = None;
                req_stream = None;
                capsules = CapsuleParser::new();
                continue;
            }
        }

        if conn.is_closed() {
            bootstrap.close_gracefully().await;
            return Err(AetherError::Masque(
                "handoff: the quic connection closed during the handshake".into(),
            ));
        }
    }

    if !connect_200 {
        bootstrap.close_gracefully().await;
        return Err(AetherError::Masque(
            "handoff: the quic handshake through the helper timed out".into(),
        ));
    }

    let Some(sid) = req_stream else {
        bootstrap.close_gracefully().await;
        return Err(AetherError::Masque("handoff: no connect-ip stream".into()));
    };
    let Some(mut h3c) = h3_conn else {
        bootstrap.close_gracefully().await;
        return Err(AetherError::Masque("handoff: no h3 connection".into()));
    };

    {
        let settle_probe = masque::build_dns_probe_packet(cfg.local_ipv4);
        if encode_ip_datagram_into(sid, &settle_probe, &mut enc_buf).is_ok() {
            let _ = conn.dgram_send(&enc_buf);
        }
        let settle_deadline = Instant::now() + SETTLE_TIME;
        let mut settled = false;
        while Instant::now() < settle_deadline && !settled {
            while let Ok((w, _)) = conn.send(&mut tx_out_buf[..bootstrap_tx_cap]) {
                if !bootstrap
                    .send_quic(cfg.local_ipv4, inner_port, peer_v4, peer_port, &tx_out_buf[..w])
                    .await
                {
                    break;
                }
            }
            let wait = conn
                .timeout()
                .unwrap_or(Duration::from_millis(30))
                .min(Duration::from_millis(50));
            match tokio::time::timeout(wait, bootstrap.recv_quic(peer_v4, peer_port, inner_port))
                .await
            {
                Ok(Some(mut payload)) => {
                    let _ = conn.recv(
                        &mut payload,
                        quiche::RecvInfo {
                            from: peer,
                            to: logical_local,
                        },
                    );
                }
                Ok(None) => break,
                Err(_) => conn.on_timeout(),
            }
            while let Ok(dn) = conn.dgram_recv(&mut dgram_buf) {
                if let Ok(Some(_)) = masque::decode_ip_datagram(&dgram_buf[..dn], sid) {
                    settled = true;
                }
            }
        }
    }

    let max_dgram = conn
        .dgram_max_writable_len()
        .unwrap_or_else(|| datagram.saturating_sub(64));
    let pad_target = jittered_pad_target(max_dgram);
    let padded_probe = build_padded_dns_probe(cfg.local_ipv4, pad_target);
    let mut rbuf = vec![0u8; 65535];
    let mut bootstrap_open = true;
    let mig_deadline = Instant::now() + MIGRATE_TIMEOUT;

    let (direct_sock, direct_detour, active_local, mut kept) = loop {
        let direct_sock = bind_direct_udp(peer).await?;
        let direct_detour = crate::upstream::attach_detour(&direct_sock, peer).await?;
        let active_local = direct_sock.local_addr()?;
        cfg.opener
            .send(
                &direct_sock,
                crate::upstream::relay_target(active_local, peer),
                quic::QUIC_V2_BAIT_WAIT,
                1,
            )
            .await;
        let mut kept = KeptOpen::new(cfg.opener);
        let direct_sock = Arc::new(direct_sock);

        let _ = conn.send_ack_eliciting();
        if encode_ip_datagram_into(sid, &padded_probe, &mut enc_buf).is_ok() {
            let _ = conn.dgram_send(&enc_buf);
        }
        let _ = flush_direct(
            &mut conn,
            &direct_sock,
            active_local,
            &mut tx_out_buf,
            &mut kept,
        )
        .await?;

        let mut direct_rx_accepted = 0usize;
        let mut direct_dgram_confirmed = false;
        let mut last_probe = Instant::now();
        let mut probe_attempt: u32 = 0;
        let mut transient_recv_errors = 0u32;
        let try_deadline = Instant::now() + MIGRATE_TRY;

        while Instant::now() < mig_deadline
            && (direct_rx_accepted > 0 || Instant::now() < try_deadline)
        {
            if last_probe.elapsed() >= Duration::from_millis(450) {
                probe_attempt = probe_attempt.wrapping_add(1);
                let _ = conn.send_ack_eliciting();
                let encoded = if probe_attempt % 2 == 1 {
                    let small_probe = masque::build_dns_probe_packet(cfg.local_ipv4);
                    encode_ip_datagram_into(sid, &small_probe, &mut enc_buf)
                } else {
                    encode_ip_datagram_into(sid, &padded_probe, &mut enc_buf)
                };
                if encoded.is_ok() {
                    let _ = conn.dgram_send(&enc_buf);
                }
                last_probe = Instant::now();
            }

            let wait = conn
                .timeout()
                .unwrap_or(Duration::from_millis(40))
                .min(Duration::from_millis(60));
            let mut received_from_direct = false;

            tokio::select! {
                r = direct_sock.recv_from(&mut rbuf) => {
                    match r {
                        Ok((n, observed)) => {
                            transient_recv_errors = 0;
                            let from = crate::upstream::real_source(active_local, observed);
                            if conn.recv(&mut rbuf[..n], quiche::RecvInfo { from, to: logical_local }).is_ok() {
                                direct_rx_accepted += 1;
                                received_from_direct = true;
                            }
                        }
                        Err(e) if crate::egress::is_transient_socket_error(&e)
                            && transient_recv_errors < crate::egress::MAX_TRANSIENT_RECV_ERRORS =>
                        {
                            transient_recv_errors += 1;
                            tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                        }
                        Err(e) => {
                            bootstrap.close_gracefully().await;
                            return Err(AetherError::Io(e));
                        }
                    }
                }
                bs_pkt = bootstrap.recv_quic(peer_v4, peer_port, inner_port), if bootstrap_open => {
                    match bs_pkt {
                        Some(mut payload) => {
                            let _ = conn.recv(&mut payload, quiche::RecvInfo { from: peer, to: logical_local });
                        }
                        None => bootstrap_open = false,
                    }
                }
                _ = tokio::time::sleep(wait) => {
                    conn.on_timeout();
                }
            }

            let _ = poll_h3(
                &mut conn,
                &mut h3c,
                sid,
                &mut capsules,
                &addr_tx,
                quiet,
                &mut h3_body_buf,
            )?;

            while let Ok(dn) = conn.dgram_recv(&mut dgram_buf) {
                if let Ok(Some(_)) = masque::decode_ip_datagram(&dgram_buf[..dn], sid) {
                    if received_from_direct {
                        direct_dgram_confirmed = true;
                    }
                }
            }

            let _ = flush_direct(
                &mut conn,
                &direct_sock,
                active_local,
                &mut tx_out_buf,
                &mut kept,
            )
            .await?;

            if direct_rx_accepted > 0 && direct_dgram_confirmed {
                break;
            }
            if conn.is_closed() {
                bootstrap.close_gracefully().await;
                return Err(AetherError::Masque(
                    "handoff: the quic connection closed while moving to this line".into(),
                ));
            }
        }

        if direct_rx_accepted > 0 && direct_dgram_confirmed {
            break (direct_sock, direct_detour, active_local, kept);
        }
        if Instant::now() >= mig_deadline {
            bootstrap.close_gracefully().await;
            let _ = conn.close(true, 0x00, b"handoff-timeout");
            let _ = flush_direct(
                &mut conn,
                &direct_sock,
                active_local,
                &mut tx_out_buf,
                &mut kept,
            )
            .await;
            return Err(AetherError::Masque(
                "handoff: the connection did not carry over to this line in time; udp may be blocked, or the helper reaches another Cloudflare node".into(),
            ));
        }
        log::debug!(
            "[handoff] nothing came back to {active_local}; moving from another port instead"
        );
    };

    bootstrap.close_gracefully().await;

    *migrated = true;
    BEFORE_THE_MOVE.store(FAILURES.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    quic::log_or_debug(
        quiet,
        format!("[+] [handoff] moved to this line, {active_local} -> {peer}"),
    );
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let (mut outbound_rx, inbound_tx, mut ctrl_rx) = internals.into_parts();
    let (net_tx, mut net_rx) =
        mpsc::channel::<(SocketAddr, Vec<u8>)>(crate::sysprofile::channel_capacity().max(1024));
    let active_reader = ReaderSlot {
        handle: spawn_direct_reader(direct_sock.clone(), active_local, net_tx),
        _detour: direct_detour,
    };

    let mut pending_outbound: VecDeque<Vec<u8>> = VecDeque::new();
    let mut pending_inbound: VecDeque<Vec<u8>> = VecDeque::new();
    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(20));
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ctrl_open = true;
    let mut outbound_open = true;

    let res = loop {
        let conn_timeout = conn.timeout();
        let aux_timeout = if !pending_inbound.is_empty() || !pending_outbound.is_empty() {
            Some(BACKPRESSURE_WAKE)
        } else {
            None
        };

        tokio::select! {
            _ = keepalive_interval.tick() => {
                if conn.is_established() {
                    let _ = conn.send_ack_eliciting();
                }
            }
            pkt = net_rx.recv() => {
                match pkt {
                    Some((from, mut data)) => {
                        let _ = conn.recv(&mut data, quiche::RecvInfo { from, to: logical_local });
                    }
                    None => break Err(AetherError::Masque("handoff: the udp reader of this line stopped".into())),
                }
            }
            ctrl = ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Close) | None => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                    Some(Control::Migrate) => {}
                }
            }
            pkt = outbound_rx.recv(), if outbound_open && pending_outbound.len() < MAX_PENDING_OUTBOUND => {
                match pkt {
                    Some(ip_packet) => pending_outbound.push_back(ip_packet),
                    None => {
                        outbound_open = false;
                        let _ = conn.close(true, 0x00, b"eof");
                    }
                }
            }
            _ = quic::sleep_opt(conn_timeout) => {
                conn.on_timeout();
            }
            _ = quic::sleep_opt(aux_timeout) => {}
        }

        let mut net_extra = 0usize;
        while net_extra < MAX_NET_BATCH {
            match net_rx.try_recv() {
                Ok((from2, mut data2)) => {
                    let _ = conn.recv(
                        &mut data2,
                        quiche::RecvInfo {
                            from: from2,
                            to: logical_local,
                        },
                    );
                    net_extra += 1;
                }
                Err(_) => break,
            }
        }

        let mut ob_extra = 0usize;
        while outbound_open
            && ob_extra < MAX_OUTBOUND_BATCH
            && pending_outbound.len() < MAX_PENDING_OUTBOUND
        {
            match outbound_rx.try_recv() {
                Ok(more) => {
                    pending_outbound.push_back(more);
                    ob_extra += 1;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    outbound_open = false;
                    let _ = conn.close(true, 0x00, b"eof");
                    break;
                }
            }
        }

        if let Err(e) = poll_h3(
            &mut conn,
            &mut h3c,
            sid,
            &mut capsules,
            &addr_tx,
            quiet,
            &mut h3_body_buf,
        ) {
            break Err(e);
        }

        drain_pending_outbound(&mut conn, sid, &mut pending_outbound, &mut enc_buf);
        drain_datagrams(
            &mut conn,
            sid,
            &inbound_tx,
            &mut pending_inbound,
            &mut dgram_buf,
        );

        if let Err(e) = flush_direct(
            &mut conn,
            &direct_sock,
            active_local,
            &mut tx_out_buf,
            &mut kept,
        )
        .await
        {
            break Err(e);
        }

        if conn.is_closed() {
            break Ok(());
        }
    };

    drop(active_reader);
    res
}

#[cfg(test)]
mod nat64_route_tests {
    use super::*;

    fn nat64(value: &str) -> Vec<crate::nat64::Prefix> {
        match parse(value) {
            Ok(Some(Via::Nat64(prefixes))) => prefixes,
            other => panic!("{value}: {other:?}"),
        }
    }

    #[test]
    fn nat64_via_parsing_supports_countries_and_custom_prefixes() {
        assert_eq!(nat64("nat64").len(), 5);
        assert_eq!(nat64("NAT64:auto"), nat64("nat64"));
        assert_eq!(nat64("nat64:de").len(), 2);
        assert_eq!(nat64("nat64:NL,GB").len(), 2);
        assert_eq!(nat64("nat64:2a01:4f8:c2c:123f:64:5::/96").len(), 1);
        assert!(matches!(parse("nat64:FR"), Err(HandoffError::BadNat64(_))));
        assert!(matches!(parse("nat64:x"), Err(HandoffError::BadNat64(_))));
        assert!(matches!(
            parse("socks5://127.0.0.1:1080"),
            Ok(Some(Via::Proxy(_)))
        ));
        assert!(matches!(parse("de"), Ok(Some(Via::Region(code))) if code == "DE"));
    }

    #[test]
    fn nat64_candidates_rotate_and_last_bootstrap_never_leaks_foreign_entry() {
        let prefixes = nat64("nat64:NL,GB");
        let peer = Ipv4Addr::new(162, 159, 198, 2);
        let first = nat64_candidates(&prefixes, peer, 0);
        assert_eq!(first.len(), 4);
        assert_eq!(
            first[0],
            "[2a00:1098:2b::1:a29f:c602]:443"
                .parse::<SocketAddr>()
                .unwrap()
        );
        assert_eq!(
            nat64_candidates(&prefixes, peer, 1)[0],
            "[2a00:1098:2c::5:a29f:c602]:443"
                .parse::<SocketAddr>()
                .unwrap()
        );
        assert_eq!(nat64_candidates(&prefixes, peer, 2), first);
        assert!(nat64_candidates(&[], peer, 3).is_empty());

        let foreign: SocketAddr = "162.159.199.2:443".parse().unwrap();
        assert_eq!(promote_last_bootstrap(Some(foreign), first.clone()), first);
        let matching = first[2];
        let promoted = promote_last_bootstrap(Some(matching), first.clone());
        assert_eq!(promoted[0], matching);
        assert_eq!(promoted.len(), first.len());
    }
}
