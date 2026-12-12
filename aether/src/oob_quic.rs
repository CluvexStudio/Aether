use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, OnceLock};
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
use crate::quic::{self, AssignedAddr, Control, Internals, TunnelConfig};
use crate::tls::{self, TlsParams};

const OOB_H2_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const OOB_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const OOB_MIGRATE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_NET_BATCH: usize = 64;
const MAX_OUTBOUND_BATCH: usize = 64;
const MAX_PENDING_OUTBOUND: usize = 256;
const MAX_PENDING_INBOUND: usize = 512;
const BACKPRESSURE_WAKE: Duration = Duration::from_millis(2);

pub(crate) fn jittered_pad_target(max_dgram: usize) -> usize {
    let hi = max_dgram.saturating_sub(4).min(1150);
    let lo = hi.saturating_sub(64).max(1060.min(hi));
    if hi > lo {
        rand::rng().random_range(lo..=hi)
    } else {
        hi
    }
}

struct OobReaderSlot {
    handle: tokio::task::JoinHandle<()>,
    _detour: crate::upstream::DetourGuard,
}

impl Drop for OobReaderSlot {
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

/// Fleet-safe exponential backoff + randomized jitter circuit breaker protecting ephemeral
/// Psiphon bootstrap infrastructure from synchronized reconnect storms across many clients.
#[derive(Default)]
struct OobBootstrapBreaker {
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
}

impl OobBootstrapBreaker {
    fn pending_wait(&self, now: Instant) -> Option<Duration> {
        self.backoff_until
            .and_then(|until| until.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    fn record_failure(&mut self, now: Instant) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = (self.consecutive_failures - 1).min(5);
        let base_secs = (1u64 << shift).min(30);
        let jitter_ms = rand::rng().random_range(250..=750u64);
        let delay = Duration::from_secs(base_secs)
            .saturating_add(Duration::from_millis(jitter_ms))
            .min(Duration::from_secs(30));
        self.backoff_until = Some(now + delay);
        delay
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.backoff_until = None;
    }
}

fn oob_bootstrap_breaker() -> &'static Mutex<OobBootstrapBreaker> {
    static BREAKER: OnceLock<Mutex<OobBootstrapBreaker>> = OnceLock::new();
    BREAKER.get_or_init(|| Mutex::new(OobBootstrapBreaker::default()))
}

/// Maps a Cloudflare edge IATA PoP code to the Psiphon region that shares the same PoP so
/// QUIC passive migration succeeds at zero hairpin latency.
pub fn region_for_colo(colo: &str) -> &'static str {
    match colo.trim().to_ascii_uppercase().as_str() {
        "FRA" | "MUC" | "DUS" | "HAM" | "BER" | "STR" | "TXL" => "DE",
        "AMS" => "NL",
        "CDG" | "MRS" | "LYS" => "FR",
        "LHR" | "MAN" | "EDI" => "GB",
        "SIN" => "SG",
        "VIE" => "AT",
        "ZRH" | "GVA" => "CH",
        "WAW" => "PL",
        "SOF" => "BG",
        "OTP" => "RO",
        "BUD" => "HU",
        "PRG" => "CZ",
        "ARN" => "SE",
        "HEL" => "FI",
        "CPH" => "DK",
        "OSL" => "NO",
        "MAD" | "BCN" => "ES",
        "MXP" | "FCO" => "IT",
        "NRT" | "KIX" => "JP",
        "YYZ" | "YVR" | "YUL" => "CA",
        "IAD" | "EWR" | "ORD" | "LAX" | "SJC" | "DFW" | "MIA" | "SEA" | "ATL" => "US",
        // Default to DE (Frankfurt FRA), Cloudflare's highest-density Eurasian anycast hub.
        _ => "DE",
    }
}

pub fn oob_region() -> Option<String> {
    let raw = crate::settings::var("AETHER_OOB_REGION").ok()?;
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed == "AUTO" {
        return Some(trimmed);
    }
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(trimmed)
    } else {
        None
    }
}

pub fn oob_proxy() -> Option<String> {
    crate::settings::var("AETHER_OOB_PROXY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn enabled() -> bool {
    crate::settings::flag("AETHER_QUIC_OOB_H2") || oob_region().is_some() || oob_proxy().is_some()
}

pub fn enabled_for_ping() -> bool {
    crate::settings::flag("AETHER_QUIC_OOB_H2") && oob_region().is_none() && oob_proxy().is_none()
}

pub fn enabled_for_hop(outer_hop: bool) -> bool {
    outer_hop && enabled()
}

pub fn oob_h2_peer(quic_peer: SocketAddr) -> SocketAddr {
    if let Ok(raw) = crate::settings::var("AETHER_OOB_H2_PEER") {
        let trimmed = raw.trim();
        if let Ok(parsed) = trimmed.parse::<SocketAddr>() {
            return parsed;
        }
    }
    quic_peer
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

pub(crate) fn build_ipv4_udp(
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

pub(crate) fn parse_ipv4_udp(pkt: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, &[u8])> {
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

pub(crate) fn build_ipv6_udp(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 40 + udp_len as usize;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60; // IPv6 version=6
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17; // Next Header = UDP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);

    // RFC 8200 §8.1: UDP checksum over IPv6 pseudo-header is mandatory (0x0000 -> 0xffff).
    let mut pseudo = Vec::with_capacity(40 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&pkt[40..]);
    let mut ucsum = ip_checksum(&pseudo);
    if ucsum == 0 {
        ucsum = 0xffff;
    }
    pkt[46..48].copy_from_slice(&ucsum.to_be_bytes());
    pkt
}

pub(crate) fn parse_ipv6_udp(pkt: &[u8]) -> Option<(Ipv6Addr, u16, Ipv6Addr, u16, &[u8])> {
    if pkt.len() < 48 || (pkt[0] >> 4) != 6 || pkt[6] != 17 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if payload_len < 8 || pkt.len() < 40 + payload_len {
        return None;
    }
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&pkt[8..24]);
    dst_bytes.copy_from_slice(&pkt[24..40]);
    let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
    let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
    let udp_len = u16::from_be_bytes([pkt[44], pkt[45]]) as usize;
    if udp_len < 8 || udp_len > payload_len || pkt.len() < 40 + udp_len {
        return None;
    }
    Some((
        Ipv6Addr::from(src_bytes),
        src_port,
        Ipv6Addr::from(dst_bytes),
        dst_port,
        &pkt[48..40 + udp_len],
    ))
}

fn build_ip_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            build_ipv4_udp(*s.ip(), s.port(), *d.ip(), d.port(), payload)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            build_ipv6_udp(*s.ip(), s.port(), *d.ip(), d.port(), payload)
        }
        _ => Vec::new(),
    }
}

fn parse_ip_udp(pkt: &[u8]) -> Option<(IpAddr, u16, IpAddr, u16, &[u8])> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => {
            let (s, sp, d, dp, p) = parse_ipv4_udp(pkt)?;
            Some((IpAddr::V4(s), sp, IpAddr::V4(d), dp, p))
        }
        Some(6) => {
            let (s, sp, d, dp, p) = parse_ipv6_udp(pkt)?;
            Some((IpAddr::V6(s), sp, IpAddr::V6(d), dp, p))
        }
        _ => None,
    }
}

pub(crate) fn build_padded_dns_probe(local_v4: Ipv4Addr, target_ip_len: usize) -> Vec<u8> {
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

struct OobEphemeralHelper {
    _psiphon: Option<crate::psiphon::Running>,
    _outer_ctrl: Option<mpsc::Sender<Control>>,
    _tasks: crate::relay::TaskGuard,
}

struct BootstrapH2 {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Control>,
    task: tokio::task::JoinHandle<Result<()>>,
    assigned_v4: Option<Ipv4Addr>,
    assigned_v6: Option<Ipv6Addr>,
    _helper: Option<OobEphemeralHelper>,
}

struct OobDirectPath {
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    reader: OobReaderSlot,
    draining: Option<(OobReaderSlot, Instant)>,
}

impl OobDirectPath {
    async fn migrate(
        &mut self,
        conn: &mut quiche::Connection,
        cfg: &TunnelConfig,
        sid: u64,
        net_tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
        enc_buf: &mut Vec<u8>,
    ) -> Result<SocketAddr> {
        let new_sock = bind_direct_udp(cfg.peer).await?;
        let new_detour = crate::upstream::attach_detour(&new_sock, cfg.peer).await?;
        let new_local = new_sock.local_addr()?;
        let new_sock = Arc::new(new_sock);
        if cfg.noize.is_enabled() && crate::upstream::configured().is_none() {
            crate::noize::pre_handshake(&new_sock, cfg.peer, &cfg.noize).await;
        }
        let new_reader = OobReaderSlot {
            handle: spawn_direct_reader(new_sock.clone(), new_local, net_tx.clone()),
            _detour: new_detour,
        };
        let prev_reader = std::mem::replace(&mut self.reader, new_reader);
        self.draining = Some((prev_reader, Instant::now() + Duration::from_secs(2)));
        self.sock = new_sock;
        self.local = new_local;
        if conn.is_established() {
            let _ = conn.send_ack_eliciting();
            let max_dgram = conn
                .dgram_max_writable_len()
                .unwrap_or_else(|| cfg.max_datagram.clamp(1200, quic::MAX_DATAGRAM_SIZE).saturating_sub(64));
            let padded = build_padded_dns_probe(cfg.local_ipv4, jittered_pad_target(max_dgram));
            if encode_ip_datagram_into(sid, &padded, enc_buf).is_ok() {
                let _ = conn.dgram_send(enc_buf);
            }
        }
        Ok(new_local)
    }

    fn expire_draining(&mut self) {
        if self
            .draining
            .as_ref()
            .is_some_and(|(_, until)| Instant::now() >= *until)
        {
            self.draining = None;
        }
    }
}

impl BootstrapH2 {
    async fn close_gracefully(mut self) {
        let _ = self.ctrl_tx.try_send(Control::Close);
        let _ = tokio::time::timeout(Duration::from_millis(250), &mut self.task).await;
        self.task.abort();
        // Dropping `_helper` immediately terminates any ephemeral Psiphon child and outer carrier.
        drop(self._helper.take());
    }
}

impl Drop for BootstrapH2 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn open_ephemeral_region_proxy(
    cfg: &TunnelConfig,
    region: &str,
) -> Result<(crate::upstream::Upstream, OobEphemeralHelper)> {
    let pending_wait = oob_bootstrap_breaker().lock().pending_wait(Instant::now());
    if let Some(wait) = pending_wait {
        log::info!(
            "[*] [oob-region={region}] fleet-safe backoff: waiting {:.1}s before bootstrap retry",
            wait.as_secs_f32()
        );
        tokio::time::sleep(wait).await;
    }

    let mut tasks = crate::relay::TaskGuard::new();
    let mut outer_ctrl: Option<mpsc::Sender<Control>> = None;
    let mut resolved_region = region.to_string();
    let psi_upstream = if let Some(existing) = crate::upstream::configured() {
        if resolved_region == "AUTO" {
            resolved_region = "DE".to_string();
            log::info!("[*] [oob-region=auto] upstream configured; defaulting shared-PoP region to DE");
        }
        Some(existing.url())
    } else {
        // Open a brief outer MASQUE H3 tunnel so Psiphon can reach its foreign region past ISP DPI.
        let (chans, internals) = quic::channels();
        let quic::Channels {
            outbound_tx,
            inbound_rx,
            ctrl_tx,
        } = chans;
        outer_ctrl = Some(ctrl_tx);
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
            version_bait: false,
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
        tasks.push(outer_task.abort_handle());
        tokio::time::timeout(Duration::from_secs(12), outer_ready_rx)
            .await
            .map_err(|_| {
                oob_bootstrap_breaker().lock().record_failure(Instant::now());
                AetherError::Masque(format!(
                    "oob-region={region} outer carrier to {} timed out",
                    cfg.peer
                ))
            })?
            .map_err(|_| {
                oob_bootstrap_breaker().lock().record_failure(Instant::now());
                AetherError::Masque(format!(
                    "oob-region={region} outer carrier exited before ready"
                ))
            })?;
        if resolved_region == "AUTO" {
            let detected = tokio::time::timeout(
                Duration::from_secs(3),
                crate::exitloc::trace_through(&stack),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .and_then(|(body, rtt)| crate::exitloc::parse_exit(&body, rtt).colo);
            resolved_region = match detected {
                Some(colo) => {
                    let cc = region_for_colo(&colo);
                    log::info!(
                        "[+] [oob-region=auto] detected direct PoP {colo} -> selecting shared-PoP region {cc}"
                    );
                    cc.to_string()
                }
                None => {
                    log::info!(
                        "[*] [oob-region=auto] PoP probe inconclusive; selecting default region DE"
                    );
                    "DE".to_string()
                }
            };
        }
        let listener = crate::socks::bind_listener(
            "oob-region outer socks5",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            "--oob-region",
        )
        .await?;
        let outer_addr = listener.local_addr()?;
        let socks_task = tokio::spawn(async move {
            let _ = crate::socks::serve(listener, stack).await;
        });
        tasks.push(socks_task.abort_handle());
        Some(format!("socks5://{outer_addr}"))
    };

    let base_cfg =
        crate::settings::var("AETHER_CONFIG").unwrap_or_else(|_| "aether.toml".to_string());
    let state_dir = crate::psiphon::state_dir(&base_cfg);
    log::info!(
        "[*] [oob-region={resolved_region}] starting ephemeral {resolved_region} bootstrap proxy (will close immediately after QUIC migration)"
    );
    let running = match crate::psiphon::start_for_region(&state_dir, psi_upstream, &resolved_region)
        .await
    {
        Ok(r) => {
            oob_bootstrap_breaker().lock().record_success();
            r
        }
        Err(e) => {
            oob_bootstrap_breaker().lock().record_failure(Instant::now());
            return Err(e);
        }
    };
    let psi_addr = crate::socks::dialable(running.socks);
    let upstream = crate::upstream::Upstream::parse(&format!("socks5://{psi_addr}"))?;
    log::info!(
        "[+] [oob-region={resolved_region}] ephemeral {resolved_region} bootstrap proxy ready on {psi_addr}"
    );
    Ok((
        upstream,
        OobEphemeralHelper {
            _psiphon: Some(running),
            _outer_ctrl: outer_ctrl,
            _tasks: tasks,
        },
    ))
}

pub(crate) fn bootstrap_h2_candidates(
    quic_peer: SocketAddr,
    preferred: SocketAddr,
    explicit_override: bool,
) -> Vec<SocketAddr> {
    let mut candidates = Vec::with_capacity(5);
    if matches!(preferred.port(), 4443 | 8095 | 8443) || explicit_override {
        candidates.push(preferred);
    }
    for port in [8095u16, 4443, 8443] {
        let same_ip = SocketAddr::new(quic_peer.ip(), port);
        if !candidates.contains(&same_ip) {
            candidates.push(same_ip);
        }
    }
    let v4_fallback: SocketAddr = "162.159.199.2:8095".parse().expect("static edge");
    let v6_fallback: SocketAddr = "[2606:4700:103::2]:8095".parse().expect("static edge v6");
    let (same_fallback, cross_fallback) = if quic_peer.is_ipv6() {
        (v6_fallback, v4_fallback)
    } else {
        (v4_fallback, v6_fallback)
    };
    if !candidates.contains(&same_fallback) {
        candidates.push(same_fallback);
    }
    // Cross-family fallback lets an IPv6 QUIC peer bootstrap over IPv4 H2 (or vice versa)
    // when TCP is blocked on one IP family while UDP direct path works on the other.
    if !explicit_override && !quic_peer.ip().is_loopback() && !candidates.contains(&cross_fallback)
    {
        candidates.push(cross_fallback);
    }
    candidates
}

async fn open_bootstrap_h2(cfg: &TunnelConfig) -> Result<BootstrapH2> {
    let (bootstrap_upstream, helper) = if let Some(raw_proxy) = oob_proxy() {
        (Some(crate::upstream::Upstream::parse(&raw_proxy)?), None)
    } else if let Some(region) = oob_region() {
        let (u, h) = open_ephemeral_region_proxy(cfg, &region).await?;
        (Some(u), Some(h))
    } else {
        (None, None)
    };

    let preferred = oob_h2_peer(cfg.peer);
    let explicit_override = crate::settings::var("AETHER_OOB_H2_PEER").is_ok();
    let candidates = bootstrap_h2_candidates(cfg.peer, preferred, explicit_override);

    let startup_budget = if bootstrap_upstream.is_some() {
        Duration::from_secs(12)
    } else {
        OOB_H2_STARTUP_TIMEOUT
    };
    let mut last_err = AetherError::Masque("oob-h2 bootstrap failed".into());
    for (idx, h2_peer) in candidates.into_iter().enumerate() {
        let (chans, internals) = quic::channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (h2_addr_tx, mut h2_addr_rx) = mpsc::channel::<AssignedAddr>(8);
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
        let up = bootstrap_upstream.clone();
        let mut task = tokio::spawn(async move {
            match up {
                Some(u) => {
                    crate::upstream::through(
                        u,
                        masque_h2::run(h2_cfg, internals, Some(h2_addr_tx), Some(ready_tx)),
                    )
                    .await
                }
                None => masque_h2::run(h2_cfg, internals, Some(h2_addr_tx), Some(ready_tx)).await,
            }
        });
        match tokio::time::timeout(startup_budget, ready_rx).await {
            Ok(Ok(())) => {
                let mut assigned_v4 = None;
                let mut assigned_v6 = None;
                while let Ok(a) = h2_addr_rx.try_recv() {
                    match a.ip {
                        IpAddr::V4(v4) => assigned_v4 = Some(v4),
                        IpAddr::V6(v6) => assigned_v6 = Some(v6),
                    }
                }
                return Ok(BootstrapH2 {
                    outbound_tx: chans.outbound_tx,
                    inbound_rx: chans.inbound_rx,
                    ctrl_tx: chans.ctrl_tx,
                    task,
                    assigned_v4,
                    assigned_v6,
                    _helper: helper,
                });
            }
            Ok(Err(_)) => {
                last_err = match tokio::time::timeout(Duration::from_millis(250), &mut task).await {
                    Ok(Ok(Err(e))) => AetherError::Masque(format!(
                        "oob-h2 bootstrap carrier to {h2_peer} failed: {e}"
                    )),
                    _ => {
                        task.abort();
                        AetherError::Masque(format!(
                            "oob-h2 bootstrap carrier to {h2_peer} exited before ready"
                        ))
                    }
                };
            }
            Err(_) => {
                task.abort();
                last_err =
                    AetherError::Masque(format!("oob-h2 bootstrap carrier to {h2_peer} timed out"));
            }
        }
        if idx == 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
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
                        quic::log_or_debug(quiet, format!("[oob-h2] connect-ip status: {status}"));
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
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                let to = crate::upstream::relay_target(active_local, send_info.to);
                sock.send_to(&out[..write], to).await?;
                total += write;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(total)
}

pub async fn run(
    mut cfg: TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    if crate::upstream::configured().is_some_and(|u| u.kind == crate::upstream::Kind::Http) {
        return Err(AetherError::from(
            crate::upstream::UpstreamError::UdpNeedsSocks5,
        ));
    }
    let h2 = open_bootstrap_h2(&cfg).await?;
    if cfg.ech_config_list.is_some() {
        if let Some(fresh) = tls::session_ech() {
            cfg.ech_config_list = Some(fresh);
        }
    }
    run_with_bootstrap(cfg, internals, addr_tx, ready_tx, h2, OOB_MIGRATE_TIMEOUT).await
}

async fn run_with_bootstrap(
    cfg: TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
    mut h2: BootstrapH2,
    migrate_timeout: Duration,
) -> Result<()> {
    let peer = cfg.peer;
    let peer_ip = peer.ip();
    let peer_port = peer.port();
    let quiet = cfg.quiet;
    let inner_port: u16 = 40_000 + (rand::rng().random::<u16>() % 20_000);
    let logical_local = match peer_ip {
        IpAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(
            h2.assigned_v4.unwrap_or(cfg.local_ipv4),
            inner_port,
        )),
        IpAddr::V6(_) => {
            let local_v6 = h2
                .assigned_v6
                .unwrap_or_else(|| "2606:4700:110::2".parse().expect("static local v6"));
            SocketAddr::V6(SocketAddrV6::new(local_v6, inner_port, 0, 0))
        }
    };

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &cfg.cert_pem,
        key_pem: &cfg.key_pem,
        pin_endpoint: true,
        expected_pins: consts::MASQUE_PINS,
    })?;
    let datagram = cfg.datagram_budget();
    config.set_max_send_udp_payload_size(datagram);
    config.set_max_recv_udp_payload_size(crate::quic::MAX_DATAGRAM_SIZE);
    config.set_disable_active_migration(false);

    let mut current_ech = cfg.ech_config_list.clone();
    let mut ech_retried = false;

    let open_conn = |config: &mut quiche::Config, ech: Option<&[u8]>| -> Result<quiche::Connection> {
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

    let hs_deadline = Instant::now() + OOB_HANDSHAKE_TIMEOUT;
    while Instant::now() < hs_deadline && !connect_200 {
        while let Ok((w, _)) = conn.send(&mut tx_out_buf) {
            let ip_pkt = build_ip_udp(logical_local, peer, &tx_out_buf[..w]);
            if h2.outbound_tx.send(ip_pkt).await.is_err() {
                h2.close_gracefully().await;
                return Err(AetherError::Masque(
                    "oob-h2 bootstrap carrier closed during quic handshake".into(),
                ));
            }
        }

        let wait = conn
            .timeout()
            .unwrap_or(Duration::from_millis(30))
            .min(Duration::from_millis(50));
        match tokio::time::timeout(wait, h2.inbound_rx.recv()).await {
            Ok(Some(ip_pkt)) => {
                if let Some((src, sp, _, dp, payload)) = parse_ip_udp(&ip_pkt) {
                    if src == peer_ip && sp == peer_port && dp == inner_port {
                        let mut p = payload.to_vec();
                        let _ = conn.recv(
                            &mut p,
                            quiche::RecvInfo {
                                from: peer,
                                to: logical_local,
                            },
                        );
                    }
                }
            }
            Ok(None) => {
                return Err(AetherError::Masque(
                    "oob-h2 bootstrap carrier closed before connect-ip".into(),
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
                "[oob-h2] quic handshake established inside h2 (0 direct udp packets sent)"
                    .to_string(),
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
                    "[oob-h2] ech_required: retrying handshake with server retry_configs ({} bytes)",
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
            h2.close_gracefully().await;
            return Err(AetherError::Masque(
                "oob-h2 quic connection closed during handshake".into(),
            ));
        }
    }

    if !connect_200 {
        h2.close_gracefully().await;
        return Err(AetherError::Masque(
            "oob-h2 quic handshake timed out inside h2".into(),
        ));
    }

    let Some(sid) = req_stream else {
        h2.close_gracefully().await;
        return Err(AetherError::Masque(
            "oob-h2 missing connect-ip stream".into(),
        ));
    };
    let Some(mut h3c) = h3_conn else {
        h2.close_gracefully().await;
        return Err(AetherError::Masque("oob-h2 missing h3 connection".into()));
    };

    // Let connect-ip 200 ACK + 1 small data-plane probe settle over the bootstrap carrier first so
    // the edge binds the bootstrap egress IP before we switch to direct UDP (passive migration).
    {
        let settle_probe = masque::build_dns_probe_packet(cfg.local_ipv4);
        if encode_ip_datagram_into(sid, &settle_probe, &mut enc_buf).is_ok() {
            let _ = conn.dgram_send(&enc_buf);
        }
        let settle_budget = if oob_region().is_some() || oob_proxy().is_some() {
            Duration::from_millis(1200)
        } else {
            Duration::from_millis(450)
        };
        let settle_deadline = Instant::now() + settle_budget;
        let mut settled = false;
        while Instant::now() < settle_deadline && !settled {
            while let Ok((w, _)) = conn.send(&mut tx_out_buf) {
                let ip_pkt = build_ip_udp(logical_local, peer, &tx_out_buf[..w]);
                if h2.outbound_tx.send(ip_pkt).await.is_err() {
                    break;
                }
            }
            let wait = conn
                .timeout()
                .unwrap_or(Duration::from_millis(30))
                .min(Duration::from_millis(50));
            match tokio::time::timeout(wait, h2.inbound_rx.recv()).await {
                Ok(Some(ip_pkt)) => {
                    if let Some((src, sp, _, dp, payload)) = parse_ip_udp(&ip_pkt) {
                        if src == peer_ip && sp == peer_port && dp == inner_port {
                            let mut p = payload.to_vec();
                            let _ = conn.recv(
                                &mut p,
                                quiche::RecvInfo {
                                    from: peer,
                                    to: logical_local,
                                },
                            );
                        }
                    }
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

    let direct_sock = bind_direct_udp(peer).await?;
    let direct_detour = crate::upstream::attach_detour(&direct_sock, peer).await?;
    let active_local = direct_sock.local_addr()?;
    let direct_sock = Arc::new(direct_sock);
    if cfg.noize.is_enabled() && crate::upstream::configured().is_none() {
        crate::noize::pre_handshake(&direct_sock, peer, &cfg.noize).await;
    }

    let max_dgram = conn
        .dgram_max_writable_len()
        .unwrap_or_else(|| datagram.saturating_sub(64));
    let pad_target = jittered_pad_target(max_dgram);
    let padded_probe = build_padded_dns_probe(cfg.local_ipv4, pad_target);
    let small_probe = masque::build_dns_probe_packet(cfg.local_ipv4);
    let _ = conn.send_ack_eliciting();
    // Send a padded datagram first so strict RFC 9000 servers get >= 3x anti-amplification budget
    // for their 1200-byte PATH_CHALLENGE on the migrated path; alternate with small_probe on retry.
    if encode_ip_datagram_into(sid, &padded_probe, &mut enc_buf).is_ok() {
        let _ = conn.dgram_send(&enc_buf);
    }
    let _ = flush_direct(&mut conn, &direct_sock, active_local, &mut tx_out_buf).await?;

    let mut direct_rx_accepted = 0usize;
    let mut direct_dgram_confirmed = !masque::data_check_enabled();
    let mut rbuf = vec![0u8; 65535];
    let mig_deadline = Instant::now() + migrate_timeout;
    let mut last_probe = Instant::now();
    let mut probe_attempt: u32 = 0;
    let mut h2_open = true;
    let mut transient_recv_errors = 0u32;

    while Instant::now() < mig_deadline {
        if last_probe.elapsed() >= Duration::from_millis(450) {
            probe_attempt = probe_attempt.wrapping_add(1);
            let _ = conn.send_ack_eliciting();
            let chosen = if probe_attempt % 2 == 1 {
                &small_probe
            } else {
                &padded_probe
            };
            if encode_ip_datagram_into(sid, chosen, &mut enc_buf).is_ok() {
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
                        h2.close_gracefully().await;
                        return Err(AetherError::Io(e));
                    }
                }
            }
            h2_pkt = h2.inbound_rx.recv(), if h2_open => {
                match h2_pkt {
                    Some(ip_pkt) => {
                        if let Some((src, sp, _, dp, payload)) = parse_ip_udp(&ip_pkt) {
                            if src == peer_ip && sp == peer_port && dp == inner_port {
                                let mut p = payload.to_vec();
                                let _ = conn.recv(&mut p, quiche::RecvInfo { from: peer, to: logical_local });
                            }
                        }
                    }
                    None => h2_open = false,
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

        let _ = flush_direct(&mut conn, &direct_sock, active_local, &mut tx_out_buf).await?;

        if direct_rx_accepted > 0 && direct_dgram_confirmed {
            break;
        }
        if conn.is_closed() {
            h2.close_gracefully().await;
            return Err(AetherError::Masque(
                "oob-h2 quic connection closed during direct udp migration".into(),
            ));
        }
    }

    h2.close_gracefully().await;

    if direct_rx_accepted == 0 || !direct_dgram_confirmed {
        let _ = conn.close(true, 0x00, b"oob-migrate-timeout");
        let _ = flush_direct(&mut conn, &direct_sock, active_local, &mut tx_out_buf).await;
        return Err(AetherError::Masque(
            "oob-h2 direct udp migration timed out (udp blocked or pop mismatch)".into(),
        ));
    }

    quic::log_or_debug(
        quiet,
        format!(
            "[+] [oob-h2] migrated to direct udp {active_local} -> {peer} (bootstrap carrier closed)"
        ),
    );
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let (mut outbound_rx, inbound_tx, mut ctrl_rx) = internals.into_parts();
    let (net_tx, mut net_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(
        crate::sysprofile::channel_capacity().max(1024),
    );
    let mut direct_path = OobDirectPath {
        reader: OobReaderSlot {
            handle: spawn_direct_reader(direct_sock.clone(), active_local, net_tx.clone()),
            _detour: direct_detour,
        },
        sock: direct_sock,
        local: active_local,
        draining: None,
    };

    let mut pending_outbound: VecDeque<Vec<u8>> = VecDeque::new();
    let mut pending_inbound: VecDeque<Vec<u8>> = VecDeque::new();
    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(20));
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ctrl_open = true;
    let mut outbound_open = true;

    let res = loop {
        direct_path.expire_draining();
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
                    None => break Err(AetherError::Masque("oob-h2 direct udp reader exited".into())),
                }
            }
            ctrl = ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Close) | None => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                    Some(Control::Migrate) => {
                        if conn.is_established() {
                            match direct_path.migrate(&mut conn, &cfg, sid, &net_tx, &mut enc_buf).await {
                                Ok(new_local) => {
                                    quic::log_or_debug(
                                        quiet,
                                        format!("[oob-h2] migrated direct udp socket -> {new_local}"),
                                    );
                                }
                                Err(e) => log::warn!("[oob-h2] migration failed: {e}"),
                            }
                        }
                    }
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
                    let _ = conn.recv(&mut data2, quiche::RecvInfo { from: from2, to: logical_local });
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
            &direct_path.sock,
            direct_path.local,
            &mut tx_out_buf,
        )
        .await
        {
            break Err(e);
        }

        if conn.is_closed() {
            break Ok(());
        }
    };

    drop(direct_path);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn ipv4_udp_round_trip_and_padded_dns_probe_size() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(162, 159, 199, 2);
        let payload = b"hello-oob-quic";
        let pkt = build_ipv4_udp(src, 45001, dst, 4443, payload);
        assert_eq!(ip_checksum(&pkt[..20]), 0);
        let (s, sp, d, dp, body) = parse_ipv4_udp(&pkt).expect("parse ipv4 udp");
        assert_eq!((s, sp, d, dp, body), (src, 45001, dst, 4443, &payload[..]));

        let padded = build_padded_dns_probe(src, 1200);
        assert_eq!(padded.len(), 1200);
        assert_eq!(ip_checksum(&padded[..20]), 0);
        let (ps, _, pd, pdp, pbody) = parse_ipv4_udp(&padded).expect("parse padded dns");
        assert_eq!(ps, src);
        assert_eq!(pd, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(pdp, 53);
        assert!(pbody.len() >= 1172);
    }

    #[tokio::test]
    async fn oob_quic_config_and_peer_resolution() {
        let _options = crate::tls::hold_options().await;
        crate::settings::remove("AETHER_QUIC_OOB_H2");
        crate::settings::remove("AETHER_OOB_H2_PEER");
        assert!(!enabled());
        assert_eq!(
            oob_h2_peer("162.159.199.2:4443".parse().unwrap()),
            "162.159.199.2:4443".parse().unwrap()
        );
        crate::settings::set("AETHER_QUIC_OOB_H2", "1");
        crate::settings::set("AETHER_OOB_H2_PEER", "162.159.199.2:8443");
        assert!(enabled());
        assert!(enabled_for_hop(true));
        assert!(!enabled_for_hop(false));
        assert_eq!(
            oob_h2_peer("162.159.199.2:4443".parse().unwrap()),
            "162.159.199.2:8443".parse().unwrap()
        );
        crate::settings::remove("AETHER_QUIC_OOB_H2");
        crate::settings::remove("AETHER_OOB_H2_PEER");
    }

    fn build_server_cfg() -> quiche::Config {
        let pair = crate::account::generate_masque_keypair().expect("server keypair");
        let mut builder = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls())
            .expect("ssl builder");
        builder
            .set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
            .expect("min tls");
        builder
            .set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
            .expect("max tls");
        let cert = boring::x509::X509::from_pem(&pair.cert_pem).expect("cert");
        let key = boring::pkey::PKey::private_key_from_pem(&pair.key_pem).expect("key");
        builder.set_certificate(&cert).expect("set cert");
        builder.set_private_key(&key).expect("set key");
        let mut cfg =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder)
                .expect("server cfg");
        cfg.set_application_protos(&[consts::ALPN_H3])
            .expect("alpn");
        cfg.set_max_idle_timeout(30_000);
        cfg.set_max_recv_udp_payload_size(1350);
        cfg.set_max_send_udp_payload_size(1350);
        cfg.set_initial_max_data(10_000_000);
        cfg.set_initial_max_stream_data_bidi_local(2_000_000);
        cfg.set_initial_max_stream_data_bidi_remote(2_000_000);
        cfg.set_initial_max_stream_data_uni(2_000_000);
        cfg.set_initial_max_streams_bidi(100);
        cfg.set_initial_max_streams_uni(100);
        cfg.set_disable_active_migration(true);
        cfg.enable_dgram(true, 1024, 1024);
        cfg
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oob_h2_bootstraps_quic_past_long_header_dpi_and_migrates_to_direct_udp() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");

        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind srv"));
        let server_addr = server_sock.local_addr().expect("srv addr");

        let dpi_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind dpi"));
        let dpi_addr = dpi_sock.local_addr().expect("dpi addr");
        let long_headers_on_direct = Arc::new(AtomicUsize::new(0));
        let short_headers_on_direct = Arc::new(AtomicUsize::new(0));
        let direct_ports = Arc::new(Mutex::new(std::collections::HashSet::<u16>::new()));
        let lh_clone = long_headers_on_direct.clone();
        let sh_clone = short_headers_on_direct.clone();
        let dp_clone = direct_ports.clone();

        let dpi_back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("dpi back"));
        let dpi_task = tokio::spawn(async move {
            let mut client_slot: Option<SocketAddr> = None;
            let mut fbuf = vec![0u8; 65535];
            let mut bbuf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    r = dpi_sock.recv_from(&mut fbuf) => {
                        let Ok((n, from)) = r else { break };
                        if n == 0 { continue; }
                        if (fbuf[0] & 0x80) != 0 {
                            lh_clone.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if n >= 8 && fbuf[4..8] == [0x21, 0x12, 0xa4, 0x42] {
                            continue;
                        }
                        sh_clone.fetch_add(1, Ordering::Relaxed);
                        dp_clone.lock().insert(from.port());
                        client_slot = Some(from);
                        let _ = dpi_back.send_to(&fbuf[..n], server_addr).await;
                    }
                    r = dpi_back.recv_from(&mut bbuf) => {
                        let Ok((n, _)) = r else { break };
                        if let Some(c) = client_slot {
                            let _ = dpi_sock.send_to(&bbuf[..n], c).await;
                        }
                    }
                }
            }
        });

        let server_task = tokio::spawn(async move {
            let mut srv_cfg = build_server_cfg();
            let mut conn: Option<quiche::Connection> = None;
            let mut h3c: Option<h3::Connection> = None;
            let mut connect_sid: Option<u64> = None;
            let mut first_peer: Option<SocketAddr> = None;
            let mut new_path_rx_bytes = 0usize;
            let mut new_path_tx_bytes = 0usize;
            let mut buf = vec![0u8; 65535];
            let mut out = vec![0u8; 1350];
            let mut dgram = vec![0u8; 65535];

            loop {
                let wait = conn
                    .as_ref()
                    .and_then(|c| c.timeout())
                    .unwrap_or(Duration::from_millis(20))
                    .min(Duration::from_millis(20));
                tokio::select! {
                    r = server_sock.recv_from(&mut buf) => {
                        let Ok((n, from)) = r else { break };
                        if conn.is_none() {
                            if n < 1200 || (buf[0] & 0xf0) != 0xc0 {
                                continue;
                            }
                            let mut scid_b = [0u8; 16];
                            rand::rng().fill_bytes(&mut scid_b);
                            let scid = quiche::ConnectionId::from_ref(&scid_b);
                            if let Ok(c) = quiche::accept(&scid, None, server_addr, from, &mut srv_cfg) {
                                first_peer = Some(from);
                                conn = Some(c);
                            }
                        }
                        if let Some(c) = conn.as_mut() {
                            if first_peer.is_some_and(|fp| fp != from) {
                                new_path_rx_bytes += n;
                            }
                            let _ = c.recv(&mut buf[..n], quiche::RecvInfo { from, to: server_addr });
                        }
                    }
                    _ = tokio::time::sleep(wait) => {
                        if let Some(c) = conn.as_mut() {
                            c.on_timeout();
                        }
                    }
                }

                if let Some(c) = conn.as_mut() {
                    if c.is_established() && h3c.is_none() {
                        let mut h3_cfg = h3::Config::new().expect("h3 cfg");
                        h3_cfg.enable_extended_connect(true);
                        if let Ok(hc) = h3::Connection::with_transport(c, &h3_cfg) {
                            h3c = Some(hc);
                        }
                    }
                    if let Some(hc) = h3c.as_mut() {
                        loop {
                            match hc.poll(c) {
                                Ok((sid, h3::Event::Headers { .. })) => {
                                    connect_sid = Some(sid);
                                    let resp = vec![h3::Header::new(b":status", b"200")];
                                    let _ = hc.send_response(c, sid, &resp, false);
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    if let Some(sid) = connect_sid {
                        while let Ok(dn) = c.dgram_recv(&mut dgram) {
                            if let Ok(Some(ip_pkt)) = masque::decode_ip_datagram(&dgram[..dn], sid)
                            {
                                if let Ok(framed) = masque::encode_ip_datagram(sid, &ip_pkt) {
                                    let _ = c.dgram_send(&framed);
                                }
                            }
                        }
                    }
                    while let Ok((w, info)) = c.send(&mut out) {
                        if first_peer.is_some_and(|fp| fp != info.to) {
                            if new_path_tx_bytes + w > new_path_rx_bytes * 3 {
                                continue;
                            }
                            new_path_tx_bytes += w;
                        }
                        let _ = server_sock.send_to(&out[..w], info.to).await;
                    }
                }
            }
        });

        let h2_closed = Arc::new(AtomicBool::new(false));
        let h2_closed_clone = h2_closed.clone();
        let (h2_out_tx, mut h2_out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (h2_in_tx, h2_in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (h2_ctrl_tx, mut h2_ctrl_rx) = mpsc::channel::<Control>(8);
        let oob_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("oob udp"));
        let h2_sim_task = tokio::spawn(async move {
            let mut last_src = (Ipv4Addr::new(172, 16, 0, 2), 0u16);
            let mut rbuf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    pkt = h2_out_rx.recv() => {
                        let Some(ip_pkt) = pkt else { break };
                        if let Some((sip, sp, _, _, payload)) = parse_ipv4_udp(&ip_pkt) {
                            last_src = (sip, sp);
                            let _ = oob_udp.send_to(payload, server_addr).await;
                        }
                    }
                    r = oob_udp.recv_from(&mut rbuf) => {
                        let Ok((n, _)) = r else { break };
                        let ip_reply = build_ipv4_udp(
                            Ipv4Addr::new(127, 0, 0, 1),
                            dpi_addr.port(),
                            last_src.0,
                            last_src.1,
                            &rbuf[..n],
                        );
                        if h2_in_tx.send(ip_reply).await.is_err() {
                            break;
                        }
                    }
                    ctrl = h2_ctrl_rx.recv() => {
                        if matches!(ctrl, Some(Control::Close) | None) {
                            h2_closed_clone.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            }
            Ok(())
        });

        let bootstrap = BootstrapH2 {
            outbound_tx: h2_out_tx,
            inbound_rx: h2_in_rx,
            ctrl_tx: h2_ctrl_tx,
            task: h2_sim_task,
            assigned_v4: None,
            assigned_v6: None,
            _helper: None,
        };

        let pair = crate::account::generate_masque_keypair().expect("client keypair");
        let cfg = TunnelConfig {
            peer: dpi_addr,
            sni: "www.cloudflare.com".to_string(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ech_config_list: None,
            noize: crate::noize::NoizeConfig::off(),
            local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
            quiet: true,
            max_datagram: 1350,
            version_bait: false,
        };

        let (chans, internals) = quic::channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run_with_bootstrap(
            cfg,
            internals,
            None,
            Some(ready_tx),
            bootstrap,
            OOB_MIGRATE_TIMEOUT,
        ));

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .expect("oob ready timeout")
            .expect("oob ready ok");

        assert_eq!(
            long_headers_on_direct.load(Ordering::Relaxed),
            0,
            "zero QUIC long headers may ever touch direct UDP"
        );
        assert!(
            short_headers_on_direct.load(Ordering::Relaxed) > 0,
            "direct UDP must carry encrypted short-header packets"
        );
        assert!(
            h2_closed.load(Ordering::Acquire),
            "temporary h2 bootstrap carrier must be closed once direct udp is active"
        );

        let sample_ip = masque::build_dns_probe_packet(Ipv4Addr::new(172, 16, 0, 2));
        chans
            .outbound_tx
            .send(sample_ip.clone())
            .await
            .expect("send ip");
        let mut inbound = chans.inbound_rx;
        let echoed = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
            .await
            .expect("echo timeout")
            .expect("echo packet");
        assert_eq!(echoed, sample_ip);

        // Trigger Control::Migrate and verify passive UDP port hop succeeds with data flowing.
        chans
            .ctrl_tx
            .send(Control::Migrate)
            .await
            .expect("send migrate");
        let sample_ip_2 = masque::build_dns_probe_packet(Ipv4Addr::new(172, 16, 0, 2));
        chans
            .outbound_tx
            .send(sample_ip_2.clone())
            .await
            .expect("send post-migrate ip");
        let got_post_migrate = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(pkt) = inbound.recv().await {
                if pkt == sample_ip_2 {
                    return true;
                }
            }
            false
        })
        .await
        .expect("post-migrate echo timeout");
        assert!(got_post_migrate, "data must continue flowing after Control::Migrate");
        assert!(
            direct_ports.lock().len() >= 2,
            "Control::Migrate must hop to a fresh local UDP port"
        );

        let _ = chans.ctrl_tx.send(Control::Close).await;
        client_task.abort();
        dpi_task.abort();
        server_task.abort();
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[test]
    fn ipv4_udp_parser_and_builder_fuzz_corpus_never_panics() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for edge in [
            vec![],
            vec![0x45],
            vec![0x40; 28],
            vec![0x4f; 28],
            vec![0x60; 48],
            vec![
                0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2, 0, 4,
                0, 0,
            ],
            vec![
                0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2, 0xff,
                0xff, 0, 0,
            ],
        ] {
            let _ = parse_ipv4_udp(&edge);
        }

        for _ in 0..20_000 {
            let len = (next_u64() % 128) as usize;
            let mut raw = vec![0u8; len];
            for b in &mut raw {
                *b = (next_u64() & 0xff) as u8;
            }
            if len >= 10 && (next_u64() % 3 == 0) {
                raw[0] = 0x40 | ((next_u64() % 16) as u8);
                raw[9] = 17;
            }
            if let Some((_, _, _, _, payload)) = parse_ipv4_udp(&raw) {
                assert!(payload.len() <= raw.len());
            }
        }

        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(162, 159, 199, 2);
        for len in [0usize, 1, 7, 20, 512, 1400] {
            let payload = vec![0xa5u8; len];
            let built = build_ipv4_udp(src, 40_000 + len as u16, dst, 4443, &payload);
            assert_eq!(ip_checksum(&built[..20]), 0);
            let (s, sp, d, dp, body) = parse_ipv4_udp(&built).expect("round-trip");
            assert_eq!(
                (s, sp, d, dp, body),
                (src, 40_000 + len as u16, dst, 4443, &payload[..])
            );
        }

        for target in [0usize, 28, 64, 256, 1100, 1200, 1452] {
            let probe = build_padded_dns_probe(src, target);
            assert_eq!(ip_checksum(&probe[..20]), 0);
            assert!(parse_ipv4_udp(&probe).is_some());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oob_h2_times_out_cleanly_and_closes_h2_when_direct_udp_is_blackholed() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");

        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind srv"));
        let server_addr = server_sock.local_addr().expect("srv addr");
        let blackhole_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind blackhole");
        let blackhole_addr = blackhole_sock.local_addr().expect("blackhole addr");

        let server_task = tokio::spawn(async move {
            let mut srv_cfg = build_server_cfg();
            let mut conn: Option<quiche::Connection> = None;
            let mut h3c: Option<h3::Connection> = None;
            let mut buf = vec![0u8; 65535];
            let mut out = vec![0u8; 1350];
            loop {
                let wait = conn
                    .as_ref()
                    .and_then(|c| c.timeout())
                    .unwrap_or(Duration::from_millis(20))
                    .min(Duration::from_millis(20));
                tokio::select! {
                    r = server_sock.recv_from(&mut buf) => {
                        let Ok((n, from)) = r else { break };
                        if conn.is_none() && n >= 1200 && (buf[0] & 0xf0) == 0xc0 {
                            let mut scid_b = [0u8; 16];
                            rand::rng().fill_bytes(&mut scid_b);
                            let scid = quiche::ConnectionId::from_ref(&scid_b);
                            if let Ok(c) = quiche::accept(&scid, None, server_addr, from, &mut srv_cfg) {
                                conn = Some(c);
                            }
                        }
                        if let Some(c) = conn.as_mut() {
                            let _ = c.recv(&mut buf[..n], quiche::RecvInfo { from, to: server_addr });
                        }
                    }
                    _ = tokio::time::sleep(wait) => {
                        if let Some(c) = conn.as_mut() {
                            c.on_timeout();
                        }
                    }
                }
                if let Some(c) = conn.as_mut() {
                    if c.is_established() && h3c.is_none() {
                        let mut h3_cfg = h3::Config::new().expect("h3 cfg");
                        h3_cfg.enable_extended_connect(true);
                        if let Ok(hc) = h3::Connection::with_transport(c, &h3_cfg) {
                            h3c = Some(hc);
                        }
                    }
                    if let Some(hc) = h3c.as_mut() {
                        while let Ok((sid, h3::Event::Headers { .. })) = hc.poll(c) {
                            let resp = vec![h3::Header::new(b":status", b"200")];
                            let _ = hc.send_response(c, sid, &resp, false);
                        }
                    }
                    while let Ok((w, info)) = c.send(&mut out) {
                        let _ = server_sock.send_to(&out[..w], info.to).await;
                    }
                }
            }
        });

        let h2_closed = Arc::new(AtomicBool::new(false));
        let h2_closed_c = h2_closed.clone();
        let (h2_out_tx, mut h2_out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (h2_in_tx, h2_in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (h2_ctrl_tx, mut h2_ctrl_rx) = mpsc::channel::<Control>(8);
        let oob_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("oob udp"));
        let h2_task = tokio::spawn(async move {
            let mut last_src = (Ipv4Addr::new(172, 16, 0, 2), 0u16);
            let mut rbuf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    pkt = h2_out_rx.recv() => {
                        let Some(ip_pkt) = pkt else { break };
                        if let Some((sip, sp, _, _, payload)) = parse_ipv4_udp(&ip_pkt) {
                            last_src = (sip, sp);
                            let _ = oob_udp.send_to(payload, server_addr).await;
                        }
                    }
                    r = oob_udp.recv_from(&mut rbuf) => {
                        let Ok((n, _)) = r else { break };
                        let ip_reply = build_ipv4_udp(
                            Ipv4Addr::new(127, 0, 0, 1),
                            blackhole_addr.port(),
                            last_src.0,
                            last_src.1,
                            &rbuf[..n],
                        );
                        if h2_in_tx.send(ip_reply).await.is_err() {
                            break;
                        }
                    }
                    ctrl = h2_ctrl_rx.recv() => {
                        if matches!(ctrl, Some(Control::Close) | None) {
                            h2_closed_c.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            }
            Ok(())
        });

        let pair = crate::account::generate_masque_keypair().expect("client keypair");
        let cfg = TunnelConfig {
            peer: blackhole_addr,
            sni: "www.cloudflare.com".to_string(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ech_config_list: None,
            noize: crate::noize::NoizeConfig::off(),
            local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
            quiet: true,
            max_datagram: 1350,
            version_bait: false,
        };

        let (_chans, internals) = quic::channels();
        let res = run_with_bootstrap(
            cfg,
            internals,
            None,
            None,
            BootstrapH2 {
                outbound_tx: h2_out_tx,
                inbound_rx: h2_in_rx,
                ctrl_tx: h2_ctrl_tx,
                task: h2_task,
                assigned_v4: None,
                assigned_v6: None,
                _helper: None,
            },
            Duration::from_millis(450),
        )
        .await;

        assert!(
            res.is_err(),
            "blackholed direct udp must fail deterministically"
        );
        assert!(
            h2_closed.load(Ordering::Acquire),
            "temporary h2 must close cleanly on migration timeout"
        );

        drop(blackhole_sock);
        server_task.abort();
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test]
    async fn oob_run_rejects_ipv6_peer_and_http_upstream_immediately() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        let pair = crate::account::generate_masque_keypair().expect("keypair");
        let base_cfg = |peer: SocketAddr| TunnelConfig {
            peer,
            sni: "www.cloudflare.com".to_string(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: pair.cert_pem.clone(),
            key_pem: pair.key_pem.clone(),
            ech_config_list: None,
            noize: crate::noize::NoizeConfig::off(),
            local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
            quiet: true,
            max_datagram: 1350,
            version_bait: true,
        };

        crate::settings::set("AETHER_UPSTREAM", "http://127.0.0.1:8080");
        let (_, internals) = quic::channels();
        let t0 = Instant::now();
        let v6_http_err = run(
            base_cfg("[2606:4700:103::1]:4443".parse().unwrap()),
            internals,
            None,
            None,
        )
        .await
        .expect_err("http upstream rejected for ipv6");
        assert!(v6_http_err.to_string().contains("socks5"), "{v6_http_err}");
        assert!(t0.elapsed() < Duration::from_millis(500));

        let (_, internals2) = quic::channels();
        let t1 = Instant::now();
        let http_err = run(
            base_cfg("162.159.199.2:4443".parse().unwrap()),
            internals2,
            None,
            None,
        )
        .await
        .expect_err("http upstream rejected");
        assert!(http_err.to_string().contains("socks5"), "{http_err}");
        assert!(t1.elapsed() < Duration::from_millis(500));
        crate::settings::remove("AETHER_UPSTREAM");
    }

    #[tokio::test]
    async fn oob_cli_flags_auto_select_h3_unless_h2_explicit_and_reject_missing_value() {
        let _options = tls::hold_options().await;
        let clear = || {
            for k in [
                "AETHER_QUIC_OOB_H2",
                "AETHER_OOB_H2_PEER",
                "AETHER_MASQUE_HTTP2",
            ] {
                crate::settings::remove(k);
            }
        };

        clear();
        assert_eq!(
            crate::cli::parse_args(vec![
                "--oob-h2".into(),
                "--oob-h2-peer".into(),
                "162.159.199.2:8443".into(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert!(enabled());
        assert!(!masque_h2::enabled());
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_HTTP2").as_deref(),
            Ok("0")
        );
        assert_eq!(
            oob_h2_peer("162.159.199.2:4443".parse().unwrap()),
            "162.159.199.2:8443".parse().unwrap()
        );

        clear();
        assert_eq!(
            crate::cli::parse_args(vec!["--h2".into(), "--oob-h2".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert!(masque_h2::enabled());
        assert!(enabled());

        clear();
        assert_eq!(
            crate::cli::parse_args(vec!["--oob-h2".into(), "--h2".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert!(masque_h2::enabled());
        assert!(enabled());

        clear();
        assert!(crate::cli::parse_args(vec!["--oob-h2-peer".into()]).is_err());
        clear();
    }

    #[test]
    fn oob_region_and_proxy_cli_flags_enable_migration_without_ping_recursion() {
        let _ctx = crate::settings::fresh();
        assert!(!enabled());
        assert_eq!(oob_region(), None);
        assert_eq!(oob_proxy(), None);

        assert_eq!(
            crate::cli::parse_args(vec!["--oob-region".into(), "de".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(oob_region().as_deref(), Some("DE"));
        assert!(enabled());
        assert!(!enabled_for_ping());
        assert!(!masque_h2::enabled());

        crate::settings::set("AETHER_OOB_REGION", "INVALID");
        assert_eq!(oob_region(), None);

        crate::settings::remove("AETHER_OOB_REGION");
        crate::settings::remove("AETHER_QUIC_OOB_H2");
        assert_eq!(
            crate::cli::parse_args(vec![
                "--oob-proxy".into(),
                "socks5://127.0.0.1:18195".into()
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(oob_proxy().as_deref(), Some("socks5://127.0.0.1:18195"));
        assert!(enabled());
        assert!(!enabled_for_ping());
    }

    #[test]
    fn oob_region_auto_and_colo_mapper_and_ipv6_framing_and_breaker() {
        let _ctx = crate::settings::fresh();
        assert_eq!(
            crate::cli::parse_args(vec!["--oob-region".into(), "auto".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(oob_region().as_deref(), Some("AUTO"));
        assert_eq!(region_for_colo("fra"), "DE");
        assert_eq!(region_for_colo("AMS"), "NL");
        assert_eq!(region_for_colo("CDG"), "FR");
        assert_eq!(region_for_colo("LHR"), "GB");
        assert_eq!(region_for_colo("SIN"), "SG");
        assert_eq!(region_for_colo("UNKNOWN"), "DE");

        let s6: Ipv6Addr = "2606:4700:110::2".parse().unwrap();
        let d6: Ipv6Addr = "2606:4700:103::1".parse().unwrap();
        let pkt = build_ipv6_udp(s6, 44444, d6, 8095, b"quic-v6-hello");
        let (ps, psp, pd, pdp, payload) = parse_ipv6_udp(&pkt).expect("valid ipv6 udp");
        assert_eq!((ps, psp, pd, pdp), (s6, 44444, d6, 8095));
        assert_eq!(payload, b"quic-v6-hello");
        assert_ne!(u16::from_be_bytes([pkt[46], pkt[47]]), 0);

        let now = Instant::now();
        let mut breaker = OobBootstrapBreaker::default();
        assert!(breaker.pending_wait(now).is_none());
        let d1 = breaker.record_failure(now);
        let d2 = breaker.record_failure(now);
        assert!(d1 >= Duration::from_millis(1250));
        assert!(d2 >= Duration::from_millis(2250));
        assert!(breaker.pending_wait(now).is_some());
        breaker.record_success();
        assert!(breaker.pending_wait(now).is_none());
    }

    #[test]
    fn bootstrap_h2_candidates_include_cross_family_fallback_unless_explicit() {
        let v6_peer: SocketAddr = "[2606:4700:103::1]:4443".parse().unwrap();
        let cands = bootstrap_h2_candidates(v6_peer, v6_peer, false);
        assert!(cands.iter().any(|a| a.is_ipv6()));
        assert_eq!(
            cands.last().copied(),
            Some("162.159.199.2:8095".parse().unwrap()),
            "v6 peer must append v4 cross-family H2 fallback"
        );

        let v4_peer: SocketAddr = "162.159.199.1:4443".parse().unwrap();
        let cands_v4 = bootstrap_h2_candidates(v4_peer, v4_peer, false);
        assert_eq!(
            cands_v4.last().copied(),
            Some("[2606:4700:103::2]:8095".parse().unwrap()),
            "v4 peer must append v6 cross-family H2 fallback"
        );

        // Explicit --oob-h2-peer override or loopback must NOT silently jump IP families.
        let explicit = bootstrap_h2_candidates(v6_peer, v4_peer, true);
        assert_eq!(explicit[0], v4_peer);
        let lo: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        assert!(
            bootstrap_h2_candidates(lo, lo, false)
                .iter()
                .all(SocketAddr::is_ipv4)
        );
    }
}
