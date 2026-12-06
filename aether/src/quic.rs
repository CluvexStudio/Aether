use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use octets::OctetsMut;
use quiche::h3;
use quiche::h3::NameValue;
use rand::{Rng, RngExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::masque::{self, CapsuleParser};
use crate::noize::{self, NoizeConfig};
use crate::tls::{self, TlsParams};
use crate::{consts, error::AetherError, error::Result};

#[derive(Debug, thiserror::Error)]
pub enum QuicError {
    #[error("no spare dcids for migration")]
    NoSpareConnectionIds,
    #[error("verify timeout")]
    VerifyTimeout,
    #[error("status {0}")]
    Status(String),
    #[error("closed before data-plane confirmation")]
    ClosedBeforeConfirmation,
}

pub const MAX_DATAGRAM_SIZE: usize = 1452;
pub const MIN_DATAGRAM_SIZE: usize = 1200;

const MAX_NET_BATCH: usize = 64;
const MAX_OUTBOUND_BATCH: usize = 64;
const MAX_PENDING_OUTBOUND: usize = 256;
const MAX_PENDING_INBOUND: usize = 512;
const BACKPRESSURE_WAKE: Duration = Duration::from_millis(2);
const MIGRATE_DRAIN_WINDOW: Duration = Duration::from_millis(1500);
const MIN_MIGRATE_SECS: u64 = 5;
const MAX_MIGRATE_SECS: u64 = 86_400;

pub fn parse_migrate_interval(raw: &str) -> Option<Duration> {
    let secs = raw.trim().parse::<u64>().ok()?;
    if secs == 0 {
        return None;
    }
    Some(Duration::from_secs(
        secs.clamp(MIN_MIGRATE_SECS, MAX_MIGRATE_SECS),
    ))
}

pub fn configured_migrate_interval() -> Option<Duration> {
    crate::settings::var("AETHER_QUIC_MIGRATE_SECS")
        .ok()
        .and_then(|v| parse_migrate_interval(&v))
}

fn next_migrate_at(every: Duration) -> Instant {
    let cap_ms = (every.as_millis() as u64 / 5).min(5000);
    let jitter_ms = if cap_ms > 0 {
        rand::rng().random_range(0..=cap_ms)
    } else {
        0
    };
    Instant::now() + every + Duration::from_millis(jitter_ms)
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

fn build_migration_padded_probe(local_v4: Ipv4Addr, max_dgram: usize) -> Vec<u8> {
    let hi = max_dgram.saturating_sub(4).min(1150);
    let lo = hi.saturating_sub(64).max(1060.min(hi));
    let target_len = if hi > lo {
        rand::rng().random_range(lo..=hi)
    } else {
        hi
    };
    let mut dns = Vec::with_capacity(target_len);
    let tx_id: u16 = rand::rng().random();
    dns.extend_from_slice(&tx_id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    dns.push(10);
    dns.extend_from_slice(b"cloudflare");
    dns.push(3);
    dns.extend_from_slice(b"com");
    dns.push(0);
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let min_opt = 15usize;
    let max_udp = target_len.saturating_sub(28);
    let pad = max_udp.saturating_sub(dns.len() + min_opt);
    let rdlen = (4 + pad) as u16;
    dns.push(0x00);
    dns.extend_from_slice(&41u16.to_be_bytes());
    dns.extend_from_slice(&1232u16.to_be_bytes());
    dns.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    dns.extend_from_slice(&rdlen.to_be_bytes());
    dns.extend_from_slice(&12u16.to_be_bytes());
    dns.extend_from_slice(&(pad as u16).to_be_bytes());
    dns.resize(dns.len() + pad, 0);

    let udp_len = (8 + dns.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    let id: u16 = rand::rng().random();
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&local_v4.octets());
    pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    let src_port = 40_000 + (rand::rng().random::<u16>() % 20_000);
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(&dns);

    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&local_v4.octets());
    pseudo.extend_from_slice(&[1, 1, 1, 1]);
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

fn net_queue() -> usize {
    let base = crate::sysprofile::channel_capacity();
    if base >= 1024 {
        base * 4
    } else if base >= 512 {
        base * 2
    } else {
        base
    }
}

async fn bind_udp_fast(bind_addr: SocketAddr) -> Result<UdpSocket> {
    use socket2::{Domain, Socket, Type};
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, None).map_err(AetherError::Io)?;
    sock.set_nonblocking(true).map_err(AetherError::Io)?;

    let base_buf = crate::sysprofile::udp_socket_buf_bytes();
    let buf_size = if base_buf >= 7 * 1024 * 1024 {
        8 * 1024 * 1024
    } else {
        base_buf
    };
    let _ = sock.set_recv_buffer_size(buf_size);
    let _ = sock.set_send_buffer_size(buf_size);
    crate::egress::apply(socket2::SockRef::from(&sock)).map_err(AetherError::Io)?;

    sock.bind(&bind_addr.into()).map_err(AetherError::Io)?;
    UdpSocket::from_std(sock.into()).map_err(AetherError::Io)
}

#[derive(Debug, Clone)]
pub enum Control {
    Migrate,
    Close,
}

#[derive(Debug, Clone)]
pub struct AssignedAddr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ech_config_list: Option<Vec<u8>>,
    pub noize: NoizeConfig,
    pub local_ipv4: Ipv4Addr,
    pub quiet: bool,
    pub max_datagram: usize,
    pub version_bait: bool,
}

impl TunnelConfig {
    pub fn datagram_budget(&self) -> usize {
        self.max_datagram
            .clamp(MIN_DATAGRAM_SIZE, MAX_DATAGRAM_SIZE)
    }
}

pub struct Channels {
    pub outbound_tx: mpsc::Sender<Vec<u8>>,
    pub inbound_rx: mpsc::Receiver<Vec<u8>>,
    pub ctrl_tx: mpsc::Sender<Control>,
}

pub fn channels() -> (Channels, Internals) {
    let (outbound_tx, outbound_rx) = mpsc::channel(net_queue());
    let (inbound_tx, inbound_rx) = mpsc::channel(net_queue());
    let (ctrl_tx, ctrl_rx) = mpsc::channel(16);

    (
        Channels {
            outbound_tx,
            inbound_rx,
            ctrl_tx,
        },
        Internals {
            outbound_rx,
            inbound_tx,
            ctrl_rx,
        },
    )
}

pub struct Internals {
    outbound_rx: mpsc::Receiver<Vec<u8>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Control>,
}

impl Internals {
    pub fn into_parts(
        self,
    ) -> (
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Control>,
    ) {
        (self.outbound_rx, self.inbound_tx, self.ctrl_rx)
    }
}

type NetPacket = (u64, SocketAddr, SocketAddr, Vec<u8>);

fn bind_addr_for(peer: &SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    }
}

fn random_scid() -> [u8; 16] {
    let mut scid = [0u8; 16];
    rand::rng().fill_bytes(&mut scid);
    scid
}

/// A QUIC connection to `peer`, named `sni` in its ClientHello, ready for its first packet: on it
/// what the fingerprint sets on each connection (see `tls::prepare_quic`), and the ECH key `ech`
/// when there is one. A key that cannot be set fails the connection.
fn connect(
    sni: &str,
    local: SocketAddr,
    peer: SocketAddr,
    config: &mut quiche::Config,
    ech: Option<&[u8]>,
) -> Result<quiche::Connection> {
    let scid_bytes = random_scid();
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let mut conn = quiche::connect(Some(sni), &scid, local, peer, config)?;
    tls::prepare_quic(&mut conn)?;
    if let Some(ech) = ech {
        tls::inject_ech(&mut conn, ech)?;
    }
    Ok(conn)
}

const QUIC_V2_VERSION: u32 = 0x6b33_43cf;
const QUIC_V2_BAIT_WAIT: Duration = Duration::from_millis(600);
const QUIC_V2_BAIT_LEN: usize = 1200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicPrimer {
    Off,
    Stun,
    ZeroRtt,
    V2Bait,
    Polymorphic,
}

impl QuicPrimer {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "0" | "false" | "no" => Some(Self::Off),
            "stun" => Some(Self::Stun),
            "0rtt" | "zerortt" | "zero-rtt" => Some(Self::ZeroRtt),
            "v2" | "bait" | "quic-v2" => Some(Self::V2Bait),
            "poly" | "polymorphic" => Some(Self::Polymorphic),
            _ => None,
        }
    }
}

pub(crate) fn quic_v2_bait_enabled() -> bool {
    !matches!(
        crate::settings::var("AETHER_QUIC_V2").as_deref(),
        Ok("0") | Ok("off") | Ok("false") | Ok("no")
    )
}

pub fn configured_primer() -> QuicPrimer {
    if let Ok(raw) = crate::settings::var("AETHER_QUIC_PRIMER") {
        if let Some(p) = QuicPrimer::parse(&raw) {
            return p;
        }
    }
    if !quic_v2_bait_enabled() {
        return QuicPrimer::Off;
    }
    QuicPrimer::Polymorphic
}

fn build_stun_primer() -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[1] = 0x01;
    pkt[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    rand::rng().fill_bytes(&mut pkt[8..20]);
    pkt
}

fn build_zero_rtt_primer() -> [u8; 48] {
    let mut rng = rand::rng();
    let mut pkt = [0u8; 48];
    pkt[0] = 0xd3;
    pkt[1..5].copy_from_slice(&quiche::PROTOCOL_VERSION.to_be_bytes());
    pkt[5] = 8;
    rng.fill_bytes(&mut pkt[6..14]);
    pkt[14] = 8;
    rng.fill_bytes(&mut pkt[15..23]);
    pkt[23] = 24;
    rng.fill_bytes(&mut pkt[24..48]);
    pkt
}

async fn send_datagram_raw(sock: &UdpSocket, target: SocketAddr, pkt: &[u8]) {
    if sock.peer_addr().is_ok() {
        let _ = sock.send(pkt).await;
    } else {
        let _ = sock.send_to(pkt, target).await;
    }
}

async fn send_primer(
    sock: &UdpSocket,
    target: SocketAddr,
    primer: QuicPrimer,
    v2_wait: Duration,
    v2_tries: usize,
) {
    match primer {
        QuicPrimer::Off => {}
        QuicPrimer::Stun => {
            let pkt = build_stun_primer();
            send_datagram_raw(sock, target, &pkt).await;
        }
        QuicPrimer::ZeroRtt => {
            let pkt = build_zero_rtt_primer();
            send_datagram_raw(sock, target, &pkt).await;
        }
        QuicPrimer::Polymorphic => {
            if rand::rng().random::<bool>() {
                let pkt = build_stun_primer();
                send_datagram_raw(sock, target, &pkt).await;
            } else {
                let pkt = build_zero_rtt_primer();
                send_datagram_raw(sock, target, &pkt).await;
            }
        }
        QuicPrimer::V2Bait => {
            send_version_bait(sock, target, v2_wait, v2_tries).await;
        }
    }
}

async fn send_migration_primer(sock: &UdpSocket, target: SocketAddr, primer: QuicPrimer) {
    match primer {
        QuicPrimer::Off => {}
        QuicPrimer::ZeroRtt => {
            let pkt = build_zero_rtt_primer();
            send_datagram_raw(sock, target, &pkt).await;
        }
        QuicPrimer::Stun | QuicPrimer::V2Bait | QuicPrimer::Polymorphic => {
            let pkt = build_stun_primer();
            send_datagram_raw(sock, target, &pkt).await;
        }
    }
}

fn quic_varint2(value: u64) -> [u8; 2] {
    (((value & 0x3fff) as u16) | 0x4000).to_be_bytes()
}

fn build_version_bait() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    rng.fill_bytes(&mut dcid);
    rng.fill_bytes(&mut scid);

    let mut pkt = Vec::with_capacity(QUIC_V2_BAIT_LEN);
    pkt.push(0xc3);
    pkt.extend_from_slice(&QUIC_V2_VERSION.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(&dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(&scid);
    pkt.push(0x00);

    let remaining = QUIC_V2_BAIT_LEN - pkt.len() - 2;
    pkt.extend_from_slice(&quic_varint2(remaining as u64));
    let mut pn = [0u8; 4];
    rng.fill_bytes(&mut pn);
    pkt.extend_from_slice(&pn);
    pkt.resize(QUIC_V2_BAIT_LEN, 0);
    pkt
}

async fn send_version_bait(sock: &UdpSocket, target: SocketAddr, wait: Duration, tries: usize) {
    let bait = build_version_bait();
    let connected = sock.peer_addr().is_ok();
    let mut buf = [0u8; 2048];

    for attempt in 0..tries.max(1) {
        let sent = if connected {
            sock.send(&bait).await
        } else {
            sock.send_to(&bait, target).await
        };
        if sent.is_err() {
            return;
        }

        let answered = tokio::time::timeout(wait, async {
            if connected {
                sock.recv(&mut buf).await
            } else {
                sock.recv_from(&mut buf).await.map(|(n, _)| n)
            }
        })
        .await;

        match answered {
            Ok(Ok(n)) => {
                log::debug!(
                    "[quic] version-negotiation bait answered with {n} bytes; the path is open for v1"
                );
                return;
            }
            Ok(Err(_)) => return,
            Err(_) => log::trace!(
                "[quic] version-negotiation bait attempt {} went unanswered",
                attempt + 1
            ),
        }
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

struct DrainingSocket {
    gen: u64,
    local: SocketAddr,
    sock: Arc<UdpSocket>,
    reader: ReaderSlot,
    confirmed: bool,
    retired_at: Instant,
}

fn spawn_reader(
    gen: u64,
    sock: Arc<UdpSocket>,
    actual_local: SocketAddr,
    logical_local: SocketAddr,
    tx: mpsc::Sender<NetPacket>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut transient_errors = 0u32;
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, observed)) => {
                    transient_errors = 0;
                    let from = crate::upstream::real_source(actual_local, observed);
                    if tx
                        .send((gen, logical_local, from, buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    let mut drained = 1usize;
                    while drained < MAX_NET_BATCH {
                        match sock.try_recv_from(&mut buf) {
                            Ok((n2, obs2)) => {
                                let from2 = crate::upstream::real_source(actual_local, obs2);
                                if tx
                                    .send((gen, logical_local, from2, buf[..n2].to_vec()))
                                    .await
                                    .is_err()
                                {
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
                    log::debug!("transient recv error: {e}; retrying");
                    tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                }
                Err(e) => {
                    log::debug!("recv error: {e}");
                    break;
                }
            }
        }
    })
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

#[allow(clippy::too_many_arguments)]
fn ingest_udp_packet(
    conn: &mut quiche::Connection,
    pkt_gen: u64,
    active_gen: u64,
    active_gen_confirmed: &mut bool,
    draining: &mut [DrainingSocket],
    to_local: SocketAddr,
    from: SocketAddr,
    mut data: Vec<u8>,
) {
    if log::log_enabled!(log::Level::Trace) {
        let mut hdr_buf = data.clone();
        if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
            log::trace!(
                "recv {} bytes type={:?} version=0x{:x} from {}",
                data.len(),
                hdr.ty,
                hdr.version,
                from
            );
        }
    }
    let info = quiche::RecvInfo { from, to: to_local };
    match conn.recv(&mut data, info) {
        Ok(n) if n > 0 => {
            if pkt_gen == active_gen {
                *active_gen_confirmed = true;
            } else if let Some(slot) = draining.iter_mut().find(|d| d.gen == pkt_gen) {
                slot.confirmed = true;
            }
        }
        Ok(_) => {}
        Err(e) => {
            log::trace!("recv error: {e}");
        }
    }
}

fn drain_pending_outbound(
    conn: &mut quiche::Connection,
    req_stream: Option<u64>,
    pending: &mut VecDeque<Vec<u8>>,
    enc_buf: &mut Vec<u8>,
) {
    let Some(sid) = req_stream else {
        return;
    };
    while let Some(ip_packet) = pending.pop_front() {
        if encode_ip_datagram_into(sid, &ip_packet, enc_buf).is_err() {
            continue;
        }
        match conn.dgram_send(enc_buf) {
            Ok(()) => {}
            Err(quiche::Error::Done) => {
                pending.push_front(ip_packet);
                break;
            }
            Err(e) => {
                log::trace!("dgram_send: {e}");
            }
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

pub async fn run(
    cfg: TunnelConfig,
    mut internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let peer = cfg.peer;
    let quiet = cfg.quiet;
    let data_check = masque::data_check_enabled();
    let probe_packet = masque::build_dns_probe_packet(cfg.local_ipv4);
    let mut ready_tx = ready_tx;
    let mut ready_fired = false;
    let mut validate_deadline: Option<Instant> = None;
    let mut validate_successes: u32 = 0;
    let primer = if cfg.version_bait {
        configured_primer()
    } else {
        QuicPrimer::Off
    };

    let init_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let init_detour = crate::upstream::attach_detour(&init_sock, peer).await?;
    let logical_local = init_sock.local_addr()?;
    let init_sock = Arc::new(init_sock);

    let target = crate::upstream::relay_target(logical_local, peer);
    send_primer(&init_sock, target, primer, QUIC_V2_BAIT_WAIT, 2).await;

    let (net_tx, mut net_rx) = mpsc::channel::<NetPacket>(net_queue());

    let mut next_gen = 1u64;
    let mut active_gen = 0u64;
    let mut active_gen_confirmed = false;
    let mut active_local = logical_local;
    let mut active_sock = init_sock.clone();
    let mut active_reader = ReaderSlot {
        handle: spawn_reader(
            active_gen,
            init_sock,
            logical_local,
            logical_local,
            net_tx.clone(),
        ),
        _detour: init_detour,
    };
    let mut draining: Vec<DrainingSocket> = Vec::new();

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &cfg.cert_pem,
        key_pem: &cfg.key_pem,
        pin_endpoint: true,
        expected_pins: consts::MASQUE_PINS,
    })?;

    let datagram = cfg.datagram_budget();
    config.set_max_send_udp_payload_size(datagram);
    config.set_max_recv_udp_payload_size(datagram);

    let mut current_ech = cfg.ech_config_list.clone();

    let mut conn = connect(
        &cfg.sni,
        logical_local,
        peer,
        &mut config,
        current_ech.as_deref(),
    )?;
    if let Some(ref ech) = current_ech {
        log::info!("ech config injected ({} bytes)", ech.len());
    }

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;
    let mut capsules = CapsuleParser::new();
    let mut established_ever = false;
    let mut ech_retried = false;

    noize::pre_handshake(active_sock.as_ref(), peer, &cfg.noize).await;

    let mut h3_body_buf = vec![0u8; 65535];
    let mut out_buf = vec![0u8; 65535];
    let mut tx_out_buf = vec![0u8; datagram];
    let mut enc_buf = Vec::with_capacity(datagram);
    let mut pending_outbound: VecDeque<Vec<u8>> = VecDeque::new();
    let mut pending_inbound: VecDeque<Vec<u8>> = VecDeque::new();

    flush_active(&mut conn, &active_sock, active_local, &mut tx_out_buf).await?;

    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(20));
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut probe_interval = tokio::time::interval(Duration::from_millis(700));
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut ctrl_open = true;
    let mut outbound_open = true;
    let migrate_every = configured_migrate_interval();
    let mut next_migrate = migrate_every.map(next_migrate_at);

    loop {
        if !active_gen_confirmed {
            if let Some(pos) = draining
                .iter()
                .rposition(|d| d.confirmed && d.retired_at.elapsed() >= MIGRATE_DRAIN_WINDOW)
            {
                let has_newer_confirmed = draining[pos + 1..].iter().any(|d| d.confirmed);
                if !has_newer_confirmed {
                    let restored = draining.remove(pos);
                    let failed_local = active_local;
                    active_local = restored.local;
                    active_sock = restored.sock;
                    active_reader = restored.reader;
                    active_gen = restored.gen;
                    active_gen_confirmed = true;
                    let _ = conn.send_ack_eliciting();
                    let _ =
                        flush_active(&mut conn, &active_sock, active_local, &mut tx_out_buf).await;
                    log::warn!(
                        "migration to {failed_local} unconfirmed after {}ms; rolled back to {active_local}",
                        MIGRATE_DRAIN_WINDOW.as_millis()
                    );
                }
            }
        }
        draining.retain(|d| d.retired_at.elapsed() < MIGRATE_DRAIN_WINDOW);

        if conn.is_established() && ready_fired {
            if let Some(at) = next_migrate {
                if Instant::now() >= at {
                    if let Err(e) = do_migrate(
                        &mut conn,
                        peer,
                        logical_local,
                        primer,
                        cfg.local_ipv4,
                        req_stream,
                        datagram,
                        &mut next_gen,
                        &mut active_gen,
                        &mut active_gen_confirmed,
                        &mut active_local,
                        &mut active_sock,
                        &mut active_reader,
                        &mut draining,
                        &net_tx,
                        &mut enc_buf,
                    )
                    .await
                    {
                        log::warn!("periodic migration failed: {e}");
                    } else {
                        let _ =
                            flush_active(&mut conn, &active_sock, active_local, &mut tx_out_buf)
                                .await;
                    }
                    next_migrate = migrate_every.map(next_migrate_at);
                }
            }
        }

        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if Instant::now() >= dl {
                    log::warn!(
                        "[-] masque data-plane validation timed out; edge {peer} accepts control but drops traffic"
                    );
                    let _ = conn.close(true, 0x00, b"validation-timeout");
                    return Err(AetherError::Masque(
                        "data-plane validation timeout (handshake ok, no traffic)".into(),
                    ));
                }
            }
        }

        let conn_timeout = conn.timeout();
        let mut aux_timeout: Option<Duration> = None;
        if !pending_inbound.is_empty() || !pending_outbound.is_empty() {
            aux_timeout = Some(BACKPRESSURE_WAKE);
        }
        if let Some(oldest) = draining.first() {
            let rem = MIGRATE_DRAIN_WINDOW.saturating_sub(oldest.retired_at.elapsed());
            aux_timeout = Some(aux_timeout.map_or(rem, |d| d.min(rem)));
        }
        if conn.is_established() && ready_fired {
            if let Some(at) = next_migrate {
                let rem = at.saturating_duration_since(Instant::now());
                aux_timeout = Some(aux_timeout.map_or(rem, |d| d.min(rem)));
            }
        }

        tokio::select! {
            _ = keepalive_interval.tick() => {
                if conn.is_established() {
                    if let Err(e) = conn.send_ack_eliciting() {
                        log::debug!("keepalive ping failed: {e}");
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if let Some(sid) = req_stream {
                    if encode_ip_datagram_into(sid, &probe_packet, &mut enc_buf).is_ok() {
                        if let Err(e) = conn.dgram_send(&enc_buf) {
                            log::trace!("data-plane probe send: {e}");
                        }
                    }
                }
            }

            Some((pkt_gen, to_local, from, data)) = net_rx.recv() => {
                ingest_udp_packet(
                    &mut conn,
                    pkt_gen,
                    active_gen,
                    &mut active_gen_confirmed,
                    &mut draining,
                    to_local,
                    from,
                    data,
                );
            }

            ctrl = internals.ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Migrate) => {
                        if let Err(e) = do_migrate(
                            &mut conn,
                            peer,
                            logical_local,
                            primer,
                            cfg.local_ipv4,
                            req_stream,
                            datagram,
                            &mut next_gen,
                            &mut active_gen,
                            &mut active_gen_confirmed,
                            &mut active_local,
                            &mut active_sock,
                            &mut active_reader,
                            &mut draining,
                            &net_tx,
                            &mut enc_buf,
                        ).await {
                            log::warn!("migration failed: {e}");
                        }
                    }
                    Some(Control::Close) => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                    None => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                }
            }

            pkt = internals.outbound_rx.recv(), if outbound_open && pending_outbound.len() < MAX_PENDING_OUTBOUND => {
                match pkt {
                    Some(ip_packet) => {
                        pending_outbound.push_back(ip_packet);
                    }
                    None => {
                        outbound_open = false;
                        let _ = conn.close(true, 0x00, b"eof");
                    }
                }
            }

            _ = sleep_opt(conn_timeout) => {
                conn.on_timeout();
            }

            _ = sleep_opt(aux_timeout) => {}
        }

        let mut net_extra = 0usize;
        while net_extra < MAX_NET_BATCH {
            match net_rx.try_recv() {
                Ok((pkt_gen2, to2, from2, data2)) => {
                    ingest_udp_packet(
                        &mut conn,
                        pkt_gen2,
                        active_gen,
                        &mut active_gen_confirmed,
                        &mut draining,
                        to2,
                        from2,
                        data2,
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
            match internals.outbound_rx.try_recv() {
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

        if conn.is_established() && h3_conn.is_none() {
            if current_ech.is_some() && !tls::ech_accepted(&mut conn) {
                return Err(AetherError::Ech("the handshake went without ECH".into()));
            }
            established_ever = true;
            log_or_debug(
                quiet,
                format!(
                    "quic handshake established; alpn={}",
                    String::from_utf8_lossy(conn.application_proto())
                ),
            );
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&cfg.authority, &cfg.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            log_or_debug(quiet, format!("connect-ip request sent on stream {sid}"));
            req_stream = Some(sid);
            h3_conn = Some(h3c);

            if data_check {
                validate_deadline = Some(Instant::now() + masque::validation_timeout());
                log_or_debug(
                    quiet,
                    "[*] validating masque data-plane before exposing socks5".to_string(),
                );
            } else if !ready_fired {
                ready_fired = true;
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
            }
        }

        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            poll_h3(
                &mut conn,
                h3c,
                sid,
                &mut capsules,
                &addr_tx,
                quiet,
                &mut h3_body_buf,
            )?;
        }

        drain_pending_outbound(&mut conn, req_stream, &mut pending_outbound, &mut enc_buf);

        let got_data = drain_datagrams(
            &mut conn,
            req_stream,
            &internals.inbound_tx,
            &mut pending_inbound,
            &mut out_buf,
        );

        if got_data && !ready_fired {
            validate_successes += 1;
            log::debug!(
                "[*] masque data-plane round-trip {}/{} confirmed",
                validate_successes,
                masque::DATA_PROBE_REQUIRED_SUCCESSES
            );
            if validate_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                ready_fired = true;
                validate_deadline = None;
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
                log_or_debug(
                    quiet,
                    "[+] masque tunnel validated (end-to-end data confirmed); exposing socks5"
                        .to_string(),
                );
            }
        }

        flush_active(&mut conn, &active_sock, active_local, &mut tx_out_buf).await?;

        if (conn.is_draining() || conn.is_closed())
            && !established_ever
            && !ech_retried
            && current_ech.is_some()
            && tls::ech_rejected(&conn)
        {
            if let Some(retry) = tls::extract_ech_retry_configs(&mut conn) {
                log::warn!(
                    "ech_required: retrying handshake with server retry_configs ({} bytes)",
                    retry.len()
                );
                tls::adopt_ech_retry(&retry);
                ech_retried = true;
                current_ech = Some(retry);

                conn = connect(
                    &cfg.sni,
                    logical_local,
                    peer,
                    &mut config,
                    current_ech.as_deref(),
                )?;

                h3_conn = None;
                req_stream = None;
                capsules = CapsuleParser::new();
                flush_active(&mut conn, &active_sock, active_local, &mut tx_out_buf).await?;
                continue;
            }
        }

        if conn.is_closed() {
            log_or_debug(quiet, format!("connection closed: {:?}", conn.stats()));
            if let Some(e) = conn.peer_error() {
                log_or_debug(
                    quiet,
                    format!(
                        "peer closed: code=0x{:x} app={} reason={}",
                        e.error_code,
                        e.is_app,
                        String::from_utf8_lossy(&e.reason)
                    ),
                );
            }
            if let Some(e) = conn.local_error() {
                log_or_debug(
                    quiet,
                    format!(
                        "local closed: code=0x{:x} app={} reason={}",
                        e.error_code,
                        e.is_app,
                        String::from_utf8_lossy(&e.reason)
                    ),
                );
            }
            return Ok(());
        }
    }
}

async fn sleep_opt(timeout: Option<Duration>) {
    match timeout {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

fn log_or_debug(quiet: bool, msg: String) {
    if quiet {
        log::debug!("{msg}");
    } else {
        log::info!("{msg}");
    }
}

fn poll_h3(
    conn: &mut quiche::Connection,
    h3c: &mut h3::Connection,
    req_stream: u64,
    capsules: &mut CapsuleParser,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    quiet: bool,
    body: &mut [u8],
) -> Result<()> {
    loop {
        match h3c.poll(conn) {
            Ok((stream_id, h3::Event::Headers { list, .. })) => {
                for h in &list {
                    if h.name() == b":status" {
                        let status = String::from_utf8_lossy(h.value()).to_string();
                        log_or_debug(quiet, format!("connect-ip status: {status}"));
                        if stream_id == req_stream && !status.starts_with('2') {
                            return Err(AetherError::Masque(format!(
                                "the edge refused connect-ip with status {status}"
                            )));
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
                drain_capsules(capsules, addr_tx);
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

    Ok(())
}

fn drain_capsules(capsules: &mut CapsuleParser, addr_tx: &Option<mpsc::Sender<AssignedAddr>>) {
    loop {
        match capsules.next_capsule() {
            Ok(Some(masque::Capsule::AddressAssign(addrs))) => {
                for a in addrs {
                    if let Some(ip) = bytes_to_ip(a.ip_version, &a.address) {
                        log::info!("edge assigned {}/{}", ip, a.prefix_len);
                        if let Some(tx) = addr_tx {
                            let _ = tx.try_send(AssignedAddr {
                                ip,
                                prefix: a.prefix_len,
                            });
                        }
                    }
                }
            }
            Ok(Some(masque::Capsule::RouteAdvertisement(routes))) => {
                log::info!("received {} route advertisements", routes.len());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                log::trace!("capsule parse: {e}");
                break;
            }
        }
    }
}

fn bytes_to_ip(version: u8, bytes: &[u8]) -> Option<IpAddr> {
    match version {
        4 if bytes.len() == 4 => Some(IpAddr::V4([bytes[0], bytes[1], bytes[2], bytes[3]].into())),
        6 if bytes.len() == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(bytes);
            Some(IpAddr::V6(b.into()))
        }
        _ => None,
    }
}

fn drain_datagrams(
    conn: &mut quiche::Connection,
    req_stream: Option<u64>,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    pending_inbound: &mut VecDeque<Vec<u8>>,
    buf: &mut [u8],
) -> bool {
    let sid = match req_stream {
        Some(s) => s,
        None => return false,
    };

    let mut delivered = false;
    let mut backpressured = drain_pending_inbound(pending_inbound, inbound_tx);

    while pending_inbound.len() < MAX_PENDING_INBOUND {
        match conn.dgram_recv(buf) {
            Ok(n) => match masque::decode_ip_datagram(&buf[..n], sid) {
                Ok(Some(ip_packet)) => {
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
                Ok(None) => {}
                Err(e) => log::trace!("decap: {e}"),
            },
            Err(quiche::Error::Done) => break,
            Err(e) => {
                log::trace!("dgram_recv: {e}");
                break;
            }
        }
    }
    delivered
}

async fn flush_active(
    conn: &mut quiche::Connection,
    sock: &Arc<UdpSocket>,
    active_local: SocketAddr,
    out: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                let to = crate::upstream::relay_target(active_local, send_info.to);
                sock.send_to(&out[..write], to).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn do_migrate(
    conn: &mut quiche::Connection,
    peer: SocketAddr,
    logical_local: SocketAddr,
    primer: QuicPrimer,
    local_v4: Ipv4Addr,
    req_stream: Option<u64>,
    datagram: usize,
    next_gen: &mut u64,
    active_gen: &mut u64,
    active_gen_confirmed: &mut bool,
    active_local: &mut SocketAddr,
    active_sock: &mut Arc<UdpSocket>,
    active_reader: &mut ReaderSlot,
    draining: &mut Vec<DrainingSocket>,
    net_tx: &mpsc::Sender<NetPacket>,
    enc_buf: &mut Vec<u8>,
) -> Result<()> {
    let new_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let new_detour = crate::upstream::attach_detour(&new_sock, peer).await?;
    let new_local = new_sock.local_addr()?;
    let new_sock = Arc::new(new_sock);

    let target = crate::upstream::relay_target(new_local, peer);
    send_migration_primer(&new_sock, target, primer).await;

    let new_gen = *next_gen;
    *next_gen = next_gen.wrapping_add(1);

    let new_reader = ReaderSlot {
        handle: spawn_reader(
            new_gen,
            new_sock.clone(),
            new_local,
            logical_local,
            net_tx.clone(),
        ),
        _detour: new_detour,
    };

    let prev_gen = *active_gen;
    let prev_confirmed = *active_gen_confirmed;
    let prev_local = *active_local;
    let prev_sock = std::mem::replace(active_sock, new_sock);
    let prev_reader = std::mem::replace(active_reader, new_reader);
    *active_local = new_local;
    *active_gen = new_gen;
    *active_gen_confirmed = false;

    draining.push(DrainingSocket {
        gen: prev_gen,
        local: prev_local,
        sock: prev_sock,
        reader: prev_reader,
        confirmed: prev_confirmed,
        retired_at: Instant::now(),
    });

    if conn.is_established() {
        let _ = conn.send_ack_eliciting();
        if let Some(sid) = req_stream {
            let max_dgram = conn
                .dgram_max_writable_len()
                .unwrap_or_else(|| datagram.saturating_sub(64));
            let padded = build_migration_padded_probe(local_v4, max_dgram);
            if encode_ip_datagram_into(sid, &padded, enc_buf).is_ok() {
                let _ = conn.dgram_send(enc_buf);
            }
        }
    }
    log::info!("migrated local udp {prev_local} -> {new_local} (passive rebind, draining 1500ms)");

    Ok(())
}

pub fn default_authority() -> &'static str {
    "cloudflareaccess.com"
}

pub fn default_path() -> &'static str {
    "/"
}

/// The server name the MASQUE handshakes send without --masque-sni.
pub fn default_sni() -> &'static str {
    consts::DEFAULT_MASQUE_SNI
}

/// The server name the MASQUE handshakes put in their ClientHello, over HTTP/3 and HTTP/2:
/// that of --masque-sni (AETHER_MASQUE_SNI), see `masque_sni_of`. Only the TLS name changes;
/// the HTTP host, the :authority of the CONNECT request, stays `default_authority`.
pub fn masque_sni() -> Result<String> {
    masque_sni_of(&crate::settings::var("AETHER_MASQUE_SNI").unwrap_or_default())
}

/// The server name `value`, given to --masque-sni, makes the MASQUE handshakes send: none
/// given, `default_sni`; else that domain name, without a trailing dot, as SNI has it
/// (RFC 6066). An address or anything else that is no domain name is refused, rather than
/// have the handshakes send the default name in its place.
pub fn masque_sni_of(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(default_sni().to_string());
    }
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.ends_with('.') || name.parse::<IpAddr>().is_ok() || !crate::dns::valid_domain(name) {
        return Err(AetherError::Tls(format!(
            "--masque-sni: {value} is no domain name"
        )));
    }
    Ok(name.to_string())
}

#[derive(Clone)]
pub struct VerifyParams {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ech_config_list: Option<Vec<u8>>,
    pub noize: NoizeConfig,
    pub timeout: Duration,
    pub local_ipv4: Ipv4Addr,
}

pub async fn verify_masque(p: &VerifyParams) -> Result<Duration> {
    let bind: SocketAddr = if p.peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = bind_udp_fast(bind).await?;
    let _detour = crate::upstream::attach_detour(&sock, p.peer).await?;
    let local = sock.local_addr()?;
    sock.connect(crate::upstream::relay_target(local, p.peer))
        .await?;

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &p.cert_pem,
        key_pem: &p.key_pem,
        pin_endpoint: true,
        expected_pins: consts::MASQUE_PINS,
    })?;

    // A key that cannot be set fails the check: left aside, the name would go in the clear.
    let mut conn = connect(
        &p.sni,
        local,
        p.peer,
        &mut config,
        p.ech_config_list.as_deref(),
    )?;
    let mut ech_retried = false;

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;

    let data_check = masque::data_check_enabled();
    let probe_packet = masque::build_dns_probe_packet(p.local_ipv4);
    let mut connect_ip_ok = false;
    let mut last_probe = Instant::now();
    let mut dgram_buf = vec![0u8; 65535];
    let mut probe_successes: u32 = 0;

    let start = Instant::now();
    let deadline = start + p.timeout;

    send_primer(
        &sock,
        p.peer,
        configured_primer(),
        Duration::from_millis(500),
        1,
    )
    .await;

    noize::pre_handshake(&sock, p.peer, &p.noize).await;

    let mut tx_out = vec![0u8; MAX_DATAGRAM_SIZE];
    flush_connected(&mut conn, &sock, &mut tx_out).await?;

    let mut buf = vec![0u8; 65535];

    loop {
        if Instant::now() >= deadline {
            return Err(AetherError::from(QuicError::VerifyTimeout));
        }

        let wait = match conn.timeout() {
            Some(t) => t.min(remaining(deadline)),
            None => remaining(deadline),
        };
        let wait = if connect_ip_ok {
            wait.min(Duration::from_millis(250))
        } else {
            wait
        };

        tokio::select! {
            r = sock.recv(&mut buf) => {
                match r {
                    Ok(n) => {
                        if log::log_enabled!(log::Level::Trace) {
                            let mut hdr_buf = buf[..n].to_vec();
                            if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                                log::trace!("verify recv {} bytes type={:?} version=0x{:x} from {}", n, hdr.ty, hdr.version, p.peer);
                            }
                        }
                        let info = quiche::RecvInfo { from: p.peer, to: local };
                        if let Err(e) = conn.recv(&mut buf[..n], info) {
                            log::trace!("verify recv error from {}: {e}", p.peer);
                        }
                    }
                    Err(e) => return Err(AetherError::Io(e)),
                }
            }
            _ = tokio::time::sleep(wait) => {
                conn.on_timeout();
            }
        }

        if conn.is_established() && h3_conn.is_none() {
            // As in the tunnel: nothing goes over a handshake that went without its key.
            if p.ech_config_list.is_some() && !tls::ech_accepted(&mut conn) {
                return Err(AetherError::Ech("the handshake went without ECH".into()));
            }
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&p.authority, &p.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            req_stream = Some(sid);
            h3_conn = Some(h3c);
        }

        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            loop {
                match h3c.poll(&mut conn) {
                    Ok((stream_id, h3::Event::Headers { list, .. })) if stream_id == sid => {
                        for h in &list {
                            if h.name() == b":status" {
                                if h.value() == b"200" {
                                    if !data_check {
                                        return Ok(start.elapsed());
                                    }
                                    connect_ip_ok = true;
                                    if let Some(sid) = req_stream {
                                        if let Ok(framed) =
                                            masque::encode_ip_datagram(sid, &probe_packet)
                                        {
                                            let _ = conn.dgram_send(&framed);
                                        }
                                    }
                                    last_probe = Instant::now();
                                } else {
                                    return Err(AetherError::from(QuicError::Status(
                                        String::from_utf8_lossy(h.value()).to_string(),
                                    )));
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(h3::Error::Done) => break,
                    Err(e) => return Err(AetherError::H3(e)),
                }
            }
        }

        if connect_ip_ok {
            if last_probe.elapsed() >= Duration::from_millis(700) {
                if let Some(sid) = req_stream {
                    if let Ok(framed) = masque::encode_ip_datagram(sid, &probe_packet) {
                        let _ = conn.dgram_send(&framed);
                    }
                }
                last_probe = Instant::now();
            }

            if let Some(sid) = req_stream {
                loop {
                    match conn.dgram_recv(&mut dgram_buf) {
                        Ok(n) => {
                            if let Ok(Some(_)) = masque::decode_ip_datagram(&dgram_buf[..n], sid) {
                                probe_successes += 1;
                                if probe_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                    return Ok(start.elapsed());
                                }
                                if let Ok(framed) = masque::encode_ip_datagram(sid, &probe_packet) {
                                    let _ = conn.dgram_send(&framed);
                                }
                                last_probe = Instant::now();
                            }
                        }
                        Err(quiche::Error::Done) => break,
                        Err(_) => break,
                    }
                }
            }
        }

        flush_connected(&mut conn, &sock, &mut tx_out).await?;

        if (conn.is_draining() || conn.is_closed()) && !ech_retried && tls::ech_rejected(&conn) {
            if let Some(retry) = tls::extract_ech_retry_configs(&mut conn) {
                log::debug!(
                    "ech_required: verifying {} again with the server's retry_configs ({} bytes)",
                    p.peer,
                    retry.len()
                );
                tls::adopt_ech_retry(&retry);
                ech_retried = true;
                conn = connect(&p.sni, local, p.peer, &mut config, Some(retry.as_slice()))?;
                h3_conn = None;
                req_stream = None;
                flush_connected(&mut conn, &sock, &mut tx_out).await?;
                continue;
            }
        }

        if conn.is_closed() {
            return Err(AetherError::from(QuicError::ClosedBeforeConfirmation));
        }
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

async fn flush_connected(
    conn: &mut quiche::Connection,
    sock: &UdpSocket,
    out: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out) {
            Ok((write, _info)) => {
                sock.send(&out[..write]).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(())
}

/// Whether a QUIC v1 Initial, the packet that carries a ClientHello, reaches `peer` within
/// `wait`. The version bait (QUIC v2) and the junk of the obfuscation are no Initial.
#[cfg(test)]
pub(crate) async fn hears_a_client_hello(peer: &UdpSocket, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    let mut packet = [0u8; 2048];
    while let Ok(Ok((read, _))) =
        tokio::time::timeout_at(deadline, peer.recv_from(&mut packet)).await
    {
        // A long header of the Initial type, and version 1.
        if read > 5 && packet[0] & 0xf0 == 0xc0 && packet[1..5] == [0, 0, 0, 1] {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod v2_bait_tests {
    use super::*;

    #[test]
    fn the_bait_is_a_v2_versioned_long_header_of_the_minimum_size() {
        let pkt = build_version_bait();
        assert_eq!(pkt.len(), QUIC_V2_BAIT_LEN);
        assert_eq!(pkt[0] & 0x80, 0x80, "long header form bit must be set");
        assert_eq!(pkt[0] & 0x40, 0x40, "fixed bit must be set");
        assert_eq!(
            u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]),
            QUIC_V2_VERSION,
            "the version field must be QUIC v2 so the filter treats the flow as v2"
        );
        assert_eq!(pkt[5], 8, "destination connection id length");
        assert_eq!(pkt[14], 8, "source connection id length");
    }

    #[test]
    fn two_baits_do_not_share_connection_ids() {
        let a = build_version_bait();
        let b = build_version_bait();
        assert_ne!(a[6..14], b[6..14], "each bait must use a fresh dcid");
    }

    #[tokio::test]
    async fn the_bait_is_on_unless_it_is_turned_off() {
        let _options = tls::hold_options().await;
        crate::settings::remove("AETHER_QUIC_V2");
        assert!(quic_v2_bait_enabled());
        crate::settings::set("AETHER_QUIC_V2", "0");
        assert!(!quic_v2_bait_enabled());
        crate::settings::set("AETHER_QUIC_V2", "off");
        assert!(!quic_v2_bait_enabled());
        crate::settings::set("AETHER_QUIC_V2", "1");
        assert!(quic_v2_bait_enabled());
        crate::settings::remove("AETHER_QUIC_V2");
    }

    #[tokio::test]
    async fn the_bait_triggers_a_version_negotiation_from_a_v1_only_server() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();

        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, QUIC_V2_BAIT_LEN);
            let dcid = buf[6..14].to_vec();
            let scid = buf[15..23].to_vec();
            let mut vn = vec![0xc0, 0x00, 0x00, 0x00, 0x00];
            vn.push(scid.len() as u8);
            vn.extend_from_slice(&scid);
            vn.push(dcid.len() as u8);
            vn.extend_from_slice(&dcid);
            vn.extend_from_slice(&1u32.to_be_bytes());
            server.send_to(&vn, from).await.unwrap();
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        send_version_bait(&client, server_addr, Duration::from_secs(2), 1).await;
        responder.await.unwrap();
    }
}

#[cfg(test)]
mod masque_sni_tests {
    use super::*;

    #[test]
    fn the_masque_sni_is_a_domain_name_or_the_default() {
        for (given, sent) in [
            // None given: www.cloudflare.com.
            ("", "www.cloudflare.com"),
            ("  ", "www.cloudflare.com"),
            // The name the WARP client sends.
            (consts::CONNECT_SNI, consts::CONNECT_SNI),
            (" front.example.test ", "front.example.test"),
            // SNI has no trailing dot (RFC 6066).
            ("front.example.test.", "front.example.test"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(
                masque_sni_of(given).ok().as_deref(),
                Some(sent),
                "{given:?}"
            );
        }
        for refused in [
            "1.1.1.1",
            "1.1.1.1.",
            "2606:4700:4700::1111",
            "[2606:4700:4700::1111]",
            "www..cloudflare.com",
            "www.cloudflare.com..",
            ".",
            "www cloudflare com",
            "www.cloudflare.com:443",
            "https://www.cloudflare.com",
        ] {
            let error = masque_sni_of(refused).expect_err(refused);
            assert_eq!(
                error.to_string(),
                format!("tls: --masque-sni: {refused} is no domain name")
            );
        }
    }

    #[tokio::test]
    async fn the_masque_sni_is_that_of_its_variable() {
        let _options = tls::hold_options().await;
        assert_eq!(masque_sni().ok().as_deref(), Some("www.cloudflare.com"));
        crate::settings::set("AETHER_MASQUE_SNI", consts::CONNECT_SNI);
        assert_eq!(masque_sni().ok().as_deref(), Some(consts::CONNECT_SNI));
        crate::settings::set("AETHER_MASQUE_SNI", "1.1.1.1");
        assert!(masque_sni().is_err());
    }
}

#[cfg(test)]
mod quic_resurrection_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    fn build_test_server_config(cid_limit: u64) -> (quiche::Config, crate::account::MasqueKeyPair) {
        let pair = crate::account::generate_masque_keypair().expect("keypair");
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
                .expect("quiche server cfg");
        cfg.set_application_protos(&[consts::ALPN_H3])
            .expect("alpn");
        cfg.set_max_idle_timeout(30_000);
        cfg.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
        cfg.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
        cfg.set_initial_max_data(10_000_000);
        cfg.set_initial_max_stream_data_bidi_local(2_000_000);
        cfg.set_initial_max_stream_data_bidi_remote(2_000_000);
        cfg.set_initial_max_stream_data_uni(2_000_000);
        cfg.set_initial_max_streams_bidi(100);
        cfg.set_initial_max_streams_uni(100);
        cfg.set_disable_active_migration(true);
        cfg.set_active_connection_id_limit(cid_limit);
        cfg.discover_pmtu(true);
        cfg.enable_dgram(true, 4096, 4096);
        (cfg, pair)
    }

    struct MockServerHandle {
        addr: SocketAddr,
        seen_ports: Arc<Mutex<Vec<SocketAddr>>>,
        first_by_port: Arc<Mutex<HashMap<SocketAddr, Vec<u8>>>>,
        inject_old_port_tx: mpsc::Sender<Vec<u8>>,
        inject_active_tx: mpsc::Sender<Vec<u8>>,
        task: tokio::task::JoinHandle<()>,
    }

    async fn spawn_mock_masque_server() -> MockServerHandle {
        spawn_mock_masque_server_with_cid_limit(8).await
    }

    async fn spawn_mock_masque_server_with_cid_limit(cid_limit: u64) -> MockServerHandle {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind server");
        let addr = sock.local_addr().expect("server addr");
        let seen_ports: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
        let first_by_port: Arc<Mutex<HashMap<SocketAddr, Vec<u8>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let seen_clone = seen_ports.clone();
        let first_clone = first_by_port.clone();
        let (inject_tx, mut inject_rx) = mpsc::channel::<Vec<u8>>(32);
        let (inject_active_tx, mut inject_active_rx) = mpsc::channel::<Vec<u8>>(1024);

        let task = tokio::spawn(async move {
            let (mut server_cfg, _pair) = build_test_server_config(cid_limit);
            let mut conn: Option<quiche::Connection> = None;
            let mut h3c: Option<h3::Connection> = None;
            let mut connect_sid: Option<u64> = None;
            let mut initial_client: Option<SocketAddr> = None;
            let mut path_budget: HashMap<SocketAddr, (usize, usize)> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
            let mut dgram = vec![0u8; 65535];

            loop {
                let wait = conn
                    .as_ref()
                    .and_then(|c| c.timeout())
                    .unwrap_or(Duration::from_millis(20))
                    .min(Duration::from_millis(20));

                tokio::select! {
                    r = sock.recv_from(&mut buf) => {
                        let Ok((n, from)) = r else { break };
                        {
                            let mut first = first_clone.lock().unwrap();
                            first.entry(from).or_insert_with(|| buf[..n].to_vec());
                            let mut ports = seen_clone.lock().unwrap();
                            if !ports.contains(&from) {
                                ports.push(from);
                            }
                        }
                        if conn.is_none() {
                            if n < 1200 || (buf[0] & 0xf0) != 0xc0 {
                                continue;
                            }
                            let mut hdr_copy = buf[..n].to_vec();
                            let Ok(hdr) = quiche::Header::from_slice(&mut hdr_copy, quiche::MAX_CONN_ID_LEN) else {
                                continue;
                            };
                            if hdr.ty != quiche::Type::Initial {
                                continue;
                            }
                            let mut scid_bytes = [0u8; 16];
                            rand::rng().fill_bytes(&mut scid_bytes);
                            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                            if let Ok(c) = quiche::accept(&scid, None, addr, from, &mut server_cfg) {
                                initial_client = Some(from);
                                conn = Some(c);
                            }
                        }
                        if let Some(c) = conn.as_mut() {
                            let recv_from = initial_client.unwrap_or(from);
                            if from != recv_from && n >= 20 && buf[4..8] == [0x21, 0x12, 0xa4, 0x42] {
                                continue;
                            }
                            if initial_client.is_some_and(|ic| ic != from) {
                                let entry = path_budget.entry(from).or_insert((0, 0));
                                entry.0 = entry.0.saturating_add(n);
                            }
                            let _ = c.recv(&mut buf[..n], quiche::RecvInfo { from, to: addr });
                        }
                    }
                    Some(raw_ip) = inject_rx.recv() => {
                        if let (Some(c), Some(sid), Some(old_peer)) = (conn.as_mut(), connect_sid, initial_client) {
                            if let Ok(framed) = masque::encode_ip_datagram(sid, &raw_ip) {
                                if c.dgram_send(&framed).is_ok() {
                                    while let Ok((w, _)) = c.send(&mut out) {
                                        let _ = sock.send_to(&out[..w], old_peer).await;
                                    }
                                }
                            }
                        }
                    }
                    Some(raw_ip) = inject_active_rx.recv() => {
                        if let (Some(c), Some(sid)) = (conn.as_mut(), connect_sid) {
                            if let Ok(framed) = masque::encode_ip_datagram(sid, &raw_ip) {
                                let _ = c.dgram_send(&framed);
                            }
                            let mut drained = 0usize;
                            while drained < 64 {
                                match inject_active_rx.try_recv() {
                                    Ok(more) => {
                                        if let Ok(framed) = masque::encode_ip_datagram(sid, &more) {
                                            if c.dgram_send(&framed).is_err() {
                                                break;
                                            }
                                        }
                                        drained += 1;
                                    }
                                    Err(_) => break,
                                }
                            }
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
                        if initial_client.is_some_and(|ic| ic != info.to) {
                            let entry = path_budget.entry(info.to).or_insert((0, 0));
                            if entry.1.saturating_add(w) > entry.0.saturating_mul(3) {
                                continue;
                            }
                            entry.1 = entry.1.saturating_add(w);
                        }
                        let _ = sock.send_to(&out[..w], info.to).await;
                    }
                }
            }
        });

        MockServerHandle {
            addr,
            seen_ports,
            first_by_port,
            inject_old_port_tx: inject_tx,
            inject_active_tx,
            task,
        }
    }

    async fn spawn_packet1_dpi_proxy(
        upstream: SocketAddr,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind dpi"));
        let front_addr = front.local_addr().expect("dpi addr");
        let task = tokio::spawn(async move {
            let mut blocked: HashMap<SocketAddr, bool> = HashMap::new();
            let mut back_socks: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            while let Ok((n, client_addr)) = front.recv_from(&mut buf).await {
                let is_blocked = *blocked.entry(client_addr).or_insert_with(|| {
                    n > 5 && (buf[0] & 0xf0) == 0xc0 && buf[1..5] == [0, 0, 0, 1]
                });
                if is_blocked {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(e) = back_socks.entry(client_addr)
                {
                    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("dpi back"));
                    let back_rx = back.clone();
                    let front_tx = front.clone();
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        while let Ok((rn, _)) = back_rx.recv_from(&mut rbuf).await {
                            let _ = front_tx.send_to(&rbuf[..rn], client_addr).await;
                        }
                    });
                    e.insert(back);
                }
                if let Some(back) = back_socks.get(&client_addr) {
                    let _ = back.send_to(&buf[..n], upstream).await;
                }
            }
        });
        (front_addr, task)
    }

    fn make_tunnel_config(peer: SocketAddr) -> TunnelConfig {
        let pair = crate::account::generate_masque_keypair().expect("client keypair");
        TunnelConfig {
            peer,
            sni: "www.cloudflare.com".to_string(),
            authority: default_authority().to_string(),
            path: default_path().to_string(),
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            ech_config_list: None,
            noize: NoizeConfig::off(),
            local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
            quiet: true,
            max_datagram: MAX_DATAGRAM_SIZE,
            version_bait: true,
        }
    }

    #[test]
    fn primer_wire_formats_and_config_precedence() {
        let stun_a = build_stun_primer();
        let stun_b = build_stun_primer();
        assert_eq!(stun_a.len(), 20);
        assert_eq!(
            &stun_a[0..8],
            &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]
        );
        assert_ne!(&stun_a[8..20], &stun_b[8..20]);

        let zrtt_a = build_zero_rtt_primer();
        let zrtt_b = build_zero_rtt_primer();
        assert_eq!(zrtt_a.len(), 48);
        assert_eq!(zrtt_a[0], 0xd3);
        assert_eq!(&zrtt_a[1..5], &quiche::PROTOCOL_VERSION.to_be_bytes());
        assert_eq!(zrtt_a[5], 8);
        assert_eq!(zrtt_a[14], 8);
        assert_eq!(zrtt_a[23], 24);
        assert_ne!(&zrtt_a[6..14], &zrtt_b[6..14]);

        assert_eq!(QuicPrimer::parse("stun"), Some(QuicPrimer::Stun));
        assert_eq!(QuicPrimer::parse("0rtt"), Some(QuicPrimer::ZeroRtt));
        assert_eq!(QuicPrimer::parse("v2"), Some(QuicPrimer::V2Bait));
        assert_eq!(QuicPrimer::parse("poly"), Some(QuicPrimer::Polymorphic));
        assert_eq!(QuicPrimer::parse("off"), Some(QuicPrimer::Off));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn packet1_dpi_blocks_bare_initial_and_passes_stun_and_zero_rtt_primers() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");

        let sample_ip = masque::build_dns_probe_packet(Ipv4Addr::new(172, 16, 0, 2));

        for (mode, expect_ready) in [("off", false), ("stun", true), ("0rtt", true)] {
            crate::settings::set("AETHER_QUIC_PRIMER", mode);
            let server = spawn_mock_masque_server().await;
            let (dpi_addr, dpi_task) = spawn_packet1_dpi_proxy(server.addr).await;
            let (chans, internals) = channels();
            let (ready_tx, ready_rx) = oneshot::channel();
            let cfg = make_tunnel_config(dpi_addr);
            let client_task = tokio::spawn(run(cfg, internals, None, Some(ready_tx)));

            let ready = tokio::time::timeout(Duration::from_millis(900), ready_rx).await;
            if expect_ready {
                assert!(
                    matches!(ready, Ok(Ok(()))),
                    "mode {mode} should bypass packet-1 DPI"
                );
                chans
                    .outbound_tx
                    .send(sample_ip.clone())
                    .await
                    .expect("send ip");
                let mut rx = chans.inbound_rx;
                let echoed = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .expect("echo timeout")
                    .expect("echo packet");
                assert_eq!(echoed, sample_ip, "mode {mode} datagram echo");
            } else {
                assert!(
                    ready.is_err(),
                    "bare initial without primer must be blocked by packet-1 DPI"
                );
            }

            let _ = chans.ctrl_tx.send(Control::Close).await;
            client_task.abort();
            dpi_task.abort();
            server.task.abort();
        }

        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn passive_nat_rebinding_migration_drains_old_port_and_switches_with_disable_active_migration(
    ) {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "stun");

        let server = spawn_mock_masque_server().await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(server.addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready timeout")
            .expect("ready ok");

        let mut inbound = chans.inbound_rx;
        let pkt1 = masque::build_dns_probe_packet(Ipv4Addr::new(172, 16, 0, 2));
        chans
            .outbound_tx
            .send(pkt1.clone())
            .await
            .expect("send pkt1");
        let echo1 = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
            .await
            .expect("echo1 timeout")
            .expect("echo1");
        assert_eq!(echo1, pkt1);

        let port_before = server.seen_ports.lock().unwrap()[0];

        chans
            .ctrl_tx
            .send(Control::Migrate)
            .await
            .expect("migrate ctrl");

        let mut pkt_old_drain = pkt1.clone();
        pkt_old_drain[4] ^= 0x55;
        let mut pkt2 = pkt1.clone();
        pkt2[4] ^= 0xaa;

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if server.seen_ports.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ports = server.seen_ports.lock().unwrap().clone();
        assert!(
            ports.len() >= 2,
            "migration must switch to a fresh source port"
        );
        let port_after = ports[1];
        assert_ne!(port_before, port_after);

        let first_on_new = server
            .first_by_port
            .lock()
            .unwrap()
            .get(&port_after)
            .cloned()
            .unwrap_or_default();
        assert_eq!(first_on_new.len(), 20);
        assert_eq!(
            &first_on_new[0..8],
            &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]
        );

        server
            .inject_old_port_tx
            .send(pkt_old_drain.clone())
            .await
            .expect("inject old port");
        let mut got_drained = false;
        let drain_dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < drain_dl {
            let rem = drain_dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == pkt_old_drain {
                    got_drained = true;
                    break;
                }
            }
        }
        assert!(got_drained, "old-port drained packet must arrive");

        chans
            .outbound_tx
            .send(pkt2.clone())
            .await
            .expect("send pkt2");
        let mut got_echo2 = false;
        let echo2_dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < echo2_dl {
            let rem = echo2_dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == pkt2 {
                    got_echo2 = true;
                    break;
                }
            }
        }
        assert!(
            got_echo2,
            "post-migration echo must arrive on new port under 3x anti-amplification"
        );

        let _ = chans.ctrl_tx.send(Control::Close).await;
        client_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test]
    async fn backpressure_preserves_inbound_datagrams_without_silent_drop() {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(2);
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        for i in 0..10u8 {
            let pkt = vec![i; 32];
            if pending.is_empty() {
                if let Err(mpsc::error::TrySendError::Full(ret)) = tx.try_send(pkt) {
                    pending.push_back(ret);
                }
            } else {
                pending.push_back(pkt);
            }
        }
        assert_eq!(pending.len(), 8);
        assert!(drain_pending_inbound(&mut pending, &tx));

        let mut received = Vec::new();
        while received.len() < 10 {
            if let Some(p) = rx.recv().await {
                received.push(p[0]);
            }
            drain_pending_inbound(&mut pending, &tx);
        }
        assert!(pending.is_empty());
        assert_eq!(received, (0..10u8).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn migrate_interval_parsing_enforces_floor_and_off_default() {
        let _options = tls::hold_options().await;
        crate::settings::remove("AETHER_QUIC_MIGRATE_SECS");
        assert_eq!(configured_migrate_interval(), None);
        assert_eq!(parse_migrate_interval("0"), None);
        assert_eq!(parse_migrate_interval("bad"), None);
        assert_eq!(
            parse_migrate_interval("2"),
            Some(Duration::from_secs(MIN_MIGRATE_SECS))
        );
        assert_eq!(parse_migrate_interval("30"), Some(Duration::from_secs(30)));
        crate::settings::set("AETHER_QUIC_MIGRATE_SECS", "45");
        assert_eq!(configured_migrate_interval(), Some(Duration::from_secs(45)));
        crate::settings::remove("AETHER_QUIC_MIGRATE_SECS");
    }

    #[derive(Clone, Copy)]
    struct ImpairmentPolicy {
        max_udp_len: Option<usize>,
        drop_first_port_after: Option<usize>,
        loss_pct: u64,
        reorder_every: u64,
        dup_pct: u64,
        seed: u64,
    }

    impl ImpairmentPolicy {
        fn mtu_blackhole(limit: usize) -> Self {
            Self {
                max_udp_len: Some(limit),
                drop_first_port_after: None,
                loss_pct: 0,
                reorder_every: 0,
                dup_pct: 0,
                seed: 1,
            }
        }

        fn throttler(limit_packets: usize) -> Self {
            Self {
                max_udp_len: None,
                drop_first_port_after: Some(limit_packets),
                loss_pct: 0,
                reorder_every: 0,
                dup_pct: 0,
                seed: 1,
            }
        }

        fn hostile_network() -> Self {
            Self {
                max_udp_len: None,
                drop_first_port_after: None,
                loss_pct: 5,
                reorder_every: 11,
                dup_pct: 3,
                seed: 0x517c_c1b7_2722_0a95,
            }
        }
    }

    fn next_lcg(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *state >> 32
    }

    async fn spawn_impairment_proxy(
        upstream: SocketAddr,
        policy: ImpairmentPolicy,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind proxy"));
        let front_addr = front.local_addr().expect("proxy addr");
        let dropped = Arc::new(AtomicUsize::new(0));
        let dropped_c = dropped.clone();

        let task = tokio::spawn(async move {
            let mut back_socks: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut first_client: Option<SocketAddr> = None;
            let mut first_client_pkts: usize = 0;
            let mut total_pkts: u64 = 0;
            let mut rng = policy.seed;
            let mut held: Option<(Arc<UdpSocket>, Vec<u8>)> = None;
            let mut buf = vec![0u8; 65535];

            while let Ok((n, client_addr)) = front.recv_from(&mut buf).await {
                if first_client.is_none() {
                    first_client = Some(client_addr);
                }
                if policy.max_udp_len.is_some_and(|cap| n > cap) {
                    dropped_c.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if let Some(limit) = policy.drop_first_port_after {
                    if first_client == Some(client_addr) {
                        first_client_pkts += 1;
                        if first_client_pkts > limit {
                            dropped_c.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                }
                total_pkts += 1;
                if policy.loss_pct > 0
                    && total_pkts > 2
                    && (next_lcg(&mut rng) % 100) < policy.loss_pct
                {
                    dropped_c.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                if let std::collections::hash_map::Entry::Vacant(e) = back_socks.entry(client_addr)
                {
                    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("proxy back"));
                    let back_rx = back.clone();
                    let front_tx = front.clone();
                    let d_rx = dropped_c.clone();
                    let max_len = policy.max_udp_len;
                    let loss = policy.loss_pct;
                    let mut rx_rng = policy.seed ^ 0xa5a5_5a5a;
                    let mut rx_pkts = 0u64;
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        while let Ok((rn, _)) = back_rx.recv_from(&mut rbuf).await {
                            if max_len.is_some_and(|cap| rn > cap) {
                                d_rx.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            rx_pkts += 1;
                            if loss > 0 && rx_pkts > 2 && (next_lcg(&mut rx_rng) % 100) < loss {
                                d_rx.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let _ = front_tx.send_to(&rbuf[..rn], client_addr).await;
                        }
                    });
                    e.insert(back);
                }

                if let Some(back) = back_socks.get(&client_addr) {
                    let pkt = buf[..n].to_vec();
                    if let Some((prev_sock, prev_pkt)) = held.take() {
                        let _ = back.send_to(&pkt, upstream).await;
                        let _ = prev_sock.send_to(&prev_pkt, upstream).await;
                        continue;
                    }
                    if policy.reorder_every > 0 && total_pkts.is_multiple_of(policy.reorder_every) {
                        held = Some((back.clone(), pkt));
                        continue;
                    }
                    let _ = back.send_to(&pkt, upstream).await;
                    if policy.dup_pct > 0 && (next_lcg(&mut rng) % 100) < policy.dup_pct {
                        let _ = back.send_to(&pkt, upstream).await;
                    }
                }
            }
        });

        (front_addr, dropped, task)
    }

    fn make_tagged_ip_packet(tag: u16, total_len: usize) -> Vec<u8> {
        let len = total_len.max(28);
        let mut pkt = vec![0u8; len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&tag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let udp_len = (len - 20) as u16;
        pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        for (i, b) in pkt[28..].iter_mut().enumerate() {
            *b = ((i as u16 ^ tag) & 0xff) as u8;
        }
        pkt
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mtu_blackhole_at_1300_bytes_transfers_data_without_stalling() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "stun");

        let server = spawn_mock_masque_server().await;
        let (proxy_addr, dropped, proxy_task) =
            spawn_impairment_proxy(server.addr, ImpairmentPolicy::mtu_blackhole(1300)).await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(proxy_addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready timeout under 1300B MTU blackhole")
            .expect("ready ok");

        let mut inbound = chans.inbound_rx;
        let warmup_dl = Instant::now() + Duration::from_secs(3);
        let mut warmed = false;
        let mut probe_seq = 1u16;
        while Instant::now() < warmup_dl {
            let pkt = make_tagged_ip_packet(probe_seq, 1000);
            probe_seq = probe_seq.wrapping_add(1);
            let _ = chans.outbound_tx.send(pkt.clone()).await;
            if let Ok(Some(echo)) =
                tokio::time::timeout(Duration::from_millis(150), inbound.recv()).await
            {
                if echo.len() == 1000 {
                    warmed = true;
                    break;
                }
            }
        }
        assert!(warmed, "1000B datagram must pass under 1300B MTU blackhole");

        for seq in 0..8u16 {
            let pkt = make_tagged_ip_packet(0x2000 | seq, 1000);
            chans
                .outbound_tx
                .send(pkt.clone())
                .await
                .expect("send 1000B pkt");
            let mut got = false;
            let dl = Instant::now() + Duration::from_secs(2);
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                if let Ok(Some(echo)) = tokio::time::timeout(rem, inbound.recv()).await {
                    if echo == pkt {
                        got = true;
                        break;
                    }
                }
            }
            assert!(
                got,
                "echo timeout for 1000B pkt #{seq} under 1300B MTU blackhole"
            );
        }

        let oversized = make_tagged_ip_packet(99, 1360);
        chans
            .outbound_tx
            .send(oversized)
            .await
            .expect("send oversized pkt");

        let after_pkt = make_tagged_ip_packet(100, 1000);
        chans
            .outbound_tx
            .send(after_pkt.clone())
            .await
            .expect("send post-oversized pkt");
        let mut got_after = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == after_pkt {
                    got_after = true;
                    break;
                }
            }
        }
        assert!(
            got_after,
            "tunnel must keep flowing after oversized packet on 1300B blackhole"
        );
        assert!(
            dropped.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "blackhole must have dropped oversized PMTUD probes"
        );

        let min_pmtu_probe = build_migration_padded_probe(Ipv4Addr::new(172, 16, 0, 2), 1158);
        assert!(min_pmtu_probe.len() <= 1154 && min_pmtu_probe.len() >= 1060);

        let _ = chans.ctrl_tx.send(Control::Close).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
        proxy_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_duplex_saturation_does_not_starve_outbound_or_close() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "off");

        let server = spawn_mock_masque_server().await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(server.addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready timeout")
            .expect("ready ok");

        let warmup = make_tagged_ip_packet(1, 64);
        chans
            .outbound_tx
            .send(warmup.clone())
            .await
            .expect("warmup");
        let mut inbound = chans.inbound_rx;
        let got_warm = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
            .await
            .expect("warmup timeout")
            .expect("warmup recv");
        assert_eq!(got_warm, warmup);

        for i in 0..64u16 {
            let pkt = make_tagged_ip_packet(0x8000 | i, 900);
            server.inject_active_tx.send(pkt).await.expect("seed flood");
        }
        let flood_tx = server.inject_active_tx.clone();
        let flood_task = tokio::spawn(async move {
            for i in 64..500u16 {
                let pkt = make_tagged_ip_packet(0x8000 | i, 900);
                if flood_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });

        let mut expected_tags = std::collections::HashSet::new();
        for i in 1..=10u16 {
            let tag = 0x4000 | i;
            expected_tags.insert(tag);
            let pkt = make_tagged_ip_packet(tag, 128);
            chans.outbound_tx.send(pkt).await.expect("outbound probe");
        }

        let mut flood_seen = 0usize;
        let dl = Instant::now() + Duration::from_secs(4);
        while (!expected_tags.is_empty() || flood_seen < 16) && Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, inbound.recv()).await {
                Ok(Some(pkt)) if pkt.len() >= 6 => {
                    let tag = u16::from_be_bytes([pkt[4], pkt[5]]);
                    if tag & 0x8000 != 0 {
                        flood_seen += 1;
                    } else {
                        expected_tags.remove(&tag);
                    }
                }
                _ => break,
            }
        }
        assert!(
            expected_tags.is_empty(),
            "outbound probes starved during inbound flood; missing {:?}",
            expected_tags
        );
        assert!(flood_seen > 0, "expected inbound flood traffic to arrive");

        chans
            .ctrl_tx
            .send(Control::Close)
            .await
            .expect("close ctrl");
        let exit = tokio::time::timeout(Duration::from_millis(1500), client_task).await;
        assert!(
            exit.is_ok(),
            "Control::Close must not be starved under saturation"
        );
        flood_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn triple_rapid_migration_storm_drains_retired_sockets_and_recovers() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "stun");

        let server = spawn_mock_masque_server().await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(server.addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready timeout")
            .expect("ready ok");

        let mut inbound = chans.inbound_rx;
        let p0 = make_tagged_ip_packet(1, 128);
        chans.outbound_tx.send(p0.clone()).await.expect("send p0");
        let e0 = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
            .await
            .expect("e0 timeout")
            .expect("e0");
        assert_eq!(e0, p0);

        for _ in 0..3 {
            chans.ctrl_tx.send(Control::Migrate).await.expect("migrate");
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            if server.seen_ports.lock().unwrap().len() >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            server.seen_ports.lock().unwrap().len() >= 4,
            "3 migrations must open 4 distinct source ports"
        );

        let old_drain = make_tagged_ip_packet(0x77, 128);
        server
            .inject_old_port_tx
            .send(old_drain.clone())
            .await
            .expect("inject old");
        let post_storm = make_tagged_ip_packet(0x88, 128);
        chans
            .outbound_tx
            .send(post_storm.clone())
            .await
            .expect("send post_storm");

        let mut got_old = false;
        let mut got_post = false;
        let recv_dl = Instant::now() + Duration::from_secs(3);
        while !(got_old && got_post) && Instant::now() < recv_dl {
            let rem = recv_dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == old_drain {
                    got_old = true;
                } else if p == post_storm {
                    got_post = true;
                }
            }
        }
        assert!(
            got_old,
            "retired socket #1 must still drain inside 1500ms window"
        );
        assert!(
            got_post,
            "traffic must echo cleanly on port #4 after triple migration storm"
        );

        let _ = chans.ctrl_tx.send(Control::Close).await;
        client_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ten_packet_udp_throttler_defeated_by_port_migration() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "stun");

        let server = spawn_mock_masque_server().await;
        let (proxy_addr, dropped, proxy_task) =
            spawn_impairment_proxy(server.addr, ImpairmentPolicy::throttler(12)).await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(proxy_addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready timeout")
            .expect("ready ok");

        let mut inbound = chans.inbound_rx;
        for seq in 1..=20u16 {
            let pkt = make_tagged_ip_packet(seq, 120);
            let _ = chans.outbound_tx.send(pkt).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            dropped.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "throttler must engage and drop packets on port #1"
        );

        chans.ctrl_tx.send(Control::Migrate).await.expect("migrate");
        tokio::time::sleep(Duration::from_millis(150)).await;

        let rescued = make_tagged_ip_packet(0x5555, 160);
        chans
            .outbound_tx
            .send(rescued.clone())
            .await
            .expect("send rescued");
        let mut got_rescued = false;
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == rescued {
                    got_rescued = true;
                    break;
                }
            }
        }
        assert!(
            got_rescued,
            "port migration must escape throttled 5-tuple immediately"
        );

        let _ = chans.ctrl_tx.send(Control::Close).await;
        client_task.abort();
        proxy_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loss_reordering_and_duplication_impairment_preserves_datagram_integrity() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "stun");

        let server = spawn_mock_masque_server().await;
        let (proxy_addr, _dropped, proxy_task) =
            spawn_impairment_proxy(server.addr, ImpairmentPolicy::hostile_network()).await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(proxy_addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .expect("ready timeout under hostile loss/reorder/dup")
            .expect("ready ok");

        let mut inbound = chans.inbound_rx;
        let mut sent: HashMap<u16, Vec<u8>> = HashMap::new();
        for seq in 1..=60u16 {
            let pkt = make_tagged_ip_packet(seq, 256);
            sent.insert(seq, pkt.clone());
            chans.outbound_tx.send(pkt).await.expect("send pkt");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let mut valid_echoes = std::collections::HashSet::new();
        let dl = Instant::now() + Duration::from_secs(3);
        while valid_echoes.len() < 40 && Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p.len() >= 6 {
                    let tag = u16::from_be_bytes([p[4], p[5]]);
                    if let Some(orig) = sent.get(&tag) {
                        assert_eq!(
                            &p, orig,
                            "echoed datagram corrupted under hostile impairment"
                        );
                        valid_echoes.insert(tag);
                    }
                }
            }
        }
        assert!(
            valid_echoes.len() >= 40,
            "expected >=40/60 uncorrupted echoes under 5% loss + reorder + dup, got {}",
            valid_echoes.len()
        );

        let _ = chans.ctrl_tx.send(Control::Close).await;
        client_task.abort();
        proxy_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[test]
    fn hot_path_encode_reuses_buffer_and_parsers_survive_fuzz_corpus() {
        let mut enc_buf = Vec::with_capacity(MAX_DATAGRAM_SIZE);
        let init_ptr = enc_buf.as_ptr();
        let init_cap = enc_buf.capacity();
        let payload = vec![0x42u8; 1400];
        for i in 0..1000usize {
            let len = 20 + (i % 1381);
            encode_ip_datagram_into(0, &payload[..len], &mut enc_buf).expect("encode");
            assert_eq!(
                enc_buf.as_ptr(),
                init_ptr,
                "hot-path encode reallocated buffer"
            );
            assert_eq!(
                enc_buf.capacity(),
                init_cap,
                "hot-path encode grew capacity"
            );
        }

        let mut rng = 0xdead_beef_cafe_babe_u64;
        let alphabet =
            b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ, .:-_/\\;\0\n\t";
        let mut s = String::new();
        for case in 0..5000usize {
            s.clear();
            let n = (next_lcg(&mut rng) as usize) % 64;
            for _ in 0..n {
                let idx = (next_lcg(&mut rng) as usize) % alphabet.len();
                s.push(alphabet[idx] as char);
            }
            if case % 50 == 0 {
                s = u64::MAX.to_string();
            } else if case % 50 == 1 {
                s = "4443,0,65535,65536,-1,4443,8095".to_string();
            }
            let _ = QuicPrimer::parse(&s);
            if let Some(d) = parse_migrate_interval(&s) {
                assert!(d >= Duration::from_secs(MIN_MIGRATE_SECS));
            }
            let ports = crate::prober::parse_masque_ports(&s);
            let unique: std::collections::HashSet<u16> = ports.iter().copied().collect();
            assert_eq!(ports.len(), unique.len());
            assert!(!ports.contains(&0));
            let _ = masque_sni_of(&s);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn migration_rolls_back_to_working_socket_when_server_rejects_new_path() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "stun");

        let server = spawn_mock_masque_server_with_cid_limit(2).await;
        let (chans, internals) = channels();
        let (ready_tx, ready_rx) = oneshot::channel();
        let client_task = tokio::spawn(run(
            make_tunnel_config(server.addr),
            internals,
            None,
            Some(ready_tx),
        ));

        tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .expect("ready timeout")
            .expect("ready ok");

        let mut inbound = chans.inbound_rx;
        let p0 = make_tagged_ip_packet(1, 128);
        chans.outbound_tx.send(p0.clone()).await.expect("send p0");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), inbound.recv())
                .await
                .expect("p0 timeout")
                .expect("p0"),
            p0
        );

        chans
            .ctrl_tx
            .send(Control::Migrate)
            .await
            .expect("migrate #1");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let p1 = make_tagged_ip_packet(2, 128);
        chans.outbound_tx.send(p1.clone()).await.expect("send p1");
        let mut got_p1 = false;
        let dl1 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl1 {
            let rem = dl1.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == p1 {
                    got_p1 = true;
                    break;
                }
            }
        }
        assert!(got_p1, "first migration within cid_limit=2 must succeed");

        chans
            .ctrl_tx
            .send(Control::Migrate)
            .await
            .expect("migrate #2 beyond cid_limit=2");
        tokio::time::sleep(Duration::from_millis(1750)).await;

        let p2 = make_tagged_ip_packet(3, 128);
        chans
            .outbound_tx
            .send(p2.clone())
            .await
            .expect("send p2 after rollback");
        let mut got_p2 = false;
        let dl2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl2 {
            let rem = dl2.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == p2 {
                    got_p2 = true;
                    break;
                }
            }
        }
        assert!(
            got_p2,
            "rejected migration must roll back to previous confirmed socket instead of wedging"
        );

        let _ = chans.ctrl_tx.send(Control::Close).await;
        client_task.abort();
        server.task.abort();
        crate::settings::remove("AETHER_QUIC_PRIMER");
        crate::settings::remove("AETHER_MASQUE_NO_DATA_CHECK");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }

    #[test]
    fn migrate_interval_clamps_huge_values_and_never_overflows_instant() {
        assert_eq!(parse_migrate_interval("0"), None);
        assert_eq!(parse_migrate_interval(""), None);
        assert_eq!(parse_migrate_interval("abc"), None);
        assert_eq!(parse_migrate_interval("-5"), None);
        assert_eq!(parse_migrate_interval("1"), Some(Duration::from_secs(5)));
        assert_eq!(parse_migrate_interval("60"), Some(Duration::from_secs(60)));
        let capped = parse_migrate_interval(&u64::MAX.to_string()).expect("clamped max");
        assert_eq!(capped, Duration::from_secs(MAX_MIGRATE_SECS));
        let next = next_migrate_at(capped);
        assert!(next >= Instant::now());
    }

    #[tokio::test]
    async fn quic_cli_flags_parse_all_modes_boundaries_and_missing_values() {
        let _options = tls::hold_options().await;
        let keys = [
            "AETHER_QUIC_PRIMER",
            "AETHER_QUIC_V2",
            "AETHER_QUIC_CC",
            "AETHER_MASQUE_PORTS",
            "AETHER_MASQUE_MTU",
            "AETHER_QUIC_MIGRATE_SECS",
            "AETHER_SCAN",
        ];
        let clear = || {
            for k in keys {
                crate::settings::remove(k);
            }
        };

        clear();
        assert_eq!(
            crate::cli::parse_args(vec![
                "--quic-primer".into(),
                "stun".into(),
                "--quic-cc".into(),
                "cubic".into(),
                "--masque-ports".into(),
                "4443,8095,8443".into(),
                "--masque-mtu".into(),
                "1360".into(),
                "--quic-migrate-secs".into(),
                "120".into(),
                "--stealth".into(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_primer(), QuicPrimer::Stun);
        assert_eq!(
            tls::configured_cc(),
            quiche::CongestionControlAlgorithm::CUBIC
        );
        assert_eq!(
            crate::prober::configured_masque_ports(),
            vec![4443, 8095, 8443]
        );
        assert_eq!(
            configured_migrate_interval(),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            crate::prober::ScanMode::parse(&crate::settings::var("AETHER_SCAN").unwrap()),
            crate::prober::ScanMode::Stealth
        );

        clear();
        assert_eq!(
            crate::cli::parse_args(vec![
                "--no-quic-v2".into(),
                "--quic-migrate-secs".into(),
                u64::MAX.to_string(),
                "--masque-ports".into(),
                "0,99999,bad".into(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_primer(), QuicPrimer::Off);
        assert_eq!(
            configured_migrate_interval(),
            Some(Duration::from_secs(MAX_MIGRATE_SECS))
        );
        assert_eq!(
            crate::prober::configured_masque_ports(),
            crate::prober::MASQUE_PORTS.to_vec()
        );

        for flag in [
            "--quic-primer",
            "--quic-cc",
            "--masque-ports",
            "--masque-mtu",
            "--quic-migrate-secs",
        ] {
            clear();
            assert!(crate::cli::parse_args(vec![flag.into()]).is_err());
        }
        clear();
    }
}
