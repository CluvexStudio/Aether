use parking_lot::Mutex as StdMutex;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError as BoringTunError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::aethernoize::{self, AetherNoizeConfig};
use crate::error::{AetherError, Result};
use crate::relay::TaskGuard;

#[derive(Debug, thiserror::Error)]
pub enum WireGuardError {
    #[error("wireguard tunnel stale: no valid data from peer")]
    Stale,
    #[error("wireguard session expired")]
    Expired,
    #[error("health task panicked: {0}")]
    HealthTask(String),
    #[error("dataplane encap: {0}")]
    Encapsulation(String),
    #[error("dataplane timeout")]
    DataPlaneTimeout,
    #[error("handshake init failed")]
    HandshakeInit,
    #[error("verify timeout")]
    VerifyTimeout,
    #[error("wireguard timer failed: {0}")]
    Timer(String),
}
use rand::RngExt;

pub const DEFAULT_WG_KEEPALIVE_SECS: u16 = 15;
const TIMER_TICK: Duration = Duration::from_millis(250);
const MAX_PACKET: usize = 65536;
const MAX_BATCH: usize = 64;
const MAX_PENDING_INBOUND: usize = 256;
const MAX_DRAIN_PACKETS: usize = 64;
const MAX_TX_RETRIES: u32 = 500;
const TX_RETRY_BACKOFF: Duration = Duration::from_millis(1);
const REKEY_OBF_COOLDOWN: Duration = Duration::from_secs(4);
const WG_TELEMETRY_INTERVAL: Duration = Duration::from_secs(10);
const VERIFY_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(750), Duration::from_millis(2_000)];

const WG_MSG_TYPE_HANDSHAKE_INIT: u8 = 1;
const WG_MSG_TYPE_DATA: u8 = 4;
const WG_MSG_TYPE_MIN: u8 = 1;
const WG_MSG_TYPE_MAX: u8 = 4;

fn inject_client_id(pkt: &mut [u8], client_id: &[u8; 3]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[0] < WG_MSG_TYPE_MIN || pkt[0] > WG_MSG_TYPE_MAX {
        return;
    }
    pkt[1..4].copy_from_slice(client_id);
}

fn strip_client_id(pkt: &mut [u8]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[0] < WG_MSG_TYPE_MIN || pkt[0] > WG_MSG_TYPE_MAX {
        return;
    }
    pkt[1..4].copy_from_slice(&[0u8; 3]);
}

#[derive(Clone)]
pub struct WgConfig {
    pub local_private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub peer_endpoint: SocketAddr,
    pub local_ipv4: Ipv4Addr,
    pub local_ipv6: Ipv6Addr,
    pub client_id: [u8; 3],
    pub preshared_key: Option<[u8; 32]>,
    pub persistent_keepalive: Option<u16>,
    pub aethernoize: Arc<AetherNoizeConfig>,
}

fn encode_wire_into(pkt: &[u8], client_id: &[u8; 3], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(pkt);
    inject_client_id(out, client_id);
}

fn encode_wire(pkt: &[u8], client_id: &[u8; 3]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pkt.len());
    encode_wire_into(pkt, client_id, &mut out);
    out
}

/// Official BoringTun contract: after `decapsulate` returns `WriteToNetwork`, repeat with an empty
/// datagram until `Done` so packets queued during initial handshake or 120s rekey are flushed.
fn drain_queued_network_packets(
    tunn: &mut Tunn,
    client_id: &[u8; 3],
    tmp: &mut [u8],
    net_out: &mut Vec<Vec<u8>>,
) {
    for _ in 0..MAX_DRAIN_PACKETS {
        match tunn.decapsulate(None, &[], tmp) {
            TunnResult::WriteToNetwork(pkt) => {
                net_out.push(encode_wire(pkt, client_id));
            }
            TunnResult::Done => break,
            TunnResult::Err(e) => {
                log::trace!("[wg] queued packet drain error: {e:?}");
                break;
            }
            _ => break,
        }
    }
}

async fn send_udp_reliable(
    sock: &UdpSocket,
    pkt: &[u8],
    enobufs_retries: Option<&AtomicU64>,
) -> std::io::Result<()> {
    let mut retries = 0u32;
    loop {
        match sock.send(pkt).await {
            Ok(_) => return Ok(()),
            Err(e) if crate::egress::is_transient_socket_error(&e) && retries < MAX_TX_RETRIES => {
                retries += 1;
                if let Some(c) = enobufs_retries {
                    c.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(TX_RETRY_BACKOFF).await;
            }
            Err(e) => return Err(e),
        }
    }
}

#[inline]
fn is_handshake_init_type(raw_wg_type: u8) -> bool {
    raw_wg_type == WG_MSG_TYPE_HANDSHAKE_INIT
}

#[inline]
fn is_data_type(raw_wg_type: u8) -> bool {
    raw_wg_type == WG_MSG_TYPE_DATA
}

fn decode_wire(buf: &mut [u8]) -> &[u8] {
    strip_client_id(buf);
    buf
}

pub struct WgTunnel {
    tunn: Arc<StdMutex<Box<Tunn>>>,
    sock: Arc<UdpSocket>,
    _detour: Arc<crate::upstream::DetourGuard>,
    peer: SocketAddr,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    pub obf_sent: Arc<AtomicBool>,
    pub aethernoize: Arc<AetherNoizeConfig>,
    pub client_id: [u8; 3],
    pub local_ipv4: Ipv4Addr,
}

#[derive(Clone)]
pub struct EstablishedSession {
    tunn: Arc<StdMutex<Box<Tunn>>>,
    sock: Arc<UdpSocket>,
    detour: Arc<crate::upstream::DetourGuard>,
    peer: SocketAddr,
    client_id: [u8; 3],
}

impl EstablishedSession {
    pub fn is_exclusive(&self) -> bool {
        Arc::strong_count(&self.sock) == 1 && Arc::strong_count(&self.tunn) == 1
    }
}

impl WgTunnel {
    pub async fn new(cfg: WgConfig, inbound_tx: mpsc::Sender<Vec<u8>>) -> Result<Self> {
        let (sock, _, detour) = crate::upstream::bind_via_upstream(cfg.peer_endpoint).await?;

        let local_secret = StaticSecret::from(cfg.local_private_key);
        let peer_public = PublicKey::from(cfg.peer_public_key);
        let preshared = cfg.preshared_key;

        let tunn = Tunn::new(
            local_secret,
            peer_public,
            preshared,
            cfg.persistent_keepalive,
            0,
            None,
        );

        Ok(Self {
            tunn: Arc::new(StdMutex::new(Box::new(tunn))),
            sock: Arc::new(sock),
            _detour: Arc::new(detour),
            peer: cfg.peer_endpoint,
            inbound_tx,
            obf_sent: Arc::new(AtomicBool::new(false)),
            aethernoize: cfg.aethernoize.clone(),
            client_id: cfg.client_id,
            local_ipv4: cfg.local_ipv4,
        })
    }

    pub fn from_established(
        session: EstablishedSession,
        aethernoize: Arc<AetherNoizeConfig>,
        inbound_tx: mpsc::Sender<Vec<u8>>,
        local_ipv4: Ipv4Addr,
    ) -> Self {
        Self {
            tunn: session.tunn,
            sock: session.sock,
            _detour: session.detour,
            peer: session.peer,
            inbound_tx,
            obf_sent: Arc::new(AtomicBool::new(true)),
            aethernoize,
            client_id: session.client_id,
            local_ipv4,
        }
    }

    pub async fn run(self, mut outbound_rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
        let sock_r = self.sock.clone();
        let sock_w = self.sock.clone();
        let sock_t = self.sock.clone();
        let sock_h = self.sock.clone();
        let tunn_r = self.tunn.clone();
        let tunn_w = self.tunn.clone();
        let tunn_t = self.tunn.clone();
        let tunn_h = self.tunn.clone();
        let inbound_tx = self.inbound_tx.clone();
        let obf_sent = self.obf_sent.clone();
        let aethernoize = self.aethernoize.clone();
        let aethernoize_t = self.aethernoize.clone();
        let client_id = self.client_id;
        let client_id_h = self.client_id;
        let peer = self.peer;
        let local_ipv4 = self.local_ipv4;

        let last_inner_rx: Arc<StdMutex<Instant>> = Arc::new(StdMutex::new(Instant::now()));
        let last_inner_rx_r = last_inner_rx.clone();
        let last_inner_rx_h = last_inner_rx.clone();

        let enobufs_retries = Arc::new(AtomicU64::new(0));
        let enobufs_r = enobufs_retries.clone();
        let enobufs_w = enobufs_retries.clone();
        let enobufs_t = enobufs_retries.clone();
        let enobufs_h = enobufs_retries.clone();

        let pending_in_gauge = Arc::new(AtomicUsize::new(0));
        let pending_in_r = pending_in_gauge.clone();

        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_PACKET];
            let mut tmp = vec![0u8; MAX_PACKET];
            let mut rx_batch: Vec<Vec<u8>> = Vec::with_capacity(MAX_BATCH);
            let mut net_out: Vec<Vec<u8>> = Vec::with_capacity(16);
            let mut tun_out: Vec<Vec<u8>> = Vec::with_capacity(MAX_BATCH);
            let mut pending_inbound: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_PENDING_INBOUND);
            let mut transient_errors = 0u32;

            loop {
                while !pending_inbound.is_empty() {
                    match inbound_tx.try_reserve() {
                        Ok(permit) => {
                            if let Some(pkt) = pending_inbound.pop_front() {
                                permit.send(pkt);
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(())) => break,
                        Err(mpsc::error::TrySendError::Closed(())) => return,
                    }
                }
                pending_in_r.store(pending_inbound.len(), Ordering::Relaxed);

                let readable_res = if !pending_inbound.is_empty() {
                    tokio::select! {
                        biased;
                        permit = inbound_tx.reserve() => {
                            match permit {
                                Ok(permit) => {
                                    if let Some(pkt) = pending_inbound.pop_front() {
                                        permit.send(pkt);
                                        pending_in_r.store(pending_inbound.len(), Ordering::Relaxed);
                                    }
                                    continue;
                                }
                                Err(_) => return,
                            }
                        }
                        r = sock_r.readable() => r,
                    }
                } else {
                    sock_r.readable().await
                };

                if let Err(e) = readable_res {
                    log::error!("[wg] socket readable error: {e}");
                    break;
                }

                rx_batch.clear();
                let mut fatal_err = None;
                let mut saw_transient = false;

                while rx_batch.len() < MAX_BATCH {
                    match sock_r.try_recv(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            transient_errors = 0;
                            rx_batch.push(buf[..n].to_vec());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if crate::egress::is_transient_socket_error(&e) => {
                            saw_transient = true;
                            break;
                        }
                        Err(e) => {
                            fatal_err = Some(e);
                            break;
                        }
                    }
                }

                if let Some(e) = fatal_err {
                    log::error!("[wg] recv error: {e}");
                    break;
                }

                if saw_transient && rx_batch.is_empty() {
                    transient_errors += 1;
                    if transient_errors > crate::egress::MAX_TRANSIENT_RECV_ERRORS {
                        log::error!(
                            "[wg] recv error: giving up after {transient_errors} consecutive transient failures"
                        );
                        break;
                    }
                    tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                    continue;
                }

                if rx_batch.is_empty() {
                    continue;
                }

                net_out.clear();
                tun_out.clear();
                let mut got_inner = false;
                let mut need_drain = false;

                {
                    let mut tunn = tunn_r.lock();
                    for mut datagram in rx_batch.drain(..) {
                        let wire = decode_wire(&mut datagram);
                        match tunn.decapsulate(Some(peer.ip()), wire, &mut tmp) {
                            TunnResult::Done => {}
                            TunnResult::Err(e) => {
                                log::trace!("[wg] decapsulate error: {e:?}");
                            }
                            TunnResult::WriteToNetwork(pkt) => {
                                net_out.push(encode_wire(pkt, &client_id));
                                need_drain = true;
                            }
                            TunnResult::WriteToTunnelV4(pkt, _)
                            | TunnResult::WriteToTunnelV6(pkt, _) => {
                                got_inner = true;
                                tun_out.push(pkt.to_vec());
                            }
                        }
                    }
                    if need_drain {
                        drain_queued_network_packets(
                            &mut tunn,
                            &client_id,
                            &mut tmp,
                            &mut net_out,
                        );
                    }
                }

                if got_inner {
                    *last_inner_rx_r.lock() = Instant::now();
                }

                for pkt in net_out.drain(..) {
                    if let Err(e) = send_udp_reliable(&sock_r, &pkt, Some(&enobufs_r)).await {
                        log::debug!("[wg] control reply send failed: {e}");
                    }
                }

                for pkt in tun_out.drain(..) {
                    if pending_inbound.is_empty() {
                        match inbound_tx.try_send(pkt) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(pkt)) => {
                                if pending_inbound.len() < MAX_PENDING_INBOUND {
                                    pending_inbound.push_back(pkt);
                                }
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    } else if pending_inbound.len() < MAX_PENDING_INBOUND {
                        pending_inbound.push_back(pkt);
                    }
                }
                pending_in_r.store(pending_inbound.len(), Ordering::Relaxed);
            }
        });

        let send_task = tokio::spawn(async move {
            let mut out_buf = vec![0u8; MAX_PACKET];
            let mut wire_scratch = Vec::with_capacity(2048);
            let mut tx_arena: Vec<u8> = Vec::with_capacity(64 * 1024);
            let mut tx_spans: Vec<(usize, usize)> = Vec::with_capacity(MAX_BATCH);
            let mut pending_out: Vec<Vec<u8>> = Vec::with_capacity(MAX_BATCH);
            let mut post_hs_junk_sent = false;

            while let Some(first) = outbound_rx.recv().await {
                pending_out.clear();
                pending_out.push(first);
                for _ in 0..(MAX_BATCH - 1) {
                    match outbound_rx.try_recv() {
                        Ok(pkt) => pending_out.push(pkt),
                        Err(_) => break,
                    }
                }

                tx_arena.clear();
                tx_spans.clear();

                {
                    let mut tunn = tunn_w.lock();
                    for ip_packet in pending_out.drain(..) {
                        match tunn.encapsulate(&ip_packet, &mut out_buf) {
                            TunnResult::WriteToNetwork(pkt) => {
                                encode_wire_into(pkt, &client_id, &mut wire_scratch);
                                let start = tx_arena.len();
                                tx_arena.extend_from_slice(&wire_scratch);
                                tx_spans.push((start, wire_scratch.len()));
                            }
                            TunnResult::Err(e) => {
                                log::trace!("[wg] encapsulate error: {e:?}");
                            }
                            _ => {}
                        }
                    }
                }

                if tx_spans.is_empty() {
                    continue;
                }

                if !obf_sent.load(Ordering::Relaxed)
                    && aethernoize.is_enabled()
                    && !obf_sent.swap(true, Ordering::AcqRel)
                {
                    aethernoize::apply_obfuscation(&sock_w, peer, &aethernoize).await;
                }

                for &(start, len) in &tx_spans {
                    if let Err(e) =
                        send_udp_reliable(&sock_w, &tx_arena[start..start + len], Some(&enobufs_w))
                            .await
                    {
                        log::debug!("[wg] tx send failed: {e}");
                        return;
                    }
                }

                // Post-handshake junk once only, not on every data packet.
                if aethernoize.jc_after_hs > 0 && !post_hs_junk_sent {
                    post_hs_junk_sent = true;
                    aethernoize::send_post_handshake_junk(&sock_w, peer, &aethernoize).await;
                }
            }
        });

        let timer_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(TIMER_TICK);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut tmp = vec![0u8; MAX_PACKET];
            let mut last_rekey_obf: Option<Instant> = None;
            let mut last_telemetry = Instant::now();

            loop {
                interval.tick().await;
                enum TimerAction {
                    None,
                    Send(u8, Vec<u8>),
                    Expired,
                }
                let mut telemetry = None;
                let action = {
                    let mut tunn = tunn_t.lock();
                    if log::log_enabled!(log::Level::Debug)
                        && last_telemetry.elapsed() >= WG_TELEMETRY_INTERVAL
                    {
                        last_telemetry = Instant::now();
                        telemetry = Some(tunn.stats());
                    }
                    match tunn.update_timers(&mut tmp) {
                        TunnResult::WriteToNetwork(pkt) => {
                            let raw_ty = pkt.first().copied().unwrap_or(0);
                            TimerAction::Send(raw_ty, encode_wire(pkt, &client_id))
                        }
                        TunnResult::Err(BoringTunError::ConnectionExpired) => TimerAction::Expired,
                        TunnResult::Err(e) => {
                            log::trace!("[wg] update_timers error: {e:?}");
                            TimerAction::None
                        }
                        _ => TimerAction::None,
                    }
                };

                if let Some((hs_age, tx_bytes, rx_bytes, est_loss, last_rtt)) = telemetry {
                    log::debug!(
                        "[wg] xray peer={} hs_age_s={} rtt_ms={} loss_pct={:.2} tx_b={} rx_b={} pending_in={} enobufs={}",
                        peer,
                        hs_age.map(|d| d.as_secs()).unwrap_or(0),
                        last_rtt.unwrap_or(0),
                        est_loss * 100.0,
                        tx_bytes,
                        rx_bytes,
                        pending_in_gauge.load(Ordering::Relaxed),
                        enobufs_t.load(Ordering::Relaxed),
                    );
                }

                match action {
                    TimerAction::None => {}
                    TimerAction::Expired => {
                        log::warn!(
                            "[wg] session expired for peer {peer} (rekey/reject timer exhausted)"
                        );
                        return Err::<(), AetherError>(AetherError::from(WireGuardError::Expired));
                    }
                    TimerAction::Send(raw_ty, pkt_vec) => {
                        if aethernoize_t.is_enabled() {
                            if is_handshake_init_type(raw_ty) {
                                let allow_obf = last_rekey_obf
                                    .is_none_or(|t| t.elapsed() >= REKEY_OBF_COOLDOWN);
                                if allow_obf {
                                    last_rekey_obf = Some(Instant::now());
                                    log::debug!(
                                        "[wg] applying aethernoize pre-handshake obfuscation before rekey/init to {peer}"
                                    );
                                    aethernoize::apply_obfuscation(&sock_t, peer, &aethernoize_t)
                                        .await;
                                }
                            } else if is_data_type(raw_ty) {
                                aethernoize::send_keepalive_junk(&sock_t, &aethernoize_t).await;
                            }
                        }
                        if let Err(e) =
                            send_udp_reliable(&sock_t, &pkt_vec, Some(&enobufs_t)).await
                        {
                            log::debug!("[wg] timer packet send failed: {e}");
                        }
                    }
                }
            }
        });

        let stale_timeout = wg_stale_timeout();
        let health_task = tokio::spawn(async move {
            let mut out_buf = vec![0u8; MAX_PACKET];
            loop {
                let pause = health_check_pause();
                tokio::time::sleep(pause).await;

                let idle = last_inner_rx_h.lock().elapsed();
                if idle >= stale_timeout {
                    log::warn!(
                        "[wg] no valid inner data from peer {} in {:?}; tunnel considered dead",
                        peer,
                        idle
                    );
                    return Err::<(), AetherError>(AetherError::from(WireGuardError::Stale));
                }

                if should_skip_health_probe(idle, pause, stale_timeout) {
                    continue;
                }

                let probe = build_dataplane_probe(local_ipv4);
                let maybe_wire = {
                    let mut tunn = tunn_h.lock();
                    match tunn.encapsulate(&probe, &mut out_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            Ok(Some(encode_wire(pkt, &client_id_h)))
                        }
                        TunnResult::Err(e) => Err(AetherError::from(
                            WireGuardError::Encapsulation(format!("{e:?}")),
                        )),
                        _ => Ok(None),
                    }
                };
                match maybe_wire {
                    Ok(Some(v)) => {
                        if let Err(e) = send_udp_reliable(&sock_h, &v, Some(&enobufs_h)).await {
                            log::trace!("[wg] health probe send failed: {e}");
                        }
                    }
                    Ok(None) => {}
                    Err(e) => log::trace!("[wg] health probe encap failed: {e}"),
                }
            }
        });

        let _guard = TaskGuard(vec![
            recv_task.abort_handle(),
            send_task.abort_handle(),
            timer_task.abort_handle(),
            health_task.abort_handle(),
        ]);

        let result = tokio::select! {
            _ = recv_task => {
                log::info!("wireguard recv task ended");
                Ok(())
            }
            _ = send_task => {
                log::info!("wireguard send task ended");
                Ok(())
            }
            r = timer_task => {
                match r {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => {
                        log::info!("wireguard timer task ended");
                        Ok(())
                    }
                    Err(e) => Err(AetherError::from(WireGuardError::Timer(e.to_string()))),
                }
            }
            r = health_task => {
                match r {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Ok(()),
                    Err(e) => Err(AetherError::from(WireGuardError::HealthTask(e.to_string()))),
                }
            }
        };

        result
    }
}

const WG_HEALTHCHECK_INTERVAL: Duration = Duration::from_secs(15);
const WG_HEALTHCHECK_JITTER: Duration = Duration::from_secs(2);
const DEFAULT_WG_STALE_SECS: u64 = 35;

fn health_check_pause() -> Duration {
    let jitter = WG_HEALTHCHECK_JITTER.as_millis() as u64;
    let offset = rand::rng().random_range(0..=jitter * 2);
    WG_HEALTHCHECK_INTERVAL - WG_HEALTHCHECK_JITTER + Duration::from_millis(offset)
}

fn should_skip_health_probe(idle: Duration, pause: Duration, stale_timeout: Duration) -> bool {
    let max_pause = WG_HEALTHCHECK_INTERVAL + WG_HEALTHCHECK_JITTER;
    // Leave room for at least two worst-case probes before stale_timeout so one lost UDP packet cannot false-stale.
    idle < pause && idle.saturating_add(max_pause * 2) < stale_timeout
}

fn wg_stale_timeout() -> Duration {
    let secs = crate::settings::var("AETHER_WG_STALE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(DEFAULT_WG_STALE_SECS);
    Duration::from_secs(secs)
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += 17u32;
    sum += udp_segment.len() as u32;
    let mut i = 0;
    while i + 1 < udp_segment.len() {
        sum += u16::from_be_bytes([udp_segment[i], udp_segment[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_segment.len() {
        sum += (udp_segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xffff
    } else {
        res
    }
}

fn build_dataplane_probe(src: Ipv4Addr) -> Vec<u8> {
    let dns = crate::dns::probe_query();
    let dst = Ipv4Addr::new(1, 1, 1, 1);
    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    let id: u16 = rand::random();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    let sport: u16 = rand::rng().random_range(20000..60000);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&dns);
    let udp_csum = udp_ipv4_checksum(src, dst, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

async fn send_dataplane_probe(
    sock: &UdpSocket,
    tunn: &mut Tunn,
    client_id: &[u8; 3],
    probe: &[u8],
    out_buf: &mut [u8],
) -> Result<()> {
    match tunn.encapsulate(probe, out_buf) {
        TunnResult::WriteToNetwork(pkt) => {
            let v = encode_wire(pkt, client_id);
            send_udp_reliable(sock, &v, None).await?;
        }
        TunnResult::Err(e) => {
            return Err(AetherError::from(WireGuardError::Encapsulation(format!(
                "{e:?}"
            ))));
        }
        _ => {}
    }
    Ok(())
}

const DATAPLANE_REQUIRED_SUCCESSES: u32 = 2;

async fn verify_dataplane(
    sock: &UdpSocket,
    tunn: &mut Tunn,
    probe_cfg: &Probe<'_>,
    start: Instant,
    deadline: Instant,
) -> Result<Duration> {
    let peer_ip = probe_cfg.peer.ip();
    let client_id = &probe_cfg.client_id;
    let local_ipv4 = probe_cfg.local_ipv4;
    let mut probe = build_dataplane_probe(local_ipv4);
    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];
    let mut net_out = Vec::new();

    let mut successes: u32 = 0;
    let mut best_rtt: Option<Duration> = None;
    let mut probe_sent = Instant::now();
    send_dataplane_probe(sock, tunn, client_id, &probe, &mut out_buf).await?;
    let mut resend_at = Instant::now() + Duration::from_millis(700);

    loop {
        let now = Instant::now();
        if now >= deadline {
            log::debug!(
                "[wg] dataplane verify timed out ({}/{} confirmations)",
                successes,
                DATAPLANE_REQUIRED_SUCCESSES
            );
            return Err(AetherError::from(WireGuardError::DataPlaneTimeout));
        }
        if now >= resend_at {
            probe = build_dataplane_probe(local_ipv4);
            probe_sent = Instant::now();
            let _ = send_dataplane_probe(sock, tunn, client_id, &probe, &mut out_buf).await;
            resend_at = now + Duration::from_millis(700);
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(resend_at.saturating_duration_since(now));

        tokio::select! {
            r = sock.recv(&mut recv_buf) => {
                let n = match r {
                    Ok(n) => n,
                    Err(e) if crate::egress::is_transient_socket_error(&e) => {
                        log::trace!("[wg] ignoring transient dataplane recv error: {e}");
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                if n == 0 {
                    continue;
                }
                let wire = decode_wire(&mut recv_buf[..n]);
                match tunn.decapsulate(Some(peer_ip), wire, &mut tmp_buf) {
                    TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                        let sample_rtt = probe_sent.elapsed();
                        best_rtt = Some(best_rtt.map_or(sample_rtt, |prev| prev.min(sample_rtt)));
                        successes += 1;
                        log::debug!(
                            "[wg] dataplane round-trip {}/{} confirmed in {:?} (1-rtt {:?})",
                            successes, DATAPLANE_REQUIRED_SUCCESSES, start.elapsed(), sample_rtt
                        );
                        if successes >= DATAPLANE_REQUIRED_SUCCESSES {
                            let rtt = best_rtt.unwrap_or_else(|| start.elapsed());
                            log::debug!("[wg] dataplane ok in {:?} (1-rtt {:?})", start.elapsed(), rtt);
                            return Ok(rtt);
                        }
                        // Chain a fresh second probe immediately instead of sleeping 600ms.
                        probe = build_dataplane_probe(local_ipv4);
                        probe_sent = Instant::now();
                        let _ = send_dataplane_probe(sock, tunn, client_id, &probe, &mut out_buf).await;
                        resend_at = Instant::now() + Duration::from_millis(700);
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        net_out.clear();
                        net_out.push(encode_wire(pkt, client_id));
                        drain_queued_network_packets(tunn, client_id, &mut tmp_buf, &mut net_out);
                        for v in net_out.drain(..) {
                            let _ = send_udp_reliable(sock, &v, None).await;
                        }
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

#[derive(Clone, Copy)]
pub struct Probe<'a> {
    pub peer: SocketAddr,
    pub private_key: [u8; 32],
    pub peer_public: [u8; 32],
    pub client_id: [u8; 3],
    pub local_ipv4: Ipv4Addr,
    pub aethernoize: &'a AetherNoizeConfig,
    pub keepalive: Option<u16>,
}

pub async fn verify_endpoint(probe: &Probe<'_>, timeout: Duration) -> Result<Duration> {
    let (elapsed, _session) = verify_endpoint_keep_session(probe, timeout).await?;
    Ok(elapsed)
}

fn data_check_enabled() -> bool {
    crate::settings::var("AETHER_WG_NO_DATA_CHECK").is_err()
}

pub async fn verify_endpoint_keep_session(
    probe: &Probe<'_>,
    timeout: Duration,
) -> Result<(Duration, EstablishedSession)> {
    let Probe {
        peer,
        private_key,
        peer_public,
        client_id,
        local_ipv4: _,
        aethernoize,
        keepalive,
    } = *probe;
    let data_check = data_check_enabled();
    log::trace!(
        "[wg] verify {} obf={} data_check={}",
        peer,
        aethernoize.is_enabled(),
        data_check
    );

    let (sock, _, detour) = crate::upstream::bind_via_upstream(peer).await?;
    let detour = Arc::new(detour);

    let start = Instant::now();
    let deadline = start + timeout;

    if aethernoize.is_enabled() {
        aethernoize::apply_obfuscation(&sock, peer, aethernoize).await;
    }

    let local_secret = StaticSecret::from(private_key);
    let peer_pk = PublicKey::from(peer_public);

    let mut tunn = Box::new(Tunn::new(
        local_secret,
        peer_pk,
        None,
        Some(keepalive.unwrap_or(DEFAULT_WG_KEEPALIVE_SECS)),
        0,
        None,
    ));

    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];
    let mut net_out = Vec::new();

    let init_packet = match tunn.encapsulate(&[], &mut out_buf) {
        TunnResult::WriteToNetwork(pkt) => encode_wire(pkt, &client_id),
        other => {
            log::warn!("[wg] unexpected encap result: {:?}", other);
            return Err(AetherError::from(WireGuardError::HandshakeInit));
        }
    };

    log::trace!("[wg] sending init {} bytes to {}", init_packet.len(), peer);
    let hs_sent = Instant::now();
    send_udp_reliable(&sock, &init_packet, None).await?;

    let mut retry_index = 0usize;
    let mut timer = tokio::time::interval(TIMER_TICK);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer.tick().await;

    let mut attempts = 0;
    loop {
        if Instant::now() >= deadline {
            log::trace!("[wg] timeout after {} recv attempts", attempts);
            return Err(AetherError::from(WireGuardError::VerifyTimeout));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());

        tokio::select! {
            r = sock.recv(&mut recv_buf) => {
                attempts += 1;
                let n = match r {
                    Ok(n) => n,
                    Err(e) if crate::egress::is_transient_socket_error(&e) => {
                        log::trace!("[wg] ignoring transient handshake recv error: {e}");
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                if n == 0 {
                    continue;
                }
                log::trace!("[wg] recv {} bytes (attempt {})", n, attempts);
                let wire = decode_wire(&mut recv_buf[..n]);

                match tunn.decapsulate(Some(peer.ip()), wire, &mut tmp_buf) {
                    TunnResult::Done => {
                        let elapsed = hs_sent.elapsed();
                        log::trace!("[wg] handshake done in {:?}", elapsed);
                        if data_check {
                            let dp_elapsed = verify_dataplane(&sock, &mut tunn, probe, start, deadline).await?;
                            return Ok((dp_elapsed, EstablishedSession {
                                tunn: Arc::new(StdMutex::new(tunn)),
                                sock: Arc::new(sock),
                                detour,
                                peer,
                                client_id,
                            }));
                        }
                        return Ok((elapsed, EstablishedSession {
                            tunn: Arc::new(StdMutex::new(tunn)),
                            sock: Arc::new(sock),
                            detour,
                            peer,
                            client_id,
                        }));
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        net_out.clear();
                        net_out.push(encode_wire(pkt, &client_id));
                        drain_queued_network_packets(&mut tunn, &client_id, &mut tmp_buf, &mut net_out);
                        for pkt_vec in net_out.drain(..) {
                            log::trace!("[wg] sending response {} bytes", pkt_vec.len());
                            send_udp_reliable(&sock, &pkt_vec, None).await?;
                        }
                        let elapsed = hs_sent.elapsed();
                        log::trace!("[wg] handshake success in {:?}", elapsed);
                        if data_check {
                            let dp_elapsed = verify_dataplane(&sock, &mut tunn, probe, start, deadline).await?;
                            return Ok((dp_elapsed, EstablishedSession {
                                tunn: Arc::new(StdMutex::new(tunn)),
                                sock: Arc::new(sock),
                                detour,
                                peer,
                                client_id,
                            }));
                        }
                        return Ok((elapsed, EstablishedSession {
                            tunn: Arc::new(StdMutex::new(tunn)),
                            sock: Arc::new(sock),
                            detour,
                            peer,
                            client_id,
                        }));
                    }
                    TunnResult::Err(e) => {
                        log::trace!("[wg] decap error: {:?}", e);
                    }
                    other => {
                        log::trace!("[wg] unexpected decap: {:?}", other);
                    }
                }
            }
            _ = timer.tick() => {
                if let Some(delay) = VERIFY_RETRY_DELAYS.get(retry_index) {
                    if start.elapsed() >= *delay {
                        retry_index += 1;
                        log::trace!(
                            "[wg] retransmitting init to {} after {:?} ({}/{})",
                            peer,
                            delay,
                            retry_index,
                            VERIFY_RETRY_DELAYS.len()
                        );
                        send_udp_reliable(&sock, &init_packet, None).await?;
                    }
                }

                match tunn.update_timers(&mut out_buf) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let pkt_vec = encode_wire(pkt, &client_id);
                        log::trace!("[wg] timer generated {} byte handshake packet", pkt_vec.len());
                        send_udp_reliable(&sock, &pkt_vec, None).await?;
                    }
                    TunnResult::Err(e) => {
                        return Err(AetherError::from(WireGuardError::Timer(format!("{e:?}"))));
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(remaining) => {
                log::trace!("[wg] sleep timeout");
                return Err(AetherError::from(WireGuardError::VerifyTimeout));
            }
        }
    }
}

pub const WG_PREFIXES_V4: &[&str] = &[
    "162.159.192.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "162.159.193.0/24",
];

pub const WG_PREFIXES_V6: &[&str] = &[
    "2606:4700:d0::/64",
    "2606:4700:d1::/64",
    "2606:4700:100::/48",
];

pub const WG_ZT_PREFIXES_V4: &[&str] = &["162.159.193.0/24"];

pub const WG_ZT_PREFIXES_V6: &[&str] = &["2606:4700:100::/48"];

pub const WG_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
    943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

pub const WG_SEEDS_V4: &[&str] = &[
    "162.159.192.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
    "162.159.193.1",
];

pub const WG_SEEDS_V6: &[&str] = &[
    "2606:4700:d0::a29f:c001",
    "2606:4700:d1::a29f:c001",
    "2606:4700:d0::a29f:c301",
    "2606:4700:d0::bc72:6001",
];

pub fn wg_prefixes_v4() -> Vec<&'static str> {
    crate::prober::prioritize(WG_PREFIXES_V4, WG_ZT_PREFIXES_V4)
}

pub fn wg_prefixes_v6() -> Vec<&'static str> {
    crate::prober::prioritize(WG_PREFIXES_V6, WG_ZT_PREFIXES_V6)
}

pub(crate) fn known_endpoint(ip: IpAddr) -> bool {
    WG_PREFIXES_V4
        .iter()
        .chain(WG_PREFIXES_V6)
        .filter_map(|range| range.parse::<ipnet::IpNet>().ok())
        .any(|range| range.contains(&ip))
}

pub fn wg_seeds_v4() -> Vec<&'static str> {
    crate::prober::prioritize(WG_SEEDS_V4, &["162.159.193.1"])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn the_documented_zero_trust_wireguard_ingress_range_is_scanned() {
        assert!(WG_PREFIXES_V4.contains(&"162.159.193.0/24"));
        assert!(WG_PREFIXES_V6.contains(&"2606:4700:100::/48"));
    }

    #[test]
    fn the_documented_wireguard_ports_are_all_covered() {
        for port in [2408u16, 500, 1701, 4500] {
            assert!(WG_PORTS.contains(&port), "port {port} should be scanned");
        }
    }

    #[test]
    fn the_documented_default_wireguard_port_leads_the_sweep() {
        assert_eq!(
            WG_PORTS.first(),
            Some(&2408),
            "the primary sweep port is taken from the head of this list"
        );
    }

    #[test]
    fn the_documented_wireguard_fallback_ports_follow_the_default() {
        assert_eq!(&WG_PORTS[..4], &[2408, 500, 1701, 4500]);
    }

    #[test]
    fn the_consumer_range_leads_when_no_team_is_configured() {
        crate::settings::remove("AETHER_TEAM");
        assert_eq!(wg_prefixes_v4().first(), Some(&"162.159.192.0/24"));
        assert_eq!(wg_prefixes_v6().first(), Some(&"2606:4700:d0::/64"));
    }

    #[test]
    fn no_prefix_is_lost_when_the_zero_trust_range_is_promoted() {
        let promoted = crate::prober::prioritize(WG_PREFIXES_V4, WG_ZT_PREFIXES_V4);
        assert_eq!(promoted.len(), WG_PREFIXES_V4.len());
        for entry in WG_PREFIXES_V4 {
            assert!(promoted.contains(entry), "{entry} went missing");
        }
    }

    #[test]
    fn every_wireguard_prefix_parses() {
        for entry in WG_PREFIXES_V4 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<std::net::Ipv4Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
        for entry in WG_PREFIXES_V6 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<std::net::Ipv6Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
    }

    #[test]
    fn health_probes_are_jittered_around_the_interval() {
        for _ in 0..200 {
            let pause = health_check_pause();
            assert!(pause >= WG_HEALTHCHECK_INTERVAL - WG_HEALTHCHECK_JITTER);
            assert!(pause <= WG_HEALTHCHECK_INTERVAL + WG_HEALTHCHECK_JITTER);
        }
    }

    #[test]
    fn every_health_probe_is_a_fresh_packet() {
        let local = Ipv4Addr::new(172, 16, 0, 2);
        let distinct: std::collections::HashSet<Vec<u8>> =
            (0..16).map(|_| build_dataplane_probe(local)).collect();
        assert!(
            distinct.len() > 1,
            "the probe must not repeat byte for byte"
        );
    }

    #[test]
    fn a_broken_socket_is_still_fatal() {
        for kind in [
            ErrorKind::NotConnected,
            ErrorKind::AddrNotAvailable,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
        ] {
            assert!(
                !crate::egress::is_transient_socket_error(&Error::from(kind)),
                "{kind:?} should be fatal"
            );
        }
    }

    #[tokio::test]
    async fn endpoint_verification_retransmits_a_lost_initial_handshake() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = server.local_addr().unwrap();
        let profile = aethernoize::from_profile("off");
        let verifier = tokio::spawn(async move {
            verify_endpoint(
                &Probe {
                    peer,
                    private_key: [7u8; 32],
                    peer_public: [9u8; 32],
                    client_id: [1u8, 2, 3],
                    local_ipv4: "172.16.0.2".parse().unwrap(),
                    aethernoize: &profile,
                    keepalive: None,
                },
                Duration::from_secs(4),
            )
            .await
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..3 {
            let n = tokio::time::timeout(Duration::from_secs(3), server.recv(&mut buf))
                .await
                .expect("handshake packet deadline")
                .expect("handshake packet");
            received.push(buf[..n].to_vec());
        }

        verifier.abort();
        let _ = verifier.await;

        assert_eq!(received.len(), 3);
        assert_eq!(received[0], received[1]);
        assert_eq!(received[1], received[2]);
    }

    #[test]
    fn dataplane_probe_targets_cloudflare_with_valid_rfc768_udp_checksum() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let pkt = build_dataplane_probe(src);
        assert!(pkt.len() > 28);
        assert_eq!(&pkt[12..16], &src.octets());
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
        assert_eq!(ipv4_checksum(&pkt[0..20]), 0);
        let udp_csum = u16::from_be_bytes([pkt[26], pkt[27]]);
        assert_ne!(udp_csum, 0);
        // Recomputing with checksum included folds to 0xffff (complement 0x0000 -> mapped 0xffff).
        assert_eq!(
            udp_ipv4_checksum(src, Ipv4Addr::new(1, 1, 1, 1), &pkt[20..]),
            0xffff
        );
    }

    #[test]
    fn health_probe_skip_keeps_budget_for_two_probes_before_stale() {
        let stale = Duration::from_secs(DEFAULT_WG_STALE_SECS);
        let pause = WG_HEALTHCHECK_INTERVAL + WG_HEALTHCHECK_JITTER;
        // stale=35s, max_pause=17s -> 2*max_pause = 34s; idle=500ms leaves room, idle=2s does not.
        assert!(should_skip_health_probe(
            Duration::from_millis(500),
            pause,
            stale
        ));
        assert!(!should_skip_health_probe(
            Duration::from_secs(2),
            pause,
            stale
        ));
        assert!(!should_skip_health_probe(
            Duration::from_millis(500),
            pause,
            Duration::from_secs(30)
        ));
    }

    #[test]
    fn decapsulate_drain_flushes_packets_queued_during_handshake() {
        let init_secret = StaticSecret::from([11u8; 32]);
        let init_pub = PublicKey::from(&init_secret);
        let resp_secret = StaticSecret::from([22u8; 32]);
        let resp_pub = PublicKey::from(&resp_secret);

        let mut initiator = Tunn::new(init_secret, resp_pub, None, None, 1, None);
        let mut responder = Tunn::new(resp_secret, init_pub, None, None, 2, None);

        let pkt1 = build_dataplane_probe(Ipv4Addr::new(172, 16, 0, 2));
        let pkt2 = build_dataplane_probe(Ipv4Addr::new(172, 16, 0, 2));
        let mut buf = vec![0u8; MAX_PACKET];
        let mut tmp = vec![0u8; MAX_PACKET];
        let cid = [0u8; 3];

        // First encapsulate queues pkt1 and emits Handshake Initiation.
        let hs_init = match initiator.encapsulate(&pkt1, &mut buf) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };
        assert!(is_handshake_init_type(hs_init[0]));

        // Second encapsulate while handshake is in flight queues pkt2 and returns Done.
        assert!(matches!(
            initiator.encapsulate(&pkt2, &mut buf),
            TunnResult::Done
        ));

        // Responder processes Handshake Initiation -> returns Handshake Response.
        let hs_resp = match responder.decapsulate(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)), &hs_init, &mut tmp) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected handshake response, got {other:?}"),
        };

        // Initiator processes Handshake Response -> emits keepalive, then drain flushes pkt1 & pkt2.
        let mut net_out = Vec::new();
        match initiator.decapsulate(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)), &hs_resp, &mut tmp) {
            TunnResult::WriteToNetwork(p) => {
                assert!(is_data_type(p[0]));
                net_out.push(encode_wire(p, &cid));
                drain_queued_network_packets(&mut initiator, &cid, &mut tmp, &mut net_out);
            }
            other => panic!("expected keepalive WriteToNetwork, got {other:?}"),
        }

        // Expect keepalive + pkt1 + pkt2 (3 network frames total).
        assert_eq!(net_out.len(), 3, "drain must flush both queued IP packets");

        let mut decrypted = Vec::new();
        for mut frame in net_out {
            let wire = decode_wire(&mut frame);
            if let TunnResult::WriteToTunnelV4(ip, _) =
                responder.decapsulate(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)), wire, &mut tmp)
            {
                decrypted.push(ip.to_vec());
            }
        }
        assert_eq!(decrypted, vec![pkt1, pkt2]);
    }

    #[test]
    fn packet_type_helpers_classify_handshake_and_data() {
        assert!(is_handshake_init_type(1));
        assert!(!is_handshake_init_type(4));
        assert!(is_data_type(4));
        assert!(!is_data_type(0));
    }

    #[tokio::test]
    async fn verify_dataplane_chains_second_probe_without_artificial_delay() {
        let client_secret_bytes = [31u8; 32];
        let server_secret_bytes = [42u8; 32];
        let client_pub = PublicKey::from(&StaticSecret::from(client_secret_bytes));
        let server_pub = PublicKey::from(&StaticSecret::from(server_secret_bytes));

        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut server = Tunn::new(
                StaticSecret::from(server_secret_bytes),
                client_pub,
                None,
                None,
                7,
                None,
            );
            let mut rx = vec![0u8; MAX_PACKET];
            let mut tmp = vec![0u8; MAX_PACKET];
            let mut out = vec![0u8; MAX_PACKET];
            let mut probe_replies = 0u32;
            while probe_replies < DATAPLANE_REQUIRED_SUCCESSES {
                let Ok((n, from)) = server_sock.recv_from(&mut rx).await else {
                    break;
                };
                strip_client_id(&mut rx[..n]);
                match server.decapsulate(Some(from.ip()), &rx[..n], &mut tmp) {
                    TunnResult::WriteToNetwork(p) => {
                        let _ = server_sock.send_to(p, from).await;
                    }
                    TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                        let reply = ip_pkt.to_vec();
                        if let TunnResult::WriteToNetwork(enc) = server.encapsulate(&reply, &mut out) {
                            let _ = server_sock.send_to(enc, from).await;
                            probe_replies += 1;
                        }
                    }
                    _ => {}
                }
            }
        });

        let profile = aethernoize::from_profile("off");
        let (elapsed, _session) = verify_endpoint_keep_session(
            &Probe {
                peer: server_addr,
                private_key: client_secret_bytes,
                peer_public: server_pub.to_bytes(),
                client_id: [1, 2, 3],
                local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
                aethernoize: &profile,
                keepalive: Some(DEFAULT_WG_KEEPALIVE_SECS),
            },
            Duration::from_secs(3),
        )
        .await
        .expect("loopback WG handshake + 2 dataplane round-trips should succeed");

        let _ = server_task.await;
        assert!(
            elapsed < Duration::from_millis(500),
            "expected immediate probe chaining (<500ms), got {elapsed:?}"
        );
    }
}
