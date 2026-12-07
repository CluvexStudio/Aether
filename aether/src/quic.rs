use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quiche::h3;
use quiche::h3::NameValue;
use rand::Rng;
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

pub const MAX_DATAGRAM_SIZE: usize = 1350;
pub const MIN_DATAGRAM_SIZE: usize = 1200;

fn net_queue() -> usize {
    crate::sysprofile::channel_capacity()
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

    let buf_size = crate::sysprofile::udp_socket_buf_bytes();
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

type NetPacket = (SocketAddr, SocketAddr, Vec<u8>);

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

pub(crate) fn quic_v2_bait_enabled() -> bool {
    !matches!(
        crate::settings::var("AETHER_QUIC_V2").as_deref(),
        Ok("0") | Ok("off") | Ok("false") | Ok("no")
    )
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

#[derive(Default)]
struct ReaderGuard {
    handles: Vec<tokio::task::JoinHandle<()>>,
    detours: Vec<crate::upstream::DetourGuard>,
}

impl ReaderGuard {
    fn push(&mut self, h: tokio::task::JoinHandle<()>) {
        self.handles.push(h);
    }
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        for h in self.handles.drain(..) {
            h.abort();
        }
    }
}

fn spawn_reader(
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    tx: mpsc::Sender<NetPacket>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut transient_errors = 0u32;
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, observed)) => {
                    transient_errors = 0;
                    let from = crate::upstream::real_source(local, observed);
                    log::trace!("recv {n} bytes from {from}");
                    if tx.send((local, from, buf[..n].to_vec())).await.is_err() {
                        break;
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

    let init_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let _init_detour = crate::upstream::attach_detour(&init_sock, peer).await?;
    let local = init_sock.local_addr()?;
    let init_sock = Arc::new(init_sock);

    if cfg.version_bait && quic_v2_bait_enabled() {
        let target = crate::upstream::relay_target(local, peer);
        send_version_bait(&init_sock, target, QUIC_V2_BAIT_WAIT, 2).await;
    }

    let (net_tx, mut net_rx) = mpsc::channel::<NetPacket>(net_queue());

    let mut sockets: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
    sockets.insert(local, init_sock.clone());
    let mut readers = ReaderGuard::default();
    readers.push(spawn_reader(init_sock, local, net_tx.clone()));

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

    let mut conn = connect(&cfg.sni, local, peer, &mut config, current_ech.as_deref())?;
    if let Some(ref ech) = current_ech {
        log::info!("ech config injected ({} bytes)", ech.len());
    }

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;
    let mut capsules = CapsuleParser::new();
    let mut established_ever = false;
    let mut ech_retried = false;

    if let Some(sock) = sockets.get(&local) {
        noize::pre_handshake(sock.as_ref(), peer, &cfg.noize).await;
        flush_ooo_initial_to(&mut conn, sock.as_ref(), peer, datagram).await?;
    }

    flush(&mut conn, &sockets, datagram).await?;

    let mut out_buf = vec![0u8; 65535];
    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(20));
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut probe_interval = tokio::time::interval(Duration::from_millis(700));
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut ctrl_open = true;
    let mut outbound_open = true;

    loop {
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

        let timeout = conn.timeout();

        tokio::select! {
            biased;

            _ = keepalive_interval.tick() => {
                if conn.is_established() {
                    if let Err(e) = conn.send_ack_eliciting() {
                        log::debug!("keepalive ping failed: {e}");
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if let Some(sid) = req_stream {
                    match masque::encode_ip_datagram(sid, &probe_packet) {
                        Ok(framed) => {
                            if let Err(e) = conn.dgram_send(&framed) {
                                log::trace!("data-plane probe send: {e}");
                            }
                        }
                        Err(e) => log::trace!("data-plane probe encode: {e}"),
                    }
                }
            }

            Some((to_local, from, mut data)) = net_rx.recv() => {
                let mut hdr_buf = data.clone();
                if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                    log::trace!("recv {} bytes type={:?} version=0x{:x} from {}", data.len(), hdr.ty, hdr.version, from);
                }
                let info = quiche::RecvInfo { from, to: to_local };
                if let Err(e) = conn.recv(&mut data, info) {
                    log::trace!("recv error: {e}");
                }
            }

            ctrl = internals.ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Migrate) => {
                        if let Err(e) = do_migrate(&mut conn, peer, &mut sockets, &net_tx, &mut readers).await {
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

            pkt = internals.outbound_rx.recv(), if outbound_open => {
                match pkt {
                    Some(ip_packet) => {
                        if let Some(sid) = req_stream {
                            match masque::encode_ip_datagram(sid, &ip_packet) {
                                Ok(framed) => {
                                    if let Err(e) = conn.dgram_send(&framed) {
                                        log::trace!("dgram_send: {e}");
                                    }
                                }
                                Err(e) => log::trace!("encap: {e}"),
                            }
                        }
                    }
                    None => {
                        outbound_open = false;
                        let _ = conn.close(true, 0x00, b"eof");
                    }
                }
            }

            _ = sleep_opt(timeout) => {
                conn.on_timeout();
            }
        }

        if conn.is_established() && h3_conn.is_none() {
            // Nothing goes over a handshake that went without the key it was given.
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
            poll_h3(&mut conn, h3c, sid, &mut capsules, &addr_tx, quiet)?;
        }

        let got_data = drain_datagrams(&mut conn, req_stream, &internals.inbound_tx, &mut out_buf);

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

        flush(&mut conn, &sockets, datagram).await?;

        // A handshake turned down for its ECH key is made again at once: the alert that
        // says so is final as soon as it is sent, and the connection need not drain first.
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
                // Later handshakes of the session offer it as well, on either carrier.
                tls::adopt_ech_retry(&retry);
                ech_retried = true;
                current_ech = Some(retry);

                conn = connect(&cfg.sni, local, peer, &mut config, current_ech.as_deref())?;

                h3_conn = None;
                req_stream = None;
                capsules = CapsuleParser::new();
                if let Some(sock) = sockets.get(&local) {
                    flush_ooo_initial_to(&mut conn, sock.as_ref(), peer, datagram).await?;
                }
                flush(&mut conn, &sockets, datagram).await?;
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
) -> Result<()> {
    let mut body = vec![0u8; 65535];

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
                while let Ok(n) = h3c.recv_body(conn, stream_id, &mut body) {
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
    buf: &mut [u8],
) -> bool {
    let sid = match req_stream {
        Some(s) => s,
        None => return false,
    };

    let mut delivered = false;
    loop {
        match conn.dgram_recv(buf) {
            Ok(n) => match masque::decode_ip_datagram(&buf[..n], sid) {
                Ok(Some(ip_packet)) => {
                    delivered = true;
                    match inbound_tx.try_send(ip_packet) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            log::trace!("inbound queue full, dropping datagram");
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

async fn flush(
    conn: &mut quiche::Connection,
    sockets: &HashMap<SocketAddr, Arc<UdpSocket>>,
    datagram: usize,
) -> Result<()> {
    let mut out = vec![0u8; datagram];

    loop {
        match conn.send(&mut out) {
            Ok((write, send_info)) => {
                if let Some(sock) = sockets.get(&send_info.from) {
                    let to = crate::upstream::relay_target(send_info.from, send_info.to);
                    sock.send_to(&out[..write], to).await?;
                } else if let Some((local, sock)) = sockets.iter().next() {
                    let to = crate::upstream::relay_target(*local, send_info.to);
                    sock.send_to(&out[..write], to).await?;
                }
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }

    Ok(())
}

async fn do_migrate(
    conn: &mut quiche::Connection,
    peer: SocketAddr,
    sockets: &mut HashMap<SocketAddr, Arc<UdpSocket>>,
    net_tx: &mpsc::Sender<NetPacket>,
    readers: &mut ReaderGuard,
) -> Result<()> {
    if conn.available_dcids() == 0 {
        return Err(AetherError::from(QuicError::NoSpareConnectionIds));
    }

    let new_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    readers
        .detours
        .push(crate::upstream::attach_detour(&new_sock, peer).await?);
    let new_local = new_sock.local_addr()?;
    let new_sock = Arc::new(new_sock);

    sockets.insert(new_local, new_sock.clone());
    readers.push(spawn_reader(new_sock, new_local, net_tx.clone()));

    conn.probe_path(new_local, peer)?;
    let seq = conn.migrate_source(new_local)?;
    log::info!("migrated to local {new_local} (path seq {seq})");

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

    if quic_v2_bait_enabled() {
        send_version_bait(&sock, p.peer, Duration::from_millis(500), 1).await;
    }

    noize::pre_handshake(&sock, p.peer, &p.noize).await;
    flush_ooo_initial_connected(&mut conn, &sock).await?;

    flush_connected(&mut conn, &sock).await?;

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
                        let mut hdr_buf = buf[..n].to_vec();
                        if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                            log::trace!("verify recv {} bytes type={:?} version=0x{:x} from {}", n, hdr.ty, hdr.version, p.peer);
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

        flush_connected(&mut conn, &sock).await?;

        // As the tunnel does: once more, at once, with the ECHConfigList the server handed
        // back as it turned the session's down, which later handshakes offer as well.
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
                flush_ooo_initial_connected(&mut conn, &sock).await?;
                flush_connected(&mut conn, &sock).await?;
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

async fn flush_connected(conn: &mut quiche::Connection, sock: &UdpSocket) -> Result<()> {
    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    loop {
        match conn.send(&mut out) {
            Ok((write, _info)) => {
                sock.send(&out[..write]).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(())
}

pub const PQ_QUIC_GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";
const OOO_INTER_PACKET_GAP: Duration = Duration::from_millis(8);

pub fn quic_ooo_init_enabled() -> bool {
    crate::settings::flag("AETHER_QUIC_OOO_INIT")
}

fn collect_initial_packets(
    conn: &mut quiche::Connection,
    datagram: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut packets = Vec::with_capacity(4);
    let mut out = vec![0u8; datagram.max(1280)];
    for _ in 0..8 {
        match conn.send(&mut out) {
            Ok((written, _info)) => packets.push(out[..written].to_vec()),
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(packets)
}

pub fn reorder_initial_packets(mut packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if packets.len() >= 2 {
        packets.swap(0, 1);
    }
    packets
}

async fn send_ooo_packets<F, Fut>(
    conn: &mut quiche::Connection,
    datagram: usize,
    mut send_one: F,
) -> Result<()>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<usize>>,
{
    if !quic_ooo_init_enabled() {
        return Ok(());
    }
    let ordered = reorder_initial_packets(collect_initial_packets(conn, datagram)?);
    for (idx, pkt) in ordered.into_iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(OOO_INTER_PACKET_GAP).await;
        }
        send_one(pkt).await?;
    }
    Ok(())
}

async fn flush_ooo_initial_to(
    conn: &mut quiche::Connection,
    sock: &UdpSocket,
    peer: SocketAddr,
    datagram: usize,
) -> Result<()> {
    let local = sock.local_addr()?;
    let target = crate::upstream::relay_target(local, peer);
    send_ooo_packets(conn, datagram, |pkt| async move {
        sock.send_to(&pkt, target).await
    })
    .await
}

async fn flush_ooo_initial_connected(
    conn: &mut quiche::Connection,
    sock: &UdpSocket,
) -> Result<()> {
    send_ooo_packets(conn, MAX_DATAGRAM_SIZE, |pkt| async move {
        sock.send(&pkt).await
    })
    .await
}

#[cfg(test)]
mod ooo_initial_tests {
    use super::*;

    #[test]
    fn reorder_initial_packets_swaps_first_two_and_keeps_tail() {
        assert_eq!(
            reorder_initial_packets(vec![vec![1], vec![2], vec![3]]),
            vec![vec![2], vec![1], vec![3]]
        );
        assert_eq!(reorder_initial_packets(vec![vec![1]]), vec![vec![1]]);
        assert!(reorder_initial_packets(Vec::new()).is_empty());
    }

    #[tokio::test]
    async fn pq_quic_initial_splits_across_two_packets_and_completes_handshake_out_of_order() {
        let _options = crate::tls::hold_options().await;
        crate::settings::set("AETHER_QUIC_OOO_INIT", "1");
        crate::settings::remove("AETHER_TLS_GROUPS");
        crate::settings::remove("AETHER_TLS_KEY_SHARES");
        crate::settings::set("AETHER_TLS_VERIFY", "0");

        let id = crate::account::handshake_identity();
        let mut client_cfg = tls::build_config(&TlsParams {
            cert_pem: &id.cert_pem,
            key_pem: &id.key_pem,
            pin_endpoint: false,
            expected_pins: &[],
        })
        .expect("client quiche config");
        let local: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mut client = connect("cloudflare-ech.com", local, peer, &mut client_cfg, None)
            .expect("client connect");

        let raw_initials = collect_initial_packets(&mut client, MAX_DATAGRAM_SIZE).expect("send");
        assert!(
            raw_initials.len() >= 2,
            "PQ QUIC Initial must split across >= 2 packets, got {}",
            raw_initials.len()
        );
        assert!(raw_initials[0].len() >= 1200 && raw_initials[1].len() >= 1200);
        let ordered = reorder_initial_packets(raw_initials);

        let mut sb = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
        sb.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
            .unwrap();
        let cert = boring::x509::X509::from_pem(&id.cert_pem).unwrap();
        let key = boring::pkey::PKey::private_key_from_pem(&id.key_pem).unwrap();
        sb.set_certificate(&cert).unwrap();
        sb.set_private_key(&key).unwrap();
        sb.set_curves_list(PQ_QUIC_GROUPS).unwrap();
        let mut server_cfg =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, sb).unwrap();
        server_cfg.set_application_protos(&[b"h3"]).unwrap();
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(100_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(100_000);
        server_cfg.set_initial_max_streams_bidi(16);

        let mut first = ordered[0].clone();
        let hdr = quiche::Header::from_slice(&mut first, 16).unwrap();
        let mut server =
            quiche::accept(&hdr.dcid, None, peer, local, &mut server_cfg).expect("server accept");
        for mut pkt in ordered {
            let _ = server.recv(
                &mut pkt,
                quiche::RecvInfo {
                    from: local,
                    to: peer,
                },
            );
        }

        let mut buf = vec![0u8; 2048];
        for _ in 0..32 {
            while let Ok((n, _)) = server.send(&mut buf) {
                let _ = client.recv(
                    &mut buf[..n],
                    quiche::RecvInfo {
                        from: peer,
                        to: local,
                    },
                );
            }
            while let Ok((n, _)) = client.send(&mut buf) {
                let _ = server.recv(
                    &mut buf[..n],
                    quiche::RecvInfo {
                        from: local,
                        to: peer,
                    },
                );
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(client.is_established() && server.is_established());

        // Fingerprint::configured() stays unaffected for HTTPS/H2 callers.
        assert!(!tls::Fingerprint::configured().groups.contains("MLKEM"));

        crate::settings::remove("AETHER_QUIC_OOO_INIT");
        crate::settings::remove("AETHER_TLS_VERIFY");
    }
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

    #[test]
    fn the_bait_is_on_unless_it_is_turned_off() {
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
