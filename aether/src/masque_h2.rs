use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use bytes::{Bytes, BytesMut};
use http::Method;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::consts;
use crate::error::{AetherError, Result};
use crate::fragment::{FragmentConfig, FragmentingStream};
use crate::masque::{self, Capsule, CapsuleParser};
use crate::quic::{AssignedAddr, Control, Internals};
use crate::tls::{self, ALPN_H2_HTTP1};

#[derive(Debug, thiserror::Error)]
pub enum H2Error {
    #[error("h2 verify timeout")]
    VerifyTimeout,
    #[error("h2 connect-ip status {0}")]
    Refused(u16),
}

/// The largest DATA frame we let the edge send us. The h2 default is the RFC
/// minimum of 16 KiB, so a fast stream pays four times the frame headers and
/// four times the wakeups it needs to.
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const H2_HEADER_TABLE_SIZE: u32 = 65_536;
const H2_MAX_HEADER_LIST_SIZE: u32 = 256 * 1024;

/// How much a single write to the edge may carry. Every capsule sent on its own
/// costs a DATA frame, a TLS record and a TCP segment, which for a 1280-byte
/// packet is mostly overhead, so packets already queued behind one another are
/// gathered up to this much and sent together.
const H2_SEND_BATCH_BYTES: usize = 32 * 1024;
const H2_WRITE_BUF_BYTES: usize = 64 * 1024;
const H2_PROBE_WRITE_BUF_BYTES: usize = 16 * 1024;
const H2_PROBE_WINDOW_BYTES: u32 = 64 * 1024;
const H2_MIGRATE_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const H2_XRAY_INTERVAL: Duration = Duration::from_secs(10);
const H2_PRIORITY_PACKET_MAX_BYTES: usize = 160;

#[derive(Default)]
struct H2Stats {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    sfq_hi: AtomicU64,
    sfq_bulk: AtomicU64,
}

fn jittered_keepalive(base: Duration) -> Duration {
    let base_ms = base.as_millis() as u64;
    if base_ms < 100 {
        return base;
    }
    let delta = (base_ms / 5).max(1);
    let lo = base_ms.saturating_sub(delta).max(1);
    let hi = base_ms.saturating_add(delta);
    Duration::from_millis(rand::rng().random_range(lo..=hi))
}

/// How long the tunnel waits, on a clean shutdown, for the send task to put the
/// closing frame on the wire.
const SENDER_CLOSE_GRACE: Duration = Duration::from_millis(250);
const PROBE_CLOSE_GRACE: Duration = Duration::from_millis(50);

/// Whether a handshake that failed with `message` was turned down for its
/// ECHConfigList, which BoringSSL reports as ECH_REJECTED once the handshake that
/// turned it down is over. Only then does it hand out the retry configs the server
/// sent, if any; asked after any other failure, it hands out a placeholder.
fn rejected_ech(message: &str) -> bool {
    message.contains("ECH_REJECTED")
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// HTTP/2 flow control decides how much data the edge may have in flight toward
/// us before it has to stop and wait for an acknowledgement, which puts a hard
/// ceiling of window / round-trip-time on a download. The h2 crate defaults to
/// the RFC minimum of 64 KiB on both the stream and the connection, and 64 KiB
/// over a 130 ms round trip is about 500 KB/s however fast the line underneath
/// really is. QUIC and WireGuard never run into this because their windows are
/// megabytes wide; this is what puts HTTP/2 on the same footing.
fn h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .header_table_size(H2_HEADER_TABLE_SIZE)
        .enable_push(false)
        .max_concurrent_streams(0)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_send_buffer_size(crate::sysprofile::h2_max_send_buffer_bytes())
        .initial_window_size(crate::sysprofile::h2_stream_window_bytes())
        .initial_connection_window_size(crate::sysprofile::h2_connection_window_bytes())
        .max_frame_size(H2_MAX_FRAME_SIZE);
    builder
}

fn h2_probe_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .header_table_size(H2_HEADER_TABLE_SIZE)
        .enable_push(false)
        .max_concurrent_streams(0)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .initial_window_size(H2_PROBE_WINDOW_BYTES)
        .initial_connection_window_size(H2_PROBE_WINDOW_BYTES);
    builder
}

pub struct H2TunnelConfig {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub local_ipv4: Ipv4Addr,
    pub quiet: bool,
    pub pin_endpoint: bool,
    pub expected_pins: &'static [crate::consts::Pin],
    /// The ECHConfigList the handshake offers: the session's, see `tls::session_ech`, or
    /// none, as on the inner hop of masque-in-masque, which rides inside the outer one.
    pub ech_config_list: Option<Vec<u8>>,
}

fn log_or_debug(quiet: bool, msg: String) {
    if quiet {
        log::debug!("{msg}");
    } else {
        log::info!("{msg}");
    }
}

const DATA_PROBE_RESEND: Duration = Duration::from_millis(700);

fn data_probe(local: Ipv4Addr) -> Bytes {
    Bytes::from(masque::encode_datagram_capsule(
        &masque::build_dns_probe_packet(local),
    ))
}

fn h2_keepalive_interval() -> Duration {
    let secs = crate::settings::var("AETHER_MASQUE_H2_KEEPALIVE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(15);
    Duration::from_secs(secs)
}

fn h2_keepalive_timeout() -> Duration {
    let secs = crate::settings::var("AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(20);
    Duration::from_secs(secs)
}

pub fn enabled() -> bool {
    match crate::settings::var("AETHER_MASQUE_HTTP2") {
        Ok(v) => {
            let v = v.trim().to_lowercase();
            v == "1" || v == "true" || v == "h2" || v == "yes" || v == "on"
        }
        Err(_) => false,
    }
}

pub fn h2_peer(quic_peer: SocketAddr) -> SocketAddr {
    if let Ok(v) = crate::settings::var("AETHER_MASQUE_H2_PEER") {
        if let Ok(addr) = v.trim().parse::<SocketAddr>() {
            return addr;
        }
    }
    quic_peer
}

const H2_TLS_CTX_CACHE_MAX: usize = 8;

#[derive(PartialEq, Eq)]
struct H2TlsKey {
    fingerprint: tls::Fingerprint,
    pin_endpoint: bool,
    pins_ptr: usize,
    pins_len: usize,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

impl H2TlsKey {
    fn from_cfg(cfg: &H2TunnelConfig, fingerprint: &tls::Fingerprint) -> Self {
        Self {
            fingerprint: fingerprint.clone(),
            pin_endpoint: cfg.pin_endpoint,
            pins_ptr: cfg.expected_pins.as_ptr() as usize,
            pins_len: cfg.expected_pins.len(),
            cert_pem: cfg.cert_pem.clone(),
            key_pem: cfg.key_pem.clone(),
        }
    }
}

type H2TlsCache = Vec<(H2TlsKey, Arc<SslConnector>)>;

fn h2_tls_cache() -> &'static parking_lot::Mutex<H2TlsCache> {
    static CACHE: std::sync::OnceLock<parking_lot::Mutex<H2TlsCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(Vec::new()))
}

fn get_or_build_tls_connector(
    cfg: &H2TunnelConfig,
    fingerprint: &tls::Fingerprint,
) -> Result<Arc<SslConnector>> {
    let key = H2TlsKey::from_cfg(cfg, fingerprint);
    {
        let cache = h2_tls_cache().lock();
        if let Some((_, connector)) = cache.iter().find(|(k, _)| k == &key) {
            return Ok(Arc::clone(connector));
        }
    }

    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;

    // The core's TLS fingerprint, with what the TLS options change of it.
    fingerprint.apply(&mut builder, ALPN_H2_HTTP1)?;

    let cert = X509::from_pem(&cfg.cert_pem).map_err(|e| AetherError::Tls(e.to_string()))?;
    let key_obj =
        PKey::private_key_from_pem(&cfg.key_pem).map_err(|e| AetherError::Tls(e.to_string()))?;
    builder
        .set_certificate(&cert)
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    builder
        .set_private_key(&key_obj)
        .map_err(|e| AetherError::Tls(e.to_string()))?;

    tls::install_verification(&mut builder, cfg.pin_endpoint, cfg.expected_pins)?;

    // Do not resume TLS 1.3 session tickets on MASQUE H2: Cloudflare WARP H2 edges reject
    // CONNECT-IP with HTTP 400 when a session is resumed without a full mTLS handshake.
    let connector = Arc::new(builder.build());

    let mut cache = h2_tls_cache().lock();
    if let Some((_, existing)) = cache.iter().find(|(k, _)| k == &key) {
        return Ok(Arc::clone(existing));
    }
    if cache.len() >= H2_TLS_CTX_CACHE_MAX {
        cache.remove(0);
    }
    cache.push((key, Arc::clone(&connector)));
    Ok(connector)
}

fn build_tls(cfg: &H2TunnelConfig, _ech_enabled: bool) -> Result<boring::ssl::ConnectConfiguration> {
    let fingerprint = tls::Fingerprint::configured();
    let connector = get_or_build_tls_connector(cfg, &fingerprint)?;
    let mut config = connector
        .configure()
        .map_err(|e| AetherError::Tls(e.to_string()))?;

    config.set_verify_hostname(false);
    config.set_use_server_name_indication(true);
    fingerprint.prepare(&mut config, ALPN_H2_HTTP1)?;

    Ok(config)
}

fn format_authority(authority: &str) -> String {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((_, after)) = rest.split_once(']') {
            if after.starts_with(':') {
                return authority.to_string();
            }
            return format!("{authority}:443");
        }
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return authority.to_string();
        }
        return format!("[{authority}]:443");
    }
    format!("{authority}:443")
}

fn build_connect_request(cfg: &H2TunnelConfig) -> Result<http::Request<()>> {
    let authority = format_authority(&cfg.authority);
    let uri = format!("https://{authority}");
    http::Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("cf-connect-proto", consts::CF_CONNECT_PROTOCOL)
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .map_err(|e| AetherError::Masque(format!("build request: {e}")))
}

fn verify_alpn_h2(selected: Option<&[u8]>) -> Result<()> {
    if selected == Some(b"h2") {
        Ok(())
    } else {
        let got = selected
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_else(|| "none".to_string());
        Err(AetherError::Masque(format!(
            "peer did not negotiate h2 ALPN (got {got})"
        )))
    }
}

fn check_capsule_protocol(headers: &http::HeaderMap) -> Result<()> {
    for value in headers.get_all("capsule-protocol") {
        if let Ok(s) = value.to_str() {
            if s.trim().split(';').next().is_some_and(|v| v.trim() == "?0") {
                return Err(AetherError::Masque(
                    "peer rejected capsule protocol (capsule-protocol: ?0)".into(),
                ));
            }
        }
    }
    Ok(())
}

pub async fn dial(peer: std::net::SocketAddr) -> Result<TcpStream> {
    match crate::upstream::configured() {
        Some(proxy) if !crate::routing::is_private(peer.ip()) => proxy.connect(peer).await,
        _ => crate::egress::tcp_connect(peer)
            .await
            .map_err(AetherError::Io),
    }
}

/// Opens the TLS connection the HTTP/2 carrier runs on: dials the peer and shakes
/// hands, offering the ECHConfigList of `cfg` when it has one. A server that turns that
/// config down hands back the one it holds now; the handshake is made once more with
/// it, and later handshakes of the session offer it as well, on either carrier.
async fn connect_tls(
    cfg: &H2TunnelConfig,
    fragment: FragmentConfig,
) -> Result<tokio_boring::SslStream<FragmentingStream<TcpStream>>> {
    let mut ech = cfg.ech_config_list.clone();
    let mut retried = false;
    loop {
        let mut tls_config = build_tls(cfg, ech.is_some())?;
        if let Some(list) = &ech {
            // BoringSSL takes a key it offers nothing from, and the name would go in the clear.
            tls::ensure_offerable(list)?;
            tls_config
                .set_ech_config_list(list)
                .map_err(|e| AetherError::Tls(format!("h2 ech config: {e}")))?;
        }
        let tcp = dial(cfg.peer).await?;
        let _ = tcp.set_nodelay(true);
        let stream = FragmentingStream::new(tcp, fragment);
        match tokio_boring::connect(tls_config, &cfg.sni, stream).await {
            Ok(tls) => {
                if ech.is_some() {
                    // Nothing goes over a handshake that went without the key it was given.
                    if !tls.ssl().ech_accepted() {
                        return Err(AetherError::Ech("the handshake went without ECH".into()));
                    }
                    log_or_debug(cfg.quiet, "[h2] ech accepted".to_string());
                }
                verify_alpn_h2(tls.ssl().selected_alpn_protocol())?;
                log::debug!("[h2] tls session resumed={}", tls.ssl().session_reused());
                return Ok(tls);
            }
            Err(e) => {
                let message = e.to_string();
                let retry = if !retried && ech.is_some() && rejected_ech(&message) {
                    e.ssl()
                        .and_then(|ssl| ssl.get_ech_retry_configs())
                        .filter(|configs| !configs.is_empty())
                        .and_then(tls::usable_retry)
                } else {
                    None
                };
                let Some(retry) = retry else {
                    return Err(AetherError::Tls(format!("h2 tls handshake: {message}")));
                };
                log_or_debug(
                    cfg.quiet,
                    format!(
                        "[h2] ech_required: retrying the handshake with the server's retry_configs ({} bytes)",
                        retry.len()
                    ),
                );
                tls::adopt_ech_retry(&retry);
                ech = Some(retry);
                retried = true;
            }
        }
    }
}

const CONNECT_IP_TRIES: usize = 4;

fn from_a_server_without_masque(error: &AetherError) -> bool {
    match error {
        AetherError::MasqueH2(H2Error::Refused(status)) => *status == 400,
        AetherError::Tls(reason) => reason.contains("CERTIFICATE_VERIFY_FAILED"),
        _ => false,
    }
}

async fn drive_until<IO, F, T>(
    conn: &mut Pin<Box<h2::client::Connection<IO, Bytes>>>,
    fut: F,
    label: &str,
) -> Result<T>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = std::result::Result<T, h2::Error>>,
{
    tokio::pin!(fut);
    tokio::select! {
        biased;
        res = &mut fut => res.map_err(|e| AetherError::Masque(format!("{label}: {e}"))),
        res = &mut *conn => match res {
            Ok(()) => Err(AetherError::Masque(format!("h2 connection closed during {label}"))),
            Err(e) => Err(AetherError::Masque(format!("h2 connection error during {label}: {e}"))),
        },
    }
}

struct EstablishedH2<IO> {
    h2: h2::client::SendRequest<Bytes>,
    connection: Pin<Box<h2::client::Connection<BufWriter<IO>, Bytes>>>,
    ping_pong: h2::PingPong,
    response: http::Response<h2::RecvStream>,
    send_stream: h2::SendStream<Bytes>,
    req_sent: Instant,
}

async fn establish_h2_stream<IO>(
    io: IO,
    cfg: &H2TunnelConfig,
    write_buf_bytes: usize,
    builder: h2::client::Builder,
    log_flow: bool,
) -> Result<EstablishedH2<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let buffered = BufWriter::with_capacity(write_buf_bytes, io);
    let (h2, mut connection) = builder
        .handshake(buffered)
        .await
        .map_err(|e| AetherError::Masque(format!("h2 handshake: {e}")))?;

    if log_flow {
        let stream_win_max = crate::sysprofile::h2_stream_window_bytes();
        let conn_win_max = crate::sysprofile::h2_connection_window_bytes();
        log_or_debug(
            cfg.quiet,
            format!(
                "[h2] flow control: stream window {}KB, connection window {}KB, max frame {}KB",
                stream_win_max / 1024,
                conn_win_max / 1024,
                H2_MAX_FRAME_SIZE / 1024,
            ),
        );
    }

    let ping_pong = connection
        .ping_pong()
        .ok_or_else(|| AetherError::Masque("h2 connection does not support ping".into()))?;
    let mut connection = Box::pin(connection);

    let mut h2 = drive_until(&mut connection, h2.ready(), "h2 ready").await?;
    let req = build_connect_request(cfg)?;
    let req_sent = Instant::now();
    let (resp_fut, send_stream) = h2
        .send_request(req, false)
        .map_err(|e| AetherError::Masque(format!("send_request: {e}")))?;
    if log_flow {
        log_or_debug(
            cfg.quiet,
            format!("[h2] connect-ip request sent to {}", cfg.authority),
        );
    }

    let response = drive_until(&mut connection, resp_fut, "await response").await?;
    let status = response.status();
    if log_flow {
        log_or_debug(
            cfg.quiet,
            format!("[h2] connect-ip status: {}", status.as_u16()),
        );
    }
    if !status.is_success() {
        return Err(H2Error::Refused(status.as_u16()).into());
    }
    check_capsule_protocol(response.headers())?;

    Ok(EstablishedH2 {
        h2,
        connection,
        ping_pong,
        response,
        send_stream,
        req_sent,
    })
}

async fn connect_h2_with_retry(
    cfg: &H2TunnelConfig,
    fragment: FragmentConfig,
    write_buf_bytes: usize,
    builder_fn: fn() -> h2::client::Builder,
    log_flow: bool,
) -> Result<EstablishedH2<tokio_boring::SslStream<FragmentingStream<TcpStream>>>> {
    let mut tries = 1;
    loop {
        let attempt = async {
            let tls = connect_tls(cfg, fragment).await?;
            if log_flow {
                log_or_debug(
                    cfg.quiet,
                    format!(
                        "[h2] tls established; alpn={} resumed={}",
                        String::from_utf8_lossy(
                            tls.ssl().selected_alpn_protocol().unwrap_or(b"")
                        ),
                        tls.ssl().session_reused()
                    ),
                );
            }
            establish_h2_stream(tls, cfg, write_buf_bytes, builder_fn(), log_flow).await
        }
        .await;
        match attempt {
            Err(e) if tries < CONNECT_IP_TRIES && from_a_server_without_masque(&e) => {
                tries += 1;
                log::debug!(
                    "[h2] {} answered from a server without masque ({e}); connecting again, try {tries}",
                    cfg.peer
                );
            }
            outcome => return outcome,
        }
    }
}
pub async fn verify_h2(cfg: &H2TunnelConfig, timeout: Duration) -> Result<Duration> {
    let start = Instant::now();
    let data_check = masque::data_check_enabled();

    let attempt = async {
        let EstablishedH2 {
            h2,
            mut connection,
            ping_pong: _,
            response,
            mut send_stream,
            req_sent,
        } = connect_h2_with_retry(
            cfg,
            FragmentConfig::from_env(),
            H2_PROBE_WRITE_BUF_BYTES,
            h2_probe_builder,
            false,
        )
        .await?;

        if !data_check {
            let rtt = req_sent.elapsed();
            let _ = send_stream.send_data(Bytes::new(), true);
            drop(send_stream);
            drop(response);
            drop(h2);
            let _ = tokio::time::timeout(PROBE_CLOSE_GRACE, &mut connection).await;
            return Ok(rtt);
        }

        let mut recv_body = response.into_body();
        let mut capsules = CapsuleParser::new();
        // Each probe uses a fresh IP ID, UDP src port, and DNS tx_id so edge/1.1.1.1
        // never deduplicates the follow-up probe and stalls on the 700ms resend timer.
        let mut probe_sent = Instant::now();
        send_capsule_driving(&mut send_stream, data_probe(cfg.local_ipv4), &mut connection).await?;

        let mut probe_successes: u32 = 0;
        let mut best_probe_rtt: Option<Duration> = None;
        let mut resend = tokio::time::interval_at(
            tokio::time::Instant::now() + DATA_PROBE_RESEND,
            DATA_PROBE_RESEND,
        );
        resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;

                res = &mut connection => {
                    return match res {
                        Ok(()) => Err(AetherError::Masque("h2 connection closed before data".into())),
                        Err(e) => Err(AetherError::Masque(format!("h2 connection: {e}"))),
                    };
                }

                data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
                    match data {
                        Some(Ok(chunk)) => {
                            let _ = recv_body.flow_control().release_capacity(chunk.len());
                            capsules.push(&chunk)?;
                            loop {
                                match capsules.next_capsule()? {
                                    Some(Capsule::Datagram(payload)) => {
                                        if masque::strip_datagram_context_owned(payload).is_none() {
                                            continue;
                                        }
                                        let sample_rtt = probe_sent.elapsed();
                                        best_probe_rtt = Some(
                                            best_probe_rtt.map_or(sample_rtt, |prev| prev.min(sample_rtt)),
                                        );
                                        probe_successes += 1;
                                        if probe_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                            let rtt = best_probe_rtt.unwrap_or_else(|| start.elapsed());
                                            let _ = send_stream.send_data(Bytes::new(), true);
                                            drop(send_stream);
                                            drop(recv_body);
                                            drop(h2);
                                            let _ = tokio::time::timeout(PROBE_CLOSE_GRACE, &mut connection).await;
                                            return Ok(rtt);
                                        }
                                        probe_sent = Instant::now();
                                        send_capsule_driving(&mut send_stream, data_probe(cfg.local_ipv4), &mut connection).await?;
                                        resend.reset();
                                    }
                                    Some(_) => continue,
                                    None => break,
                                }
                            }
                        }
                        Some(Err(e)) => {
                            return Err(AetherError::Masque(format!("h2 body: {e}")));
                        }
                        None => {
                            return Err(AetherError::Masque("h2 stream closed before data".into()));
                        }
                    }
                }

                _ = resend.tick() => {
                    probe_sent = Instant::now();
                    send_capsule_driving(&mut send_stream, data_probe(cfg.local_ipv4), &mut connection).await?;
                }
            }
        }
    };

    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(rtt)) => Ok(rtt),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(H2Error::VerifyTimeout.into()),
    }
}

async fn send_capsule_driving<IO>(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    conn: &mut Pin<Box<h2::client::Connection<IO, Bytes>>>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = loop {
            let cap = send.capacity();
            if cap > 0 {
                break cap;
            }
            tokio::select! {
                biased;
                res = futures::future::poll_fn(|cx| send.poll_capacity(cx)) => {
                    match res {
                        Some(Ok(n)) if n > 0 => break n,
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return Err(AetherError::Masque(format!("h2 capacity: {e}"))),
                        None => return Err(AetherError::Masque("h2 stream closed".into())),
                    }
                }
                res = &mut *conn => {
                    return match res {
                        Ok(()) => Err(AetherError::Masque("h2 connection closed while sending".into())),
                        Err(e) => Err(AetherError::Masque(format!("h2 connection: {e}"))),
                    };
                }
            }
        };
        let chunk = data.split_to(cap.min(data.len()));
        send.send_data(chunk, false)
            .map_err(|e| AetherError::Masque(format!("h2 send_data: {e}")))?;
    }
    Ok(())
}

async fn sleep_until_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

pub async fn run(
    cfg: H2TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let quiet = cfg.quiet;

    log_or_debug(quiet, format!("[h2] connecting tcp to {}", cfg.peer));

    let frag_cfg = FragmentConfig::from_env();
    if frag_cfg.enabled {
        log_or_debug(
            quiet,
            format!(
                "[h2] fragmenting client hello: size={}..{} delay={}..{}ms",
                frag_cfg.size_min, frag_cfg.size_max, frag_cfg.delay_min_ms, frag_cfg.delay_max_ms
            ),
        );
    }

    let established = connect_h2_with_retry(
        &cfg,
        frag_cfg,
        H2_WRITE_BUF_BYTES,
        h2_builder,
        true,
    )
    .await?;

    run_established_h2(
        established,
        &cfg,
        internals,
        addr_tx,
        ready_tx,
        masque::data_check_enabled(),
        h2_keepalive_interval(),
        h2_keepalive_timeout(),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn run_over_io<IO>(
    io: IO,
    cfg: &H2TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
    data_check: bool,
    keepalive_period: Duration,
    keepalive_timeout: Duration,
    builder: h2::client::Builder,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let established =
        establish_h2_stream(io, cfg, H2_WRITE_BUF_BYTES, builder, true).await?;
    run_established_h2(
        established,
        cfg,
        internals,
        addr_tx,
        ready_tx,
        data_check,
        keepalive_period,
        keepalive_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_established_h2<IO>(
    established: EstablishedH2<IO>,
    cfg: &H2TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    mut ready_tx: Option<oneshot::Sender<()>>,
    data_check: bool,
    keepalive_period: Duration,
    keepalive_timeout: Duration,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let EstablishedH2 {
        h2,
        mut connection,
        mut ping_pong,
        response,
        send_stream,
        req_sent: _,
    } = established;
    let (outbound_rx, inbound_tx, mut ctrl_rx) = internals.into_parts();
    let quiet = cfg.quiet;
    let mut ready_fired = false;
    let mut validate_successes: u32 = 0;
    let stats = Arc::new(H2Stats::default());

    let mut recv_body = response.into_body();
    let mut capsules = CapsuleParser::new();
    let mut pending_inbound: VecDeque<(Vec<u8>, usize)> = VecDeque::new();

    // Sending gets a task of its own. Kept in the receive loop, a send that has
    // to wait for the edge's window to open would stop poll_data from being
    // polled as well, so a busy upload would stall the download alongside it.
    let (sender_tx, sender_rx) = mpsc::channel::<Bytes>(16);
    let (outcome_tx, mut sender_outcome) = oneshot::channel::<Result<()>>();
    let pump_stats = Arc::clone(&stats);
    let sender_task = tokio::spawn(async move {
        let _ = outcome_tx.send(pump_outbound(send_stream, outbound_rx, sender_rx, pump_stats).await);
    });
    let _sender_guard = AbortOnDrop(sender_task.abort_handle());

    let mut validate_deadline: Option<tokio::time::Instant> = None;
    if data_check {
        if sender_tx.send(data_probe(cfg.local_ipv4)).await.is_err() {
            log::debug!("[h2] initial data-plane probe: the send path is gone");
        }
        validate_deadline = Some(tokio::time::Instant::now() + masque::validation_timeout());
        log_or_debug(
            quiet,
            "[h2] validating data-plane (end-to-end probe) before exposing socks5".to_string(),
        );
    } else if !ready_fired {
        ready_fired = true;
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(());
        }
    }

    let mut probe_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + DATA_PROBE_RESEND,
        DATA_PROBE_RESEND,
    );
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut next_keepalive = tokio::time::Instant::now() + jittered_keepalive(keepalive_period);
    let mut awaiting_pong = false;
    let mut pong_deadline: Option<tokio::time::Instant> = None;
    let mut ping_sent_at: Option<Instant> = None;
    let mut last_rtt_ms: Option<u64> = None;
    let mut xray_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + H2_XRAY_INTERVAL,
        H2_XRAY_INTERVAL,
    );
    xray_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if tokio::time::Instant::now() >= dl {
                    log::warn!(
                        "[h2] data-plane validation timed out; edge accepts control but drops traffic"
                    );
                    shutdown_connection(
                        sender_tx,
                        recv_body,
                        &mut sender_outcome,
                        h2,
                        &mut connection,
                    )
                    .await;
                    return Err(AetherError::Masque(
                        "h2 data-plane validation timeout (handshake ok, no traffic)".into(),
                    ));
                }
            }
        }

        if let Some(dl) = pong_deadline {
            if tokio::time::Instant::now() >= dl {
                log::warn!(
                    "[h2] no PING response from edge within {:?}; connection is stalled",
                    keepalive_timeout
                );
                shutdown_connection(
                    sender_tx,
                    recv_body,
                    &mut sender_outcome,
                    h2,
                    &mut connection,
                )
                .await;
                return Err(AetherError::Masque("h2 keepalive timeout".into()));
            }
        }

        tokio::select! {
            biased;

            conn_res = &mut connection => {
                drop(sender_tx);
                drop(recv_body);
                drain_pending_before_exit(&mut pending_inbound, &inbound_tx).await;
                return match conn_res {
                    Ok(()) => {
                        log_or_debug(quiet, "[h2] connection closed by peer".to_string());
                        Ok(())
                    }
                    Err(e) => {
                        log::warn!("[h2] connection error: {e}");
                        Err(AetherError::Masque(format!("h2 connection: {e}")))
                    }
                };
            }

            _ = tokio::time::sleep_until(next_keepalive), if ready_fired && !awaiting_pong => {
                match ping_pong.send_ping(h2::Ping::opaque()) {
                    Ok(()) => {
                        awaiting_pong = true;
                        ping_sent_at = Some(Instant::now());
                        pong_deadline = Some(tokio::time::Instant::now() + keepalive_timeout);
                        log::debug!("[h2] keepalive ping sent");
                    }
                    Err(e) => {
                        log::warn!("[h2] keepalive ping send failed: {e}");
                        shutdown_connection(
                            sender_tx,
                            recv_body,
                            &mut sender_outcome,
                            h2,
                            &mut connection,
                        )
                        .await;
                        return Err(AetherError::Masque(format!("h2 keepalive ping send: {e}")));
                    }
                }
            }

            pong = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                match pong {
                    Ok(_) => {
                        awaiting_pong = false;
                        pong_deadline = None;
                        if let Some(sent) = ping_sent_at.take() {
                            last_rtt_ms = Some(sent.elapsed().as_millis() as u64);
                        }
                        next_keepalive = tokio::time::Instant::now() + jittered_keepalive(keepalive_period);
                        log::debug!("[h2] keepalive pong received (rtt_ms={:?})", last_rtt_ms);
                    }
                    Err(e) => {
                        log::warn!("[h2] keepalive ping failed: {e}");
                        shutdown_connection(
                            sender_tx,
                            recv_body,
                            &mut sender_outcome,
                            h2,
                            &mut connection,
                        )
                        .await;
                        return Err(AetherError::Masque(format!("h2 keepalive: {e}")));
                    }
                }
            }

            _ = xray_interval.tick(), if ready_fired => {
                if log::log_enabled!(log::Level::Debug) {
                    let rtt = last_rtt_ms
                        .map(|ms| ms.to_string())
                        .unwrap_or_else(|| "na".to_string());
                    log::debug!(
                        "[h2] xray peer={} rtt_ms={} tx_b={} rx_b={} sfq_hi={} sfq_bulk={} pending_in={}",
                        cfg.peer,
                        rtt,
                        stats.tx_bytes.load(Ordering::Relaxed),
                        stats.rx_bytes.load(Ordering::Relaxed),
                        stats.sfq_hi.load(Ordering::Relaxed),
                        stats.sfq_bulk.load(Ordering::Relaxed),
                        pending_inbound.len(),
                    );
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if sender_tx.try_send(data_probe(cfg.local_ipv4)).is_err() {
                    log::trace!("[h2] data-plane probe resend was dropped");
                }
            }

            _ = sleep_until_deadline(pong_deadline) => {}

            _ = sleep_until_deadline(validate_deadline), if data_check && !ready_fired => {}

            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(Control::Close) | None => {
                        shutdown_connection(
                            sender_tx,
                            recv_body,
                            &mut sender_outcome,
                            h2,
                            &mut connection,
                        )
                        .await;
                        log_or_debug(quiet, "[h2] closing tunnel".to_string());
                        return Ok(());
                    }
                    Some(Control::Migrate) => {
                        if ready_fired {
                            let fast_dl = tokio::time::Instant::now()
                                + keepalive_timeout.min(H2_MIGRATE_PROBE_TIMEOUT);
                            if awaiting_pong {
                                pong_deadline = Some(match pong_deadline {
                                    Some(existing) => existing.min(fast_dl),
                                    None => fast_dl,
                                });
                            } else {
                                match ping_pong.send_ping(h2::Ping::opaque()) {
                                    Ok(()) => {
                                        awaiting_pong = true;
                                        ping_sent_at = Some(Instant::now());
                                        pong_deadline = Some(fast_dl);
                                        log::debug!("[h2] network change: probing connection liveness with PING");
                                    }
                                    Err(e) => {
                                        log::warn!("[h2] migrate liveness ping failed: {e}");
                                        shutdown_connection(
                                            sender_tx,
                                            recv_body,
                                            &mut sender_outcome,
                                            h2,
                                            &mut connection,
                                        )
                                        .await;
                                        return Err(AetherError::Masque(format!("h2 migrate ping: {e}")));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            outcome = &mut sender_outcome => {
                drop(sender_tx);
                drop(recv_body);
                drop(h2);
                let _ = tokio::time::timeout(SENDER_CLOSE_GRACE, &mut connection).await;
                return match outcome {
                    Ok(Ok(())) => {
                        log_or_debug(quiet, "[h2] send path closed".to_string());
                        Ok(())
                    }
                    Ok(Err(e)) => {
                        log::debug!("[h2] send: {e}");
                        Err(e)
                    }
                    Err(_) => Err(AetherError::Masque("h2 send task stopped".into())),
                };
            }

            permit = inbound_tx.reserve(), if !pending_inbound.is_empty() => {
                match permit {
                    Ok(permit) => {
                        if let Some((pkt, release)) = pending_inbound.pop_front() {
                            permit.send(pkt);
                            if release > 0 {
                                let _ = recv_body.flow_control().release_capacity(release);
                            }
                        }
                        if !flush_pending_inbound(&mut pending_inbound, &inbound_tx, &mut recv_body) {
                            shutdown_connection(
                                sender_tx,
                                recv_body,
                                &mut sender_outcome,
                                h2,
                                &mut connection,
                            )
                            .await;
                            return Ok(());
                        }
                    }
                    Err(_) => {
                        shutdown_connection(
                            sender_tx,
                            recv_body,
                            &mut sender_outcome,
                            h2,
                            &mut connection,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }

            data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)), if pending_inbound.is_empty() => {
                match data {
                    Some(Ok(chunk)) => {
                        let chunk_len = chunk.len();
                        stats.rx_bytes.fetch_add(chunk_len as u64, Ordering::Relaxed);
                        if let Err(e) = capsules.push(&chunk) {
                            shutdown_connection(
                                sender_tx,
                                recv_body,
                                &mut sender_outcome,
                                h2,
                                &mut connection,
                            )
                            .await;
                            return Err(e);
                        }
                        let got_data = match drain_capsules(&mut capsules, &mut pending_inbound, &addr_tx, chunk_len) {
                            Ok(got) => got,
                            Err(e) => {
                                shutdown_connection(
                                    sender_tx,
                                    recv_body,
                                    &mut sender_outcome,
                                    h2,
                                    &mut connection,
                                )
                                .await;
                                return Err(e);
                            }
                        };
                        if pending_inbound.is_empty() && chunk_len > 0 {
                            let _ = recv_body.flow_control().release_capacity(chunk_len);
                        } else if !flush_pending_inbound(&mut pending_inbound, &inbound_tx, &mut recv_body) {
                            shutdown_connection(
                                sender_tx,
                                recv_body,
                                &mut sender_outcome,
                                h2,
                                &mut connection,
                            )
                            .await;
                            return Ok(());
                        }
                        if got_data && !ready_fired {
                            validate_successes += 1;
                            log::debug!(
                                "[h2] data-plane round-trip {}/{} confirmed",
                                validate_successes, masque::DATA_PROBE_REQUIRED_SUCCESSES
                            );
                            if validate_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                ready_fired = true;
                                validate_deadline = None;
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(());
                                }
                                log_or_debug(quiet, "[h2] tunnel validated (end-to-end data confirmed); exposing socks5".to_string());
                            } else {
                                if sender_tx.try_send(data_probe(cfg.local_ipv4)).is_err() {
                                    log::trace!("[h2] follow-up data-plane probe was dropped");
                                }
                                probe_interval.reset();
                            }
                        }
                    }
                    Some(Err(e)) => {
                        log::warn!("[h2] recv body error: {e}");
                        shutdown_connection(
                            sender_tx,
                            recv_body,
                            &mut sender_outcome,
                            h2,
                            &mut connection,
                        )
                        .await;
                        return Err(AetherError::Masque(format!("h2 body: {e}")));
                    }
                    None => {
                        log_or_debug(quiet, "[h2] server closed stream".to_string());
                        shutdown_connection(
                            sender_tx,
                            recv_body,
                            &mut sender_outcome,
                            h2,
                            &mut connection,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
        }
    }
}

fn flush_pending_inbound(
    pending: &mut VecDeque<(Vec<u8>, usize)>,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    recv_body: &mut h2::RecvStream,
) -> bool {
    while !pending.is_empty() {
        match inbound_tx.try_reserve() {
            Ok(permit) => {
                if let Some((pkt, release)) = pending.pop_front() {
                    permit.send(pkt);
                    if release > 0 {
                        let _ = recv_body.flow_control().release_capacity(release);
                    }
                }
            }
            Err(mpsc::error::TrySendError::Full(())) => return true,
            Err(mpsc::error::TrySendError::Closed(())) => return false,
        }
    }
    true
}

async fn drain_pending_before_exit(
    pending: &mut VecDeque<(Vec<u8>, usize)>,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
) {
    let deadline = tokio::time::Instant::now() + SENDER_CLOSE_GRACE;
    while let Some((pkt, _)) = pending.pop_front() {
        match tokio::time::timeout_at(deadline, inbound_tx.send(pkt)).await {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

/// Ends the request stream and drives the connection briefly so the closing
/// frame reaches the wire before teardown.
async fn shutdown_connection<IO>(
    sender_tx: mpsc::Sender<Bytes>,
    recv_body: h2::RecvStream,
    outcome: &mut oneshot::Receiver<Result<()>>,
    h2: h2::client::SendRequest<Bytes>,
    conn: &mut Pin<Box<h2::client::Connection<IO, Bytes>>>,
) where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    drop(sender_tx);
    let deadline = tokio::time::Instant::now() + SENDER_CLOSE_GRACE;
    tokio::select! {
        biased;
        _ = &mut *outcome => {}
        res = &mut *conn => {
            let _ = res;
            drop(recv_body);
            drop(h2);
            return;
        }
        _ = tokio::time::sleep_until(deadline) => {}
    }
    drop(recv_body);
    drop(h2);
    let _ = tokio::time::timeout_at(deadline, &mut *conn).await;
}

/// Owns the request stream and is the only thing that writes to it, so capsules
/// cannot interleave and a wait for send capacity costs nothing but upload.
/// Prioritizes small control packets (DNS, TCP SYN/ACK <= 160B) ahead of bulk uploads.
async fn pump_outbound(
    mut send: h2::SendStream<Bytes>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    mut control_rx: mpsc::Receiver<Bytes>,
    stats: Arc<H2Stats>,
) -> Result<()> {
    let mut batch = BytesMut::with_capacity(H2_SEND_BATCH_BYTES);
    let mut hi_queue: VecDeque<Vec<u8>> = VecDeque::new();
    let mut bulk_queue: VecDeque<Vec<u8>> = VecDeque::new();

    loop {
        if hi_queue.is_empty() && bulk_queue.is_empty() {
            tokio::select! {
                biased;

                msg = control_rx.recv() => {
                    match msg {
                        Some(framed) => {
                            stats.tx_bytes.fetch_add(framed.len() as u64, Ordering::Relaxed);
                            send_capsule(&mut send, framed).await?;
                        }
                        None => {
                            let _ = send.send_data(Bytes::new(), true);
                            return Ok(());
                        }
                    }
                    continue;
                }

                packet = outbound_rx.recv() => {
                    let Some(packet) = packet else {
                        let _ = send.send_data(Bytes::new(), true);
                        return Ok(());
                    };
                    if packet.len() <= H2_PRIORITY_PACKET_MAX_BYTES {
                        hi_queue.push_back(packet);
                    } else {
                        bulk_queue.push_back(packet);
                    }
                }
            }
        }

        loop {
            match control_rx.try_recv() {
                Ok(framed) => {
                    stats.tx_bytes.fetch_add(framed.len() as u64, Ordering::Relaxed);
                    send_capsule(&mut send, framed).await?;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    let _ = send.send_data(Bytes::new(), true);
                    return Ok(());
                }
            }
        }

        for _ in 0..64 {
            match outbound_rx.try_recv() {
                Ok(next) => {
                    if next.len() <= H2_PRIORITY_PACKET_MAX_BYTES {
                        hi_queue.push_back(next);
                    } else {
                        bulk_queue.push_back(next);
                    }
                }
                Err(_) => break,
            }
        }

        if !hi_queue.is_empty() {
            let mut hi_count = 0u64;
            while batch.len() < H2_SEND_BATCH_BYTES {
                let Some(pkt) = hi_queue.pop_front() else {
                    break;
                };
                masque::append_datagram_capsule_bytes(&mut batch, &pkt);
                hi_count += 1;
            }
            if !batch.is_empty() {
                let framed = batch.split().freeze();
                stats.tx_bytes.fetch_add(framed.len() as u64, Ordering::Relaxed);
                stats.sfq_hi.fetch_add(hi_count, Ordering::Relaxed);
                send_capsule(&mut send, framed).await?;
            }
        } else {
            let mut bulk_count = 0u64;
            while batch.len() < H2_SEND_BATCH_BYTES {
                let Some(pkt) = bulk_queue.pop_front() else {
                    break;
                };
                masque::append_datagram_capsule_bytes(&mut batch, &pkt);
                bulk_count += 1;
            }
            if !batch.is_empty() {
                let framed = batch.split().freeze();
                stats.tx_bytes.fetch_add(framed.len() as u64, Ordering::Relaxed);
                stats.sfq_bulk.fetch_add(bulk_count, Ordering::Relaxed);
                send_capsule(&mut send, framed).await?;
            }
        }
    }
}

async fn send_capsule(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = loop {
            let cap = send.capacity();
            if cap > 0 {
                break cap;
            }
            match futures::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(n)) if n > 0 => break n,
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(AetherError::Masque(format!("h2 capacity: {e}"))),
                None => return Err(AetherError::Masque("h2 stream closed".into())),
            }
        };
        let chunk = data.split_to(cap.min(data.len()));
        send.send_data(chunk, false)
            .map_err(|e| AetherError::Masque(format!("h2 send_data: {e}")))?;
    }
    Ok(())
}

fn drain_capsules(
    capsules: &mut CapsuleParser,
    pending_inbound: &mut VecDeque<(Vec<u8>, usize)>,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    chunk_len: usize,
) -> Result<bool> {
    let mut delivered = false;
    let start_len = pending_inbound.len();
    loop {
        match capsules.next_capsule()? {
            Some(Capsule::Datagram(payload)) => {
                let Some(pkt) = masque::strip_datagram_context_owned(payload) else {
                    log::trace!("[h2] discarding a datagram that is not an ip packet");
                    continue;
                };
                delivered = true;
                pending_inbound.push_back((pkt, 0));
            }
            Some(Capsule::AddressAssign(addrs)) => {
                for a in addrs {
                    if let Some(ip) = bytes_to_ip(a.ip_version, &a.address) {
                        log::info!("[h2] edge assigned {}/{}", ip, a.prefix_len);
                        if let Some(tx) = addr_tx {
                            let _ = tx.try_send(AssignedAddr {
                                ip,
                                prefix: a.prefix_len,
                            });
                        }
                    }
                }
            }
            Some(Capsule::RouteAdvertisement(routes)) => {
                log::info!("[h2] received {} route advertisements", routes.len());
            }
            Some(_) => {}
            None => break,
        }
    }
    if pending_inbound.len() > start_len {
        if let Some(last) = pending_inbound.back_mut() {
            last.1 = last.1.saturating_add(chunk_len);
        }
    }
    Ok(delivered)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    fn dummy_cfg(authority: &str) -> H2TunnelConfig {
        H2TunnelConfig {
            peer: "127.0.0.1:443".parse().unwrap(),
            sni: "cloudflareaccess.com".into(),
            authority: authority.into(),
            path: "/".into(),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            local_ipv4: Ipv4Addr::new(172, 16, 0, 2),
            quiet: true,
            pin_endpoint: false,
            expected_pins: &[],
            ech_config_list: None,
        }
    }

    fn fake_ipv4_packet(seq: u16, payload_len: usize) -> Vec<u8> {
        let total = 20 + payload_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&seq.to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt
    }

    type TestChannels = (
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Control>,
        Internals,
    );

    fn test_channels(inbound_cap: usize, outbound_cap: usize) -> TestChannels {
        let (outbound_tx, outbound_rx) = mpsc::channel(outbound_cap);
        let (inbound_tx, inbound_rx) = mpsc::channel(inbound_cap);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let internals = Internals::from_parts(outbound_rx, inbound_tx, ctrl_rx);
        (outbound_tx, inbound_rx, ctrl_tx, internals)
    }

    struct WriteSizeTap<S> {
        inner: S,
        sizes: Arc<Mutex<Vec<usize>>>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for WriteSizeTap<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for WriteSizeTap<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    if n > 0 {
                        this.sizes.lock().unwrap().push(n);
                    }
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    #[test]
    fn only_a_handshake_turned_down_for_its_ech_config_is_made_again() {
        assert!(rejected_ech("TLS handshake failed [ECH_REJECTED]"));
        assert!(!rejected_ech("TLS handshake failed [WRONG_VERSION_NUMBER]"));
        assert!(!rejected_ech("unknown BoringSSL error"));
        assert!(!rejected_ech("the SSL session has been shut down"));
    }

    #[test]
    fn authority_formatting_never_duplicates_port() {
        assert_eq!(
            format_authority("cloudflareaccess.com"),
            "cloudflareaccess.com:443"
        );
        assert_eq!(
            format_authority("cloudflareaccess.com:8443"),
            "cloudflareaccess.com:8443"
        );
        assert_eq!(
            format_authority("[2606:4700::1]:8443"),
            "[2606:4700::1]:8443"
        );
        assert_eq!(format_authority("[2606:4700::1]"), "[2606:4700::1]:443");
        assert_eq!(format_authority("2606:4700::1"), "[2606:4700::1]:443");
    }

    #[test]
    fn alpn_and_capsule_protocol_guards_work() {
        assert!(verify_alpn_h2(Some(b"h2")).is_ok());
        assert!(verify_alpn_h2(Some(b"http/1.1")).is_err());
        assert!(verify_alpn_h2(None).is_err());

        let mut headers = http::HeaderMap::new();
        assert!(check_capsule_protocol(&headers).is_ok());
        headers.insert("capsule-protocol", "?1".parse().unwrap());
        assert!(check_capsule_protocol(&headers).is_ok());
        headers.insert("capsule-protocol", "?1;foo=bar".parse().unwrap());
        assert!(check_capsule_protocol(&headers).is_ok());
        headers.insert("capsule-protocol", "?0".parse().unwrap());
        assert!(check_capsule_protocol(&headers).is_err());
        headers.insert(
            "capsule-protocol",
            "?0;reason=\"unsupported\"".parse().unwrap(),
        );
        assert!(check_capsule_protocol(&headers).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_capsule_streams_across_small_peer_window_and_coalesces_writes() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let write_sizes = Arc::new(Mutex::new(Vec::<usize>::new()));
        let tapped = WriteSizeTap {
            inner: client_io,
            sizes: Arc::clone(&write_sizes),
        };

        let expected_bytes = 128 * 1024usize;
        let server = tokio::spawn(async move {
            let mut sb = h2::server::Builder::new();
            sb.initial_window_size(4096)
                .initial_connection_window_size(4096);
            let mut conn = sb.handshake::<_, Bytes>(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = req.into_body();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let _send = respond.send_response(resp, false).unwrap();

            let driver = tokio::spawn(async move {
                while let Some(res) = conn.accept().await {
                    if res.is_err() {
                        break;
                    }
                }
            });

            let mut received = 0usize;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                received += chunk.len();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                if received >= expected_bytes {
                    break;
                }
            }
            driver.abort();
            received
        });

        let (outbound_tx, _inbound_rx, ctrl_tx, internals) = test_channels(64, 256);
        let (ready_tx, ready_rx) = oneshot::channel();
        let cfg = dummy_cfg("cloudflareaccess.com");
        let client = tokio::spawn(async move {
            run_over_io(
                tapped,
                &cfg,
                internals,
                None,
                Some(ready_tx),
                false,
                Duration::from_secs(60),
                Duration::from_secs(5),
                h2_builder(),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        let mut sent = 0usize;
        let mut seq = 0u16;
        while sent < expected_bytes {
            let pkt = fake_ipv4_packet(seq, 1200);
            seq = seq.wrapping_add(1);
            sent += masque::encode_datagram_capsule(&pkt).len();
            outbound_tx.send(pkt).await.unwrap();
        }

        let got = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("upload must not deadlock on a 4 KiB peer window")
            .unwrap();
        assert!(got >= expected_bytes);

        let _ = ctrl_tx.send(Control::Close).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), client).await;

        let sizes = write_sizes.lock().unwrap().clone();
        let nine_byte_writes = sizes.iter().filter(|&&n| n == 9).count();
        assert_eq!(
            nine_byte_writes, 0,
            "BufWriter must coalesce 9-byte H2 frame headers with payloads: {sizes:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn receive_backpressure_drops_zero_packets_while_keepalive_and_close_stay_live() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let total_packets = 120u16;

        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();

            let _driver = tokio::spawn(async move {
                while let Some(res) = conn.accept().await {
                    if res.is_err() {
                        break;
                    }
                }
            });

            let mut payload = BytesMut::new();
            for seq in 0..total_packets {
                let pkt = fake_ipv4_packet(seq, 1200);
                masque::append_datagram_capsule_bytes(&mut payload, &pkt);
            }
            let data = payload.freeze();
            let _ = send_capsule(&mut send, data).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let (_outbound_tx, mut inbound_rx, ctrl_tx, internals) = test_channels(4, 16);
        let (ready_tx, ready_rx) = oneshot::channel();
        let cfg = dummy_cfg("cloudflareaccess.com");
        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(64 * 1024)
            .initial_connection_window_size(64 * 1024);

        let client = tokio::spawn(async move {
            run_over_io(
                client_io,
                &cfg,
                internals,
                None,
                Some(ready_tx),
                false,
                Duration::from_millis(50),
                Duration::from_secs(2),
                builder,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;

        let mut received_seqs = Vec::new();
        for _ in 0..total_packets {
            let pkt = tokio::time::timeout(Duration::from_secs(5), inbound_rx.recv())
                .await
                .expect("backpressured stream must deliver all packets")
                .expect("inbound channel open");
            let seq = u16::from_be_bytes([pkt[4], pkt[5]]);
            received_seqs.push(seq);
        }

        let expected: Vec<u16> = (0..total_packets).collect();
        assert_eq!(
            received_seqs, expected,
            "every single packet must arrive in order with zero drops"
        );

        ctrl_tx.send(Control::Close).await.unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .expect("Control::Close must finish cleanly")
            .unwrap();
        assert!(outcome.is_ok(), "{outcome:?}");
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn capsule_protocol_rejection_and_server_goaway_end_tunnel_immediately() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let resp = http::Response::builder()
                .status(200)
                .header("capsule-protocol", "?0")
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            let _ = conn.accept().await;
        });

        let (_out, _in, _ctrl, internals) = test_channels(16, 16);
        let cfg = dummy_cfg("cloudflareaccess.com");
        let err = run_over_io(
            client_io,
            &cfg,
            internals,
            None,
            None,
            false,
            Duration::from_secs(30),
            Duration::from_secs(5),
            h2_builder(),
        )
        .await
        .expect_err("capsule-protocol: ?0 must be rejected");
        assert!(err.to_string().contains("?0"), "{err}");
        server.abort();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let _send = respond.send_response(resp, false).unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            conn.abrupt_shutdown(h2::Reason::ENHANCE_YOUR_CALM);
            let _ = futures::future::poll_fn(|cx| conn.poll_closed(cx)).await;
        });

        let (_out, _in, _ctrl, internals) = test_channels(16, 16);
        let cfg = dummy_cfg("cloudflareaccess.com");
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            run_over_io(
                client_io,
                &cfg,
                internals,
                None,
                None,
                false,
                Duration::from_secs(30),
                Duration::from_secs(5),
                h2_builder(),
            ),
        )
        .await
        .expect("GOAWAY must terminate run_over_io promptly");
        assert!(res.is_err(), "abrupt GOAWAY error should surface: {res:?}");
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outbound_sfq_prioritizes_small_control_packets_ahead_of_bulk_upload() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (gate_tx, gate_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut sb = h2::server::Builder::new();
            sb.initial_window_size(2048)
                .initial_connection_window_size(2048);
            let mut conn = sb.handshake::<_, Bytes>(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = req.into_body();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let _send = respond.send_response(resp, false).unwrap();

            let driver = tokio::spawn(async move {
                while let Some(res) = conn.accept().await {
                    if res.is_err() {
                        break;
                    }
                }
            });

            let _ = gate_rx.await;

            let mut capsules = CapsuleParser::new();
            let mut seqs = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                capsules.push(&chunk).unwrap();
                while let Some(cap) = capsules.next_capsule().unwrap() {
                    if let Capsule::Datagram(payload) = cap {
                        if let Some(pkt) = masque::strip_datagram_context_owned(payload) {
                            seqs.push(u16::from_be_bytes([pkt[4], pkt[5]]));
                        }
                    }
                }
                if seqs.len() >= 13 {
                    break;
                }
            }
            driver.abort();
            seqs
        });

        let (outbound_tx, _inbound_rx, ctrl_tx, internals) = test_channels(16, 64);
        let (ready_tx, ready_rx) = oneshot::channel();
        let cfg = dummy_cfg("cloudflareaccess.com");
        let client = tokio::spawn(async move {
            run_over_io(
                client_io,
                &cfg,
                internals,
                None,
                Some(ready_tx),
                false,
                Duration::from_secs(60),
                Duration::from_secs(5),
                h2_builder(),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        outbound_tx.send(fake_ipv4_packet(1, 1200)).await.unwrap();
        outbound_tx.send(fake_ipv4_packet(2, 1200)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        for seq in 3u16..=12 {
            outbound_tx.send(fake_ipv4_packet(seq, 1200)).await.unwrap();
        }
        outbound_tx.send(fake_ipv4_packet(999, 40)).await.unwrap();
        let _ = gate_tx.send(());

        let seqs = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server received all packets")
            .unwrap();
        let pos_ctrl = seqs.iter().position(|&s| s == 999).expect("control packet arrived");
        assert!(
            pos_ctrl < 12,
            "priority control packet (seq 999) must jump ahead of queued bulk: {seqs:?}"
        );

        let _ = ctrl_tx.send(Control::Close).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), client).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_migrate_keeps_live_peer_and_fails_stalled_peer_fast() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (freeze_tx, mut freeze_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let _send = respond.send_response(resp, false).unwrap();
            loop {
                tokio::select! {
                    _ = &mut freeze_rx => {
                        std::future::pending::<()>().await;
                    }
                    res = conn.accept() => {
                        if !matches!(res, Some(Ok(_))) {
                            break;
                        }
                    }
                }
            }
        });

        let (_outbound_tx, _inbound_rx, ctrl_tx, internals) = test_channels(16, 16);
        let (ready_tx, ready_rx) = oneshot::channel();
        let cfg = dummy_cfg("cloudflareaccess.com");
        let client = tokio::spawn(async move {
            run_over_io(
                client_io,
                &cfg,
                internals,
                None,
                Some(ready_tx),
                false,
                Duration::from_secs(60),
                Duration::from_millis(200),
                h2_builder(),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();

        ctrl_tx.send(Control::Migrate).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!client.is_finished(), "live peer must survive Control::Migrate");

        let _ = freeze_tx.send(());
        tokio::time::sleep(Duration::from_millis(20)).await;
        ctrl_tx.send(Control::Migrate).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), client)
            .await
            .expect("stalled peer must time out promptly after Control::Migrate")
            .unwrap()
            .expect_err("expected keepalive timeout error");
        assert!(err.to_string().contains("keepalive timeout"), "{err}");
        server.abort();
    }

    #[test]
    fn h2_tls_cache_key_isolates_distinct_configs_and_identities() {
        let fp_default = tls::Fingerprint::default();
        let mut fp_no_ticket = fp_default.clone();
        fp_no_ticket.session_ticket = false;

        let mut cfg_a = dummy_cfg("cloudflareaccess.com");
        cfg_a.cert_pem = b"cert-a".to_vec();
        cfg_a.key_pem = b"key-a".to_vec();

        let mut cfg_b = dummy_cfg("cloudflareaccess.com");
        cfg_b.cert_pem = b"cert-b".to_vec();
        cfg_b.key_pem = b"key-a".to_vec();

        let mut cfg_pinned = dummy_cfg("cloudflareaccess.com");
        cfg_pinned.cert_pem = b"cert-a".to_vec();
        cfg_pinned.key_pem = b"key-a".to_vec();
        cfg_pinned.pin_endpoint = true;

        let k_a = H2TlsKey::from_cfg(&cfg_a, &fp_default);
        let k_a2 = H2TlsKey::from_cfg(&cfg_a, &fp_default);
        let k_b = H2TlsKey::from_cfg(&cfg_b, &fp_default);
        let k_pin = H2TlsKey::from_cfg(&cfg_pinned, &fp_default);
        let k_notick = H2TlsKey::from_cfg(&cfg_a, &fp_no_ticket);

        assert!(k_a == k_a2);
        assert!(k_a != k_b);
        assert!(k_a != k_pin);
        assert!(k_a != k_notick);
    }
}
