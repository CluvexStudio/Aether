use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::time::{Duration, Instant};

use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use bytes::{Bytes, BytesMut};
use http::Method;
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
}

const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const H2_MAX_HEADER_LIST_SIZE: u32 = 256 * 1024;
const H2_SEND_BATCH_BYTES: usize = 32 * 1024;
const H2_WRITE_BUF_BYTES: usize = 64 * 1024;
const H2_PROBE_WRITE_BUF_BYTES: usize = 16 * 1024;
const H2_PROBE_WINDOW_BYTES: u32 = 64 * 1024;
const H2_MIN_STREAM_WINDOW: u32 = 256 * 1024;
const H2_MIN_CONN_WINDOW: u32 = 512 * 1024;
const H2_WINDOW_HYSTERESIS_BYTES: u32 = 128 * 1024;
const H2_BDP_MIN_SAMPLE_BYTES: u64 = 64 * 1024;
const H2_MAX_PROTO_WINDOW: u32 = (1u32 << 31) - 1;
const SENDER_CLOSE_GRACE: Duration = Duration::from_millis(250);
const PROBE_CLOSE_GRACE: Duration = Duration::from_millis(50);

fn rejected_ech(message: &str) -> bool {
    message.contains("ECH_REJECTED")
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum SenderMsg {
    Capsule(Bytes),
    Finish,
}

struct WindowTuner {
    min_stream: u32,
    max_stream: u32,
    min_conn: u32,
    max_conn: u32,
    current_stream: u32,
    current_conn: u32,
    ewma_rtt_secs: Option<f64>,
    ewma_rate_bps: Option<f64>,
}

impl WindowTuner {
    fn new(stream_max: u32, conn_max: u32) -> Self {
        let max_stream = stream_max.clamp(H2_MIN_STREAM_WINDOW, H2_MAX_PROTO_WINDOW);
        let max_conn = conn_max
            .max(max_stream)
            .clamp(H2_MIN_CONN_WINDOW, H2_MAX_PROTO_WINDOW);
        Self {
            min_stream: H2_MIN_STREAM_WINDOW.min(max_stream),
            max_stream,
            min_conn: H2_MIN_CONN_WINDOW.min(max_conn),
            max_conn,
            current_stream: max_stream,
            current_conn: max_conn,
            ewma_rtt_secs: None,
            ewma_rate_bps: None,
        }
    }

    fn observe(&mut self, rtt: Duration, interval: Duration, rx_bytes: u64) -> Option<(u32, u32)> {
        let rtt_s = rtt.as_secs_f64().clamp(0.001, 10.0);
        let smooth_rtt = match self.ewma_rtt_secs {
            Some(prev) => prev * 0.75 + rtt_s * 0.25,
            None => rtt_s,
        };
        self.ewma_rtt_secs = Some(smooth_rtt);

        if rx_bytes < H2_BDP_MIN_SAMPLE_BYTES {
            return None;
        }
        let elapsed_s = interval.as_secs_f64();
        if elapsed_s <= 0.01 {
            return None;
        }
        let rate = rx_bytes as f64 / elapsed_s;
        let smooth_rate = match self.ewma_rate_bps {
            Some(prev) => prev * 0.70 + rate * 0.30,
            None => rate,
        };
        self.ewma_rate_bps = Some(smooth_rate);

        let bdp = smooth_rate * smooth_rtt;
        let raw_stream = (bdp * 3.0)
            .clamp(self.min_stream as f64, self.max_stream as f64)
            .round() as u32;
        let target_stream = raw_stream.clamp(self.min_stream, self.max_stream);
        let target_conn = target_stream
            .saturating_mul(2)
            .clamp(self.min_conn, self.max_conn);

        let min_delta = (self.current_stream / 4).max(H2_WINDOW_HYSTERESIS_BYTES);
        if target_stream.abs_diff(self.current_stream) >= min_delta {
            Some((target_stream, target_conn))
        } else {
            None
        }
    }

    fn commit(&mut self, stream: u32, conn: u32) {
        self.current_stream = stream;
        self.current_conn = conn;
    }
}

fn h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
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
        .enable_push(false)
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

fn build_tls(cfg: &H2TunnelConfig) -> Result<boring::ssl::ConnectConfiguration> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;

    let fingerprint = tls::Fingerprint::configured();
    fingerprint.apply(&mut builder, ALPN_H2_HTTP1)?;

    let cert = X509::from_pem(&cfg.cert_pem).map_err(|e| AetherError::Tls(e.to_string()))?;
    let key =
        PKey::private_key_from_pem(&cfg.key_pem).map_err(|e| AetherError::Tls(e.to_string()))?;
    builder
        .set_certificate(&cert)
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    builder
        .set_private_key(&key)
        .map_err(|e| AetherError::Tls(e.to_string()))?;

    tls::install_verification(&mut builder, cfg.pin_endpoint, cfg.expected_pins)?;

    let connector = builder.build();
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
            if s.trim().eq_ignore_ascii_case("?0") {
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

async fn connect_tls(
    cfg: &H2TunnelConfig,
    fragment: FragmentConfig,
) -> Result<tokio_boring::SslStream<FragmentingStream<TcpStream>>> {
    let mut ech = cfg.ech_config_list.clone();
    let mut retried = false;
    loop {
        let mut tls_config = build_tls(cfg)?;
        if let Some(list) = &ech {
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
                    if !tls.ssl().ech_accepted() {
                        return Err(AetherError::Ech("the handshake went without ECH".into()));
                    }
                    log_or_debug(cfg.quiet, "[h2] ech accepted".to_string());
                }
                verify_alpn_h2(tls.ssl().selected_alpn_protocol())?;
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

async fn drive_until<IO, F, T>(
    conn: &mut Pin<&mut h2::client::Connection<IO, Bytes>>,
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

pub async fn verify_h2(cfg: &H2TunnelConfig, timeout: Duration) -> Result<Duration> {
    let start = Instant::now();
    let data_check = masque::data_check_enabled();

    let attempt = async {
        let tls = connect_tls(cfg, FragmentConfig::from_env()).await?;
        let buffered = BufWriter::with_capacity(H2_PROBE_WRITE_BUF_BYTES, tls);
        let (h2, connection) = h2_probe_builder()
            .handshake(buffered)
            .await
            .map_err(|e| AetherError::Masque(format!("h2 handshake: {e}")))?;
        tokio::pin!(connection);

        let mut h2 = drive_until(&mut connection, h2.ready(), "h2 ready").await?;
        let req = build_connect_request(cfg)?;
        let (resp_fut, mut send_stream) = h2
            .send_request(req, false)
            .map_err(|e| AetherError::Masque(format!("send_request: {e}")))?;
        let response = drive_until(&mut connection, resp_fut, "await response").await?;
        let status = response.status();
        if !status.is_success() {
            return Err(AetherError::Masque(format!(
                "h2 connect-ip status {}",
                status.as_u16()
            )));
        }
        check_capsule_protocol(response.headers())?;

        if !data_check {
            let _ = send_stream.send_data(Bytes::new(), true);
            drop(h2);
            let _ = tokio::time::timeout(PROBE_CLOSE_GRACE, &mut connection).await;
            return Ok(());
        }

        let mut recv_body = response.into_body();
        let mut capsules = CapsuleParser::new();
        let probe = masque::build_dns_probe_packet(cfg.local_ipv4);
        let framed = masque::encode_datagram_capsule(&probe);
        send_capsule_driving(&mut send_stream, Bytes::from(framed), &mut connection).await?;

        let mut probe_successes: u32 = 0;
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
                                        probe_successes += 1;
                                        if probe_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                            let _ = send_stream.send_data(Bytes::new(), true);
                                            drop(h2);
                                            let _ = tokio::time::timeout(PROBE_CLOSE_GRACE, &mut connection).await;
                                            return Ok(());
                                        }
                                        let framed = masque::encode_datagram_capsule(&probe);
                                        send_capsule_driving(&mut send_stream, Bytes::from(framed), &mut connection).await?;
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
                    let framed = masque::encode_datagram_capsule(&probe);
                    send_capsule_driving(&mut send_stream, Bytes::from(framed), &mut connection).await?;
                }
            }
        }
    };

    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(())) => Ok(start.elapsed()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(H2Error::VerifyTimeout.into()),
    }
}

async fn send_capsule_driving<IO>(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    conn: &mut Pin<&mut h2::client::Connection<IO, Bytes>>,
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

async fn sleep_until_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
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

    let tls = connect_tls(&cfg, frag_cfg).await?;
    log_or_debug(
        quiet,
        format!(
            "[h2] tls established; alpn={}",
            String::from_utf8_lossy(tls.ssl().selected_alpn_protocol().unwrap_or(b""))
        ),
    );

    run_over_io(
        tls,
        &cfg,
        internals,
        addr_tx,
        ready_tx,
        masque::data_check_enabled(),
        h2_keepalive_interval(),
        h2_keepalive_timeout(),
        h2_builder(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_over_io<IO>(
    io: IO,
    cfg: &H2TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    mut ready_tx: Option<oneshot::Sender<()>>,
    data_check: bool,
    keepalive_period: Duration,
    keepalive_timeout: Duration,
    builder: h2::client::Builder,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (outbound_rx, inbound_tx, mut ctrl_rx) = internals.into_parts();
    let quiet = cfg.quiet;
    let probe_packet = masque::build_dns_probe_packet(cfg.local_ipv4);
    let mut ready_fired = false;
    let mut validate_successes: u32 = 0;

    let buffered = BufWriter::with_capacity(H2_WRITE_BUF_BYTES, io);
    let (h2, mut connection) = builder
        .handshake(buffered)
        .await
        .map_err(|e| AetherError::Masque(format!("h2 handshake: {e}")))?;

    let stream_win_max = crate::sysprofile::h2_stream_window_bytes();
    let conn_win_max = crate::sysprofile::h2_connection_window_bytes();
    log_or_debug(
        quiet,
        format!(
            "[h2] flow control: stream window {}KB, connection window {}KB, max frame {}KB",
            stream_win_max / 1024,
            conn_win_max / 1024,
            H2_MAX_FRAME_SIZE / 1024,
        ),
    );

    let mut ping_pong = connection
        .ping_pong()
        .ok_or_else(|| AetherError::Masque("h2 connection does not support ping".into()))?;
    let mut window_tuner = WindowTuner::new(stream_win_max, conn_win_max);

    tokio::pin!(connection);

    let mut h2 = drive_until(&mut connection, h2.ready(), "h2 ready").await?;
    let req = build_connect_request(cfg)?;

    let (resp_fut, send_stream) = h2
        .send_request(req, false)
        .map_err(|e| AetherError::Masque(format!("send_request: {e}")))?;
    log_or_debug(
        quiet,
        format!("[h2] connect-ip request sent to {}", cfg.authority),
    );

    let response = drive_until(&mut connection, resp_fut, "await response").await?;
    let status = response.status();
    log_or_debug(
        quiet,
        format!("[h2] connect-ip status: {}", status.as_u16()),
    );
    if !status.is_success() {
        return Err(AetherError::Masque(format!(
            "h2 connect-ip status {}",
            status.as_u16()
        )));
    }
    check_capsule_protocol(response.headers())?;

    let mut recv_body = response.into_body();
    let mut capsules = CapsuleParser::new();
    let mut pending_inbound: VecDeque<(Vec<u8>, usize)> = VecDeque::new();

    let (sender_tx, sender_rx) = mpsc::channel::<SenderMsg>(16);
    let (outcome_tx, mut sender_outcome) = oneshot::channel::<Result<()>>();
    let sender_task = tokio::spawn(async move {
        let _ = outcome_tx.send(pump_outbound(send_stream, outbound_rx, sender_rx).await);
    });
    let _sender_guard = AbortOnDrop(sender_task.abort_handle());

    let mut validate_deadline: Option<Instant> = None;
    if data_check {
        let framed = masque::encode_datagram_capsule(&probe_packet);
        if sender_tx
            .send(SenderMsg::Capsule(Bytes::from(framed)))
            .await
            .is_err()
        {
            log::debug!("[h2] initial data-plane probe: the send path is gone");
        }
        validate_deadline = Some(Instant::now() + masque::validation_timeout());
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

    let mut keepalive_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + keepalive_period,
        keepalive_period,
    );
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut awaiting_pong = false;
    let mut ping_sent_at: Option<Instant> = None;
    let mut pong_deadline: Option<Instant> = None;
    let mut rx_sample_start = Instant::now();
    let mut rx_bytes_since_sample: u64 = 0;

    loop {
        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if Instant::now() >= dl {
                    log::warn!(
                        "[h2] data-plane validation timed out; edge accepts control but drops traffic"
                    );
                    shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                    return Err(AetherError::Masque(
                        "h2 data-plane validation timeout (handshake ok, no traffic)".into(),
                    ));
                }
            }
        }

        if let Some(dl) = pong_deadline {
            if Instant::now() >= dl {
                log::warn!(
                    "[h2] no PING response from edge within {:?}; connection is stalled",
                    keepalive_timeout
                );
                shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                return Err(AetherError::Masque("h2 keepalive timeout".into()));
            }
        }

        tokio::select! {
            biased;

            conn_res = &mut connection => {
                let _ = sender_tx.try_send(SenderMsg::Finish);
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

            _ = keepalive_interval.tick(), if ready_fired && !awaiting_pong => {
                match ping_pong.send_ping(h2::Ping::opaque()) {
                    Ok(()) => {
                        let now = Instant::now();
                        awaiting_pong = true;
                        ping_sent_at = Some(now);
                        pong_deadline = Some(now + keepalive_timeout);
                        log::debug!("[h2] keepalive ping sent");
                    }
                    Err(e) => {
                        log::warn!("[h2] keepalive ping send failed: {e}");
                        shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                        return Err(AetherError::Masque(format!("h2 keepalive ping send: {e}")));
                    }
                }
            }

            pong = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                match pong {
                    Ok(_) => {
                        let now = Instant::now();
                        awaiting_pong = false;
                        pong_deadline = None;
                        if let Some(sent_at) = ping_sent_at.take() {
                            let rtt = now.saturating_duration_since(sent_at);
                            let sample_interval = now.saturating_duration_since(rx_sample_start);
                            let sample_bytes = std::mem::take(&mut rx_bytes_since_sample);
                            rx_sample_start = now;
                            if let Some((new_stream, new_conn)) =
                                window_tuner.observe(rtt, sample_interval, sample_bytes)
                            {
                                connection.set_target_window_size(new_conn);
                                if connection.set_initial_window_size(new_stream).is_ok() {
                                    window_tuner.commit(new_stream, new_conn);
                                    log::debug!(
                                        "[h2] auto-tuned windows: stream={}KB conn={}KB (rtt={:?})",
                                        new_stream / 1024,
                                        new_conn / 1024,
                                        rtt
                                    );
                                }
                            }
                        }
                        log::debug!("[h2] keepalive pong received");
                    }
                    Err(e) => {
                        log::warn!("[h2] keepalive ping failed: {e}");
                        shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                        return Err(AetherError::Masque(format!("h2 keepalive: {e}")));
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                let framed = masque::encode_datagram_capsule(&probe_packet);
                if sender_tx.try_send(SenderMsg::Capsule(Bytes::from(framed))).is_err() {
                    log::trace!("[h2] data-plane probe resend was dropped");
                }
            }

            _ = sleep_until_deadline(pong_deadline) => {}

            _ = sleep_until_deadline(validate_deadline), if data_check && !ready_fired => {}

            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(Control::Close) | None => {
                        shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                        log_or_debug(quiet, "[h2] closing tunnel".to_string());
                        return Ok(());
                    }
                    Some(Control::Migrate) => {}
                }
            }

            outcome = &mut sender_outcome => {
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
                            shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                            return Ok(());
                        }
                    }
                    Err(_) => {
                        shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                        return Ok(());
                    }
                }
            }

            data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)), if pending_inbound.is_empty() => {
                match data {
                    Some(Ok(chunk)) => {
                        let chunk_len = chunk.len();
                        rx_bytes_since_sample = rx_bytes_since_sample.saturating_add(chunk_len as u64);
                        if let Err(e) = capsules.push(&chunk) {
                            shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                            return Err(e);
                        }
                        let got_data = match drain_capsules(&mut capsules, &mut pending_inbound, &addr_tx, chunk_len) {
                            Ok(got) => got,
                            Err(e) => {
                                shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                                return Err(e);
                            }
                        };
                        if pending_inbound.is_empty() && chunk_len > 0 {
                            let _ = recv_body.flow_control().release_capacity(chunk_len);
                        } else if !flush_pending_inbound(&mut pending_inbound, &inbound_tx, &mut recv_body) {
                            shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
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
                                let framed = masque::encode_datagram_capsule(&probe_packet);
                                if sender_tx
                                    .try_send(SenderMsg::Capsule(Bytes::from(framed)))
                                    .is_err()
                                {
                                    log::trace!("[h2] follow-up data-plane probe was dropped");
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        log::warn!("[h2] recv body error: {e}");
                        shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
                        return Err(AetherError::Masque(format!("h2 body: {e}")));
                    }
                    None => {
                        log_or_debug(quiet, "[h2] server closed stream".to_string());
                        shutdown_connection(&sender_tx, &mut sender_outcome, h2, &mut connection).await;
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

async fn shutdown_connection<IO>(
    sender_tx: &mpsc::Sender<SenderMsg>,
    outcome: &mut oneshot::Receiver<Result<()>>,
    h2: h2::client::SendRequest<Bytes>,
    conn: &mut Pin<&mut h2::client::Connection<IO, Bytes>>,
) where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let _ = sender_tx.try_send(SenderMsg::Finish);
    let deadline = tokio::time::Instant::now() + SENDER_CLOSE_GRACE;
    tokio::select! {
        biased;
        _ = &mut *outcome => {}
        res = &mut *conn => {
            let _ = res;
            drop(h2);
            return;
        }
        _ = tokio::time::sleep_until(deadline) => {}
    }
    drop(h2);
    let _ = tokio::time::timeout_at(deadline, &mut *conn).await;
}

async fn pump_outbound(
    mut send: h2::SendStream<Bytes>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    mut control_rx: mpsc::Receiver<SenderMsg>,
) -> Result<()> {
    let mut batch = BytesMut::with_capacity(H2_SEND_BATCH_BYTES);

    loop {
        tokio::select! {
            biased;

            msg = control_rx.recv() => {
                match msg {
                    Some(SenderMsg::Capsule(framed)) => send_capsule(&mut send, framed).await?,
                    Some(SenderMsg::Finish) | None => {
                        let _ = send.send_data(Bytes::new(), true);
                        return Ok(());
                    }
                }
            }

            packet = outbound_rx.recv() => {
                let Some(packet) = packet else {
                    let _ = send.send_data(Bytes::new(), true);
                    return Ok(());
                };

                masque::append_datagram_capsule_bytes(&mut batch, &packet);

                while batch.len() < H2_SEND_BATCH_BYTES {
                    match outbound_rx.try_recv() {
                        Ok(next) => masque::append_datagram_capsule_bytes(&mut batch, &next),
                        Err(_) => break,
                    }
                }

                let framed = batch.split().freeze();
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
        headers.insert("capsule-protocol", "?0".parse().unwrap());
        assert!(check_capsule_protocol(&headers).is_err());
    }

    #[test]
    fn bdp_window_tuner_clamps_and_enforces_hysteresis() {
        let mut tuner = WindowTuner::new(8 * 1024 * 1024, 16 * 1024 * 1024);
        assert!(tuner
            .observe(Duration::from_millis(50), Duration::from_secs(15), 1024)
            .is_none());

        let (s1, c1) = tuner
            .observe(
                Duration::from_millis(50),
                Duration::from_secs(1),
                2 * 1024 * 1024,
            )
            .expect("should shrink from 8MB toward 3*BDP");
        assert!((H2_MIN_STREAM_WINDOW..=8 * 1024 * 1024).contains(&s1));
        assert!((H2_MIN_CONN_WINDOW..=16 * 1024 * 1024).contains(&c1));
        tuner.commit(s1, c1);

        assert!(
            tuner
                .observe(
                    Duration::from_millis(52),
                    Duration::from_secs(1),
                    2 * 1024 * 1024
                )
                .is_none(),
            "small jitter must not trigger a SETTINGS update"
        );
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
}
