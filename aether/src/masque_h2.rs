use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use bytes::Bytes;
use http::Method;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::consts;
use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum H2Error {
    #[error("h2 verify timeout")]
    VerifyTimeout,
    #[error("h2 connect-ip status {0}")]
    Refused(u16),
}
use crate::fragment::{FragmentConfig, FragmentMode, TcpFragmentStream};
use crate::masque::{self, Capsule, CapsuleParser};
use crate::quic::{AssignedAddr, Control, Internals};
use crate::tls;

/// ALPN: HTTP/2, then HTTP/1.1, as Chrome offers them; the edge picks HTTP/2, which the
/// tunnel speaks.
const H2_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// The largest DATA frame we let the edge send us. The h2 default is the RFC
/// minimum of 16 KiB, so a fast stream pays four times the frame headers and
/// four times the wakeups it needs to.
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;

/// How much a single write to the edge may carry. Every capsule sent on its own
/// costs a DATA frame, a TLS record and a TCP segment, which for a 1280-byte
/// packet is mostly overhead, so packets already queued behind one another are
/// gathered up to this much and sent together.
const H2_SEND_BATCH_BYTES: usize = 32 * 1024;

/// How long the tunnel waits, on a clean shutdown, for the send task to put the
/// closing frame on the wire.
const SENDER_CLOSE_GRACE: Duration = Duration::from_millis(250);

/// Per-stage TCP dial and TLS handshake bounds so a DPI silent drop advances
/// promptly instead of waiting for OS SYN/TLS timeouts.
const H2_STAGE_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const H2_STAGE_TLS_TIMEOUT: Duration = Duration::from_secs(3);

/// Remembers the last TLS fragmentation fallback stage that bypassed on-path DPI
/// so subsequent connections, pool slots, and reconnects skip repeated stage-0 RSTs.
static LEARNED_FRAGMENT_STAGE: AtomicU8 = AtomicU8::new(0);
/// Set once an unfragmented (`stage 0`) TLS handshake succeeds in this process so
/// transient packet drops on anti-fragment ISPs retry raw once before escalating.
static RAW_HANDSHAKE_CONFIRMED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn reset_learned_fragment_stage() {
    LEARNED_FRAGMENT_STAGE.store(0, Ordering::Relaxed);
    RAW_HANDSHAKE_CONFIRMED.store(false, Ordering::Relaxed);
}

fn fragment_explicitly_disabled() -> bool {
    std::env::var("AETHER_MASQUE_H2_FRAGMENT")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off" | "never"
            )
        })
        .unwrap_or(false)
}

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

/// Everything the send task accepts besides the packets on the outbound queue.
enum SenderMsg {
    /// A capsule that is already framed, used by the data-plane probes.
    Capsule(Bytes),
    /// End the request stream and stop.
    Finish,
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
        .initial_window_size(crate::sysprofile::h2_stream_window_bytes())
        .initial_connection_window_size(crate::sysprofile::h2_connection_window_bytes())
        .max_frame_size(H2_MAX_FRAME_SIZE);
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
    pub fragment: bool,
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

fn build_tls(cfg: &H2TunnelConfig) -> Result<boring::ssl::ConnectConfiguration> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;

    // The core's TLS fingerprint, with what the TLS options change of it.
    let fingerprint = tls::Fingerprint::configured();
    fingerprint.apply(&mut builder, H2_ALPN)?;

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
    fingerprint.prepare(&mut config, H2_ALPN)?;

    Ok(config)
}

fn build_connect_request(cfg: &H2TunnelConfig) -> Result<http::Request<()>> {
    let authority = format!("{}:443", cfg.authority);
    let uri = format!("https://{}", authority);
    http::Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("cf-connect-proto", consts::CF_CONNECT_PROTOCOL)
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .map_err(|e| AetherError::Masque(format!("build request: {e}")))
}

pub async fn dial(peer: std::net::SocketAddr) -> Result<TcpStream> {
    match crate::upstream::configured() {
        Some(proxy) if !crate::routing::is_private(peer.ip()) => proxy.connect(peer).await,
        _ => crate::egress::tcp_connect(peer)
            .await
            .map_err(AetherError::Io),
    }
}

fn stage_fragment_config(stage: u8, ech: bool, base: FragmentConfig) -> FragmentConfig {
    match stage {
        0 if ech && !base.enabled => FragmentConfig::tcp_header_only(1),
        0 => base,
        1 if ech => FragmentConfig::tls_record_byte1(),
        1 => FragmentConfig::tcp_header_sni(),
        2 => FragmentConfig::tcp_header_only(2),
        3 => FragmentConfig::tcp_oob_byte1(),
        _ => FragmentConfig::tls_record_byte1(),
    }
}

fn stage_plan(start: u8, max_stage: u8) -> Vec<u8> {
    let start = start.min(max_stage);
    let mut stages = Vec::with_capacity((max_stage + 1) as usize);
    stages.push(start);
    for s in 0..=max_stage {
        if s != start {
            stages.push(s);
        }
    }
    stages
}

fn connect_stage_plan(
    start: u8,
    max_stage: u8,
    explicit_raw: bool,
    raw_confirmed: bool,
) -> Vec<u8> {
    if explicit_raw {
        return vec![0, 0];
    }
    let mut stages = stage_plan(start, max_stage);
    if raw_confirmed && start == 0 {
        stages.insert(1, 0);
    }
    stages
}

/// Opens the TLS connection the HTTP/2 carrier runs on: dials the peer and shakes
/// hands, offering the ECHConfigList of `cfg` when it has one. A server that turns that
/// config down hands back the one it holds now; the handshake is made once more with
/// it, and later handshakes of the session offer it as well, on either carrier.
async fn connect_tls(
    cfg: &H2TunnelConfig,
    fragment: FragmentConfig,
) -> Result<tokio_boring::SslStream<TcpFragmentStream>> {
    let mut ech = cfg.ech_config_list.clone();
    let mut retried_ech = false;
    let is_local = cfg.peer.ip().is_loopback();
    let allow_oob = crate::upstream::configured().is_none() && !is_local;
    let use_sticky = !is_local && ech.is_none() && !fragment.enabled;
    let explicit_raw = use_sticky && fragment_explicitly_disabled();
    let max_stage: u8 = if allow_oob && ech.is_none() { 4 } else { 2 };
    let initial_stage = if use_sticky && !explicit_raw {
        LEARNED_FRAGMENT_STAGE.load(Ordering::Relaxed).min(max_stage)
    } else {
        0
    };
    let raw_confirmed = use_sticky && RAW_HANDSHAKE_CONFIRMED.load(Ordering::Relaxed);
    let stages = connect_stage_plan(initial_stage, max_stage, explicit_raw, raw_confirmed);
    let mut stage_idx: usize = 0;

    loop {
        let fallback_stage = stages[stage_idx];
        let mut tls_config = build_tls(cfg)?;
        if let Some(list) = &ech {
            // BoringSSL takes a key it offers nothing from, and the name would go in the clear.
            tls::ensure_offerable(list)?;
            tls_config
                .set_ech_config_list(list)
                .map_err(|e| AetherError::Tls(format!("h2 ech config: {e}")))?;
        }
        let tcp = match tokio::time::timeout(H2_STAGE_DIAL_TIMEOUT, dial(cfg.peer)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(AetherError::Tls(format!(
                    "h2 tcp connect to {} timed out after {:?}",
                    cfg.peer, H2_STAGE_DIAL_TIMEOUT
                )));
            }
        };
        let _ = tcp.set_nodelay(true);
        let active_fragment = stage_fragment_config(fallback_stage, ech.is_some(), fragment);
        let stream = TcpFragmentStream::new(tcp, active_fragment, allow_oob);
        let handshake = tokio::time::timeout(
            H2_STAGE_TLS_TIMEOUT,
            tokio_boring::connect(tls_config, &cfg.sni, stream),
        )
        .await;
        match handshake {
            Ok(Ok(tls)) => {
                if ech.is_some() {
                    // Nothing goes over a handshake that went without the key it was given.
                    if !tls.ssl().ech_accepted() {
                        return Err(AetherError::Ech("the handshake went without ECH".into()));
                    }
                    log_or_debug(cfg.quiet, "[h2] ech accepted".to_string());
                }
                if use_sticky {
                    LEARNED_FRAGMENT_STAGE.store(fallback_stage, Ordering::Relaxed);
                    if fallback_stage == 0 {
                        RAW_HANDSHAKE_CONFIRMED.store(true, Ordering::Relaxed);
                    }
                }
                return Ok(tls);
            }
            Ok(Err(e)) => {
                let message = e.to_string();
                let retry = if !retried_ech && ech.is_some() && rejected_ech(&message) {
                    e.ssl()
                        .and_then(|ssl| ssl.get_ech_retry_configs())
                        .filter(|configs| !configs.is_empty())
                        .and_then(tls::usable_retry)
                } else {
                    None
                };
                if let Some(retry) = retry {
                    log_or_debug(
                        cfg.quiet,
                        format!(
                            "[h2] ech_required: retrying the handshake with the server's retry_configs ({} bytes)",
                            retry.len()
                        ),
                    );
                    tls::adopt_ech_retry(&retry);
                    ech = Some(retry);
                    retried_ech = true;
                    continue;
                }
                let can_fallback = !is_local
                    && stage_idx + 1 < stages.len()
                    && crate::fragment::is_dpi_handshake_error(&message)
                    && (stage_idx > 0
                        || fallback_stage > 0
                        || ech.is_some()
                        || !fragment.enabled
                        || fragment.mode == FragmentMode::TlsRecord);
                if can_fallback {
                    stage_idx += 1;
                    let next_stage = stages[stage_idx];
                    log_or_debug(
                        cfg.quiet,
                        format!(
                            "[h2] handshake failed ({message}); retrying with TCP header split stage {next_stage}"
                        ),
                    );
                    continue;
                }
                return Err(AetherError::Tls(format!("h2 tls handshake: {message}")));
            }
            Err(_) => {
                let message = format!(
                    "TLS handshake timed out after {:?}",
                    H2_STAGE_TLS_TIMEOUT
                );
                let can_fallback = !is_local
                    && stage_idx + 1 < stages.len()
                    && (stage_idx > 0
                        || fallback_stage > 0
                        || ech.is_some()
                        || !fragment.enabled
                        || fragment.mode == FragmentMode::TlsRecord);
                if can_fallback {
                    stage_idx += 1;
                    let next_stage = stages[stage_idx];
                    log_or_debug(
                        cfg.quiet,
                        format!(
                            "[h2] handshake failed ({message}); retrying with TCP header split stage {next_stage}"
                        ),
                    );
                    continue;
                }
                return Err(AetherError::Tls(format!("h2 tls handshake: {message}")));
            }
        }
    }
}

struct ConnectIp {
    response: http::Response<h2::RecvStream>,
    send_stream: h2::SendStream<Bytes>,
    ping_pong: h2::PingPong,
    _driver: AbortOnDrop,
}

const CONNECT_IP_TRIES: usize = 4;

async fn connect_ip(cfg: &H2TunnelConfig, fragment: FragmentConfig) -> Result<ConnectIp> {
    let mut tries = 1;
    loop {
        match try_connect_ip(cfg, fragment).await {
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

fn from_a_server_without_masque(error: &AetherError) -> bool {
    match error {
        AetherError::MasqueH2(H2Error::Refused(status)) => *status == 400,
        AetherError::Tls(reason) => reason.contains("CERTIFICATE_VERIFY_FAILED"),
        _ => false,
    }
}

async fn try_connect_ip(cfg: &H2TunnelConfig, fragment: FragmentConfig) -> Result<ConnectIp> {
    let tls = connect_tls(cfg, fragment).await?;
    log_or_debug(
        cfg.quiet,
        format!(
            "[h2] tls established; alpn={}",
            String::from_utf8_lossy(tls.ssl().selected_alpn_protocol().unwrap_or(b""))
        ),
    );

    let (h2, mut connection) = h2_builder()
        .handshake(tls)
        .await
        .map_err(|e| AetherError::Masque(format!("h2 handshake: {e}")))?;

    // Worth saying out loud: this is the ceiling on a download, at
    // window / round-trip-time, and it is the first thing to look at when the
    // HTTP/2 carrier is slower than the line underneath it.
    log_or_debug(
        cfg.quiet,
        format!(
            "[h2] flow control: stream window {}KB, connection window {}KB, max frame {}KB",
            crate::sysprofile::h2_stream_window_bytes() / 1024,
            crate::sysprofile::h2_connection_window_bytes() / 1024,
            H2_MAX_FRAME_SIZE / 1024,
        ),
    );

    let ping_pong = connection
        .ping_pong()
        .ok_or_else(|| AetherError::Masque("h2 connection does not support ping".into()))?;

    let driver = tokio::spawn(async move {
        if let Err(e) = connection.await {
            log::debug!("[h2] connection driver ended: {e}");
        }
    });
    let _driver = AbortOnDrop(driver.abort_handle());

    let mut h2 = h2
        .ready()
        .await
        .map_err(|e| AetherError::Masque(format!("h2 ready: {e}")))?;

    let (response, send_stream) = h2
        .send_request(build_connect_request(cfg)?, false)
        .map_err(|e| AetherError::Masque(format!("send_request: {e}")))?;
    log_or_debug(
        cfg.quiet,
        format!("[h2] connect-ip request sent to {}", cfg.authority),
    );

    let response = response
        .await
        .map_err(|e| AetherError::Masque(format!("await response: {e}")))?;
    let status = response.status();
    log_or_debug(
        cfg.quiet,
        format!("[h2] connect-ip status: {}", status.as_u16()),
    );
    if !status.is_success() {
        return Err(H2Error::Refused(status.as_u16()).into());
    }

    Ok(ConnectIp {
        response,
        send_stream,
        ping_pong,
        _driver,
    })
}

pub async fn verify_h2(cfg: &H2TunnelConfig, timeout: Duration) -> Result<Duration> {
    let start = Instant::now();
    let data_check = masque::data_check_enabled();

    let attempt = async {
        let frag_cfg = if cfg.fragment {
            FragmentConfig::from_env()
        } else {
            FragmentConfig::disabled()
        };
        let ConnectIp {
            response,
            mut send_stream,
            ping_pong: _,
            _driver,
        } = connect_ip(cfg, frag_cfg).await?;

        if !data_check {
            return Ok(());
        }

        let mut recv_body = response.into_body();
        let mut capsules = CapsuleParser::new();
        send_capsule(&mut send_stream, data_probe(cfg.local_ipv4)).await?;

        let mut probe_successes: u32 = 0;
        let mut resend = tokio::time::interval(DATA_PROBE_RESEND);
        resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        resend.tick().await;

        loop {
            tokio::select! {
                biased;

                data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
                    match data {
                        Some(Ok(chunk)) => {
                            let _ = recv_body.flow_control().release_capacity(chunk.len());
                            capsules.push(&chunk);
                            loop {
                                match capsules.next_capsule() {
                                    Ok(Some(Capsule::Datagram(_))) => {
                                        probe_successes += 1;
                                        if probe_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                            return Ok(());
                                        }
                                        send_capsule(&mut send_stream, data_probe(cfg.local_ipv4)).await?;
                                        resend.reset();
                                    }
                                    Ok(Some(_)) => continue,
                                    Ok(None) => break,
                                    Err(_) => break,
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
                    send_capsule(&mut send_stream, data_probe(cfg.local_ipv4)).await?;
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
    let (outbound_rx, inbound_tx, mut ctrl_rx) = internals.into_parts();
    let quiet = cfg.quiet;
    let data_check = masque::data_check_enabled();
    let mut ready_tx = ready_tx;
    let mut ready_fired = false;
    let mut validate_successes: u32 = 0;

    log_or_debug(quiet, format!("[h2] connecting tcp to {}", cfg.peer));

    let frag_cfg = if cfg.fragment {
        FragmentConfig::from_env()
    } else {
        FragmentConfig::disabled()
    };
    if frag_cfg.enabled {
        log_or_debug(
            quiet,
            format!(
                "[h2] fragmenting client hello: size={}..{} delay={}..{}ms",
                frag_cfg.size_min, frag_cfg.size_max, frag_cfg.delay_min_ms, frag_cfg.delay_max_ms
            ),
        );
    }

    let ConnectIp {
        response,
        send_stream,
        mut ping_pong,
        _driver,
    } = connect_ip(&cfg, frag_cfg).await?;

    let mut recv_body = response.into_body();
    let mut capsules = CapsuleParser::new();

    // Sending gets a task of its own. Kept in the receive loop, a send that has
    // to wait for the edge's window to open would stop poll_data from being
    // polled as well, so a busy upload would stall the download alongside it.
    let (sender_tx, sender_rx) = mpsc::channel::<SenderMsg>(16);
    let (outcome_tx, mut sender_outcome) = oneshot::channel::<Result<()>>();
    let sender_task = tokio::spawn(async move {
        let _ = outcome_tx.send(pump_outbound(send_stream, outbound_rx, sender_rx).await);
    });
    let _sender_guard = AbortOnDrop(sender_task.abort_handle());

    let mut validate_deadline: Option<Instant> = None;
    if data_check {
        if sender_tx
            .send(SenderMsg::Capsule(data_probe(cfg.local_ipv4)))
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

    let mut probe_interval = tokio::time::interval(DATA_PROBE_RESEND);
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let keepalive_period = h2_keepalive_interval();
    let mut keepalive_interval = tokio::time::interval(keepalive_period);
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut awaiting_pong = false;
    let mut pong_deadline: Option<Instant> = None;
    let keepalive_timeout = h2_keepalive_timeout();

    loop {
        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if Instant::now() >= dl {
                    log::warn!(
                        "[h2] data-plane validation timed out; edge accepts control but drops traffic"
                    );
                    close_sender(&sender_tx, &mut sender_outcome).await;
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
                close_sender(&sender_tx, &mut sender_outcome).await;
                return Err(AetherError::Masque("h2 keepalive timeout".into()));
            }
        }

        tokio::select! {
            biased;

            _ = keepalive_interval.tick(), if ready_fired && !awaiting_pong => {
                match ping_pong.send_ping(h2::Ping::opaque()) {
                    Ok(()) => {
                        awaiting_pong = true;
                        pong_deadline = Some(Instant::now() + keepalive_timeout);
                        log::debug!("[h2] keepalive ping sent");
                    }
                    Err(e) => log::debug!("[h2] keepalive ping send failed: {e}"),
                }
            }

            pong = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                match pong {
                    Ok(_) => {
                        awaiting_pong = false;
                        pong_deadline = None;
                        log::debug!("[h2] keepalive pong received");
                    }
                    Err(e) => {
                        log::warn!("[h2] keepalive ping failed: {e}");
                        close_sender(&sender_tx, &mut sender_outcome).await;
                        return Err(AetherError::Masque(format!("h2 keepalive: {e}")));
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if sender_tx.try_send(SenderMsg::Capsule(data_probe(cfg.local_ipv4))).is_err() {
                    log::trace!("[h2] data-plane probe resend was dropped");
                }
            }

            _ = sleep_until_deadline(pong_deadline) => {}

            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(Control::Close) | None => {
                        close_sender(&sender_tx, &mut sender_outcome).await;
                        log_or_debug(quiet, "[h2] closing tunnel".to_string());
                        return Ok(());
                    }
                    Some(Control::Migrate) => {}
                }
            }

            outcome = &mut sender_outcome => {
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

            data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
                match data {
                    Some(Ok(chunk)) => {
                        let _ = recv_body.flow_control().release_capacity(chunk.len());
                        capsules.push(&chunk);
                        let got_data = drain_capsules(&mut capsules, &inbound_tx, &addr_tx);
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
                                if sender_tx
                                    .try_send(SenderMsg::Capsule(data_probe(cfg.local_ipv4)))
                                    .is_err()
                                {
                                    log::trace!("[h2] follow-up data-plane probe was dropped");
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        log::warn!("[h2] recv body error: {e}");
                        return Err(AetherError::Masque(format!("h2 body: {e}")));
                    }
                    None => {
                        log_or_debug(quiet, "[h2] server closed stream".to_string());
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Ends the request stream and waits briefly for the send task to get the
/// closing frame out before the connection is torn down.
async fn close_sender(
    sender_tx: &mpsc::Sender<SenderMsg>,
    outcome: &mut oneshot::Receiver<Result<()>>,
) {
    if sender_tx.send(SenderMsg::Finish).await.is_ok() {
        let _ = tokio::time::timeout(SENDER_CLOSE_GRACE, outcome).await;
    }
}

/// Owns the request stream and is the only thing that writes to it, so capsules
/// cannot interleave and a wait for send capacity costs nothing but upload.
async fn pump_outbound(
    mut send: h2::SendStream<Bytes>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    mut control_rx: mpsc::Receiver<SenderMsg>,
) -> Result<()> {
    let mut batch: Vec<u8> = Vec::with_capacity(H2_SEND_BATCH_BYTES);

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

                masque::append_datagram_capsule(&mut batch, &packet);

                // Anything already queued behind this packet rides along, so a
                // burst costs one frame rather than one frame per packet.
                while batch.len() < H2_SEND_BATCH_BYTES {
                    match outbound_rx.try_recv() {
                        Ok(next) => masque::append_datagram_capsule(&mut batch, &next),
                        Err(_) => break,
                    }
                }

                let framed = Bytes::copy_from_slice(&batch);
                batch.clear();
                send_capsule(&mut send, framed).await?;
            }
        }
    }
}

async fn send_capsule(send: &mut h2::SendStream<Bytes>, data: Bytes) -> Result<()> {
    let len = data.len();
    if len == 0 {
        return Ok(());
    }

    send.reserve_capacity(len);
    while send.capacity() < len {
        match futures::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(AetherError::Masque(format!("h2 capacity: {e}"))),
            None => return Err(AetherError::Masque("h2 stream closed".into())),
        }
    }

    send.send_data(data, false)
        .map_err(|e| AetherError::Masque(format!("h2 send_data: {e}")))?;
    Ok(())
}

fn drain_capsules(
    capsules: &mut CapsuleParser,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
) -> bool {
    let mut delivered = false;
    loop {
        match capsules.next_capsule() {
            Ok(Some(Capsule::Datagram(payload))) => {
                let pkt = match masque::strip_datagram_context(&payload) {
                    Some(inner) => inner,
                    None => {
                        log::trace!("[h2] discarding a datagram that is not an ip packet");
                        continue;
                    }
                };
                delivered = true;
                match inbound_tx.try_send(pkt) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        log::trace!("[h2] inbound queue full, dropping datagram");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return delivered,
                }
            }
            Ok(Some(Capsule::AddressAssign(addrs))) => {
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
            Ok(Some(Capsule::RouteAdvertisement(routes))) => {
                log::info!("[h2] received {} route advertisements", routes.len());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                log::trace!("[h2] capsule parse: {e}");
                break;
            }
        }
    }
    delivered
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

    #[test]
    fn only_a_handshake_turned_down_for_its_ech_config_is_made_again() {
        assert!(rejected_ech("TLS handshake failed [ECH_REJECTED]"));
        assert!(!rejected_ech("TLS handshake failed [WRONG_VERSION_NUMBER]"));
        assert!(!rejected_ech("unknown BoringSSL error"));
        assert!(!rejected_ech("the SSL session has been shut down"));
    }

    #[test]
    fn stage_plan_starts_at_learned_stage_and_covers_all_fallbacks() {
        reset_learned_fragment_stage();
        assert_eq!(stage_plan(0, 3), vec![0, 1, 2, 3]);
        assert_eq!(stage_plan(1, 3), vec![1, 0, 2, 3]);
        assert_eq!(stage_plan(3, 3), vec![3, 0, 1, 2]);
        assert_eq!(stage_plan(9, 2), vec![2, 0, 1]);

        let oob = stage_fragment_config(3, false, FragmentConfig::disabled());
        assert_eq!(oob.mode, FragmentMode::Oob);
        assert!(oob.enabled);
        let sni = stage_fragment_config(1, false, FragmentConfig::disabled());
        assert_eq!(sni.mode, FragmentMode::Tcp);
        assert!(sni.sni_split);

        assert_eq!(connect_stage_plan(0, 4, true, false), vec![0, 0]);
        assert_eq!(connect_stage_plan(2, 4, true, true), vec![0, 0]);
        assert_eq!(connect_stage_plan(0, 3, false, true), vec![0, 0, 1, 2, 3]);
        assert_eq!(connect_stage_plan(0, 3, false, false), vec![0, 1, 2, 3]);
    }
}
