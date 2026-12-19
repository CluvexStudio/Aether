use std::borrow::Borrow;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};

use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum SocksError {
    #[error("the {kind} listener cannot use {listen}: {reason}")]
    Bind {
        kind: String,
        listen: SocketAddr,
        reason: String,
    },
    #[error("the client did not finish the socks5 handshake in time")]
    HandshakeTimeout,
    #[error("unsupported socks command")]
    UnsupportedCommand,
    #[error("bad socks version")]
    BadVersion,
    #[error("bad greeting version")]
    BadGreeting,
    #[error("bad atyp")]
    BadAddressType,
    #[error("only connect and udp associate are carried on this listener")]
    NotCarried,
    #[error("{0} does not exist")]
    NoSuchName(String),
    #[error("no A or AAAA record for {0}")]
    NoRecord(String),
    #[error("dns timeout")]
    DnsTimeout,
    #[error("dns channel closed")]
    DnsClosed,
    #[error("dns timeout from {0}")]
    DnsTimeoutFrom(SocketAddr),
    #[error("{host}:{port}: {reason}")]
    Unreachable {
        host: String,
        port: u16,
        reason: String,
    },
    #[error("gateway {0} did not accept a connection")]
    GatewayNotAccepting(SocketAddr),
    #[error("gateway {0} did not answer in time")]
    GatewaySilent(SocketAddr),
    #[error("gateway {0} closed the connection")]
    GatewayClosed(SocketAddr),
    #[error("gateway {0} sent a malformed response")]
    GatewayMalformed(SocketAddr),
    #[error("gateway refused {authority}:{port} ({status})")]
    GatewayRefused {
        authority: String,
        port: u16,
        status: String,
    },
    #[error("gateway {0} sent an oversized response head")]
    GatewayOversized(SocketAddr),
}
use crate::netstack::{StackHandle, TcpSender, UdpSender};
use crate::routing::{Action, Host, RuleSet};

pub(crate) const VER: u8 = 0x05;
pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub(crate) const ATYP_V4: u8 = 0x01;
pub(crate) const ATYP_DOMAIN: u8 = 0x03;
pub(crate) const ATYP_V6: u8 = 0x04;
pub(crate) const REP_OK: u8 = 0x00;
const REP_GENERAL: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NOT_SUPPORTED: u8 = 0x07;

#[derive(Debug, Clone)]
enum Target {
    Ip(IpAddr),
    Domain(String),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Ip(ip) => write!(f, "{ip}"),
            Target::Domain(name) => write!(f, "{name}"),
        }
    }
}

static GATEWAY_PROXY: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();

pub fn set_gateway_proxy(address: &str) {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return;
    }
    match trimmed.parse::<SocketAddr>() {
        Ok(parsed) => {
            if GATEWAY_PROXY.set(parsed).is_ok() {
                log::info!(
                    "[+] gateway filtering active: http and https will traverse {parsed} inside the tunnel"
                );
            }
        }
        Err(_) => log::warn!("[-] ignoring malformed gateway proxy address {trimmed}"),
    }
}

fn routes() -> std::sync::Arc<RuleSet> {
    crate::routing::global()
}

pub(crate) fn routes_given() -> bool {
    !routes().is_empty()
}

fn host_of(target: &Target) -> Host<'_> {
    match target {
        Target::Domain(name) => Host::Domain(name.as_str()),
        Target::Ip(ip) => Host::Ip(*ip),
    }
}

fn gateway_proxy() -> Option<SocketAddr> {
    if !crate::proxy_guard::gateway_available() {
        return None;
    }
    GATEWAY_PROXY.get().copied()
}

fn retire_gateway(reason: &str) {
    crate::proxy_guard::gateway_mark_unhealthy(reason);
}

pub(crate) fn should_use_gateway(port: u16) -> bool {
    matches!(port, 80 | 443)
}

pub(crate) fn build_proxy_connect(target: &str, port: u16) -> Vec<u8> {
    let authority = if target.contains(':') && !target.starts_with('[') {
        format!("[{target}]:{port}")
    } else {
        format!("{target}:{port}")
    };

    format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {}\r\n\r\n",
        crate::consts::UA_REGISTER
    )
    .into_bytes()
}

pub(crate) fn proxy_connect_succeeded(head: &[u8]) -> Option<bool> {
    let text = String::from_utf8_lossy(head);
    let line_end = text.find("\r\n")?;
    let status = text[..line_end]
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((200..300).contains(&status))
}

pub(crate) fn warn_if_world_reachable(kind: &str, listen: SocketAddr) {
    if listen.ip().is_loopback() {
        return;
    }
    log::warn!(
        "[!] the {kind} listener is bound to {listen}, which is reachable from outside this machine. \
         It accepts every client without authentication, so anyone who can reach {listen} can send \
         traffic through your tunnel. Bind it to 127.0.0.1 unless you intend to share it."
    );
}

/// Where aether dials a listener of its own, or of Tor or Psiphon, bound on `bound`: there, but a
/// listener bound on every address (0.0.0.0 or ::) is dialled on the loopback address of its
/// family, which every system answers there; Windows refuses to connect to an unspecified address.
/// `bound` is the address the system gave, so a port 0 asked for is the port it picked.
pub fn dialable(bound: SocketAddr) -> SocketAddr {
    match bound.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), bound.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), bound.port())
        }
        _ => bound,
    }
}

/// Binds the `kind` of listener on `listen`, which the option `flag` sets, as the hint of a failed
/// bind says.
pub async fn bind_listener(kind: &str, listen: SocketAddr, flag: &str) -> Result<TcpListener> {
    TcpListener::bind(listen).await.map_err(|error| {
        AetherError::from(SocksError::Bind {
            kind: kind.to_string(),
            listen,
            reason: format!("{error}{}", bind_hint(&error, flag)),
        })
    })
}

fn bind_hint(error: &std::io::Error, flag: &str) -> String {
    match error.kind() {
        std::io::ErrorKind::AddrInUse => format!(
            "; another program already listens there, so stop it or choose another port with {flag}"
        ),
        std::io::ErrorKind::PermissionDenied if cfg!(windows) => format!(
            "; Windows reserves some port ranges for Hyper-V and WSL (see `netsh interface ipv4 show \
             excludedportrange protocol=tcp`), so choose a port outside them with {flag}"
        ),
        std::io::ErrorKind::PermissionDenied => {
            format!("; ports below 1024 need extra privileges, so choose a higher one with {flag}")
        }
        std::io::ErrorKind::AddrNotAvailable => {
            "; that address does not belong to this machine".to_string()
        }
        _ => String::new(),
    }
}

/// Serves socks5 clients of `listener` through `stack` until it fails or is dropped. The listener may
/// be one the caller holds beyond this serving (lent to it): it stays bound when the serving ends.
pub async fn serve<L: Borrow<TcpListener>>(listener: L, stack: StackHandle) -> Result<()> {
    let listen = listener.borrow().local_addr()?;
    log::info!("[+] socks5 server listening on {listen}");
    warn_if_world_reachable("socks5", listen);

    accept_clients(listener, "socks5", client_limit(), move |sock, peer| {
        let stack = stack.clone();
        async move {
            if let Err(e) = handle_client(sock, stack).await {
                log::debug!("socks client {peer} ended: {e}");
            }
        }
    })
    .await
}

pub(crate) async fn serve_own(listener: TcpListener, stack: StackHandle) -> Result<()> {
    accept_clients(listener, "socks5", client_limit(), move |sock, peer| {
        let stack = stack.clone();
        async move {
            if let Err(e) = carry_own(sock, stack).await {
                log::debug!("aether's own socks client {peer} ended: {e}");
            }
        }
    })
    .await
}

async fn carry_own(mut sock: TcpStream, stack: StackHandle) -> Result<()> {
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut sock))
        .await
        .map_err(|_| AetherError::from(SocksError::HandshakeTimeout))??;
    if cmd != CMD_CONNECT {
        reply(&mut sock, REP_NOT_SUPPORTED).await?;
        return Err(AetherError::from(SocksError::UnsupportedCommand));
    }
    let opened = match resolve(&stack, target).await {
        Ok(ip) => stack.open_tcp(SocketAddr::new(ip, port)).await,
        Err(e) => Err(e),
    };
    let (sender, from_stack) = match opened {
        Ok(conn) => conn.into_split(),
        Err(e) => {
            let _ = reply(&mut sock, REP_GENERAL).await;
            return Err(e);
        }
    };
    reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
    relay_tunneled(sock, sender, from_stack, half_close_linger()).await;
    Ok(())
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const ACCEPT_WARN_EVERY: Duration = Duration::from_secs(10);

fn client_limit() -> usize {
    if let Some(limit) = crate::settings::var("AETHER_MAX_CLIENTS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
    {
        return limit;
    }

    let by_tier = match crate::sysprofile::tuning().tier {
        crate::sysprofile::Tier::Low => 512,
        crate::sysprofile::Tier::Medium => 2048,
        crate::sysprofile::Tier::High => 8192,
    };

    match crate::sysprofile::open_file_limit() {
        Some(files) => by_tier.min((files.saturating_sub(64) / 2).max(32)),
        None => by_tier,
    }
}

async fn accept_reaping(
    listener: &TcpListener,
    clients: &mut tokio::task::JoinSet<()>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    while clients.try_join_next().is_some() {}
    loop {
        tokio::select! {
            biased;
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            res = listener.accept() => return res,
        }
    }
}

async fn accept_clients<L, F, Fut>(
    listener: L,
    kind: &'static str,
    max: usize,
    serve_one: F,
) -> Result<()>
where
    L: Borrow<TcpListener>,
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = listener.borrow();
    let limit = Arc::new(Semaphore::new(max));
    let mut clients = tokio::task::JoinSet::new();
    let mut last_accept_warning: Option<std::time::Instant> = None;
    let mut last_limit_warning: Option<std::time::Instant> = None;

    loop {
        if limit.available_permits() == 0 && due(&mut last_limit_warning, ACCEPT_WARN_EVERY) {
            log::warn!(
                "{kind}: {max} clients are connected, the most served at once; new ones wait \
                 until one finishes (AETHER_MAX_CLIENTS raises the limit)"
            );
        }

        tokio::select! {
            biased;
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            permit = Arc::clone(&limit).acquire_owned() => {
                let permit = permit.expect("the client limit is never closed");
                let (sock, peer) = match accept_reaping(listener, &mut clients).await {
                    Ok((_, peer)) if !crate::proxy_guard::client_allowed(peer.ip()) => {
                        log::debug!("{kind}: refused client {peer} (blocked by --allow-from)");
                        continue;
                    }
                    Ok(accepted) => accepted,
                    Err(error) => {
                        if let Some(delay) = accept_backoff(&error) {
                            if due(&mut last_accept_warning, ACCEPT_WARN_EVERY) {
                                log::warn!(
                                    "{kind} accept failed: {error}; the listener stays open and retries"
                                );
                            }
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        log::error!("{kind} listener cannot continue: {error}");
                        return Err(error.into());
                    }
                };
                enable_keepalive(&sock);
                let client = Box::pin(serve_one(sock, peer));
                clients.spawn(async move {
                    client.await;
                    drop(permit);
                });
            }
        }
    }
}

/// How long [`until_answered`] first waits for a reply: a socks5 server that is up answers at once.
const ANSWER_WAIT: Duration = Duration::from_secs(2);

/// How long each later greeting of [`until_answered`] may wait in the queue of a held listener.
const QUEUED_WAIT: Duration = Duration::from_secs(60);

/// Whether a socks5 server answers on `address` within `wait`: it takes the connection and accepts
/// the greeting, which offers no authentication, as the core's own server does. A listener that is
/// held but not served yet, as the core's own between two tunnels, takes the connection and says
/// nothing, so it does not count until it does; nor does a peer that sends back anything else, as
/// a connection to itself echoes the greeting.
pub(crate) async fn answers(address: SocketAddr, wait: Duration) -> bool {
    let greeting = async {
        let mut sock = TcpStream::connect(address).await.ok()?;
        sock.write_all(&[VER, 1, 0x00]).await.ok()?;
        let mut reply = [0u8; 2];
        sock.read_exact(&mut reply).await.ok()?;
        Some(reply == [VER, 0x00])
    };
    matches!(tokio::time::timeout(wait, greeting).await, Ok(Some(true)))
}

/// Waits until the socks5 server on `address` answers, and calls `waiting` once if it does not at
/// once. A held listener that no server takes yet keeps a greeting in its queue and has it answered
/// as soon as one does, so after the first look each greeting may wait there long: short ones, one
/// after another, would each leave a dead connection in that queue. Between two greetings that go
/// unanswered or are refused, it pauses for `pause`.
pub(crate) async fn until_answered(address: SocketAddr, pause: Duration, waiting: impl FnOnce()) {
    if answers(address, ANSWER_WAIT).await {
        return;
    }
    waiting();
    while !answers(address, QUEUED_WAIT).await {
        tokio::time::sleep(pause).await;
    }
}

/// Passes every client of `listener` on to `to`, byte for byte, until it fails or is aborted: a
/// proxy that listens on `to`, a port of its own choosing, is reached on `listener`'s address, which
/// the caller held before that proxy was up. A client `to` does not take is closed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ForwardMode {
    Raw,
    Socks5,
    Http,
}

fn forward_mode(kind: &str) -> ForwardMode {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("socks") {
        ForwardMode::Socks5
    } else if lower.contains("http") {
        ForwardMode::Http
    } else {
        ForwardMode::Raw
    }
}

async fn dial_upstream_socks5(
    proxy: SocketAddr,
    target: &Target,
    port: u16,
) -> std::result::Result<TcpStream, (Option<u8>, AetherError)> {
    let mut remote = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(proxy))
        .await
        .map_err(|_| (None, AetherError::from(SocksError::HandshakeTimeout)))?
        .map_err(|e| (None, AetherError::Io(e)))?;
    let _ = remote.set_nodelay(true);

    let io_err = |e| (Some(REP_GENERAL), AetherError::Io(e));
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        remote.write_all(&[VER, 0x01, 0x00]).await.map_err(io_err)?;
        let mut method = [0u8; 2];
        remote.read_exact(&mut method).await.map_err(io_err)?;
        if method[0] != VER || method[1] != 0x00 {
            return Err((
                None,
                AetherError::Other(format!(
                    "upstream socks5 {proxy} rejected no-auth greeting ({:?})",
                    method
                )),
            ));
        }

        let mut req = Vec::with_capacity(22);
        req.extend_from_slice(&[VER, CMD_CONNECT, 0x00]);
        match target {
            Target::Ip(IpAddr::V4(v4)) => {
                req.push(ATYP_V4);
                req.extend_from_slice(&v4.octets());
            }
            Target::Ip(IpAddr::V6(v6)) => {
                req.push(ATYP_V6);
                req.extend_from_slice(&v6.octets());
            }
            Target::Domain(name) => {
                let bytes = name.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err((
                        Some(REP_GENERAL),
                        AetherError::Other("invalid domain length for upstream socks5".into()),
                    ));
                }
                req.push(ATYP_DOMAIN);
                req.push(bytes.len() as u8);
                req.extend_from_slice(bytes);
            }
        }
        req.extend_from_slice(&port.to_be_bytes());
        remote.write_all(&req).await.map_err(io_err)?;

        let mut resp = [0u8; 4];
        remote.read_exact(&mut resp).await.map_err(io_err)?;
        if resp[0] != VER {
            return Err((
                Some(REP_GENERAL),
                AetherError::Other(format!("upstream socks5 {proxy} returned bad version")),
            ));
        }
        let drain_len = match resp[3] {
            ATYP_V4 => 4 + 2,
            ATYP_V6 => 16 + 2,
            ATYP_DOMAIN => {
                let mut len = [0u8; 1];
                remote.read_exact(&mut len).await.map_err(io_err)?;
                len[0] as usize + 2
            }
            atyp => {
                return Err((
                    Some(REP_GENERAL),
                    AetherError::Other(format!(
                        "upstream socks5 {proxy} returned unknown atyp {atyp}"
                    )),
                ));
            }
        };
        let mut sink = vec![0u8; drain_len];
        remote.read_exact(&mut sink).await.map_err(io_err)?;

        if resp[1] != REP_OK {
            return Err((
                Some(resp[1]),
                AetherError::Other(format!(
                    "upstream socks5 {proxy} refused connect (rep=0x{:02x})",
                    resp[1]
                )),
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| (Some(REP_GENERAL), AetherError::from(SocksError::HandshakeTimeout)))??;

    Ok(remote)
}

async fn handle_socks_forward(mut sock: TcpStream, to: SocketAddr, count: Count) -> Result<()> {
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut sock))
        .await
        .map_err(|_| AetherError::from(SocksError::HandshakeTimeout))??;

    if cmd != CMD_CONNECT {
        let _ = reply(&mut sock, REP_NOT_SUPPORTED).await;
        return Err(AetherError::from(SocksError::NotCarried));
    }

    let mut head: Vec<u8> = Vec::new();
    let mut replied = false;
    let mut named: Option<String> = None;

    if matches!(target, Target::Ip(_)) && sniff_enabled() && routes().has_domain_rules() {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
        replied = true;
        if !read_sniff_head(&mut sock, &mut head).await {
            return Ok(());
        }
        if !head.is_empty() {
            named = crate::sniff::hostname(&head);
        }
    }

    match decide_route(routes(), &target, named.as_deref(), port) {
        Action::Block => {
            log::debug!("[route] block chained socks5 {target}:{port}");
            if !replied {
                let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
            }
            return Ok(());
        }
        Action::Direct => {
            log::debug!("[route] direct chained socks5 {target}:{port}");
            return handle_direct(sock, target, port, head, replied).await;
        }
        Action::Proxy => {}
    }

    let mut remote = match dial_upstream_socks5(to, &target, port).await {
        Ok(remote) => remote,
        Err((rep, err)) => {
            if !replied {
                let _ = reply(&mut sock, rep.unwrap_or(REP_GENERAL)).await;
            }
            return Err(err);
        }
    };

    if !replied {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
    }
    if !head.is_empty() {
        remote.write_all(&head).await?;
    }
    relay_generic(sock, remote, half_close_linger(), count).await;
    Ok(())
}

async fn handle_http_forward(mut sock: TcpStream, to: SocketAddr, count: Count) -> Result<()> {
    let (head, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(&mut sock))
        .await
        .map_err(|_| {
            AetherError::Other("the client did not send a request head in time".into())
        })??;
    if crate::proxy_guard::has_bare_cr_or_lf(&head) {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(AetherError::Other(
            "http request head contained bare CR or LF".into(),
        ));
    }
    let text = String::from_utf8_lossy(&head).to_string();
    if crate::proxy_guard::has_http_smuggling_headers(&text) {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(AetherError::Other(
            "http request head rejected by request smuggling guard".into(),
        ));
    }
    let peer_ip = sock.peer_addr().ok().map(|a| a.ip());
    if let crate::proxy_guard::AuthPolicy::Required(ref cred) = crate::proxy_guard::auth_policy() {
        if peer_ip.is_some_and(crate::proxy_guard::auth_rate_limited) {
            let _ = sock
                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        if !cred.verify_http_proxy_auth(&text) {
            if let Some(ip) = peer_ip {
                crate::proxy_guard::auth_record_failure(ip);
            }
            let _ = sock
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"Aether\"\r\n\
                      Connection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        if let Some(ip) = peer_ip {
            crate::proxy_guard::auth_record_success(ip);
        }
    } else if matches!(crate::proxy_guard::auth_policy(), crate::proxy_guard::AuthPolicy::Invalid) {
        let _ = sock
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"Aether\"\r\n\
                  Connection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let first_line = text.split("\r\n").next().unwrap_or_default();
    let request = match parse_request_line(first_line) {
        Some(value) => value,
        None => {
            let _ = sock
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err(AetherError::Other(format!(
                "unsupported http proxy request: {first_line}"
            )));
        }
    };

    let target = match request.authority.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Domain(request.authority.clone()),
    };

    let mut connect_replied = false;
    let mut sniffed_head = Vec::new();
    let mut http_sniff_host: Option<String> = None;

    if request.rewritten.is_none()
        && matches!(target, Target::Ip(_))
        && sniff_enabled()
        && routes().has_domain_rules()
    {
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        connect_replied = true;
        sniffed_head.extend_from_slice(&early);
        if !read_sniff_head(&mut sock, &mut sniffed_head).await {
            return Ok(());
        }
        if !sniffed_head.is_empty() {
            http_sniff_host = crate::sniff::hostname(&sniffed_head);
        }
    } else if request.rewritten.is_some()
        && matches!(target, Target::Ip(_))
        && routes().has_domain_rules()
    {
        http_sniff_host = crate::sniff::hostname(&head);
    }

    match decide_route(routes(), &target, http_sniff_host.as_deref(), request.port) {
        Action::Block => {
            log::debug!(
                "[route] block chained http {}:{}",
                request.authority,
                request.port
            );
            if !connect_replied {
                let _ = sock
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    .await;
            }
            return Ok(());
        }
        Action::Direct => {
            log::debug!(
                "[route] direct chained http {}:{}",
                request.authority,
                request.port
            );
            if connect_replied {
                return handle_direct(sock, target, request.port, sniffed_head, true).await;
            }
            return relay_http_direct(sock, &request, &head, &early).await;
        }
        Action::Proxy => {}
    }

    let mut remote = match tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(to)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            if !connect_replied {
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
            }
            return Err(AetherError::Io(err));
        }
        Err(_) => {
            if !connect_replied {
                let _ = sock
                    .write_all(b"HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\n\r\n")
                    .await;
            }
            return Err(AetherError::from(SocksError::HandshakeTimeout));
        }
    };
    let _ = remote.set_nodelay(true);

    if connect_replied {
        let connect_req = build_proxy_connect(&request.authority, request.port);
        remote.write_all(&connect_req).await?;
        let (up_head, up_early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(&mut remote))
            .await
            .map_err(|_| AetherError::from(SocksError::HandshakeTimeout))??;
        if proxy_connect_succeeded(&up_head) != Some(true) {
            return Err(AetherError::Other(format!(
                "upstream http proxy {to} refused CONNECT {}:{}",
                request.authority, request.port
            )));
        }
        if !sniffed_head.is_empty() {
            remote.write_all(&sniffed_head).await?;
        }
        if !up_early.is_empty() {
            sock.write_all(&up_early).await?;
        }
    } else if request.rewritten.is_none() {
        let connect_req = build_proxy_connect(&request.authority, request.port);
        remote.write_all(&connect_req).await?;
        if !early.is_empty() {
            remote.write_all(&early).await?;
        }
    } else {
        // Strip Proxy-Authorization and force Connection: close so a keep-alive client cannot
        // smuggle a subsequent request for a different host past routing rules.
        let clean = forwarded_head(&format!("{first_line}\r\n"), &text);
        remote.write_all(clean.as_bytes()).await?;
        if !early.is_empty() {
            remote.write_all(&early).await?;
        }
    }

    relay_generic(sock, remote, half_close_linger(), count).await;
    Ok(())
}

pub(crate) async fn forward<L: Borrow<TcpListener>>(
    listener: L,
    kind: &'static str,
    to: SocketAddr,
    count: Count,
) -> Result<()> {
    let mode = forward_mode(kind);
    match crate::proxy_guard::auth_policy() {
        crate::proxy_guard::AuthPolicy::Invalid => {
            return Err(AetherError::Other(format!(
                "refusing {kind} forward with invalid --proxy-auth configuration"
            )));
        }
        crate::proxy_guard::AuthPolicy::Required(_) if mode == ForwardMode::Raw => {
            return Err(AetherError::Other(format!(
                "refusing raw {kind} forward while --proxy-auth is enabled"
            )));
        }
        _ => {}
    }
    warn_if_world_reachable(kind, listener.borrow().local_addr()?);
    accept_clients(
        listener,
        kind,
        client_limit(),
        move |sock, peer| async move {
            let needs_inspect = !routes().is_empty()
                || !matches!(
                    crate::proxy_guard::auth_policy(),
                    crate::proxy_guard::AuthPolicy::Disabled
                );
            if needs_inspect {
                match mode {
                    ForwardMode::Socks5 => {
                        if let Err(e) = handle_socks_forward(sock, to, count).await {
                            log::debug!("{kind} client {peer} ended: {e}");
                        }
                        return;
                    }
                    ForwardMode::Http => {
                        if let Err(e) = handle_http_forward(sock, to, count).await {
                            log::debug!("{kind} client {peer} ended: {e}");
                        }
                        return;
                    }
                    ForwardMode::Raw => {}
                }
            }
            match TcpStream::connect(to).await {
                Ok(remote) => relay_generic(sock, remote, half_close_linger(), count).await,
                Err(e) => log::debug!("{kind} client {peer}: {to} did not take it: {e}"),
            }
        },
    )
    .await
}

fn due(last: &mut Option<std::time::Instant>, every: Duration) -> bool {
    let now = std::time::Instant::now();
    if last.is_some_and(|at| now.duration_since(at) < every) {
        return false;
    }
    *last = Some(now);
    true
}

fn enable_keepalive(sock: &TcpStream) {
    let idle = crate::netstack::tcp_keepalive();
    let probes = socket2::TcpKeepalive::new().with_time(idle);
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    let probes =
        probes.with_interval((idle / 4).clamp(Duration::from_secs(5), Duration::from_secs(30)));
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    let probes = probes.with_retries(4);

    if let Err(error) = socket2::SockRef::from(sock).set_tcp_keepalive(&probes) {
        log::debug!("could not enable keep-alive on a connection: {error}");
    }
}

/// Whether an accept that failed with `error` leaves the listener usable, and how long to pause
/// before the next one: a client that went away, or failed while it waited to be taken, and a
/// process or system short of descriptors or buffers for a moment are retried; anything else means
/// the listener itself is broken.
pub fn accept_backoff(error: &std::io::Error) -> Option<std::time::Duration> {
    use std::io::ErrorKind;
    use std::time::Duration;

    if matches!(
        error.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::PermissionDenied
    ) {
        return Some(Duration::ZERO);
    }

    let code = error.raw_os_error()?;
    if out_of_resources(code) {
        return Some(Duration::from_millis(100));
    }
    failed_while_queued(code).then_some(Duration::ZERO)
}

/// Error codes of an accept for a process or system short of descriptors or buffers for a moment.
/// Windows' sockets report codes of their own, not the C runtime's.
fn out_of_resources(code: i32) -> bool {
    #[cfg(windows)]
    {
        // WSAEMFILE and WSAENOBUFS.
        matches!(code, 10024 | 10055)
    }
    #[cfg(not(windows))]
    {
        matches!(
            code,
            libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM
        )
    }
}

/// Error codes that Linux passes on from a connection that failed while it waited to be taken,
/// which accept(2) says to retry as it would EAGAIN: the listener itself is fine.
fn failed_while_queued(code: i32) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        matches!(
            code,
            libc::ENETDOWN
                | libc::EPROTO
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
                | libc::ENONET
                | libc::EHOSTUNREACH
                | libc::EOPNOTSUPP
                | libc::ENETUNREACH
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = code;
        false
    }
}

async fn handle_client(mut sock: TcpStream, stack: StackHandle) -> Result<()> {
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut sock))
        .await
        .map_err(|_| AetherError::from(SocksError::HandshakeTimeout))??;

    match cmd {
        CMD_CONNECT => handle_connect(sock, stack, target, port).await,
        CMD_UDP_ASSOCIATE => handle_udp_associate(sock, stack, target).await,
        _ => {
            reply(&mut sock, REP_NOT_SUPPORTED).await?;
            Err(AetherError::from(SocksError::UnsupportedCommand))
        }
    }
}

async fn read_request(sock: &mut TcpStream) -> Result<(u8, Target, u16)> {
    handshake(sock).await?;

    let mut head = [0u8; 4];
    sock.read_exact(&mut head).await?;
    if head[0] != VER {
        return Err(AetherError::from(SocksError::BadVersion));
    }

    let (target, port) = read_target(sock, head[3]).await?;
    Ok((head[1], target, port))
}

async fn handshake(sock: &mut TcpStream) -> Result<()> {
    let mut prefix = [0u8; 2];
    sock.read_exact(&mut prefix).await?;
    if prefix[0] != VER {
        return Err(AetherError::from(SocksError::BadGreeting));
    }
    let nmethods = prefix[1] as usize;
    if nmethods == 0 {
        let _ = sock.write_all(&[VER, 0xff]).await;
        return Err(AetherError::from(SocksError::BadGreeting));
    }
    let mut methods = vec![0u8; nmethods];
    sock.read_exact(&mut methods).await?;
    match crate::proxy_guard::auth_policy() {
        crate::proxy_guard::AuthPolicy::Invalid => {
            let _ = sock.write_all(&[VER, 0xff]).await;
            return Err(AetherError::from(SocksError::BadGreeting));
        }
        crate::proxy_guard::AuthPolicy::Required(cred) => {
            let peer_ip = sock.peer_addr().ok().map(|a| a.ip());
            if peer_ip.is_some_and(crate::proxy_guard::auth_rate_limited) {
                let _ = sock.write_all(&[VER, 0xff]).await;
                return Err(AetherError::from(SocksError::BadGreeting));
            }
            if !methods.contains(&0x02) {
                let _ = sock.write_all(&[VER, 0xff]).await;
                return Err(AetherError::from(SocksError::BadGreeting));
            }
            sock.write_all(&[VER, 0x02]).await?;
            let mut auth_head = [0u8; 2];
            sock.read_exact(&mut auth_head).await?;
            if auth_head[0] != 0x01 {
                let _ = sock.write_all(&[0x01, 0x01]).await;
                return Err(AetherError::from(SocksError::BadGreeting));
            }
            let mut user = vec![0u8; auth_head[1] as usize];
            sock.read_exact(&mut user).await?;
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await?;
            let mut pass = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut pass).await?;
            if !cred.verify(&user, &pass) {
                if let Some(ip) = peer_ip {
                    crate::proxy_guard::auth_record_failure(ip);
                }
                let _ = sock.write_all(&[0x01, 0x01]).await;
                return Err(AetherError::from(SocksError::BadGreeting));
            }
            if let Some(ip) = peer_ip {
                crate::proxy_guard::auth_record_success(ip);
            }
            sock.write_all(&[0x01, 0x00]).await?;
            return Ok(());
        }
        crate::proxy_guard::AuthPolicy::Disabled => {}
    }
    if !methods.contains(&0x00) {
        let _ = sock.write_all(&[VER, 0xff]).await;
        return Err(AetherError::from(SocksError::BadGreeting));
    }
    sock.write_all(&[VER, 0x00]).await?;
    Ok(())
}

async fn read_target(sock: &mut TcpStream, atyp: u8) -> Result<(Target, u16)> {
    let target = match atyp {
        ATYP_V4 => {
            let mut b = [0u8; 4];
            sock.read_exact(&mut b).await?;
            Target::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        ATYP_V6 => {
            let mut b = [0u8; 16];
            sock.read_exact(&mut b).await?;
            Target::Ip(IpAddr::V6(b.into()))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            sock.read_exact(&mut name).await?;
            let valid = crate::proxy_guard::validate_target_domain(&name)
                .ok_or_else(|| AetherError::from(SocksError::BadAddressType))?;
            Target::Domain(valid)
        }
        _ => return Err(AetherError::from(SocksError::BadAddressType)),
    };

    let mut port = [0u8; 2];
    sock.read_exact(&mut port).await?;
    Ok((target, u16::from_be_bytes(port)))
}

async fn reply(sock: &mut TcpStream, code: u8) -> Result<()> {
    sock.write_all(&[VER, code, 0x00, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}

async fn refuse(sock: &mut TcpStream, replied: bool, code: u8) {
    if !replied {
        let _ = reply(sock, code).await;
    }
}

async fn reply_bound(sock: &mut TcpStream, bound: SocketAddr) -> Result<()> {
    let mut buf = vec![VER, REP_OK, 0x00];
    match bound.ip() {
        IpAddr::V4(v4) => {
            buf.push(ATYP_V4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(ATYP_V6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&bound.port().to_be_bytes());
    sock.write_all(&buf).await?;
    Ok(())
}

async fn resolve(stack: &StackHandle, target: Target) -> Result<IpAddr> {
    match target {
        Target::Ip(ip) => Ok(ip),
        Target::Domain(name) => {
            if let Ok(ip) = name.parse::<IpAddr>() {
                return Ok(ip);
            }
            dns_resolve(stack, &name).await
        }
    }
}

pub(crate) async fn dns_resolve(stack: &StackHandle, name: &str) -> Result<IpAddr> {
    let udp = stack.open_udp().await?;
    let (sender, mut from_stack) = udp.into_split();
    let outcome = resolve_preferring_v4(&sender, &mut from_stack, name).await;
    sender.close().await;
    outcome
}

async fn resolve_preferring_v4(
    sender: &UdpSender,
    from_stack: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    name: &str,
) -> Result<IpAddr> {
    match dns_exchange(sender, from_stack, name, QTYPE_A).await? {
        DnsAnswer::Found(ip) => Ok(ip),
        DnsAnswer::NoSuchName => Err(AetherError::from(SocksError::NoSuchName(name.to_string()))),
        DnsAnswer::NoRecord => match dns_exchange(sender, from_stack, name, QTYPE_AAAA).await? {
            DnsAnswer::Found(ip) => Ok(ip),
            _ => Err(AetherError::from(SocksError::NoRecord(name.to_string()))),
        },
    }
}

enum DnsAnswer {
    Found(IpAddr),
    NoRecord,
    NoSuchName,
}

pub(crate) fn resolver_addresses() -> Vec<SocketAddr> {
    let configured = crate::settings::var("AETHER_DNS").unwrap_or_default();
    let mut servers: Vec<SocketAddr> = Vec::new();

    for token in configured.split([',', ' ', ';']) {
        let entry = token.trim();
        if entry.is_empty() {
            continue;
        }
        let parsed = entry.parse::<SocketAddr>().ok().or_else(|| {
            entry
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, 53))
        });
        if let Some(server) = parsed {
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }

    if servers.is_empty() {
        servers.push("1.1.1.1:53".parse().unwrap());
        servers.push("1.0.0.1:53".parse().unwrap());
    }
    servers
}

async fn dns_exchange(
    sender: &UdpSender,
    from_stack: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    name: &str,
    qtype: u16,
) -> Result<DnsAnswer> {
    let mut last = AetherError::from(SocksError::DnsTimeout);

    for server in resolver_addresses() {
        let (query, id) = crate::dns::build_query(name, qtype);
        if let Err(error) = sender.send_to(server, query).await {
            last = error;
            continue;
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        loop {
            let resp = match tokio::time::timeout_at(deadline, from_stack.recv()).await {
                Ok(Some(resp)) => resp,
                Ok(None) => return Err(AetherError::from(SocksError::DnsClosed)),
                Err(_) => {
                    last = AetherError::from(SocksError::DnsTimeoutFrom(server));
                    break;
                }
            };

            if !dns_response_matches(&resp.1, id, name, qtype) {
                continue;
            }
            if let Some(ip) = parse_dns_answer(&resp.1, qtype) {
                return Ok(DnsAnswer::Found(ip));
            }
            if dns_rcode(&resp.1) == Some(RCODE_NXDOMAIN) {
                return Ok(DnsAnswer::NoSuchName);
            }
            return Ok(DnsAnswer::NoRecord);
        }
    }

    Err(last)
}

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const RCODE_NXDOMAIN: u8 = 3;

fn dns_rcode(resp: &[u8]) -> Option<u8> {
    resp.get(3).map(|flags| flags & 0x0f)
}

pub(crate) fn dns_response_matches(
    resp: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> bool {
    if resp.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != expected_id {
        return false;
    }
    if resp[2] & 0x80 == 0 {
        return false;
    }
    if u16::from_be_bytes([resp[4], resp[5]]) != 1 {
        return false;
    }

    let mut pos = 12;
    for label in expected_name.split('.') {
        if label.is_empty() {
            continue;
        }
        let len = match resp.get(pos) {
            Some(value) => *value as usize,
            None => return false,
        };
        if len != label.len() {
            return false;
        }
        pos += 1;
        let end = match pos.checked_add(len) {
            Some(value) if value <= resp.len() => value,
            _ => return false,
        };
        if !resp[pos..end].eq_ignore_ascii_case(label.as_bytes()) {
            return false;
        }
        pos = end;
    }

    if resp.get(pos) != Some(&0) {
        return false;
    }
    pos += 1;

    if pos + 4 > resp.len() {
        return false;
    }
    u16::from_be_bytes([resp[pos], resp[pos + 1]]) == expected_qtype
}

fn parse_dns_answer(resp: &[u8], qtype: u16) -> Option<IpAddr> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;

    for _ in 0..qd {
        pos = skip_name(resp, pos)?;
        pos = pos.checked_add(4)?;
    }

    for _ in 0..an {
        pos = skip_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return None;
        }
        if rtype == qtype && qtype == QTYPE_A && rdlen == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            )));
        }
        if rtype == qtype && qtype == QTYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[pos..pos + 16]);
            return Some(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }
    None
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len & 0xc0 == 0xc0 {
            return Some(pos + 2);
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + len as usize;
    }
}

fn decide_route(
    set: impl std::ops::Deref<Target = RuleSet>,
    target: &Target,
    sniffed: Option<&str>,
    port: u16,
) -> Action {
    set.decide_with_sniff(
        host_of(target),
        sniffed,
        port,
        Some(crate::routing::TransportProto::Tcp),
    )
}

fn sniff_enabled() -> bool {
    !matches!(
        crate::settings::var("AETHER_ROUTE_SNIFF").as_deref(),
        Ok("0") | Ok("off") | Ok("false")
    )
}

fn sniff_window() -> Duration {
    let ms = crate::settings::var("AETHER_ROUTE_SNIFF_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|&value| value > 0)
        .unwrap_or(400);
    Duration::from_millis(ms)
}

async fn read_sniff_head(sock: &mut TcpStream, head: &mut Vec<u8>) -> bool {
    let deadline = tokio::time::Instant::now() + sniff_window();
    let mut scratch = [0u8; 2048];
    loop {
        if !head.is_empty()
            && crate::sniff::stream_read_state(head) == crate::sniff::StreamReadState::Ready
        {
            return true;
        }
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return true;
        }
        let max_read = (crate::sniff::PEEK_BUDGET.saturating_sub(head.len())).min(scratch.len());
        if max_read == 0 {
            return true;
        }
        match tokio::time::timeout(remain, sock.read(&mut scratch[..max_read])).await {
            Ok(Ok(0)) | Ok(Err(_)) => return !head.is_empty(),
            Ok(Ok(read)) => {
                head.extend_from_slice(&scratch[..read]);
                if crate::sniff::stream_read_state(head) == crate::sniff::StreamReadState::Ready {
                    return true;
                }
            }
            Err(_) => return true,
        }
    }
}

struct Admitted {
    sock: TcpStream,
    head: Vec<u8>,
    replied: bool,
}

async fn admit(mut sock: TcpStream, target: &Target, port: u16) -> Result<Option<Admitted>> {
    let mut head = Vec::new();
    let mut replied = false;
    let mut named: Option<String> = None;

    if matches!(target, Target::Ip(_)) && sniff_enabled() && routes().has_domain_rules() {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
        replied = true;

        if !read_sniff_head(&mut sock, &mut head).await {
            return Ok(None);
        }

        if head.is_empty() {
            log::trace!("[route] {target}:{port} sent nothing to read a name from");
        } else {
            named = crate::sniff::hostname(&head);
            if let Some(name) = &named {
                log::debug!("[route] {target}:{port} announced itself as {name}");
            }
        }
    }

    match decide_route(routes(), target, named.as_deref(), port) {
        Action::Block => {
            log::debug!("[route] block tcp {target}:{port}");
            if !replied {
                let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
            }
            return Ok(None);
        }
        Action::Direct => {
            log::debug!("[route] direct tcp {target}:{port}");
            handle_direct(sock, target.clone(), port, head, replied).await?;
            return Ok(None);
        }
        Action::Proxy => {}
    }

    Ok(Some(Admitted {
        sock,
        head,
        replied,
    }))
}

async fn handle_connect(
    sock: TcpStream,
    stack: StackHandle,
    target: Target,
    port: u16,
) -> Result<()> {
    let Some(Admitted {
        mut sock,
        head,
        replied,
    }) = admit(sock, &target, port).await?
    else {
        return Ok(());
    };

    let via_gateway = gateway_proxy().filter(|_| should_use_gateway(port));

    let conn = match via_gateway {
        Some(proxy) => {
            let authority = match &target {
                Target::Domain(name) => name.clone(),
                Target::Ip(ip) => ip.to_string(),
            };
            match open_through_gateway(&stack, proxy, &authority, port).await {
                Ok(conn) => {
                    crate::proxy_guard::gateway_mark_healthy();
                    conn
                }
                Err(refused @ AetherError::Socks(SocksError::GatewayRefused { .. })) => {
                    refuse(&mut sock, replied, REP_NOT_ALLOWED).await;
                    return Err(refused);
                }
                Err(AetherError::Socks(SocksError::GatewayNotAccepting(addr))) => {
                    retire_gateway(&SocksError::GatewayNotAccepting(addr).to_string());
                    let ip = match resolve(&stack, target).await {
                        Ok(ip) => ip,
                        Err(e) => {
                            refuse(&mut sock, replied, REP_GENERAL).await;
                            return Err(e);
                        }
                    };
                    if routes().decide_resolved_ip(
                        ip,
                        port,
                        Some(crate::routing::TransportProto::Tcp),
                    ) == Action::Block
                    {
                        log::debug!("[route] block resolved tcp {ip}:{port}");
                        if !replied {
                            let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
                        }
                        return Ok(());
                    }
                    let dst = SocketAddr::new(ip, port);
                    match stack.open_tcp(dst).await {
                        Ok(c) => {
                            let (sender, from_stack) = c.into_split();
                            (sender, from_stack, Vec::new())
                        }
                        Err(e) => {
                            refuse(&mut sock, replied, REP_GENERAL).await;
                            return Err(e);
                        }
                    }
                }
                Err(e) => {
                    if !replied {
                        let _ = reply(&mut sock, REP_GENERAL).await;
                    }
                    return Err(e);
                }
            }
        }
        None => {
            let ip = match resolve(&stack, target).await {
                Ok(ip) => ip,
                Err(e) => {
                    refuse(&mut sock, replied, REP_GENERAL).await;
                    return Err(e);
                }
            };
            if routes().decide_resolved_ip(
                ip,
                port,
                Some(crate::routing::TransportProto::Tcp),
            ) == Action::Block
            {
                log::debug!("[route] block resolved tcp {ip}:{port}");
                if !replied {
                    let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
                }
                return Ok(());
            }

            let dst = SocketAddr::new(ip, port);
            match stack.open_tcp(dst).await {
                Ok(c) => {
                    let (sender, from_stack) = c.into_split();
                    (sender, from_stack, Vec::new())
                }
                Err(e) => {
                    refuse(&mut sock, replied, REP_GENERAL).await;
                    return Err(e);
                }
            }
        }
    };

    if !replied {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
    }

    let (sender, from_stack, leftover) = conn;

    if !head.is_empty() && sender.send(head).await.is_err() {
        return Ok(());
    }

    if !leftover.is_empty() && sock.write_all(&leftover).await.is_err() {
        return Ok(());
    }

    relay_tunneled(sock, sender, from_stack, half_close_linger()).await;
    Ok(())
}

pub(crate) async fn serve_connector<F, Fut, S>(
    listener: TcpListener,
    kind: &'static str,
    rules: bool,
    count: Count,
    connect: F,
) -> Result<()>
where
    F: Fn(String, u16) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = std::io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let listen = listener.local_addr()?;
    log::info!("[+] {kind} listening on {listen}");
    warn_if_world_reachable(kind, listen);

    accept_clients(listener, kind, client_limit(), move |sock, peer| {
        let connect = connect.clone();
        async move {
            if let Err(e) = serve_one_through(sock, rules, count, connect).await {
                log::debug!("{kind} client {peer} ended: {e}");
            }
        }
    })
    .await
}

async fn serve_one_through<F, Fut, S>(
    mut sock: TcpStream,
    rules: bool,
    count: Count,
    connect: F,
) -> Result<()>
where
    F: Fn(String, u16) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = std::io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut sock))
        .await
        .map_err(|_| AetherError::from(SocksError::HandshakeTimeout))??;

    if cmd == CMD_UDP_ASSOCIATE {
        return handle_udp_over_connector(sock, rules, connect, target).await;
    }

    if cmd != CMD_CONNECT {
        let _ = reply(&mut sock, REP_NOT_SUPPORTED).await;
        return Err(AetherError::from(SocksError::NotCarried));
    }

    let admitted = if rules {
        admit(sock, &target, port).await?
    } else {
        Some(Admitted {
            sock,
            head: Vec::new(),
            replied: false,
        })
    };
    let Some(Admitted {
        mut sock,
        head,
        replied,
    }) = admitted
    else {
        return Ok(());
    };

    let host = match &target {
        Target::Domain(name) => name.clone(),
        Target::Ip(ip) => ip.to_string(),
    };

    match connect(host.clone(), port).await {
        Ok(mut remote) => {
            if !replied {
                reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
            }
            if !head.is_empty() {
                remote.write_all(&head).await?;
                remote.flush().await?;
            }
            relay_generic(sock, remote, half_close_linger(), count).await;
            Ok(())
        }
        Err(error) => {
            refuse(&mut sock, replied, REP_GENERAL).await;
            Err(AetherError::from(SocksError::Unreachable {
                host: host.to_string(),
                port,
                reason: error.to_string(),
            }))
        }
    }
}

const DNS_PORT: u16 = 53;
const DNS_OVER_TCP_TIMEOUT: Duration = Duration::from_secs(20);
const DNS_MAX_IN_FLIGHT: usize = 32;

async fn dns_over_stream<S>(mut stream: S, query: Vec<u8>) -> std::io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    if query.len() > u16::MAX as usize {
        return Err(std::io::Error::other("dns query is too long to frame"));
    }

    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await?;
    stream.flush().await?;

    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}

async fn handle_udp_over_connector<F, Fut, S>(
    mut sock: TcpStream,
    rules: bool,
    connect: F,
    requested: Target,
) -> Result<()>
where
    F: Fn(String, u16) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = std::io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let control_peer = sock.peer_addr()?;
    let expected_ip = expected_udp_source(control_peer, &requested);
    if !crate::proxy_guard::client_allowed(expected_ip) {
        let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
        return Ok(());
    }
    let relay = UdpSocket::bind(udp_relay_address(&sock)?).await?;
    crate::proxy_guard::disable_udp_connreset(&relay);
    let relay_addr = relay.local_addr()?;
    reply_bound(&mut sock, relay_addr).await?;

    let direct_relay = crate::egress::udp_bind("0.0.0.0:0".parse().expect("a wildcard address"))?;
    let (answers_tx, mut answers_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
    let in_flight = Arc::new(Semaphore::new(DNS_MAX_IN_FLIGHT));

    let mut client: Option<SocketAddr> = None;
    let mut refused: u64 = 0;
    let mut dropped_udp: u64 = 0;
    let mut cbuf = vec![0u8; 65535];
    let mut dbuf = vec![0u8; 65535];
    let mut ctrl = [0u8; 256];

    loop {
        tokio::select! {
            r = relay.recv_from(&mut cbuf) => {
                let (n, from) = match r { Ok(v) => v, Err(_) => break };
                if !udp_source_allowed(expected_ip, client, from) {
                    refused += 1;
                    if refused == 1 || refused.is_multiple_of(64) {
                        log::warn!(
                            "[-] udp relay {relay_addr} dropped a datagram from {from}; \
                             this association only serves {expected_ip} (refused={refused})"
                        );
                    }
                    continue;
                }
                if client.is_none() {
                    log::debug!("udp relay {relay_addr} latched to client {from}");
                    client = Some(from);
                }

                let Some((dst, (dst_port, payload))) = parse_udp_request(&cbuf[..n]) else {
                    continue;
                };

                let action = if rules {
                    routes().decide(host_of(&dst), dst_port)
                } else {
                    Action::Proxy
                };
                match action {
                    Action::Block => {
                        log::debug!("[route] block udp {dst}:{dst_port}");
                        continue;
                    }
                    Action::Direct => {
                        send_udp_direct(&direct_relay, &dst, dst_port, &payload, control_peer.ip()).await;
                        continue;
                    }
                    Action::Proxy => {}
                }

                if dst_port != DNS_PORT {
                    dropped_udp += 1;
                    if dropped_udp == 1 || dropped_udp.is_multiple_of(64) {
                        log::debug!(
                            "[-] udp to {dst}:{dst_port} cannot be carried: this listener \
                             reaches the internet over tcp only (dropped={dropped_udp})"
                        );
                    }
                    continue;
                }

                let resolver = match dst {
                    Target::Ip(ip) => SocketAddr::new(ip, dst_port),
                    Target::Domain(name) => {
                        log::debug!("[-] dns resolver given as the name {name}; give an address instead");
                        continue;
                    }
                };

                let permit = match in_flight.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        log::debug!("[-] too many dns lookups are already in flight; dropping one");
                        continue;
                    }
                };

                let connect = connect.clone();
                let answers_tx = answers_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let exchange = async {
                        let stream = connect(resolver.ip().to_string(), resolver.port()).await?;
                        dns_over_stream(stream, payload).await
                    };
                    match tokio::time::timeout(DNS_OVER_TCP_TIMEOUT, exchange).await {
                        Ok(Ok(answer)) => {
                            let _ = answers_tx.send((resolver, answer)).await;
                        }
                        Ok(Err(e)) => log::debug!("dns over tcp to {resolver} failed: {e}"),
                        Err(_) => log::debug!("dns over tcp to {resolver} timed out"),
                    }
                });
            }

            maybe = answers_rx.recv() => {
                let Some((src, answer)) = maybe else { break };
                if let Some(c) = client {
                    let pkt = build_udp_reply(src, &answer);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }

            r = direct_relay.recv_from(&mut dbuf) => {
                let Ok((n, from)) = r else { continue };
                if let Some(c) = client {
                    let pkt = build_udp_reply(from, &dbuf[..n]);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }

            r = sock.read(&mut ctrl) => {
                match r { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
        }
    }

    Ok(())
}

pub(crate) async fn relay_generic<A, B>(client: A, remote: B, linger: Duration, count: Count)
where
    A: AsyncRead + AsyncWrite + Send + Unpin,
    B: AsyncRead + AsyncWrite + Send + Unpin,
{
    let (mut client_rd, mut client_wr) = tokio::io::split(client);
    let (mut remote_rd, mut remote_wr) = tokio::io::split(remote);
    let activity = Activity::new();
    let (up, down) = match count {
        Count::Here => (Way::Up, Way::Down),
        Count::FurtherOn => (Way::Uncounted, Way::Uncounted),
    };

    let upload = async {
        let _ = pump(&mut client_rd, &mut remote_wr, &activity, up).await;
        let _ = remote_wr.shutdown().await;
    };

    let download = async {
        if pump(&mut remote_rd, &mut client_wr, &activity, down)
            .await
            .is_ok()
        {
            let _ = client_wr.shutdown().await;
        }
    };

    relay_halves(upload, download, &activity, linger).await;
}

const RELAY_CHUNK: usize = 16384;

pub(crate) fn half_close_linger() -> Duration {
    let secs = crate::settings::var("AETHER_HALF_CLOSE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(30);
    Duration::from_secs(secs)
}

struct Activity {
    started: tokio::time::Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            started: tokio::time::Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_ms.store(elapsed, Ordering::Relaxed);
    }

    fn quiet_until(&self, idle: Duration) -> tokio::time::Instant {
        self.started + Duration::from_millis(self.last_ms.load(Ordering::Relaxed)) + idle
    }
}

async fn relay_halves<U, D>(upload: U, download: D, activity: &Activity, linger: Duration)
where
    U: Future<Output = ()>,
    D: Future<Output = ()>,
{
    tokio::pin!(upload);
    tokio::pin!(download);

    tokio::select! {
        _ = &mut download => return,
        _ = &mut upload => {}
    }

    activity.touch();
    loop {
        tokio::select! {
            _ = &mut download => return,
            _ = tokio::time::sleep_until(activity.quiet_until(linger)) => {
                if activity.quiet_until(linger) <= tokio::time::Instant::now() {
                    return;
                }
            }
        }
    }
}

pub(crate) async fn relay_tunneled(
    sock: TcpStream,
    sender: TcpSender,
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    linger: Duration,
) {
    let (mut rd, mut wr) = sock.into_split();
    let activity = Activity::new();

    let upload = async {
        let mut buf = vec![0u8; RELAY_CHUNK];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sender.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                    crate::stats::add_up(n);
                    activity.touch();
                }
            }
        }
        sender.close().await;
    };

    let download = async {
        while let Some(chunk) = from_stack.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                return;
            }
            crate::stats::add_down(chunk.len());
            activity.touch();
        }
        let _ = wr.shutdown().await;
    };

    relay_halves(upload, download, &activity, linger).await;
}

async fn relay_direct(client: TcpStream, remote: TcpStream, linger: Duration) {
    let (mut client_rd, mut client_wr) = client.into_split();
    let (mut remote_rd, mut remote_wr) = remote.into_split();
    let activity = Activity::new();

    let upload = async {
        let _ = pump(&mut client_rd, &mut remote_wr, &activity, Way::Up).await;
        let _ = remote_wr.shutdown().await;
    };

    let download = async {
        if pump(&mut remote_rd, &mut client_wr, &activity, Way::Down)
            .await
            .is_ok()
        {
            let _ = client_wr.shutdown().await;
        }
    };

    relay_halves(upload, download, &activity, linger).await;
}

#[derive(Clone, Copy)]
pub(crate) enum Count {
    Here,
    FurtherOn,
}

/// The traffic total that the bytes a pump moves count toward.
#[derive(Clone, Copy)]
enum Way {
    Up,
    Down,
    /// None: they are counted elsewhere.
    Uncounted,
}

async fn pump<R, W>(from: &mut R, to: &mut W, activity: &Activity, way: Way) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_CHUNK];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        match way {
            Way::Up => crate::stats::add_up(n),
            Way::Down => crate::stats::add_down(n),
            Way::Uncounted => {}
        }
        activity.touch();
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    crate::proxy_guard::canonical_ip(ip)
}

fn udp_relay_address(sock: &TcpStream) -> std::io::Result<SocketAddr> {
    let mut reached = sock.local_addr()?;
    if let IpAddr::V4(v4) = normalize_ip(reached.ip()) {
        reached = SocketAddr::new(v4.into(), 0);
    }
    reached.set_port(0);
    Ok(reached)
}

fn expected_udp_source(control_peer: SocketAddr, requested: &Target) -> IpAddr {
    match requested {
        Target::Ip(ip) if !ip.is_unspecified() => normalize_ip(*ip),
        _ => normalize_ip(control_peer.ip()),
    }
}

fn udp_source_allowed(expected_ip: IpAddr, latched: Option<SocketAddr>, from: SocketAddr) -> bool {
    match latched {
        Some(known) => known == from,
        None => normalize_ip(from.ip()) == normalize_ip(expected_ip),
    }
}

async fn handle_direct(
    mut sock: TcpStream,
    target: Target,
    port: u16,
    head: Vec<u8>,
    replied: bool,
) -> Result<()> {
    let host = match &target {
        Target::Domain(name) => name.clone(),
        Target::Ip(ip) => ip.to_string(),
    };
    let client = sock.peer_addr()?.ip();

    let mut upstream =
        match tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, connect_direct(&host, port, client))
            .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                log::debug!("[route] direct connect to {host}:{port} failed: {error}");
                if !replied {
                    let code = if error.kind() == std::io::ErrorKind::PermissionDenied {
                        REP_NOT_ALLOWED
                    } else {
                        REP_GENERAL
                    };
                    let _ = reply(&mut sock, code).await;
                }
                return Ok(());
            }
            Err(_) => {
                log::debug!("[route] direct connect to {host}:{port} timed out");
                if !replied {
                    let _ = reply(&mut sock, REP_GENERAL).await;
                }
                return Ok(());
            }
        };

    if !head.is_empty() && upstream.write_all(&head).await.is_err() {
        return Ok(());
    }

    if !replied {
        reply_bound(&mut sock, "0.0.0.0:0".parse().unwrap()).await?;
    }

    relay_direct(sock, upstream, half_close_linger()).await;
    Ok(())
}

const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn direct_target_allowed(client: IpAddr, address: IpAddr) -> bool {
    let address = normalize_ip(address);
    if address.is_loopback()
        || address.is_unspecified()
        || crate::proxy_guard::is_link_local_or_metadata(address)
    {
        return normalize_ip(client).is_loopback();
    }
    true
}

async fn connect_direct(host: &str, port: u16, client: IpAddr) -> std::io::Result<TcpStream> {
    let mut last_error = None;
    for address in tokio::net::lookup_host((host, port)).await? {
        if !direct_target_allowed(client, address.ip()) {
            last_error = Some(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{address} is this machine's own loopback, which only local clients may reach"
                ),
            ));
            continue;
        }
        if routes().decide_resolved_ip(
            address.ip(),
            port,
            Some(crate::routing::TransportProto::Tcp),
        ) == Action::Block
        {
            last_error = Some(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{address} is blocked by routing rules"),
            ));
            continue;
        }
        match crate::egress::tcp_connect(address).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                enable_keepalive(&stream);
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{host} did not resolve to any address"),
        )
    }))
}

const GATEWAY_HEAD_LIMIT: usize = 8192;
const GATEWAY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

type GatewayChannel = (TcpSender, mpsc::Receiver<Vec<u8>>, Vec<u8>);

pub(crate) fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

async fn open_through_gateway(
    stack: &StackHandle,
    proxy: SocketAddr,
    authority: &str,
    port: u16,
) -> Result<GatewayChannel> {
    if crate::proxy_guard::validate_target_domain(authority.as_bytes()).is_none() {
        return Err(AetherError::from(SocksError::GatewayRefused {
            authority: authority.to_string(),
            port,
            status: "invalid authority".to_string(),
        }));
    }
    let conn = tokio::time::timeout(GATEWAY_PROBE_TIMEOUT, stack.open_tcp(proxy))
        .await
        .map_err(|_| AetherError::from(SocksError::GatewayNotAccepting(proxy)))?
        .map_err(|_| AetherError::from(SocksError::GatewayNotAccepting(proxy)))?;
    let (sender, mut from_stack) = conn.into_split();

    sender.send(build_proxy_connect(authority, port)).await?;

    let mut head: Vec<u8> = Vec::new();
    loop {
        let chunk = tokio::time::timeout(GATEWAY_PROBE_TIMEOUT, from_stack.recv())
            .await
            .map_err(|_| AetherError::from(SocksError::GatewaySilent(proxy)))?
            .ok_or_else(|| AetherError::from(SocksError::GatewayClosed(proxy)))?;

        head.extend_from_slice(&chunk);

        if let Some(at) = find_head_end(&head) {
            let accepted = proxy_connect_succeeded(&head)
                .ok_or_else(|| AetherError::from(SocksError::GatewayMalformed(proxy)))?;

            if !accepted {
                let status = String::from_utf8_lossy(&head[..at])
                    .lines()
                    .next()
                    .unwrap_or("no status")
                    .trim()
                    .to_string();
                sender.close().await;
                return Err(AetherError::from(SocksError::GatewayRefused {
                    authority: authority.to_string(),
                    port,
                    status: status.to_string(),
                }));
            }

            return Ok((sender, from_stack, head[at..].to_vec()));
        }

        if head.len() > GATEWAY_HEAD_LIMIT {
            sender.close().await;
            return Err(AetherError::from(SocksError::GatewayOversized(proxy)));
        }
    }
}

async fn handle_udp_associate(
    mut sock: TcpStream,
    stack: StackHandle,
    requested: Target,
) -> Result<()> {
    let control_peer = sock.peer_addr()?;
    let expected_ip = expected_udp_source(control_peer, &requested);
    if !crate::proxy_guard::client_allowed(expected_ip) {
        let _ = reply(&mut sock, REP_NOT_ALLOWED).await;
        return Ok(());
    }

    let relay = UdpSocket::bind(udp_relay_address(&sock)?).await?;
    crate::proxy_guard::disable_udp_connreset(&relay);
    let relay_addr = relay.local_addr()?;
    reply_bound(&mut sock, relay_addr).await?;

    let udp = stack.open_udp().await?;
    let (sender, mut from_stack) = udp.into_split();

    let direct_relay = crate::egress::udp_bind("0.0.0.0:0".parse().expect("a wildcard address"))?;
    crate::proxy_guard::disable_udp_connreset(&direct_relay);

    let mut client: Option<SocketAddr> = None;
    let mut refused: u64 = 0;
    let mut nat = crate::proxy_guard::UdpNatTable::default();
    let udp_idle = crate::proxy_guard::udp_idle_timeout();
    let mut last_udp = tokio::time::Instant::now();
    let idle_sleep = tokio::time::sleep_until(last_udp + udp_idle);
    tokio::pin!(idle_sleep);
    let mut cbuf = vec![0u8; 65535];
    let mut dbuf = vec![0u8; 65535];
    let mut ctrl = [0u8; 256];

    loop {
        tokio::select! {
            r = relay.recv_from(&mut cbuf) => {
                let (n, from) = match r {
                    Ok(v) => v,
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if !udp_source_allowed(expected_ip, client, from)
                    || !crate::proxy_guard::client_allowed(from.ip())
                {
                    refused += 1;
                    if refused == 1 || refused.is_multiple_of(64) {
                        log::warn!(
                            "[-] udp relay {relay_addr} dropped a datagram from {from}; \
                             this association only serves {expected_ip} (refused={refused})"
                        );
                    }
                    continue;
                }
                last_udp = tokio::time::Instant::now();
                if client.is_none() {
                    log::debug!("udp relay {relay_addr} latched to client {from}");
                    client = Some(from);
                }
                if let Some((dst, payload)) = parse_udp_request(&cbuf[..n]) {
                    let dst_port = payload.0;
                    let udp_host = if sniff_enabled() && routes().has_domain_rules() {
                        crate::sniff::quic_sni(&payload.1)
                    } else {
                        None
                    };

                    match routes().decide_with_sniff(
                        host_of(&dst),
                        udp_host.as_deref(),
                        dst_port,
                        Some(crate::routing::TransportProto::Udp),
                    ) {
                        Action::Block => {
                            log::debug!("[route] block udp {dst}:{dst_port}");
                            continue;
                        }
                        Action::Direct => {
                            let outside = match &dst {
                                Target::Ip(ip) => Some(SocketAddr::new(*ip, dst_port)),
                                Target::Domain(name) => {
                                    tokio::net::lookup_host((name.as_str(), dst_port))
                                        .await
                                        .ok()
                                        .and_then(|mut found| found.next())
                                }
                            };
                            match outside {
                                Some(addr) if !direct_target_allowed(control_peer.ip(), addr.ip()) => {
                                    log::debug!(
                                        "[route] direct udp to {addr} refused: only local clients may reach this machine's loopback"
                                    );
                                }
                                Some(addr)
                                    if routes().decide_resolved_ip(
                                        addr.ip(),
                                        dst_port,
                                        Some(crate::routing::TransportProto::Udp),
                                    ) == Action::Block =>
                                {
                                    log::debug!("[route] block resolved direct udp {addr}");
                                }
                                Some(addr) => {
                                    log::trace!("[route] direct udp {dst}:{dst_port}");
                                    nat.record_outbound(addr);
                                    let _ = direct_relay.send_to(&payload.1, addr).await;
                                }
                                None => log::debug!("[route] direct udp {dst} did not resolve"),
                            }
                            continue;
                        }
                        Action::Proxy => {}
                    }

                    let dst = match dst {
                        Target::Ip(ip) => SocketAddr::new(ip, dst_port),
                        Target::Domain(name) => match dns_resolve(&stack, &name).await {
                            Ok(ip) => {
                                if routes().decide_resolved_ip(
                                    ip,
                                    dst_port,
                                    Some(crate::routing::TransportProto::Udp),
                                ) == Action::Block
                                {
                                    log::debug!("[route] block resolved udp {ip}:{dst_port}");
                                    continue;
                                }
                                SocketAddr::new(ip, dst_port)
                            }
                            Err(_) => continue,
                        },
                    };
                    let _ = sender.send_to(dst, payload.1).await;
                }
            }

            maybe = from_stack.recv() => {
                let (src, data) = match maybe { Some(v) => v, None => break };
                last_udp = tokio::time::Instant::now();
                if let Some(c) = client {
                    let pkt = build_udp_reply(src, &data);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }

            r = direct_relay.recv_from(&mut dbuf) => {
                let (n, from) = match r { Ok(v) => v, Err(_) => continue };
                if !nat.allow_inbound(from) {
                    continue;
                }
                last_udp = tokio::time::Instant::now();
                if let Some(c) = client {
                    let pkt = build_udp_reply(from, &dbuf[..n]);
                    let _ = relay.send_to(&pkt, c).await;
                }
            }

            _ = &mut idle_sleep => {
                if last_udp.elapsed() >= udp_idle {
                    break;
                }
                idle_sleep.as_mut().reset(last_udp + udp_idle);
            }

            r = sock.read(&mut ctrl) => {
                match r { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
        }
    }

    sender.close().await;
    Ok(())
}

async fn send_udp_direct(
    direct: &UdpSocket,
    dst: &Target,
    port: u16,
    payload: &[u8],
    client: IpAddr,
) {
    let outside = match dst {
        Target::Ip(ip) => Some(SocketAddr::new(*ip, port)),
        Target::Domain(name) => tokio::net::lookup_host((name.as_str(), port))
            .await
            .ok()
            .and_then(|mut found| found.next()),
    };
    match outside {
        Some(addr) if !direct_target_allowed(client, addr.ip()) => log::debug!(
            "[route] direct udp to {addr} refused: only local clients may reach this machine's loopback"
        ),
        Some(addr) => {
            log::trace!("[route] direct udp {dst}:{port}");
            let _ = direct.send_to(payload, addr).await;
        }
        None => log::debug!("[route] direct udp {dst} did not resolve"),
    }
}

fn parse_udp_request(buf: &[u8]) -> Option<(Target, (u16, Vec<u8>))> {
    if buf.len() < 4 || buf[2] != 0 {
        return None;
    }
    let atyp = buf[3];
    let mut pos = 4;
    let target = match atyp {
        ATYP_V4 => {
            if buf.len() < pos + 4 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            pos += 4;
            Target::Ip(IpAddr::V4(ip))
        }
        ATYP_V6 => {
            if buf.len() < pos + 16 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            Target::Ip(IpAddr::V6(b.into()))
        }
        ATYP_DOMAIN => {
            let len = *buf.get(pos)? as usize;
            pos += 1;
            if buf.len() < pos + len {
                return None;
            }
            let name = crate::proxy_guard::validate_target_domain(&buf[pos..pos + len])?;
            pos += len;
            Target::Domain(name)
        }
        _ => return None,
    };

    if buf.len() < pos + 2 {
        return None;
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    Some((target, (port, buf[pos..].to_vec())))
}

fn build_udp_reply(src: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0x00, 0x00, 0x00];
    match src.ip() {
        IpAddr::V4(v4) => {
            pkt.push(ATYP_V4);
            pkt.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            pkt.push(ATYP_V6);
            pkt.extend_from_slice(&v6.octets());
        }
    }
    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(data);
    pkt
}

#[cfg(test)]
mod dialable_tests {
    use super::*;

    #[test]
    fn a_listener_on_every_address_is_dialled_on_the_loopback_address_of_its_family() {
        let any4: SocketAddr = "0.0.0.0:1819".parse().unwrap();
        let any6: SocketAddr = "[::]:1819".parse().unwrap();
        assert_eq!(
            dialable(any4),
            "127.0.0.1:1819".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(dialable(any6), "[::1]:1819".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn a_listener_on_one_address_is_dialled_there() {
        for address in [
            "127.0.0.1:1819",
            "[::1]:1819",
            "192.168.1.5:1819",
            "127.0.0.2:1",
        ] {
            let address: SocketAddr = address.parse().unwrap();
            assert_eq!(dialable(address), address);
        }
    }

    #[tokio::test]
    async fn a_listener_on_port_0_is_dialled_on_the_port_the_system_gave() {
        // Loopback, not every address: a test that listens on every address can make Windows ask
        // about its firewall.
        let listener = bind_listener("test", "127.0.0.1:0".parse().unwrap(), "--bind")
            .await
            .unwrap();
        let dialled = dialable(listener.local_addr().unwrap());
        assert_ne!(dialled.port(), 0);
        let (connected, accepted) = tokio::join!(TcpStream::connect(dialled), listener.accept());
        connected.unwrap();
        accepted.unwrap();
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dialed, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        (dialed.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn a_far_end_that_never_closes_does_not_pin_a_half_closed_client() {
        let (mut client, proxied) = pair().await;
        let (dialed, mut far_end) = pair().await;
        let relay = tokio::spawn(relay_direct(proxied, dialed, Duration::from_millis(200)));

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let mut request = Vec::new();
        far_end.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");

        tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("the relay must let go once the answer stops coming")
            .unwrap();

        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut rest))
            .await
            .expect("the client must see the connection end");
        assert_eq!(read.unwrap(), 0);
        drop(far_end);
    }

    #[tokio::test]
    async fn the_answer_to_a_half_closed_request_still_arrives_whole() {
        let (mut client, proxied) = pair().await;
        let (dialed, mut far_end) = pair().await;
        let relay = tokio::spawn(relay_direct(proxied, dialed, Duration::from_secs(5)));

        client.write_all(b"GET").await.unwrap();
        client.shutdown().await.unwrap();

        let mut request = Vec::new();
        far_end.read_to_end(&mut request).await.unwrap();
        far_end.write_all(b"the answer").await.unwrap();
        drop(far_end);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"the answer");
        tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("the relay ends with the far end")
            .unwrap();
    }

    #[tokio::test]
    async fn an_answer_that_keeps_moving_outlives_the_linger() {
        let (mut client, proxied) = pair().await;
        let (dialed, mut far_end) = pair().await;
        let relay = tokio::spawn(relay_direct(proxied, dialed, Duration::from_millis(500)));

        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        far_end.read_to_end(&mut request).await.unwrap();

        for byte in 0..20u8 {
            far_end.write_all(&[byte]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(far_end);

        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, (0..20u8).collect::<Vec<_>>());
        relay.await.unwrap();
    }

    #[test]
    fn only_local_clients_may_reach_this_machines_loopback_directly() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "192.168.1.20".parse().unwrap();
        assert!(direct_target_allowed(local, "127.0.0.1".parse().unwrap()));
        assert!(direct_target_allowed(
            "::1".parse().unwrap(),
            "127.0.0.1".parse().unwrap()
        ));
        assert!(!direct_target_allowed(lan, "127.0.0.1".parse().unwrap()));
        assert!(!direct_target_allowed(lan, "127.8.9.10".parse().unwrap()));
        assert!(!direct_target_allowed(lan, "::1".parse().unwrap()));
        assert!(!direct_target_allowed(
            lan,
            "::ffff:127.0.0.1".parse().unwrap()
        ));
        assert!(!direct_target_allowed(lan, "0.0.0.0".parse().unwrap()));
        assert!(direct_target_allowed(lan, "192.168.1.1".parse().unwrap()));
        assert!(direct_target_allowed(lan, "93.184.216.34".parse().unwrap()));
    }

    #[tokio::test]
    async fn a_lan_client_is_refused_a_loopback_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let refused = connect_direct("127.0.0.1", port, "192.168.1.20".parse().unwrap())
            .await
            .expect_err("a lan client must not reach this machine's loopback");
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);

        assert!(
            connect_direct("127.0.0.1", port, "127.0.0.1".parse().unwrap())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn clients_past_the_limit_wait_for_a_free_slot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (served_tx, mut served) = mpsc::unbounded_channel::<SocketAddr>();

        let server = tokio::spawn(accept_clients(
            listener,
            "test",
            1,
            move |mut sock, peer| {
                let served_tx = served_tx.clone();
                async move {
                    let _ = served_tx.send(peer);
                    let mut buf = [0u8; 16];
                    while let Ok(read) = sock.read(&mut buf).await {
                        if read == 0 {
                            break;
                        }
                    }
                }
            },
        ));

        let first = TcpStream::connect(address).await.unwrap();
        let first_served = tokio::time::timeout(Duration::from_secs(2), served.recv())
            .await
            .expect("the first client is served")
            .unwrap();
        assert_eq!(first_served, first.local_addr().unwrap());

        let second = TcpStream::connect(address).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), served.recv())
                .await
                .is_err(),
            "the second client must wait while the first holds the only slot"
        );

        drop(first);
        let second_served = tokio::time::timeout(Duration::from_secs(2), served.recv())
            .await
            .expect("the second client is served once the slot frees up")
            .unwrap();
        assert_eq!(second_served, second.local_addr().unwrap());
        server.abort();
    }

    /// Serves `listener` with a stand-in socks5 server that answers each greeting with `reply`.
    fn greeted_with(
        listener: &Arc<TcpListener>,
        reply: Option<[u8; 2]>,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(accept_clients(
            Arc::clone(listener),
            "test",
            4,
            move |mut sock, _peer| async move {
                let mut greeting = [0u8; 3];
                if sock.read_exact(&mut greeting).await.is_ok() {
                    // None: send the greeting back, as a connection to itself does.
                    let _ = sock
                        .write_all(&reply.unwrap_or([greeting[0], greeting[1]]))
                        .await;
                }
            },
        ))
    }

    #[tokio::test]
    async fn a_held_listener_answers_only_once_served() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        // Held, but no one serves it: the connection is taken, the greeting goes unanswered.
        assert!(!answers(address, Duration::from_millis(300)).await);

        let server = greeted_with(&listener, Some([VER, 0x00]));
        assert!(answers(address, Duration::from_secs(2)).await);
        server.abort();
        let _ = server.await;

        // A peer that sends the greeting back is no socks5 server.
        let echo = greeted_with(&listener, None);
        assert!(!answers(address, Duration::from_secs(2)).await);
        echo.abort();

        // A port nothing listens on.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_address = closed.local_addr().unwrap();
        drop(closed);
        assert!(!answers(closed_address, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn a_greeting_queued_on_a_held_listener_is_answered_as_soon_as_it_is_served() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let (told, mut waiting_told) = mpsc::unbounded_channel::<()>();
        // A pause far longer than the test: the wait must not end by trying again.
        let waiting = tokio::spawn(until_answered(
            address,
            Duration::from_secs(600),
            move || {
                let _ = told.send(());
            },
        ));
        tokio::time::timeout(ANSWER_WAIT * 3, waiting_told.recv())
            .await
            .expect("the first look goes unanswered and the wait is told")
            .expect("told once");
        // The next greeting waits in the queue meanwhile.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!waiting.is_finished());

        let server = greeted_with(&listener, Some([VER, 0x00]));
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("answered as soon as a server takes the queue")
            .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn forward_passes_clients_on_to_the_port_behind() {
        let _options = crate::tls::hold_options().await;
        // The proxy behind, on a port of its own, echoes what it gets.
        let behind = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = behind.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            while let Ok((mut sock, _)) = behind.accept().await {
                tokio::spawn(async move {
                    let (mut rd, mut wr) = sock.split();
                    let _ = tokio::io::copy(&mut rd, &mut wr).await;
                });
            }
        });
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = held.local_addr().unwrap();
        let forwarder = tokio::spawn(forward(held, "test", to, Count::FurtherOn));

        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut answer = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut answer))
            .await
            .expect("the answer comes back through the held port")
            .unwrap();
        assert_eq!(&answer, b"hello");

        forwarder.abort();
        echo.abort();
    }

    #[tokio::test]
    async fn a_port_in_use_is_told_with_the_option_that_sets_it() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = taken.local_addr().unwrap();
        let error = bind_listener("psiphon socks5", address, "--psiphon-bind")
            .await
            .expect_err("the port is taken")
            .to_string();
        assert!(
            error.contains(&format!("the psiphon socks5 listener cannot use {address}")),
            "{error}"
        );
        assert!(
            error.ends_with("choose another port with --psiphon-bind"),
            "{error}"
        );
    }
}

#[cfg(test)]
mod accept_tests {
    use super::accept_backoff;
    use std::io::{Error, ErrorKind};

    #[test]
    fn a_dropped_client_never_takes_the_listener_down() {
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionRefused,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
            ErrorKind::PermissionDenied,
        ] {
            assert!(
                accept_backoff(&Error::from(kind)).is_some(),
                "{kind:?} should keep the listener alive"
            );
        }
    }

    #[test]
    fn running_out_of_descriptors_backs_off_instead_of_spinning() {
        // Windows' sockets say so with codes of their own: WSAEMFILE and WSAENOBUFS.
        #[cfg(windows)]
        let codes = [10024, 10055];
        #[cfg(not(windows))]
        let codes = [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM];
        for code in codes {
            let delay = accept_backoff(&Error::from_raw_os_error(code))
                .expect("resource exhaustion should be survivable");
            assert!(
                !delay.is_zero(),
                "os error {code} should pause before retrying"
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_client_that_failed_while_it_waited_does_not_take_the_listener_down() {
        for code in [
            libc::ENETDOWN,
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::ENONET,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENETUNREACH,
        ] {
            assert_eq!(
                accept_backoff(&Error::from_raw_os_error(code)),
                Some(std::time::Duration::ZERO),
                "os error {code} should be retried at once"
            );
        }
    }

    #[test]
    fn a_broken_listener_is_still_fatal() {
        // WSAENOTSOCK on Windows.
        #[cfg(windows)]
        let broken = 10038;
        #[cfg(not(windows))]
        let broken = libc::EBADF;
        assert!(accept_backoff(&Error::from_raw_os_error(broken)).is_none());
        for kind in [ErrorKind::InvalidInput, ErrorKind::AddrNotAvailable] {
            assert!(
                accept_backoff(&Error::from(kind)).is_none(),
                "{kind:?} should stop the listener"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_resolvers(raw: &str) -> Vec<SocketAddr> {
        let mut servers: Vec<SocketAddr> = Vec::new();
        for token in raw.split([',', ' ', ';']) {
            let entry = token.trim();
            if entry.is_empty() {
                continue;
            }
            let parsed = entry.parse::<SocketAddr>().ok().or_else(|| {
                entry
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            });
            if let Some(server) = parsed {
                if !servers.contains(&server) {
                    servers.push(server);
                }
            }
        }
        servers
    }

    #[test]
    fn only_web_ports_are_sent_through_the_gateway() {
        assert!(should_use_gateway(80));
        assert!(should_use_gateway(443));
        assert!(!should_use_gateway(22));
        assert!(!should_use_gateway(853));
    }

    #[test]
    fn the_proxy_request_carries_the_domain_so_the_gateway_can_filter_it() {
        let wire = String::from_utf8(build_proxy_connect("example.com", 443)).expect("utf8");
        assert!(wire.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(wire.contains("Host: example.com:443\r\n"));
        assert!(wire.ends_with("\r\n\r\n"));
    }

    #[test]
    fn a_bare_ipv6_target_is_bracketed_for_the_proxy() {
        let wire = String::from_utf8(build_proxy_connect("2606:4700::1", 443)).expect("utf8");
        assert!(wire.starts_with("CONNECT [2606:4700::1]:443 HTTP/1.1\r\n"));
    }

    #[test]
    fn an_already_bracketed_target_is_left_alone() {
        let wire = String::from_utf8(build_proxy_connect("[2606:4700::1]", 443)).expect("utf8");
        assert!(wire.starts_with("CONNECT [2606:4700::1]:443 HTTP/1.1\r\n"));
    }

    #[test]
    fn the_gateway_verdict_is_read_from_the_status_line() {
        assert_eq!(
            proxy_connect_succeeded(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(true)
        );
        assert_eq!(
            proxy_connect_succeeded(b"HTTP/1.1 403 Forbidden\r\n\r\nblocked"),
            Some(false)
        );
        assert_eq!(
            proxy_connect_succeeded(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
            Some(false)
        );
        assert_eq!(proxy_connect_succeeded(b"garbage"), None);
        assert_eq!(proxy_connect_succeeded(b"HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn the_end_of_the_proxy_response_head_is_located() {
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r\n"), Some(19));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r\npayload"), Some(19));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[test]
    fn a_malformed_gateway_address_is_ignored_rather_than_fatal() {
        set_gateway_proxy("not an address");
        set_gateway_proxy("   ");
        assert!(gateway_proxy().is_none());
    }

    #[test]
    fn the_first_datagram_must_come_from_the_control_connection_address() {
        let expected: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(udp_source_allowed(
            expected,
            None,
            "127.0.0.1:51000".parse().unwrap()
        ));
        assert!(!udp_source_allowed(
            expected,
            None,
            "192.168.1.44:51000".parse().unwrap()
        ));
    }

    #[test]
    fn a_latched_client_cannot_be_replaced_by_another_source() {
        let expected: IpAddr = "10.0.0.5".parse().unwrap();
        let latched: Option<SocketAddr> = Some("10.0.0.5:40000".parse().unwrap());
        assert!(udp_source_allowed(
            expected,
            latched,
            "10.0.0.5:40000".parse().unwrap()
        ));
        assert!(!udp_source_allowed(
            expected,
            latched,
            "10.0.0.5:40001".parse().unwrap()
        ));
        assert!(!udp_source_allowed(
            expected,
            latched,
            "10.0.0.9:40000".parse().unwrap()
        ));
    }

    #[test]
    fn the_control_address_is_used_when_the_client_declares_a_wildcard() {
        let control: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let wildcard = Target::Ip("0.0.0.0".parse().unwrap());
        assert_eq!(
            expected_udp_source(control, &wildcard),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        let unset = Target::Domain(String::new());
        assert_eq!(
            expected_udp_source(control, &unset),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn an_explicit_client_address_in_the_request_is_honoured() {
        let control: SocketAddr = "192.168.1.10:1080".parse().unwrap();
        let declared = Target::Ip("192.168.1.77".parse().unwrap());
        assert_eq!(
            expected_udp_source(control, &declared),
            "192.168.1.77".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn a_v4_mapped_control_address_matches_a_plain_v4_datagram() {
        let control: SocketAddr = "[::ffff:127.0.0.1]:1080".parse().unwrap();
        let expected = expected_udp_source(control, &Target::Domain(String::new()));
        assert_eq!(expected, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert!(udp_source_allowed(
            expected,
            None,
            "127.0.0.1:9000".parse().unwrap()
        ));
    }

    #[test]
    fn plain_resolver_addresses_get_the_dns_port() {
        let servers = parse_resolvers("9.9.9.9, 8.8.4.4");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].port(), 53);
        assert_eq!(servers[1].to_string(), "8.8.4.4:53");
    }

    #[test]
    fn an_explicit_resolver_port_survives() {
        let servers = parse_resolvers("127.0.0.1:5353");
        assert_eq!(servers[0].port(), 5353);
    }

    #[test]
    fn duplicate_and_malformed_resolvers_are_dropped() {
        let servers = parse_resolvers("1.1.1.1,1.1.1.1,not-an-ip,,1.0.0.1");
        assert_eq!(servers.len(), 2);
    }

    #[test]
    fn an_empty_resolver_list_falls_back_to_cloudflare() {
        assert!(parse_resolvers("   ").is_empty());
        let defaults = resolver_addresses();
        assert!(defaults.len() >= 2);
        assert_eq!(defaults[0].port(), 53);
    }

    fn reply(id: u16, name: &str, qtype: u16, qr: bool) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.push(if qr { 0x81 } else { 0x01 });
        msg.push(0x80);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg
    }

    #[test]
    fn socks_errors_read_as_they_did_before_they_had_a_type() {
        let detail = |error: SocksError| AetherError::from(error).detail();
        let proxy: SocketAddr = "10.0.0.1:443".parse().expect("an address");
        assert_eq!(
            detail(SocksError::GatewaySilent(proxy)),
            "gateway 10.0.0.1:443 did not answer in time"
        );
        assert_eq!(
            detail(SocksError::GatewayRefused {
                authority: "example.com".into(),
                port: 443,
                status: "HTTP/1.1 403 Forbidden".into(),
            }),
            "gateway refused example.com:443 (HTTP/1.1 403 Forbidden)"
        );
        assert_eq!(
            detail(SocksError::NoRecord("example.com".into())),
            "no A or AAAA record for example.com"
        );
        assert_eq!(detail(SocksError::BadAddressType), "bad atyp");
    }

    #[test]
    fn a_name_ending_in_a_dot_asks_the_same_question_as_without_it() {
        let (dotted, _) = crate::dns::build_query("example.com.", QTYPE_A);
        let (plain, _) = crate::dns::build_query("example.com", QTYPE_A);
        assert_eq!(dotted[2..], plain[2..]);

        let msg = reply(0x4242, "example.com", QTYPE_A, true);
        assert!(dns_response_matches(&msg, 0x4242, "example.com.", QTYPE_A));
    }

    #[test]
    fn accepts_the_matching_answer() {
        let msg = reply(0x4242, "example.com", QTYPE_A, true);
        assert!(dns_response_matches(&msg, 0x4242, "example.com", QTYPE_A));
    }

    #[test]
    fn rejects_an_answer_with_a_forged_transaction_id() {
        let msg = reply(0x1111, "example.com", QTYPE_A, true);
        assert!(!dns_response_matches(&msg, 0x4242, "example.com", QTYPE_A));
    }

    #[test]
    fn rejects_an_answer_for_another_domain() {
        let msg = reply(0x4242, "evil.example", QTYPE_A, true);
        assert!(!dns_response_matches(&msg, 0x4242, "example.com", QTYPE_A));
    }

    #[test]
    fn rejects_a_query_shaped_message() {
        let msg = reply(0x4242, "example.com", QTYPE_A, false);
        assert!(!dns_response_matches(&msg, 0x4242, "example.com", QTYPE_A));
    }

    #[test]
    fn rejects_truncated_input_without_panicking() {
        let msg = reply(0x4242, "example.com", QTYPE_A, true);
        for cut in 0..msg.len() {
            assert!(!dns_response_matches(
                &msg[..cut],
                0x4242,
                "example.com",
                QTYPE_A
            ));
        }
    }

    const V6_ONLY: &str = "2001:470:1:18::125";

    fn answer(id: u16, name: &str, qtype: u16, rcode: u8, records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.push(0x81);
        msg.push(0x80 | rcode);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&(records.len() as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for (rtype, data) in records {
            msg.extend_from_slice(&[0xc0, 0x0c]);
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&300u32.to_be_bytes());
            msg.extend_from_slice(&(data.len() as u16).to_be_bytes());
            msg.extend_from_slice(data);
        }
        msg
    }

    #[test]
    fn an_aaaa_answer_is_read_for_an_aaaa_question() {
        let v6: Ipv6Addr = V6_ONLY.parse().unwrap();
        let msg = answer(
            1,
            "ip6only.me",
            QTYPE_AAAA,
            0,
            &[(QTYPE_AAAA, v6.octets().to_vec())],
        );
        assert_eq!(parse_dns_answer(&msg, QTYPE_AAAA), Some(IpAddr::V6(v6)));
        assert_eq!(parse_dns_answer(&msg, QTYPE_A), None);
    }

    #[test]
    fn an_alias_ahead_of_the_address_is_skipped() {
        let v6: Ipv6Addr = V6_ONLY.parse().unwrap();
        let alias = vec![3, b'w', b'w', b'w', 0xc0, 0x0c];
        let msg = answer(
            1,
            "ip6only.me",
            QTYPE_AAAA,
            0,
            &[(5, alias), (QTYPE_AAAA, v6.octets().to_vec())],
        );
        assert_eq!(parse_dns_answer(&msg, QTYPE_AAAA), Some(IpAddr::V6(v6)));
    }

    #[test]
    fn a_name_that_does_not_exist_is_told_apart_from_a_missing_record() {
        let gone = answer(1, "nothing.example", QTYPE_A, RCODE_NXDOMAIN, &[]);
        let empty = answer(1, "ip6only.me", QTYPE_A, 0, &[]);
        assert_eq!(dns_rcode(&gone), Some(RCODE_NXDOMAIN));
        assert_eq!(dns_rcode(&empty), Some(0));
        assert_eq!(parse_dns_answer(&empty, QTYPE_A), None);
    }

    async fn fake_resolver(
        mut from_stack: mpsc::Receiver<Vec<u8>>,
        to_stack: mpsc::Sender<Vec<u8>>,
        asked: std::sync::Arc<std::sync::Mutex<Vec<(String, u16)>>>,
    ) {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};

        let caps = ChecksumCapabilities::default();
        while let Some(pkt) = from_stack.recv().await {
            let Ok(ip) = Ipv4Packet::new_checked(&pkt[..]) else {
                continue;
            };
            let Ok(ip_repr) = Ipv4Repr::parse(&ip, &caps) else {
                continue;
            };
            if ip_repr.next_header != IpProtocol::Udp {
                continue;
            }
            let src = IpAddress::Ipv4(ip_repr.src_addr);
            let dst = IpAddress::Ipv4(ip_repr.dst_addr);
            let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                continue;
            };
            let Ok(udp_repr) = UdpRepr::parse(&udp, &src, &dst, &caps) else {
                continue;
            };

            let query = udp.payload();
            let mut pos = 12;
            let mut labels = Vec::new();
            while pos < query.len() && query[pos] != 0 {
                let n = query[pos] as usize;
                labels.push(String::from_utf8_lossy(&query[pos + 1..pos + 1 + n]).to_string());
                pos += 1 + n;
            }
            let name = labels.join(".");
            let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
            let id = u16::from_be_bytes([query[0], query[1]]);
            asked.lock().unwrap().push((name.clone(), qtype));

            let v6: Ipv6Addr = V6_ONLY.parse().unwrap();
            let dual_v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
            let reply = match (name.as_str(), qtype) {
                ("dualstack.example", QTYPE_A) => {
                    answer(id, &name, qtype, 0, &[(QTYPE_A, vec![93, 184, 216, 34])])
                }
                ("dualstack.example", QTYPE_AAAA) => answer(
                    id,
                    &name,
                    qtype,
                    0,
                    &[(QTYPE_AAAA, dual_v6.octets().to_vec())],
                ),
                ("ip6only.me", QTYPE_AAAA) => {
                    answer(id, &name, qtype, 0, &[(QTYPE_AAAA, v6.octets().to_vec())])
                }
                ("ip6only.me", _) => answer(id, &name, qtype, 0, &[]),
                _ => answer(id, &name, qtype, RCODE_NXDOMAIN, &[]),
            };

            let out_udp = UdpRepr {
                src_port: 53,
                dst_port: udp_repr.src_port,
            };
            let out_ip = Ipv4Repr {
                src_addr: ip_repr.dst_addr,
                dst_addr: ip_repr.src_addr,
                next_header: IpProtocol::Udp,
                payload_len: 8 + reply.len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; out_ip.buffer_len() + out_ip.payload_len];
            let mut packet = Ipv4Packet::new_unchecked(&mut buf[..]);
            out_ip.emit(&mut packet, &caps);
            let mut datagram = UdpPacket::new_unchecked(packet.payload_mut());
            out_udp.emit(
                &mut datagram,
                &dst,
                &src,
                reply.len(),
                |b| b.copy_from_slice(&reply),
                &caps,
            );
            let _ = to_stack.send(buf).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_name_with_only_an_ipv6_address_resolves_through_the_tunnel() {
        let (to_stack, stack_in) = mpsc::channel(64);
        let (stack_out, from_stack) = mpsc::channel(64);
        let stack = crate::netstack::spawn(
            "172.16.0.2",
            "2606:4700:110:8a36::1",
            1280,
            stack_in,
            stack_out,
        )
        .unwrap();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tokio::spawn(fake_resolver(from_stack, to_stack, asked.clone()));

        assert_eq!(
            dns_resolve(&stack, "dualstack.example").await.unwrap(),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(
            resolve(&stack, Target::Domain("ip6only.me".into()))
                .await
                .unwrap(),
            IpAddr::V6(V6_ONLY.parse().unwrap())
        );
        let missing = dns_resolve(&stack, "nothing.example")
            .await
            .unwrap_err()
            .to_string();
        assert!(missing.contains("does not exist"), "{missing}");

        let asked = asked.lock().unwrap().clone();
        assert_eq!(
            asked,
            vec![
                ("dualstack.example".to_string(), QTYPE_A),
                ("ip6only.me".to_string(), QTYPE_A),
                ("ip6only.me".to_string(), QTYPE_AAAA),
                ("nothing.example".to_string(), QTYPE_A),
            ]
        );
    }
}

const HTTP_HEAD_LIMIT: usize = 16 * 1024;

/// Serves http proxy clients of `listener` through `stack`; the listener may be one the caller holds
/// beyond this serving, lent to it, as for [`serve`].
pub async fn serve_http<L: Borrow<TcpListener>>(listener: L, stack: StackHandle) -> Result<()> {
    let listen = listener.borrow().local_addr()?;
    log::info!("[+] http proxy listening on {listen}");
    warn_if_world_reachable("http proxy", listen);

    accept_clients(listener, "http proxy", client_limit(), move |sock, peer| {
        let stack = stack.clone();
        async move {
            if let Err(e) = handle_http_client(sock, stack).await {
                log::debug!("http proxy client {peer} ended: {e}");
            }
        }
    })
    .await
}

pub(crate) async fn serve_http_connector<F, Fut, S>(
    listener: TcpListener,
    kind: &'static str,
    count: Count,
    connect: F,
) -> Result<()>
where
    F: Fn(String, u16) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = std::io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let listen = listener.local_addr()?;
    log::info!("[+] {kind} listening on {listen}");
    warn_if_world_reachable(kind, listen);

    accept_clients(listener, kind, client_limit(), move |sock, peer| {
        let connect = connect.clone();
        async move {
            if let Err(e) = handle_http_through(sock, count, connect).await {
                log::debug!("{kind} client {peer} ended: {e}");
            }
        }
    })
    .await
}

async fn handle_http_through<F, Fut, S>(mut sock: TcpStream, count: Count, connect: F) -> Result<()>
where
    F: Fn(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<S>>,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (head, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(&mut sock))
        .await
        .map_err(|_| {
            AetherError::Other("the client did not send a request head in time".into())
        })??;
    if crate::proxy_guard::has_bare_cr_or_lf(&head) {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(AetherError::Other(
            "http request head contained bare CR or LF".into(),
        ));
    }
    let text = String::from_utf8_lossy(&head).to_string();
    if crate::proxy_guard::has_http_smuggling_headers(&text) {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(AetherError::Other(
            "http request head rejected by request smuggling guard".into(),
        ));
    }
    let peer_ip = sock.peer_addr().ok().map(|a| a.ip());
    if let crate::proxy_guard::AuthPolicy::Required(ref cred) = crate::proxy_guard::auth_policy() {
        if peer_ip.is_some_and(crate::proxy_guard::auth_rate_limited) {
            let _ = sock
                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        if !cred.verify_http_proxy_auth(&text) {
            if let Some(ip) = peer_ip {
                crate::proxy_guard::auth_record_failure(ip);
            }
            let _ = sock
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"Aether\"\r\n\
                      Connection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        if let Some(ip) = peer_ip {
            crate::proxy_guard::auth_record_success(ip);
        }
    } else if matches!(crate::proxy_guard::auth_policy(), crate::proxy_guard::AuthPolicy::Invalid) {
        let _ = sock
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"Aether\"\r\n\
                  Connection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let first_line = text.split("\r\n").next().unwrap_or_default();

    let request = match parse_request_line(first_line) {
        Some(value) => value,
        None => {
            let _ = sock
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err(AetherError::Other(format!(
                "unsupported http proxy request: {first_line}"
            )));
        }
    };

    let target = match request.authority.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Domain(request.authority.clone()),
    };

    let mut connect_replied = false;
    let mut sniffed_head = Vec::new();
    let mut host_sniff: Option<String> = None;

    if request.rewritten.is_none()
        && matches!(target, Target::Ip(_))
        && sniff_enabled()
        && routes().has_domain_rules()
    {
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        connect_replied = true;
        sniffed_head.extend_from_slice(&early);
        if !read_sniff_head(&mut sock, &mut sniffed_head).await {
            return Ok(());
        }
        if !sniffed_head.is_empty() {
            host_sniff = crate::sniff::hostname(&sniffed_head);
        }
    } else if request.rewritten.is_some()
        && matches!(target, Target::Ip(_))
        && routes().has_domain_rules()
    {
        host_sniff = crate::sniff::hostname(&head);
    }

    match decide_route(routes(), &target, host_sniff.as_deref(), request.port) {
        Action::Block => {
            log::debug!("[route] block http {}:{}", request.authority, request.port);
            if !connect_replied {
                let _ = sock
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    .await;
            }
            return Ok(());
        }
        Action::Direct => {
            log::debug!("[route] direct http {}:{}", request.authority, request.port);
            if connect_replied {
                return handle_direct(sock, target, request.port, sniffed_head, true).await;
            }
            return relay_http_direct(sock, &request, &head, &early).await;
        }
        Action::Proxy => {}
    }

    let remote = match connect(request.authority.clone(), request.port).await {
        Ok(remote) => remote,
        Err(error) => {
            if !connect_replied {
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
            }
            return Err(AetherError::Other(format!(
                "{}:{}: {error}",
                request.authority, request.port
            )));
        }
    };

    let mut remote = remote;

    match &request.rewritten {
        Some(line) => {
            remote
                .write_all(forwarded_head(line, &text).as_bytes())
                .await?;
            if !early.is_empty() {
                remote.write_all(&early).await?;
            }
        }
        None => {
            if !connect_replied {
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
                if !early.is_empty() {
                    remote.write_all(&early).await?;
                }
            } else if !sniffed_head.is_empty() {
                remote.write_all(&sniffed_head).await?;
            }
        }
    }
    remote.flush().await?;

    relay_generic(sock, remote, half_close_linger(), count).await;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct HttpRequestLine {
    pub method: String,
    pub authority: String,
    pub port: u16,
    pub rewritten: Option<String>,
}

pub fn parse_authority(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let value = tail.strip_prefix(':')?;
            value.parse().ok()?
        };
        return Some((host.to_string(), port));
    }

    match raw.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            if host.is_empty() {
                return None;
            }
            Some((host.to_string(), port.parse().ok()?))
        }
        _ => Some((raw.to_string(), default_port)),
    }
}

pub fn parse_request_line(line: &str) -> Option<HttpRequestLine> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (authority, port) = parse_authority(target, 443)?;
        return Some(HttpRequestLine {
            method,
            authority,
            port,
            rewritten: None,
        });
    }

    if !target
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        return None;
    }
    let without_scheme = &target[7..];
    let (authority_raw, path) = match without_scheme.find(['/', '?']) {
        Some(index) => (&without_scheme[..index], &without_scheme[index..]),
        None => (without_scheme, "/"),
    };
    let authority_part = match authority_raw.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority_raw,
    };
    let (authority, port) = parse_authority(authority_part, 80)?;
    let rewritten_path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };

    Some(HttpRequestLine {
        method: method.clone(),
        authority,
        port,
        rewritten: Some(format!("{method} {rewritten_path} {version}\r\n")),
    })
}

fn forwarded_head(line: &str, head: &str) -> String {
    let rest = head.split_once("\r\n").map(|(_, tail)| tail).unwrap_or("");
    let fields: Vec<&str> = rest
        .split("\r\n")
        .filter(|field| !field.is_empty())
        .collect();
    let field_name = |field: &str| {
        field
            .split_once(':')
            .map(|(name, _)| name.trim().to_string())
    };
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut upgrades = false;
    for field in &fields {
        if let Some((name, value)) = field.split_once(':') {
            if name.trim().eq_ignore_ascii_case("connection") {
                for tok in value.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if t == "upgrade" {
                        upgrades = true;
                    }
                    if !t.is_empty() {
                        connection_tokens.push(t);
                    }
                }
            }
        }
    }

    let mut out = String::from(line);
    for field in fields {
        let Some(name) = field_name(field) else {
            continue;
        };
        let is_proxy_hdr = name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("proxy-authenticate")
            || name.eq_ignore_ascii_case("proxy-connection");
        if is_proxy_hdr {
            continue;
        }
        if upgrades {
            out.push_str(field);
            out.push_str("\r\n");
            continue;
        }
        let protected = name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("host");
        let standard_hop = ["connection", "keep-alive", "te"]
            .iter()
            .any(|hop| name.eq_ignore_ascii_case(hop));
        let listed_hop = !protected
            && connection_tokens
                .iter()
                .any(|tok| name.eq_ignore_ascii_case(tok));
        if !standard_hop && !listed_hop {
            out.push_str(field);
            out.push_str("\r\n");
        }
    }
    if upgrades {
        out.push_str("\r\n");
    } else {
        out.push_str("Connection: close\r\n\r\n");
    }
    out
}

async fn read_head(sock: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];

    loop {
        let read = sock.read(&mut chunk).await?;
        if read == 0 {
            return Err(AetherError::Other(
                "the http client closed before sending a request".into(),
            ));
        }

        let search_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..read]);

        if let Some(pos) = buf[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let early = buf.split_off(search_from + pos + 4);
            return Ok((buf, early));
        }

        if buf.len() > HTTP_HEAD_LIMIT {
            return Err(AetherError::Other("http request head too large".into()));
        }
    }
}

async fn open_tunneled(stack: &StackHandle, target: Target, port: u16) -> Result<GatewayChannel> {
    let via_gateway = gateway_proxy().filter(|_| should_use_gateway(port));

    if let Some(proxy) = via_gateway {
        let authority = match &target {
            Target::Domain(name) => name.clone(),
            Target::Ip(ip) => ip.to_string(),
        };
        match open_through_gateway(stack, proxy, &authority, port).await {
            Ok(conn) => {
                crate::proxy_guard::gateway_mark_healthy();
                return Ok(conn);
            }
            Err(AetherError::Socks(SocksError::GatewayNotAccepting(addr))) => {
                retire_gateway(&SocksError::GatewayNotAccepting(addr).to_string());
            }
            Err(e) => return Err(e),
        }
    }

    let ip = resolve(stack, target).await?;
    if routes().decide_resolved_ip(ip, port, Some(crate::routing::TransportProto::Tcp))
        == Action::Block
    {
        return Err(AetherError::Other(format!(
            "resolved address {ip}:{port} is blocked by routing rules"
        )));
    }
    let conn = stack.open_tcp(SocketAddr::new(ip, port)).await?;
    let (sender, from_stack) = conn.into_split();
    Ok((sender, from_stack, Vec::new()))
}

async fn handle_http_client(mut sock: TcpStream, stack: StackHandle) -> Result<()> {
    let (head, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(&mut sock))
        .await
        .map_err(|_| {
            AetherError::Other("the client did not send a request head in time".into())
        })??;
    if crate::proxy_guard::has_bare_cr_or_lf(&head) {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(AetherError::Other(
            "http request head contained bare CR or LF".into(),
        ));
    }
    let text = String::from_utf8_lossy(&head).to_string();
    if crate::proxy_guard::has_http_smuggling_headers(&text) {
        let _ = sock
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(AetherError::Other(
            "http request head rejected by request smuggling guard".into(),
        ));
    }
    let peer_ip = sock.peer_addr().ok().map(|a| a.ip());
    if let crate::proxy_guard::AuthPolicy::Required(ref cred) = crate::proxy_guard::auth_policy() {
        if peer_ip.is_some_and(crate::proxy_guard::auth_rate_limited) {
            let _ = sock
                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        if !cred.verify_http_proxy_auth(&text) {
            if let Some(ip) = peer_ip {
                crate::proxy_guard::auth_record_failure(ip);
            }
            let _ = sock
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"Aether\"\r\n\
                      Connection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        if let Some(ip) = peer_ip {
            crate::proxy_guard::auth_record_success(ip);
        }
    } else if matches!(crate::proxy_guard::auth_policy(), crate::proxy_guard::AuthPolicy::Invalid) {
        let _ = sock
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"Aether\"\r\n\
                  Connection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let first_line = text.split("\r\n").next().unwrap_or_default();

    let request = match parse_request_line(first_line) {
        Some(value) => value,
        None => {
            let _ = sock
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err(AetherError::Other(format!(
                "unsupported http proxy request: {first_line}"
            )));
        }
    };

    let target = match request.authority.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Domain(request.authority.clone()),
    };

    let mut connect_replied = false;
    let mut sniffed_head = Vec::new();
    let mut http_sniff_host: Option<String> = None;

    if request.rewritten.is_none()
        && matches!(target, Target::Ip(_))
        && sniff_enabled()
        && routes().has_domain_rules()
    {
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        connect_replied = true;

        let mut combined = early.clone();
        if !read_sniff_head(&mut sock, &mut combined).await {
            return Ok(());
        }
        if !combined.is_empty() {
            http_sniff_host = crate::sniff::hostname(&combined);
        }
        sniffed_head = combined;
    } else if request.rewritten.is_some()
        && matches!(target, Target::Ip(_))
        && routes().has_domain_rules()
    {
        // Plain-HTTP IP-literal requests still carry a Host header that domain block rules must see.
        http_sniff_host = crate::sniff::hostname(&head);
    }
    let early = if connect_replied { Vec::new() } else { early };

    let channel = match decide_route(routes(), &target, http_sniff_host.as_deref(), request.port) {
        Action::Block => {
            log::debug!("[route] block http {}:{}", request.authority, request.port);
            if !connect_replied {
                let _ = sock
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    .await;
            }
            return Ok(());
        }
        Action::Direct => {
            log::debug!("[route] direct http {}:{}", request.authority, request.port);
            if connect_replied {
                return handle_direct(sock, target, request.port, sniffed_head, true).await;
            }
            return relay_http_direct(sock, &request, &head, &early).await;
        }
        Action::Proxy => match open_tunneled(&stack, target, request.port).await {
            Ok(channel) => channel,
            Err(error) => {
                if !connect_replied {
                    let _ = sock
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                }
                return Err(error);
            }
        },
    };

    let (sender, from_stack, leftover) = channel;

    let preamble = request
        .rewritten
        .as_deref()
        .map(|line| forwarded_head(line, &text).into_bytes());

    if request.rewritten.is_none() && !connect_replied {
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
    }

    if !leftover.is_empty() && sock.write_all(&leftover).await.is_err() {
        return Ok(());
    }
    if let Some(bytes) = preamble {
        if sender.send(bytes).await.is_err() {
            return Ok(());
        }
    }
    if !sniffed_head.is_empty() && sender.send(sniffed_head).await.is_err() {
        return Ok(());
    }
    if !early.is_empty() && sender.send(early).await.is_err() {
        return Ok(());
    }

    relay_tunneled(sock, sender, from_stack, half_close_linger()).await;
    Ok(())
}

async fn relay_http_direct(
    mut sock: TcpStream,
    request: &HttpRequestLine,
    head: &[u8],
    early: &[u8],
) -> Result<()> {
    let client = sock.peer_addr()?.ip();
    let upstream = tokio::time::timeout(
        DIRECT_CONNECT_TIMEOUT,
        connect_direct(&request.authority, request.port, client),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "direct connect to {}:{} timed out",
                request.authority, request.port
            ),
        ))
    });

    let mut upstream = match upstream {
        Ok(stream) => stream,
        Err(error) => {
            let answer: &[u8] = if error.kind() == std::io::ErrorKind::PermissionDenied {
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"
            };
            let _ = sock.write_all(answer).await;
            return Err(error.into());
        }
    };

    match &request.rewritten {
        Some(line) => {
            let text = String::from_utf8_lossy(head).to_string();
            upstream
                .write_all(forwarded_head(line, &text).as_bytes())
                .await?;
        }
        None => {
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
        }
    }
    if !early.is_empty() {
        upstream.write_all(early).await?;
    }

    relay_direct(sock, upstream, half_close_linger()).await;
    Ok(())
}

#[cfg(test)]
mod http_proxy_tests {
    use super::{forwarded_head, parse_authority, parse_request_line, read_head};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn head_over_socket(chunks: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let owned: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
        let writer = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.expect("connect");
            for chunk in owned {
                client.write_all(&chunk).await.expect("write");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            client.flush().await.expect("flush");
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let (mut server, _) = listener.accept().await.expect("accept");
        let (head, mut leftover) = read_head(&mut server).await.expect("head");

        let mut more = vec![0u8; 64];
        let n = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            server.read(&mut more),
        )
        .await
        .map(|r| r.unwrap_or(0))
        .unwrap_or(0);
        leftover.extend_from_slice(&more[..n]);

        writer.abort();
        (head, leftover)
    }

    #[tokio::test]
    async fn a_head_arriving_in_one_piece_is_read_exactly() {
        let (head, leftover) =
            head_over_socket(&[b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n"]).await;
        assert_eq!(head, b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(leftover.is_empty());
    }

    #[tokio::test]
    async fn a_head_split_across_writes_is_still_assembled() {
        let (head, _) =
            head_over_socket(&[b"CONNECT a:443 HT", b"TP/1.1\r\nHos", b"t: a\r\n", b"\r\n"]).await;
        assert_eq!(head, b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n");
    }

    #[tokio::test]
    async fn bytes_after_the_head_are_kept_for_the_far_end() {
        let (head, leftover) =
            head_over_socket(&[b"CONNECT a:443 HTTP/1.1\r\n\r\n\x16\x03\x01pipelined"]).await;
        assert_eq!(head, b"CONNECT a:443 HTTP/1.1\r\n\r\n");
        assert_eq!(leftover, b"\x16\x03\x01pipelined");
    }

    #[test]
    fn a_connect_request_carries_the_host_and_port() {
        let parsed = parse_request_line("CONNECT ipwho.is:443 HTTP/1.1").expect("parsed");
        assert_eq!(parsed.method, "CONNECT");
        assert_eq!(parsed.authority, "ipwho.is");
        assert_eq!(parsed.port, 443);
        assert!(parsed.rewritten.is_none());
    }

    #[test]
    fn a_connect_request_without_a_port_defaults_to_https() {
        let parsed = parse_request_line("CONNECT example.com HTTP/1.1").expect("parsed");
        assert_eq!(parsed.port, 443);
    }

    #[test]
    fn a_forwarded_request_asks_the_origin_to_close_after_its_answer() {
        let head = "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\
                    Proxy-Connection: Keep-Alive\r\nConnection: keep-alive\r\n\
                    Keep-Alive: timeout=5\r\nAccept: */*\r\n\r\n";
        assert_eq!(
            forwarded_head("GET /a HTTP/1.1\r\n", head),
            "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn a_forwarded_upgrade_keeps_its_connection_fields() {
        let head = "GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\n\
                    Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(
            forwarded_head("GET /ws HTTP/1.1\r\n", head),
            "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
    }

    #[test]
    fn an_absolute_get_is_rewritten_to_origin_form() {
        let parsed = parse_request_line("GET http://ip-api.com/json/?fields=query HTTP/1.1")
            .expect("parsed");
        assert_eq!(parsed.authority, "ip-api.com");
        assert_eq!(parsed.port, 80);
        assert_eq!(
            parsed.rewritten.as_deref(),
            Some("GET /json/?fields=query HTTP/1.1\r\n")
        );
    }

    #[test]
    fn an_absolute_url_without_a_path_gets_a_root_path() {
        let parsed = parse_request_line("GET http://example.com HTTP/1.1").expect("parsed");
        assert_eq!(parsed.rewritten.as_deref(), Some("GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn an_explicit_port_in_an_absolute_url_is_honoured() {
        let parsed = parse_request_line("GET http://example.com:8080/x HTTP/1.1").expect("parsed");
        assert_eq!(parsed.port, 8080);
        assert_eq!(parsed.authority, "example.com");
    }

    #[test]
    fn ipv6_authorities_are_understood() {
        let parsed = parse_request_line("CONNECT [2606:4700::1]:443 HTTP/1.1").expect("parsed");
        assert_eq!(parsed.authority, "2606:4700::1");
        assert_eq!(parsed.port, 443);

        let bare = parse_authority("[2606:4700::1]", 443).expect("parsed");
        assert_eq!(bare, ("2606:4700::1".to_string(), 443));
        assert!(parse_authority("[2606:4700::1]garbage", 443).is_none());

        let q =
            parse_request_line("GET HtTp://user:pass@example.com?a=1 HTTP/1.1").expect("query url");
        assert_eq!(q.authority, "example.com");
        assert_eq!(q.port, 80);
        assert_eq!(q.rewritten.as_deref(), Some("GET /?a=1 HTTP/1.1\r\n"));

        let leak = "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\
                    Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
                    Connection: X-Custom-Hop\r\nX-Custom-Hop: secret\r\nTE: trailers\r\n\r\n";
        let clean = forwarded_head("GET /a HTTP/1.1\r\n", leak);
        assert!(!clean.contains("Proxy-Authorization"));
        assert!(!clean.contains("X-Custom-Hop"));
        assert!(!clean.contains("TE:"));

        let upg = "GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\n\
                   Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
                   Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let clean_upg = forwarded_head("GET /ws HTTP/1.1\r\n", upg);
        assert!(!clean_upg.contains("Proxy-Authorization"));
        assert!(clean_upg.contains("Upgrade: websocket"));
    }

    #[test]
    fn metadata_and_link_local_targets_are_blocked_for_remote_clients() {
        let lan: std::net::IpAddr = "192.168.1.50".parse().unwrap();
        let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!super::direct_target_allowed(
            lan,
            "169.254.169.254".parse().unwrap()
        ));
        assert!(!super::direct_target_allowed(
            lan,
            "fe80::1".parse().unwrap()
        ));
        assert!(super::direct_target_allowed(
            local,
            "169.254.169.254".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn socks5_rfc1929_auth_and_method_rejection_are_enforced() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_PROXY_AUTH", "admin:pass123");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let r1 = super::handshake(&mut s1).await;
            let (mut s2, _) = listener.accept().await.unwrap();
            let r2 = super::handshake(&mut s2).await;
            (r1.is_err(), r2.is_ok())
        });

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep1 = [0u8; 2];
        c1.read_exact(&mut rep1).await.unwrap();
        assert_eq!(rep1, [0x05, 0xff]);
        drop(c1);

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        let mut rep2 = [0u8; 2];
        c2.read_exact(&mut rep2).await.unwrap();
        assert_eq!(rep2, [0x05, 0x02]);
        let mut auth = vec![0x01, 5];
        auth.extend_from_slice(b"admin");
        auth.push(7);
        auth.extend_from_slice(b"pass123");
        c2.write_all(&auth).await.unwrap();
        let mut rep_auth = [0u8; 2];
        c2.read_exact(&mut rep_auth).await.unwrap();
        assert_eq!(rep_auth, [0x01, 0x00]);
        drop(c2);

        let (rejected, accepted) = srv.await.unwrap();
        crate::settings::remove("AETHER_PROXY_AUTH");
        assert!(rejected);
        assert!(accepted);
    }

    #[test]
    fn origin_form_requests_are_refused_because_a_proxy_needs_the_host() {
        assert!(parse_request_line("GET /json HTTP/1.1").is_none());
    }

    #[test]
    fn https_absolute_urls_are_refused_since_clients_must_use_connect() {
        assert!(parse_request_line("GET https://example.com/ HTTP/1.1").is_none());
    }

    #[test]
    fn a_malformed_line_is_rejected() {
        assert!(parse_request_line("").is_none());
        assert!(parse_request_line("CONNECT").is_none());
    }
}

#[cfg(test)]
mod sniff_route_tests {
    use super::*;

    fn ip(value: &str) -> Target {
        Target::Ip(value.parse().unwrap())
    }

    #[test]
    fn a_domain_rule_reaches_traffic_that_arrived_as_an_address() {
        let set = RuleSet::parse("ads.example", "");
        assert_eq!(
            decide_route(&set, &ip("93.184.216.34"), None, 443),
            Action::Proxy
        );
        assert_eq!(
            decide_route(&set, &ip("93.184.216.34"), Some("ads.example"), 443),
            Action::Block
        );
        assert_eq!(
            decide_route(&set, &ip("93.184.216.34"), Some("tracker.ads.example"), 443),
            Action::Block
        );
    }

    #[test]
    fn a_sniffed_name_can_send_traffic_direct() {
        let set = RuleSet::parse("", "internal.example");
        assert_eq!(
            decide_route(&set, &ip("10.1.2.3"), Some("internal.example"), 443),
            Action::Direct
        );
    }

    #[test]
    fn an_address_rule_still_applies_when_the_name_says_nothing() {
        let set = RuleSet::parse("10.0.0.0/8", "");
        assert_eq!(
            decide_route(&set, &ip("10.1.2.3"), Some("unlisted.example"), 443),
            Action::Block
        );
    }

    #[test]
    fn a_name_that_matches_nothing_leaves_the_address_decision_alone() {
        let set = RuleSet::parse("ads.example", "private");
        assert_eq!(
            decide_route(&set, &ip("192.168.1.5"), Some("unlisted.example"), 443),
            Action::Direct
        );
    }

    #[test]
    fn a_domain_target_is_decided_on_its_own_name() {
        let set = RuleSet::parse("ads.example", "");
        let target = Target::Domain("ads.example".to_string());
        assert_eq!(decide_route(&set, &target, None, 443), Action::Block);
    }

    #[tokio::test]
    async fn a_server_speaks_first_protocol_survives_the_sniff_window() {
        crate::settings::set("AETHER_ROUTE_SNIFF_MS", "50");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let quiet = tokio::spawn(async move {
            let _client = tokio::net::TcpStream::connect(address).await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        });

        let (mut server, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let ok = read_sniff_head(&mut server, &mut head).await;
        crate::settings::remove("AETHER_ROUTE_SNIFF_MS");

        assert!(
            ok && head.is_empty(),
            "a client that waits for a greeting must not be treated as gone"
        );
        quiet.abort();
    }

    #[tokio::test]
    async fn a_client_that_hangs_up_is_reported_as_gone() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let client = tokio::net::TcpStream::connect(address).await.unwrap();
            drop(client);
        });

        let (mut server, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        assert!(!read_sniff_head(&mut server, &mut head).await);
    }

    #[test]
    fn sniffing_is_on_unless_it_is_turned_off() {
        crate::settings::remove("AETHER_ROUTE_SNIFF");
        assert!(sniff_enabled());
        crate::settings::set("AETHER_ROUTE_SNIFF", "0");
        assert!(!sniff_enabled());
        crate::settings::set("AETHER_ROUTE_SNIFF", "off");
        assert!(!sniff_enabled());
        crate::settings::set("AETHER_ROUTE_SNIFF", "1");
        assert!(sniff_enabled());
        crate::settings::remove("AETHER_ROUTE_SNIFF");
    }

    #[tokio::test]
    async fn psiphon_socks5_forward_applies_direct_block_and_proxy_routes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _options = crate::tls::hold_options().await;

        // Local direct target server (echoes "DIRECT:" + payload).
        let direct_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_srv.local_addr().unwrap();
        let direct_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = direct_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(b"DIR:").await;
                        let _ = s.write_all(&buf).await;
                    }
                });
            }
        });

        // Mock Psiphon upstream SOCKS5 server (counts hits and echoes "UP:" + payload).
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);
        let upstream_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_srv.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream_srv.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    if s.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut hdr = [0u8; 4];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let skip = match hdr[3] {
                        0x01 => 6,
                        0x04 => 18,
                        0x03 => {
                            let mut n = [0u8; 1];
                            if s.read_exact(&mut n).await.is_err() {
                                return;
                            }
                            n[0] as usize + 2
                        }
                        _ => return,
                    };
                    let mut rest = vec![0u8; skip];
                    if s.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(b"UP_:").await;
                        let _ = s.write_all(&buf).await;
                    }
                });
            }
        });

        crate::settings::set("AETHER_ROUTE_DIRECT", "127.0.0.1");
        crate::settings::set("AETHER_ROUTE_BLOCK", "blocked.example");
        crate::settings::remove("AETHER_PROXY_AUTH");
        crate::routing::reload();

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let fwd_task = tokio::spawn(forward(front, "psiphon socks5", upstream_addr, Count::FurtherOn));

        // 1. Direct target -> hits direct_srv directly, upstream_hits remains 0.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x00]);
            let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            req.extend_from_slice(&direct_addr.port().to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            c.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 8];
            c.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"DIR:ping");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
        }

        // 2. Blocked domain -> REP_NOT_ALLOWED (0x02), upstream_hits remains 0.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            let host = b"blocked.example";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&443u16.to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], REP_NOT_ALLOWED);
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
        }

        // 3. Proxied domain -> forwarded through mock upstream SOCKS5, upstream_hits == 1.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            let host = b"proxied.example";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&443u16.to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            c.write_all(b"pong").await.unwrap();
            let mut out = [0u8; 8];
            c.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"UP_:pong");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
        }

        fwd_task.abort();
        direct_task.abort();
        upstream_task.abort();
        crate::settings::remove("AETHER_ROUTE_DIRECT");
        crate::settings::remove("AETHER_ROUTE_BLOCK");
        crate::routing::reload();
    }

    #[tokio::test]
    async fn psiphon_http_forward_enforces_routes_and_auth_and_strips_credentials() {
        let _options = crate::tls::hold_options().await;

        let direct_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_srv.local_addr().unwrap();
        let direct_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = direct_srv.accept().await {
                tokio::spawn(async move {
                    let _ = read_head(&mut s).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nDIRECT")
                        .await;
                });
            }
        });

        let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured);
        let upstream_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_srv.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream_srv.accept().await {
                let cap = Arc::clone(&captured_clone);
                tokio::spawn(async move {
                    if let Ok((head, _)) = read_head(&mut s).await {
                        *cap.lock().await = String::from_utf8_lossy(&head).to_string();
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nUPSTREAM")
                            .await;
                    }
                });
            }
        });

        crate::settings::set("AETHER_ROUTE_DIRECT", "127.0.0.1");
        crate::settings::set("AETHER_ROUTE_BLOCK", "blocked.example");
        crate::settings::set("AETHER_PROXY_AUTH", "alice:secret");
        crate::routing::reload();

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let fwd_task = tokio::spawn(forward(front, "psiphon http proxy", upstream_addr, Count::FurtherOn));

        // 1. Missing Proxy-Authorization -> 407.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            c.write_all(b"GET http://proxied.example/ HTTP/1.1\r\nHost: proxied.example\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 407"));
        }

        // Basic base64("alice:secret") = "YWxpY2U6c2VjcmV0"
        let auth_hdr = "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n";

        // 2. Blocked host -> 403.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            let req = format!(
                "GET http://blocked.example/ HTTP/1.1\r\nHost: blocked.example\r\n{auth_hdr}\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"));
        }

        // 3. Direct target -> hits direct_srv directly.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/test HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_hdr}\r\n",
                direct_addr.port(),
                direct_addr.port()
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp).ends_with("DIRECT"));
        }

        // 4. Proxied target -> reaches upstream with Proxy-Authorization stripped & Connection: close.
        {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            let req = format!(
                "GET http://proxied.example/ok HTTP/1.1\r\nHost: proxied.example\r\n\
                 Proxy-Connection: keep-alive\r\n{auth_hdr}\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp).ends_with("UPSTREAM"));
            let seen = captured.lock().await.clone();
            assert!(!seen.contains("Proxy-Authorization"), "credentials leaked: {seen}");
            assert!(seen.contains("Connection: close"), "missing Connection: close: {seen}");
        }

        fwd_task.abort();
        direct_task.abort();
        upstream_task.abort();
        crate::settings::remove("AETHER_ROUTE_DIRECT");
        crate::settings::remove("AETHER_ROUTE_BLOCK");
        crate::settings::remove("AETHER_PROXY_AUTH");
        crate::routing::reload();
    }
}
