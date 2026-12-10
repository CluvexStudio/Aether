use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::error::AetherError;
use crate::socks::{ATYP_DOMAIN, ATYP_V4, ATYP_V6, CMD_CONNECT, CMD_UDP_ASSOCIATE, REP_OK, VER};
use crate::Result;

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("--upstream cannot be used: {0}; aether ends rather than connect around it")]
    Unusable(String),
    #[error("{0} is not an upstream proxy kind aether understands")]
    UnknownKind(String),
    #[error(
        "an https:// upstream with a password is refused: aether talks to its upstream over \
         plain http, which would send the password in the clear; use http:// only if that is \
         acceptable, or socks5://"
    )]
    PasswordOverHttps,
    #[error("{url} is unusable: {reason}")]
    UnusableUrl { url: String, reason: String },
    #[error("the upstream proxy at {0} did not answer in time")]
    Silent(String),
    #[error("only a socks5 proxy can carry udp, an http proxy cannot")]
    UdpNeedsSocks5,
    #[error("the upstream proxy at {0} never opened a udp relay")]
    NoUdpRelay(String),
    #[error("the upstream proxy did not speak socks5")]
    NotSocks5,
    #[error("the upstream proxy skipped authentication even though credentials are configured")]
    SkippedAuthentication,
    #[error("the upstream proxy rejected every authentication method offered")]
    NoAcceptableMethod,
    #[error("the upstream proxy asked for authentication method {0}, which aether cannot do")]
    UnknownMethod(u8),
    #[error("the upstream proxy credentials are longer than socks5 allows")]
    CredentialsTooLong,
    #[error("the upstream proxy answered the password negotiation with the wrong version")]
    WrongAuthVersion,
    #[error("the upstream proxy refused the credentials supplied")]
    CredentialsRefused,
    #[error("the upstream proxy sent an oversized answer")]
    OversizedAnswer,
    #[error("the upstream proxy closed before answering the connect")]
    ClosedBeforeAnswer,
    #[error("the upstream proxy answer was not http")]
    NotHttp,
    #[error("the upstream proxy answered {0} to the connect")]
    ConnectRefused(u16),
    #[error("{0} is not a host and port an upstream proxy can live at")]
    BadEndpoint(String),
    #[error("{0:?} is no name a socks5 proxy can be asked for")]
    BadName(String),
    #[error("the upstream proxy answered with something other than socks5")]
    AnsweredNotSocks5,
    #[error("the upstream proxy refused the request with code {0}")]
    RequestRefused(u8),
    #[error("the upstream proxy sent address type {0}, which aether cannot read")]
    UnknownAddressType(u8),
    #[error("{0} does not resolve to a usable relay address")]
    Unresolvable(String),
}

const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_REJECTED: u8 = 0xff;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Socks5,
    Http,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Socks5 => "socks5",
            Kind::Http => "http",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Upstream {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

tokio::task_local! {
    /// The proxy one task goes through instead of AETHER_UPSTREAM, see [`through`].
    static TASK_UPSTREAM: Upstream;
}

/// Runs `future` with the connections it makes going through `proxy` instead of AETHER_UPSTREAM.
/// The setting stays as it is, and every other task of the process keeps going through it, so one
/// call can be sent elsewhere, as gool sends the registration of its wireguard identity through
/// its tunnel, without the rest of the process following it. A task `future` spawns goes through
/// the setting as well.
pub async fn through<F: std::future::Future>(proxy: Upstream, future: F) -> F::Output {
    TASK_UPSTREAM.scope(proxy, future).await
}

/// The proxy AETHER_UPSTREAM names, as it names it now, or the one a task runs [`through`]. It is
/// looked up on every call rather than once: --tor-reverse and --psiphon-reverse name their
/// carrier only when it is up, and tor looks the setting up while it bootstraps, to fetch bridges,
/// so an answer kept from then sent the registration and the tunnel past the carrier instead of
/// through it. A setting is parsed, and announced, only when it changes.
pub fn configured() -> Option<Upstream> {
    if let Ok(proxy) = TASK_UPSTREAM.try_with(Upstream::clone) {
        return Some(proxy);
    }
    static SEEN: std::sync::Mutex<Option<(String, Option<Upstream>)>> = std::sync::Mutex::new(None);
    let raw = crate::settings::var("AETHER_UPSTREAM").unwrap_or_default();
    let mut seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    remembered(&mut seen, raw)
}

/// Stops aether when AETHER_UPSTREAM, which --upstream sets, names a proxy it cannot dial through:
/// [`configured`] sets such a setting aside, and every connection would then go straight out,
/// around the proxy the user named. A blank setting names none.
pub fn check_setting() -> Result<()> {
    usable(&crate::settings::var("AETHER_UPSTREAM").unwrap_or_default())
}

/// Whether `raw`, a setting of AETHER_UPSTREAM, is blank or names a proxy aether can dial through.
fn usable(raw: &str) -> Result<()> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    Upstream::parse(raw)
        .map(|_| ())
        .map_err(|e| AetherError::from(UpstreamError::Unusable(e.detail())))
}

/// The hold on AETHER_UPSTREAM of a test: the variable is the whole process's, and the tests run
/// side by side, so each test that sets it, or that dials through the setting, holds it first.
/// Let go, the hold clears the variable, which a test that failed half way may have left set.
#[cfg(test)]
pub(crate) struct SettingHeld {
    _held: tokio::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for SettingHeld {
    fn drop(&mut self) {
        crate::settings::remove("AETHER_UPSTREAM");
    }
}

/// Waits for the hold on AETHER_UPSTREAM, see `SettingHeld`; the variable starts out clear.
#[cfg(test)]
pub(crate) async fn hold_setting() -> SettingHeld {
    static SETTING: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    let held = SETTING
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    crate::settings::remove("AETHER_UPSTREAM");
    SettingHeld { _held: held }
}

/// The proxy `raw` names, parsed once per setting: while the setting stays the same, the proxy
/// `seen` holds for it is used again.
fn remembered(seen: &mut Option<(String, Option<Upstream>)>, raw: String) -> Option<Upstream> {
    if let Some((last, upstream)) = seen.as_ref() {
        if *last == raw {
            return upstream.clone();
        }
    }
    let upstream = Upstream::from_value(&raw);
    *seen = Some((raw, upstream.clone()));
    upstream
}

impl Upstream {
    pub fn from_env() -> Option<Self> {
        Self::from_value(&crate::settings::var("AETHER_UPSTREAM").ok()?)
    }

    /// The proxy `raw` names, announced in the log; none when it is blank or cannot be read.
    fn from_value(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }

        match Self::parse(trimmed) {
            Ok(upstream) => {
                log::info!(
                    "[+] dialling out through the {} proxy at {}:{}",
                    upstream.kind.label(),
                    upstream.host,
                    upstream.port
                );
                Some(upstream)
            }
            Err(error) => {
                log::error!("[-] the upstream proxy setting was ignored: {error}");
                None
            }
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let (scheme, rest) = match raw.split_once("://") {
            Some((scheme, rest)) => (scheme.to_lowercase(), rest),
            None => ("socks5".to_string(), raw),
        };

        let kind = match scheme.as_str() {
            "socks5" | "socks5h" | "socks" => Kind::Socks5,
            "http" | "https" => Kind::Http,
            other => {
                return Err(AetherError::from(UpstreamError::UnknownKind(
                    other.to_string(),
                )))
            }
        };

        let (credentials, endpoint) = match rest.rsplit_once('@') {
            Some((credentials, endpoint)) => (Some(credentials), endpoint),
            None => (None, rest),
        };

        if scheme == "https" {
            if credentials.is_some() {
                return Err(AetherError::from(UpstreamError::PasswordOverHttps));
            }
            log::warn!(
                "[-] the upstream is written as https:// but aether talks to it over plain http; \
                 the tunnel inside stays encrypted"
            );
        }

        let endpoint = endpoint.trim_end_matches('/');
        let (host, port) = split_endpoint(endpoint)?;

        let (user, password) = match credentials {
            Some(pair) => match pair.split_once(':') {
                Some((user, password)) => {
                    (Some(percent_decode(user)), Some(percent_decode(password)))
                }
                None => (Some(percent_decode(pair)), None),
            },
            None => (None, None),
        };

        Ok(Self {
            kind,
            host,
            port,
            user,
            password,
        })
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn url(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let scheme = match self.kind {
            Kind::Socks5 => "socks5h",
            Kind::Http => "http",
        };
        format!("{scheme}://{host}:{}", self.port)
    }

    /// The proxy as psiphon's UpstreamProxyURL takes it: socks5 or http, with any credentials
    /// written into the address.
    pub fn psiphon_url(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let scheme = match self.kind {
            Kind::Socks5 => "socks5",
            Kind::Http => "http",
        };
        format!("{scheme}://{}{host}:{}", self.credentials(), self.port)
    }

    /// The proxy tor can dial its relays and bridges through, as tor's outbound proxy takes it: a
    /// socks5 proxy at an address, with no name to resolve, and any credentials written into the
    /// address. One with a password is taken on this machine only: tor prints a proxy elsewhere in
    /// its log, password and all.
    pub fn tor_proxy(&self) -> Option<String> {
        if self.kind != Kind::Socks5 {
            return None;
        }
        let ip: IpAddr = self.host.parse().ok()?;
        if self.user.is_some() && !ip.is_loopback() {
            return None;
        }
        Some(format!(
            "socks5://{}{}",
            self.credentials(),
            SocketAddr::new(ip, self.port)
        ))
    }

    /// The credentials as a proxy's address carries them, percent-encoded and ending in @; empty
    /// without a user.
    fn credentials(&self) -> String {
        match (&self.user, &self.password) {
            (Some(user), Some(password)) => {
                format!("{}:{}@", percent_encode(user), percent_encode(password))
            }
            (Some(user), None) => format!("{}@", percent_encode(user)),
            _ => String::new(),
        }
    }

    pub fn as_reqwest_proxy(&self) -> Result<reqwest::Proxy> {
        let proxy = reqwest::Proxy::all(self.url()).map_err(|error| {
            AetherError::from(UpstreamError::UnusableUrl {
                url: self.url(),
                reason: error.to_string(),
            })
        })?;

        match &self.user {
            Some(user) => Ok(proxy.basic_auth(user, self.password.as_deref().unwrap_or(""))),
            None => Ok(proxy),
        }
    }

    pub async fn connect(&self, target: SocketAddr) -> Result<TcpStream> {
        self.open(encode_request(CMD_CONNECT, target), &target.to_string())
            .await
    }

    /// A TCP connection to `host`:`port` through the proxy. A name goes to the proxy as it is,
    /// for the proxy to look up, so that no DNS query for it leaves this machine.
    pub async fn connect_host(&self, host: &str, port: u16) -> Result<TcpStream> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.connect(SocketAddr::new(ip, port)).await;
        }
        self.open(
            encode_name_request(CMD_CONNECT, host, port)?,
            &format!("{host}:{port}"),
        )
        .await
    }

    /// A TCP connection through the proxy: `socks_request` asked of a socks5 proxy, a CONNECT
    /// to `authority` of an http one.
    async fn open(&self, socks_request: Vec<u8>, authority: &str) -> Result<TcpStream> {
        let attempt = async {
            let mut stream = crate::egress::tcp_connect_host(&self.host, self.port).await?;
            let _ = stream.set_nodelay(true);

            match self.kind {
                Kind::Socks5 => {
                    self.socks_greet(&mut stream).await?;
                    stream.write_all(&socks_request).await?;
                    read_reply(&mut stream).await?;
                }
                Kind::Http => self.http_connect(&mut stream, authority).await?,
            }

            Ok(stream)
        };

        match tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt).await {
            Ok(result) => result,
            Err(_) => Err(AetherError::from(UpstreamError::Silent(self.endpoint()))),
        }
    }

    pub async fn associate(&self) -> Result<UdpRelay> {
        if self.kind != Kind::Socks5 {
            return Err(AetherError::from(UpstreamError::UdpNeedsSocks5));
        }

        let attempt = async {
            let mut control = crate::egress::tcp_connect_host(&self.host, self.port).await?;
            let _ = control.set_nodelay(true);
            self.socks_greet(&mut control).await?;

            let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let request = encode_request(CMD_UDP_ASSOCIATE, unspecified);
            control.write_all(&request).await?;
            let bound = read_reply(&mut control).await?;
            let control_peer = control.peer_addr().ok().map(|a| a.ip());

            let relay = relay_address(bound, &self.host, self.port, control_peer).await?;
            let local = if relay.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = crate::egress::udp_bind(local.parse().expect("a wildcard address"))?;
            socket.connect(relay).await?;

            Ok(UdpRelay {
                socket,
                relay,
                control,
            })
        };

        match tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt).await {
            Ok(result) => result,
            Err(_) => Err(AetherError::from(UpstreamError::NoUdpRelay(
                self.endpoint(),
            ))),
        }
    }

    async fn socks_greet(&self, stream: &mut TcpStream) -> Result<()> {
        let wants_auth = self.user.is_some();
        let greeting: Vec<u8> = if wants_auth {
            vec![VER, 1, AUTH_USERPASS]
        } else {
            vec![VER, 1, AUTH_NONE]
        };
        stream.write_all(&greeting).await?;

        let mut answer = [0u8; 2];
        stream.read_exact(&mut answer).await?;
        if answer[0] != VER {
            return Err(AetherError::from(UpstreamError::NotSocks5));
        }

        match answer[1] {
            AUTH_NONE if wants_auth => Err(AetherError::from(UpstreamError::SkippedAuthentication)),
            AUTH_NONE => Ok(()),
            AUTH_USERPASS => self.socks_authenticate(stream).await,
            AUTH_REJECTED => Err(AetherError::from(UpstreamError::NoAcceptableMethod)),
            other => Err(AetherError::from(UpstreamError::UnknownMethod(other))),
        }
    }

    async fn socks_authenticate(&self, stream: &mut TcpStream) -> Result<()> {
        let user = self.user.clone().unwrap_or_default();
        let password = self.password.clone().unwrap_or_default();

        if user.len() > 255 || password.len() > 255 {
            return Err(AetherError::from(UpstreamError::CredentialsTooLong));
        }

        let mut message = Vec::with_capacity(3 + user.len() + password.len());
        message.push(0x01);
        message.push(user.len() as u8);
        message.extend_from_slice(user.as_bytes());
        message.push(password.len() as u8);
        message.extend_from_slice(password.as_bytes());
        stream.write_all(&message).await?;

        let mut answer = [0u8; 2];
        stream.read_exact(&mut answer).await?;
        if answer[0] != 0x01 {
            return Err(AetherError::from(UpstreamError::WrongAuthVersion));
        }
        if answer[1] != 0x00 {
            return Err(AetherError::from(UpstreamError::CredentialsRefused));
        }
        Ok(())
    }

    async fn http_connect(&self, stream: &mut TcpStream, authority: &str) -> Result<()> {
        if authority.is_empty() || authority.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(AetherError::from(UpstreamError::NotHttp));
        }
        let mut request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );

        if let Some(user) = &self.user {
            let password = self.password.clone().unwrap_or_default();
            let token =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
            request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        request.push_str("\r\n");

        stream.write_all(request.as_bytes()).await?;

        let mut head = Vec::with_capacity(256);
        let mut chunk = [0u8; 512];
        loop {
            let peeked = stream.peek(&mut chunk).await?;
            if peeked == 0 {
                return Err(AetherError::from(UpstreamError::ClosedBeforeAnswer));
            }
            let tail_start = head.len().saturating_sub(3);
            let found = find_header_end(&head[tail_start..], &chunk[..peeked]);
            let consume = found.unwrap_or(peeked);
            if head.len() + consume > 8192 {
                return Err(AetherError::from(UpstreamError::OversizedAnswer));
            }
            stream.read_exact(&mut chunk[..consume]).await?;
            head.extend_from_slice(&chunk[..consume]);
            if found.is_some() {
                break;
            }
        }

        let status = http_status(&head).ok_or_else(|| AetherError::from(UpstreamError::NotHttp))?;

        if !(200..300).contains(&status) {
            return Err(AetherError::from(UpstreamError::ConnectRefused(status)));
        }
        Ok(())
    }
}

pub struct UdpRelay {
    socket: UdpSocket,
    relay: SocketAddr,
    control: TcpStream,
}

impl UdpRelay {
    pub fn relay(&self) -> SocketAddr {
        self.relay
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        let mut framed = Vec::with_capacity(22 + payload.len());
        send_framed_udp(&self.socket, payload, target, &mut framed).await
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut framed = vec![0u8; out.len().max(2048) + 512];
        recv_framed_udp(&self.socket, out, &mut framed).await
    }
}

async fn send_framed_udp(
    socket: &UdpSocket,
    payload: &[u8],
    target: SocketAddr,
    scratch: &mut Vec<u8>,
) -> std::io::Result<usize> {
    scratch.clear();
    encode_udp_header_into(target, scratch);
    scratch.extend_from_slice(payload);
    socket.send(scratch).await?;
    Ok(payload.len())
}

async fn recv_framed_udp(
    socket: &UdpSocket,
    out: &mut [u8],
    scratch: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    let read = socket.recv(scratch).await?;

    let (origin, offset) = decode_udp_header(&scratch[..read]).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the udp relay sent a malformed header",
        )
    })?;

    let payload = &scratch[offset..read];
    let copied = payload.len().min(out.len());
    out[..copied].copy_from_slice(&payload[..copied]);
    Ok((copied, origin))
}

struct Detour {
    id: u64,
    shim: SocketAddr,
    peer: SocketAddr,
}

#[derive(Default)]
#[must_use = "the detour is closed as soon as its guard is dropped"]
pub struct DetourGuard(Option<(SocketAddr, u64, tokio::task::AbortHandle)>);

impl Drop for DetourGuard {
    fn drop(&mut self) {
        if let Some((client, id, pump)) = self.0.take() {
            pump.abort();
            forget_detour(client, id);
        }
    }
}

static HAS_DETOURS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn forget_detour(client: SocketAddr, id: u64) {
    if let Ok(mut map) = detours().lock() {
        if map.get(&client).is_some_and(|detour| detour.id == id) {
            map.remove(&client);
            if map.is_empty() {
                HAS_DETOURS.store(false, std::sync::atomic::Ordering::Release);
            }
        }
    }
}

fn next_detour_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn detours() -> &'static std::sync::Mutex<std::collections::HashMap<SocketAddr, Detour>> {
    static DETOURS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<SocketAddr, Detour>>,
    > = std::sync::OnceLock::new();
    DETOURS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn relay_target(local: SocketAddr, intended: SocketAddr) -> SocketAddr {
    if !HAS_DETOURS.load(std::sync::atomic::Ordering::Acquire) {
        return intended;
    }
    match detours().lock() {
        Ok(map) => map.get(&local).map(|d| d.shim).unwrap_or(intended),
        Err(_) => intended,
    }
}

pub fn real_source(local: SocketAddr, observed: SocketAddr) -> SocketAddr {
    if !HAS_DETOURS.load(std::sync::atomic::Ordering::Acquire) {
        return observed;
    }
    match detours().lock() {
        Ok(map) => match map.get(&local) {
            Some(detour) if detour.shim == observed => detour.peer,
            _ => observed,
        },
        Err(_) => observed,
    }
}

pub async fn attach_detour(socket: &UdpSocket, peer: SocketAddr) -> Result<DetourGuard> {
    match configured() {
        Some(proxy) => attach_detour_via(&proxy, socket, peer).await,
        None => Ok(DetourGuard::default()),
    }
}

async fn attach_detour_via(
    proxy: &Upstream,
    socket: &UdpSocket,
    peer: SocketAddr,
) -> Result<DetourGuard> {
    if crate::routing::is_private(peer.ip()) {
        log::debug!("[*] {peer} is local, reaching it without the upstream proxy");
        return Ok(DetourGuard::default());
    }

    let relay = proxy.associate().await?;
    let client = socket.local_addr()?;
    let loopback = if client.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    let shim = UdpSocket::bind(SocketAddr::new(loopback, 0)).await?;
    let shim_address = shim.local_addr()?;
    let id = next_detour_id();

    if let Ok(mut map) = detours().lock() {
        map.insert(
            client,
            Detour {
                id,
                shim: shim_address,
                peer,
            },
        );
        HAS_DETOURS.store(true, std::sync::atomic::Ordering::Release);
    }

    log::info!(
        "[+] {peer} is reached through the upstream relay at {}",
        relay.relay()
    );

    let task = tokio::spawn(async move {
        if let Err(error) = pump(shim, client, peer, relay).await {
            log::warn!("[-] the upstream udp relay for {peer} stopped: {error}");
        }
    });

    Ok(DetourGuard(Some((client, id, task.abort_handle()))))
}

pub async fn bind_via_upstream(peer: SocketAddr) -> Result<(UdpSocket, SocketAddr, DetourGuard)> {
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let socket = crate::egress::udp_bind(bind.parse().expect("a wildcard address"))?;
    let detour = attach_detour(&socket, peer).await?;

    let local = socket.local_addr()?;
    let target = relay_target(local, peer);
    socket.connect(target).await?;

    Ok((socket, target, detour))
}

fn from_detoured_socket(client: SocketAddr, origin: SocketAddr) -> bool {
    origin.port() == client.port()
        && (origin.ip() == client.ip()
            || (client.ip().is_unspecified() && origin.ip().is_loopback()))
}

async fn pump(
    shim: UdpSocket,
    client: SocketAddr,
    peer: SocketAddr,
    relay: UdpRelay,
) -> std::io::Result<()> {
    let UdpRelay {
        socket: relay_socket,
        mut control,
        ..
    } = relay;
    let mut from_client = vec![0u8; 65535];
    let mut send_scratch = Vec::with_capacity(2048);
    let mut recv_scratch = vec![0u8; 65535 + 512];
    let mut ctrl_buf = [0u8; 16];
    let mut reply_to: Option<SocketAddr> = None;

    loop {
        tokio::select! {
            read = shim.recv_from(&mut from_client) => {
                let (len, origin) = read?;
                if !from_detoured_socket(client, origin) {
                    continue;
                }
                reply_to = Some(origin);
                send_framed_udp(&relay_socket, &from_client[..len], peer, &mut send_scratch)
                    .await?;
            }
            read = relay_socket.recv(&mut recv_scratch) => {
                let read = read?;
                let Some((_origin, offset)) = decode_udp_header(&recv_scratch[..read]) else {
                    continue;
                };
                if let Some(to) = reply_to {
                    shim.send_to(&recv_scratch[offset..read], to).await?;
                }
            }
            ctrl = control.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "upstream socks5 udp control connection closed",
                        ));
                    }
                    Ok(_) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

fn split_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let malformed = || AetherError::from(UpstreamError::BadEndpoint(endpoint.to_string()));

    if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(malformed)?;
        let port = tail.strip_prefix(':').ok_or_else(malformed)?;
        let port = port.parse::<u16>().map_err(|_| malformed())?;
        if host.is_empty() || port == 0 {
            return Err(malformed());
        }
        return Ok((host.to_string(), port));
    }

    let (host, port) = endpoint.rsplit_once(':').ok_or_else(malformed)?;
    let port = port.parse::<u16>().map_err(|_| malformed())?;
    if host.is_empty() || port == 0 {
        return Err(malformed());
    }
    Ok((host.to_string(), port))
}

fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn find_header_end(tail: &[u8], chunk: &[u8]) -> Option<usize> {
    let tail_len = tail.len().min(3);
    let tail = &tail[tail.len() - tail_len..];
    let mut window = [0u8; 515];
    let total = tail_len + chunk.len().min(512);
    window[..tail_len].copy_from_slice(tail);
    window[tail_len..total].copy_from_slice(&chunk[..total - tail_len]);
    window[..total]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4 - tail_len)
}

fn http_status(head: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(head);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn encode_address_into(target: SocketAddr, out: &mut Vec<u8>) {
    match target.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_V4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_V6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
}

pub fn encode_address(target: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    encode_address_into(target, &mut out);
    out
}

fn encode_udp_header_into(target: SocketAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_address_into(target, out);
}

pub fn encode_request(command: u8, target: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.push(VER);
    out.push(command);
    out.push(0x00);
    out.extend_from_slice(&encode_address(target));
    out
}

/// A socks5 request for `name`:`port`, the name for the proxy to look up (RFC 1928, 4-5).
pub fn encode_name_request(command: u8, name: &str, port: u16) -> Result<Vec<u8>> {
    let length = u8::try_from(name.len())
        .ok()
        .filter(|length| *length > 0)
        .ok_or_else(|| AetherError::from(UpstreamError::BadName(name.to_string())))?;
    let mut out = Vec::with_capacity(7 + name.len());
    out.extend_from_slice(&[VER, command, 0x00, ATYP_DOMAIN, length]);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

pub fn encode_udp_header(target: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.push(0x00);
    out.push(0x00);
    out.push(0x00);
    out.extend_from_slice(&encode_address(target));
    out
}

pub fn decode_udp_header(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    if buf.len() < 4 || buf[2] != 0x00 {
        return None;
    }

    match buf[3] {
        ATYP_V4 => {
            if buf.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), 10))
        }
        ATYP_V6 => {
            if buf.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Some((SocketAddr::new(IpAddr::V6(octets.into()), port), 22))
        }
        ATYP_DOMAIN => {
            let length = *buf.get(4)? as usize;
            let end = 5 + length;
            if buf.len() < end + 2 {
                return None;
            }
            let port = u16::from_be_bytes([buf[end], buf[end + 1]]);
            let name = std::str::from_utf8(&buf[5..end]).ok()?;
            let ip = name.parse::<IpAddr>().ok()?;
            Some((SocketAddr::new(ip, port), end + 2))
        }
        _ => None,
    }
}

enum BoundAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

async fn read_reply(stream: &mut TcpStream) -> Result<BoundAddr> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;

    if head[0] != VER {
        return Err(AetherError::from(UpstreamError::AnsweredNotSocks5));
    }
    if head[1] != REP_OK {
        return Err(AetherError::from(UpstreamError::RequestRefused(head[1])));
    }

    let bound = match head[3] {
        ATYP_V4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            BoundAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                u16::from_be_bytes(port),
            ))
        }
        ATYP_V6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            BoundAddr::Ip(SocketAddr::new(
                IpAddr::V6(octets.into()),
                u16::from_be_bytes(port),
            ))
        }
        ATYP_DOMAIN => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; length[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            let port = u16::from_be_bytes(port);
            let text = String::from_utf8_lossy(&name);
            if let Ok(ip) = text.parse::<IpAddr>() {
                BoundAddr::Ip(SocketAddr::new(ip, port))
            } else if !text.trim().is_empty() {
                BoundAddr::Domain(text.into_owned(), port)
            } else {
                BoundAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
            }
        }
        other => return Err(AetherError::from(UpstreamError::UnknownAddressType(other))),
    };

    Ok(bound)
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

async fn relay_address(
    bound: BoundAddr,
    host: &str,
    port: u16,
    control_peer: Option<IpAddr>,
) -> Result<SocketAddr> {
    let pin_if_unsafe = |addr: SocketAddr| -> SocketAddr {
        // Never let a remote SOCKS5 proxy redirect UDP traffic to local loopback or link-local.
        if let Some(peer_ip) = control_peer.filter(|ip| !ip.is_loopback()) {
            if addr.ip().is_loopback() || addr.ip().is_unspecified() || is_link_local_ip(addr.ip())
            {
                return SocketAddr::new(peer_ip, addr.port());
            }
        }
        addr
    };

    let (lookup_host, relay_port) = match bound {
        BoundAddr::Ip(addr) if !addr.ip().is_unspecified() && addr.port() != 0 => {
            return Ok(pin_if_unsafe(addr));
        }
        BoundAddr::Ip(addr) => {
            let relay_port = if addr.port() == 0 { port } else { addr.port() };
            if let Some(peer_ip) = control_peer {
                return Ok(SocketAddr::new(peer_ip, relay_port));
            }
            (host.to_string(), relay_port)
        }
        BoundAddr::Domain(domain, bound_port) => {
            let relay_port = if bound_port == 0 { port } else { bound_port };
            // Avoid unproxied local DNS lookup of an attacker-supplied remote BND.ADDR domain.
            if !domain.eq_ignore_ascii_case(host) {
                if let Some(peer_ip) = control_peer {
                    return Ok(SocketAddr::new(peer_ip, relay_port));
                }
                return Err(AetherError::from(UpstreamError::Unresolvable(domain)));
            }
            (domain, relay_port)
        }
    };

    if let Ok(ip) = lookup_host.parse::<IpAddr>() {
        return Ok(pin_if_unsafe(SocketAddr::new(ip, relay_port)));
    }

    let found = tokio::net::lookup_host((lookup_host.as_str(), relay_port))
        .await?
        .next();
    found
        .map(pin_if_unsafe)
        .ok_or_else(|| AetherError::from(UpstreamError::Unresolvable(lookup_host)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_aether_can_dial_through_or_none_lets_it_start() {
        for raw in [
            "",
            "   ",
            "socks5://127.0.0.1:1080",
            "socks5h://user:secret@[::1]:1080",
            "http://proxy.example:8080",
        ] {
            assert!(usable(raw).is_ok(), "{raw}");
        }
    }

    #[test]
    fn a_setting_aether_would_set_aside_stops_it_instead_of_going_around_it() {
        for raw in [
            "socks5://127.0.0.1:0",
            "socks5://127.0.0.1",
            "ftp://127.0.0.1:21",
            "https://user:secret@proxy.example:443",
        ] {
            let error = usable(raw).unwrap_err().to_string();
            assert!(
                error.starts_with("--upstream cannot be used: ")
                    && error.ends_with("aether ends rather than connect around it")
                    && !error.contains("used: other: "),
                "{raw}: {error}"
            );
            // The password a setting carries stays out of what aether prints.
            assert!(!error.contains("secret"), "{error}");
        }
        assert_eq!(
            usable("socks5://127.0.0.1:0").unwrap_err().to_string(),
            "--upstream cannot be used: 127.0.0.1:0 is not a host and port an upstream \
             proxy can live at; aether ends rather than connect around it"
        );
    }

    #[tokio::test]
    async fn a_task_through_a_proxy_of_its_own_leaves_the_rest_on_the_setting() {
        let _setting = hold_setting().await;
        crate::settings::set("AETHER_UPSTREAM", "socks5://127.0.0.1:1080");
        let tunnel = Upstream::parse("socks5h://127.0.0.1:2080").expect("proxy");

        // Another task looks while the one inside is still there.
        let (look, looking) = tokio::sync::oneshot::channel::<()>();
        let (seen, saw) = tokio::sync::oneshot::channel::<Option<Upstream>>();
        tokio::spawn(async move {
            looking.await.ok();
            seen.send(configured()).ok();
        });
        let (inside, beside, spawned) = through(tunnel, async move {
            look.send(()).ok();
            let beside = saw.await.expect("the other task");
            let spawned = tokio::spawn(async { configured() })
                .await
                .expect("a task of its own");
            (configured(), beside, spawned)
        })
        .await;

        assert_eq!(inside.map(|proxy| proxy.port), Some(2080));
        assert_eq!(beside.map(|proxy| proxy.port), Some(1080));
        assert_eq!(spawned.map(|proxy| proxy.port), Some(1080));
        // The setting itself was never touched, and the task is back on it once out.
        assert_eq!(
            crate::settings::var("AETHER_UPSTREAM").as_deref(),
            Ok("socks5://127.0.0.1:1080")
        );
        assert_eq!(configured().map(|proxy| proxy.port), Some(1080));
    }

    #[tokio::test]
    async fn a_call_to_the_api_through_a_proxy_of_its_own_goes_to_that_proxy_alone() {
        let _setting = hold_setting().await;
        // The setting names a proxy that only counts the connections it gets.
        let setting = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        crate::settings::set(
            "AETHER_UPSTREAM",
            format!("socks5://{}", setting.local_addr().unwrap()),
        );
        let (tunnel, server) = fake_socks_http_server().await;
        let tunnel = Upstream::parse(&format!("socks5h://{tunnel}")).unwrap();

        let headers = Vec::new();
        let request = crate::https::Request {
            method: "POST",
            host: "api.cloudflareclient.com",
            port: 443,
            address: None,
            sni: None,
            path: "/v0a4005/reg",
            headers: &headers,
            body: None,
        };
        let fingerprint = crate::tls::Fingerprint::default();
        let call = crate::https::send(&request, &fingerprint, None, Duration::from_secs(5));
        // The fake answers in plain HTTP, so the handshake fails: where the call went is what
        // counts.
        let _ = through(tunnel, call).await;

        let target = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the call went to the proxy of its own")
            .unwrap();
        assert_eq!(target.as_deref(), Some("api.cloudflareclient.com"));
        let dialled = tokio::time::timeout(Duration::from_millis(100), setting.accept()).await;
        assert!(dialled.is_err(), "the call went to the setting's proxy too");
    }

    #[test]
    fn a_proxy_named_after_the_first_look_is_still_used() {
        // --tor-reverse names its carrier once tor is up, after tor looked for a proxy to fetch bridges through.
        let mut seen = None;
        assert!(remembered(&mut seen, String::new()).is_none());
        let carrier =
            remembered(&mut seen, "socks5://127.0.0.1:1820".to_string()).expect("the carrier");
        assert_eq!(carrier.port, 1820);
        assert_eq!(
            remembered(&mut seen, "socks5://127.0.0.1:1820".to_string()),
            Some(carrier)
        );
        assert!(remembered(&mut seen, "  ".to_string()).is_none());
    }

    #[test]
    fn psiphon_reads_the_proxy_with_its_credentials_in_the_address() {
        let plain = Upstream::parse("socks5://127.0.0.1:10821").unwrap();
        assert_eq!(plain.psiphon_url(), "socks5://127.0.0.1:10821");
        let named = Upstream::parse("http://al%40ice:p%3Ass@proxy.example:8080").unwrap();
        assert_eq!(
            named.psiphon_url(),
            "http://al%40ice:p%3Ass@proxy.example:8080"
        );
        let six = Upstream::parse("socks5://[::1]:1080").unwrap();
        assert_eq!(six.psiphon_url(), "socks5://[::1]:1080");
    }

    #[test]
    fn tor_takes_a_socks5_proxy_at_an_address_with_a_password_on_this_machine_only() {
        let at = |raw: &str| Upstream::parse(raw).unwrap().tor_proxy();
        assert_eq!(
            at("socks5://127.0.0.1:10821").as_deref(),
            Some("socks5://127.0.0.1:10821")
        );
        assert_eq!(
            at("socks5://203.0.113.7:1080").as_deref(),
            Some("socks5://203.0.113.7:1080")
        );
        assert_eq!(
            at("socks5://al%40ice:p%3Ass@127.0.0.1:1080").as_deref(),
            Some("socks5://al%40ice:p%3Ass@127.0.0.1:1080")
        );
        assert_eq!(
            at("socks5://alice:secret@[::1]:1080").as_deref(),
            Some("socks5://alice:secret@[::1]:1080")
        );
        assert!(at("http://127.0.0.1:8080").is_none());
        assert!(at("socks5://proxy.example:1080").is_none());
        assert!(at("socks5://alice:secret@203.0.113.7:1080").is_none());
    }

    #[cfg(feature = "tor")]
    #[test]
    fn tor_reads_the_password_the_proxy_carries() {
        let proxy: tor_chanmgr::ProxyProtocol =
            Upstream::parse("socks5://al%40ice:p%3Ass@127.0.0.1:1080")
                .unwrap()
                .tor_proxy()
                .unwrap()
                .parse()
                .unwrap();
        // Written back from what tor read: the credentials were decoded once, not twice or never.
        assert_eq!(proxy.to_string(), "socks5://al%40ice:p%3Ass@127.0.0.1:1080");
    }

    #[test]
    fn a_bare_host_and_port_is_taken_as_socks5() {
        let upstream = Upstream::parse("127.0.0.1:1080").unwrap();
        assert_eq!(upstream.kind, Kind::Socks5);
        assert_eq!(upstream.host, "127.0.0.1");
        assert_eq!(upstream.port, 1080);
        assert!(upstream.user.is_none());
    }

    #[test]
    fn every_socks_spelling_is_accepted() {
        for raw in [
            "socks5://127.0.0.1:1080",
            "socks5h://127.0.0.1:1080",
            "socks://127.0.0.1:1080",
        ] {
            assert_eq!(Upstream::parse(raw).unwrap().kind, Kind::Socks5, "{raw}");
        }
    }

    #[test]
    fn an_http_proxy_is_recognised() {
        let upstream = Upstream::parse("http://proxy.example:8080").unwrap();
        assert_eq!(upstream.kind, Kind::Http);
        assert_eq!(upstream.host, "proxy.example");
        assert_eq!(upstream.port, 8080);
    }

    #[test]
    fn credentials_are_pulled_out_of_the_url() {
        let upstream = Upstream::parse("socks5://alice:s3cret@10.0.0.2:1080").unwrap();
        assert_eq!(upstream.user.as_deref(), Some("alice"));
        assert_eq!(upstream.password.as_deref(), Some("s3cret"));
        assert_eq!(upstream.host, "10.0.0.2");
    }

    #[test]
    fn a_password_holding_an_at_sign_survives() {
        let upstream = Upstream::parse("socks5://alice:p%40ss@10.0.0.2:1080").unwrap();
        assert_eq!(upstream.password.as_deref(), Some("p@ss"));
        assert_eq!(upstream.host, "10.0.0.2");
    }

    #[test]
    fn an_ipv6_endpoint_is_read_in_brackets() {
        let upstream = Upstream::parse("socks5://[::1]:1080").unwrap();
        assert_eq!(upstream.host, "::1");
        assert_eq!(upstream.port, 1080);
    }

    #[test]
    fn nonsense_is_refused_rather_than_guessed_at() {
        for raw in [
            "",
            "socks5://",
            "socks5://host",
            "socks5://host:0",
            "socks5://host:notaport",
            "ftp://host:21",
            "socks5://:1080",
        ] {
            assert!(Upstream::parse(raw).is_err(), "{raw} should be refused");
        }
    }

    #[test]
    fn a_connect_request_matches_the_socks5_wire_format() {
        let request = encode_request(CMD_CONNECT, "93.184.216.34:443".parse().unwrap());
        assert_eq!(
            request,
            vec![0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb]
        );
    }

    #[test]
    fn an_ipv6_request_carries_all_sixteen_octets() {
        let request = encode_request(CMD_CONNECT, "[::1]:80".parse().unwrap());
        assert_eq!(request[3], ATYP_V6);
        assert_eq!(request.len(), 4 + 16 + 2);
        assert_eq!(&request[request.len() - 2..], &[0x00, 0x50]);
    }

    #[test]
    fn a_udp_header_round_trips() {
        for raw in ["1.2.3.4:53", "[2606:4700::1111]:443"] {
            let target: SocketAddr = raw.parse().unwrap();
            let mut framed = encode_udp_header(target);
            let offset = framed.len();
            framed.extend_from_slice(b"payload");

            let (decoded, at) = decode_udp_header(&framed).unwrap();
            assert_eq!(decoded, target, "{raw}");
            assert_eq!(at, offset, "{raw}");
            assert_eq!(&framed[at..], b"payload", "{raw}");
        }
    }

    #[test]
    fn a_udp_header_that_is_fragmented_is_refused() {
        let mut framed = encode_udp_header("1.2.3.4:53".parse().unwrap());
        framed[2] = 0x01;
        assert!(decode_udp_header(&framed).is_none());
    }

    #[test]
    fn a_truncated_udp_header_is_refused_without_panicking() {
        let framed = encode_udp_header("[2606:4700::1111]:443".parse().unwrap());
        for cut in 0..framed.len() {
            assert!(decode_udp_header(&framed[..cut]).is_none(), "cut {cut}");
        }
    }

    async fn fake_socks_udp_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();

            let mut greeting = [0u8; 3];
            control.read_exact(&mut greeting).await.unwrap();
            control.write_all(&[VER, AUTH_NONE]).await.unwrap();

            let mut head = [0u8; 4];
            control.read_exact(&mut head).await.unwrap();
            assert_eq!(head[1], CMD_UDP_ASSOCIATE);
            let mut rest = [0u8; 6];
            control.read_exact(&mut rest).await.unwrap();

            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay_address = relay.local_addr().unwrap();

            let mut answer = vec![VER, REP_OK, 0x00];
            answer.extend_from_slice(&encode_address(relay_address));
            control.write_all(&answer).await.unwrap();

            let mut buf = vec![0u8; 4096];
            let (len, from) = relay.recv_from(&mut buf).await.unwrap();
            let (target, offset) = decode_udp_header(&buf[..len]).unwrap();

            let mut echo = encode_udp_header(target);
            echo.extend_from_slice(b"pong:");
            echo.extend_from_slice(&buf[offset..len]);
            relay.send_to(&echo, from).await.unwrap();

            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(control);
        });

        (address, handle)
    }

    #[tokio::test]
    async fn a_datagram_makes_the_round_trip_through_a_socks5_relay() {
        let _setting = hold_setting().await;
        let (proxy_address, server) = fake_socks_udp_server().await;
        crate::settings::set("AETHER_UPSTREAM", format!("socks5://{proxy_address}"));

        let proxy = Upstream::parse(&format!("socks5://{proxy_address}")).unwrap();
        let relay = proxy.associate().await.unwrap();

        let peer: SocketAddr = "203.0.113.9:2408".parse().unwrap();
        relay.send_to(b"ping", peer).await.unwrap();

        let mut out = vec![0u8; 1024];
        let (len, origin) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut out))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(&out[..len], b"pong:ping");
        assert_eq!(origin, peer);

        crate::settings::remove("AETHER_UPSTREAM");
        server.abort();
    }

    async fn round_trip_through_a_detour(bind: &str, peer: SocketAddr) {
        let (proxy_address, server) = fake_socks_udp_server().await;
        let proxy = Upstream::parse(&format!("socks5://{proxy_address}")).unwrap();

        let socket = UdpSocket::bind(bind).await.unwrap();
        let detour = attach_detour_via(&proxy, &socket, peer).await.unwrap();

        let local = socket.local_addr().unwrap();
        let target = relay_target(local, peer);
        assert_ne!(
            target, peer,
            "the datagram has to go to the shim, not straight to the peer"
        );
        socket.send_to(b"ping", target).await.unwrap();

        let mut buf = [0u8; 64];
        let (len, observed) =
            tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
                .await
                .expect("the answer must come back through the relay")
                .unwrap();
        assert_eq!(&buf[..len], b"pong:ping");
        assert_eq!(real_source(local, observed), peer);

        drop(detour);
        assert_eq!(
            relay_target(local, peer),
            peer,
            "dropping the guard retires the detour"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_relay_that_dies_never_hands_the_socket_back_to_the_direct_path() {
        let (proxy_address, server) = fake_socks_udp_server().await;
        let proxy = Upstream::parse(&format!("socks5://{proxy_address}")).unwrap();
        let peer: SocketAddr = "162.159.192.1:2408".parse().unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let detour = attach_detour_via(&proxy, &socket, peer).await.unwrap();
        let local = socket.local_addr().unwrap();
        let target = relay_target(local, peer);

        socket.send_to(b"ping", target).await.unwrap();
        let mut buf = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
            .await
            .expect("the first answer comes back through the relay")
            .unwrap();
        server.await.unwrap();

        let pump_ended = || {
            detour
                .0
                .as_ref()
                .is_some_and(|(_, _, pump)| pump.is_finished())
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !pump_ended() && tokio::time::Instant::now() < deadline {
            let _ = socket.send_to(b"again", target).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(pump_ended(), "with the relay gone the pump stops");
        assert_eq!(
            relay_target(local, peer),
            target,
            "a dead relay leaves the socket on the shim, never on the direct path"
        );

        drop(detour);
        assert_eq!(relay_target(local, peer), peer);
    }

    #[tokio::test]
    async fn a_wildcard_bound_socket_reaches_its_peer_through_the_relay() {
        round_trip_through_a_detour("0.0.0.0:0", "162.159.192.1:2408".parse().unwrap()).await;
    }

    #[tokio::test]
    async fn an_ipv6_socket_reaches_its_peer_through_the_relay() {
        if UdpSocket::bind("[::1]:0").await.is_err() {
            eprintln!("skipped: this machine has no IPv6 loopback");
            return;
        }
        round_trip_through_a_detour("[::]:0", "[2606:4700:d0::a29f:c001]:2408".parse().unwrap())
            .await;
    }

    #[test]
    fn only_the_detoured_socket_is_served_by_its_shim() {
        let wildcard: SocketAddr = "0.0.0.0:5000".parse().unwrap();
        assert!(from_detoured_socket(
            wildcard,
            "127.0.0.1:5000".parse().unwrap()
        ));
        assert!(!from_detoured_socket(
            wildcard,
            "127.0.0.1:5001".parse().unwrap()
        ));
        assert!(!from_detoured_socket(
            wildcard,
            "192.168.1.2:5000".parse().unwrap()
        ));

        let wildcard_v6: SocketAddr = "[::]:5000".parse().unwrap();
        assert!(from_detoured_socket(
            wildcard_v6,
            "[::1]:5000".parse().unwrap()
        ));
        assert!(!from_detoured_socket(
            wildcard_v6,
            "[::1]:5001".parse().unwrap()
        ));

        let bound: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(from_detoured_socket(
            bound,
            "127.0.0.1:5000".parse().unwrap()
        ));
    }

    async fn fake_socks_http_server() -> (SocketAddr, tokio::task::JoinHandle<Option<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.ok()?;

            let mut greeting = [0u8; 2];
            control.read_exact(&mut greeting).await.ok()?;
            let mut methods = vec![0u8; greeting[1] as usize];
            control.read_exact(&mut methods).await.ok()?;
            control.write_all(&[VER, AUTH_NONE]).await.ok()?;

            let mut head = [0u8; 4];
            control.read_exact(&mut head).await.ok()?;
            if head[1] != CMD_CONNECT {
                return None;
            }
            let target = match head[3] {
                ATYP_DOMAIN => {
                    let mut len = [0u8; 1];
                    control.read_exact(&mut len).await.ok()?;
                    let mut name = vec![0u8; len[0] as usize];
                    control.read_exact(&mut name).await.ok()?;
                    String::from_utf8(name).ok()?
                }
                ATYP_V4 => {
                    let mut octets = [0u8; 4];
                    control.read_exact(&mut octets).await.ok()?;
                    Ipv4Addr::from(octets).to_string()
                }
                _ => return None,
            };
            let mut port = [0u8; 2];
            control.read_exact(&mut port).await.ok()?;

            let mut answer = vec![VER, REP_OK, 0x00];
            answer.extend_from_slice(&encode_address("127.0.0.1:1".parse().unwrap()));
            control.write_all(&answer).await.ok()?;

            let mut request = vec![0u8; 2048];
            let _ = control.read(&mut request).await.ok()?;
            control
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .ok()?;
            Some(target)
        });

        (address, handle)
    }

    #[tokio::test]
    async fn the_api_client_reaches_its_host_through_a_socks5_upstream() {
        let (proxy_address, server) = fake_socks_http_server().await;
        let upstream = Upstream::parse(&format!("socks5://{proxy_address}")).unwrap();
        let client = reqwest::Client::builder()
            .proxy(upstream.as_reqwest_proxy().unwrap())
            .build()
            .unwrap();

        let body = tokio::time::timeout(Duration::from_secs(5), async {
            client
                .get("http://api.example.test/ping")
                .send()
                .await?
                .text()
                .await
        })
        .await
        .expect("the request finishes")
        .expect("the request goes through the socks5 proxy");

        assert_eq!(body, "ok");
        assert_eq!(
            server.await.unwrap().as_deref(),
            Some("api.example.test"),
            "the name has to be resolved by the proxy, not looked up locally"
        );
    }

    #[test]
    fn a_name_goes_to_a_socks5_proxy_as_it_is() {
        let request = encode_name_request(CMD_CONNECT, "api.cloudflareclient.com", 443).unwrap();
        assert_eq!(request[..5], [VER, CMD_CONNECT, 0x00, ATYP_DOMAIN, 24]);
        assert_eq!(&request[5..29], b"api.cloudflareclient.com");
        assert_eq!(request[29..], 443u16.to_be_bytes());
        assert!(encode_name_request(CMD_CONNECT, "", 443).is_err());
        assert!(encode_name_request(CMD_CONNECT, &"a".repeat(256), 443).is_err());
    }

    /// What `host` reaches through a socks5 proxy by connect_host: the target the proxy is
    /// asked for, after the answer the proxy relays comes back.
    async fn target_of(host: &str) -> Option<String> {
        let (proxy_address, server) = fake_socks_http_server().await;
        let upstream = Upstream::parse(&format!("socks5://{proxy_address}")).unwrap();
        let mut stream = upstream
            .connect_host(host, 80)
            .await
            .expect("a connection through the proxy");
        stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        assert!(answer.ends_with(b"ok"));
        server.await.unwrap()
    }

    #[tokio::test]
    async fn a_name_is_dialled_through_the_proxy_unresolved_and_an_address_as_it_is() {
        assert_eq!(
            target_of("api.example.test").await.as_deref(),
            Some("api.example.test")
        );
        assert_eq!(target_of("127.0.0.1").await.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn a_password_is_never_sent_in_the_clear_to_an_https_upstream() {
        assert!(Upstream::parse("https://alice:s3cret@proxy.example:8443").is_err());
        let plain = Upstream::parse("https://proxy.example:8443").unwrap();
        assert_eq!(plain.kind, Kind::Http);
    }

    #[test]
    fn the_upstream_password_stays_out_of_debug_output() {
        let upstream = Upstream::parse("socks5://alice:s3cret@127.0.0.1:1080").unwrap();
        let shown = format!("{upstream:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(shown.contains("alice"));
    }

    #[tokio::test]
    async fn an_http_proxy_cannot_be_asked_to_carry_udp() {
        let proxy = Upstream::parse("http://127.0.0.1:8080").unwrap();
        assert!(proxy.associate().await.is_err());
    }

    #[tokio::test]
    async fn a_local_peer_is_reached_without_the_proxy() {
        let _setting = hold_setting().await;
        crate::settings::set("AETHER_UPSTREAM", "socks5://127.0.0.1:9");
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        for local in ["127.0.0.1:53", "10.0.0.1:2408", "192.168.1.1:443"] {
            let peer: SocketAddr = local.parse().unwrap();
            assert!(
                attach_detour(&socket, peer).await.is_ok(),
                "{local} must not be sent through the proxy"
            );
            assert_eq!(
                relay_target(socket.local_addr().unwrap(), peer),
                peer,
                "{local} should still be dialled directly"
            );
        }

        crate::settings::remove("AETHER_UPSTREAM");
    }

    #[test]
    fn the_proxy_url_handed_to_the_api_client_is_well_formed() {
        assert_eq!(
            Upstream::parse("socks5://127.0.0.1:1080").unwrap().url(),
            "socks5h://127.0.0.1:1080"
        );
        assert_eq!(
            Upstream::parse("http://proxy.example:8080").unwrap().url(),
            "http://proxy.example:8080"
        );
        assert_eq!(
            Upstream::parse("socks5://[::1]:1080").unwrap().url(),
            "socks5h://[::1]:1080",
            "an ipv6 proxy host has to stay bracketed"
        );
    }

    #[test]
    fn every_shape_of_proxy_is_accepted_by_the_api_client() {
        for raw in [
            "socks5://127.0.0.1:1080",
            "socks5://alice:s3cret@127.0.0.1:1080",
            "http://proxy.example:8080",
            "http://alice:s3cret@proxy.example:8080",
            "socks5://[::1]:1080",
        ] {
            let upstream = Upstream::parse(raw).unwrap();
            assert!(
                upstream.as_reqwest_proxy().is_ok(),
                "{raw} should be usable for the api calls"
            );
        }
    }

    #[test]
    fn an_http_status_line_is_read() {
        assert_eq!(
            http_status(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(
            http_status(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n"),
            Some(407)
        );
        assert_eq!(http_status(b"NOTHTTP 200 OK\r\n\r\n"), None);
        assert_eq!(http_status(b""), None);
    }

    #[test]
    fn find_header_end_handles_split_crlf_boundary() {
        assert_eq!(
            find_header_end(b"", b"HTTP/1.1 200 OK\r\n\r\nEXTRA"),
            Some(19)
        );
        assert_eq!(find_header_end(b"\r\n\r", b"\nTLS_BYTES"), Some(1));
        assert_eq!(find_header_end(b"\r\n", b"\r\nTLS_BYTES"), Some(2));
        assert_eq!(find_header_end(b"\r", b"\n\r\nTLS_BYTES"), Some(3));
        assert_eq!(find_header_end(b"abc", b"def"), None);
    }

    #[tokio::test]
    async fn http_connect_buffered_preserves_trailing_payload_and_rejects_crlf() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\nX-Test: 1\r\n\r\nTUNNEL_DATA")
                .await
                .unwrap();
        });

        let upstream = Upstream::parse(&format!("http://{addr}")).unwrap();
        let mut stream = upstream.connect_host("example.com", 443).await.unwrap();
        let mut tail = [0u8; 11];
        stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"TUNNEL_DATA");
        server.await.unwrap();

        assert!(upstream.connect_host("evil.com\r\nX-Bad: 1", 443).await.is_err());
    }

    #[tokio::test]
    async fn relay_address_blocks_unproxied_domain_leak_and_remote_loopback_redirect() {
        let matching = relay_address(
            BoundAddr::Domain("localhost".to_string(), 1088),
            "localhost",
            1080,
            Some("127.0.0.1".parse().unwrap()),
        )
        .await
        .expect("matching configured host resolves");
        assert!(matching.ip().is_loopback());
        assert_eq!(matching.port(), 1088);

        let remote_peer: IpAddr = "192.0.2.1".parse().unwrap();
        let domain_pinned = relay_address(
            BoundAddr::Domain("dns-leak.attacker.invalid".to_string(), 5555),
            "192.0.2.1",
            1080,
            Some(remote_peer),
        )
        .await
        .expect("mismatched BND.ADDR domain must pin to control peer without DNS lookup");
        assert_eq!(domain_pinned, SocketAddr::new(remote_peer, 5555));

        let loopback_pinned = relay_address(
            BoundAddr::Ip("127.0.0.1:53".parse().unwrap()),
            "192.0.2.1",
            1080,
            Some(remote_peer),
        )
        .await
        .expect("remote loopback BND.ADDR must pin to control peer");
        assert_eq!(loopback_pinned, SocketAddr::new(remote_peer, 53));
    }

    #[tokio::test]
    async fn pump_exits_when_socks5_control_connection_closes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = listener.local_addr().unwrap();
        let (client_ctrl, server_ctrl) =
            tokio::join!(TcpStream::connect(ctrl_addr), listener.accept());
        let client_ctrl = client_ctrl.unwrap();
        let (server_ctrl, _) = server_ctrl.unwrap();

        let relay_remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_remote_addr = relay_remote.local_addr().unwrap();
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay_socket.connect(relay_remote_addr).await.unwrap();

        let shim = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let peer: SocketAddr = "1.1.1.1:53".parse().unwrap();

        let relay = UdpRelay {
            socket: relay_socket,
            relay: relay_remote_addr,
            control: client_ctrl,
        };
        let task = tokio::spawn(pump(shim, client, peer, relay));

        // Keep the UDP relay open so exit can only come from the closed TCP control stream.
        drop(server_ctrl);

        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("pump should exit promptly when control closes")
            .expect("pump task should not panic");
        let err = result.expect_err("closing control should return an io error");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        drop(relay_remote);
    }
}
