use std::collections::VecDeque;
use std::ffi::c_void;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::error::Result;

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("'{0}' is not a socket mark; give a number such as 255 or 0xff")]
    NotAMark(String),
    #[error("cannot mark sockets with {mark:#x}: {error}; marking needs root or CAP_NET_ADMIN")]
    CannotMark { mark: u32, error: io::Error },
    #[error("cannot bind sockets to egress interface '{iface}': {error}")]
    CannotBindInterface { iface: String, error: io::Error },
}

#[derive(Debug, Clone)]
pub(crate) struct EgressIface {
    name: String,
    #[cfg(any(target_os = "macos", target_os = "ios", windows))]
    index: u32,
}

static MARK: AtomicU32 = AtomicU32::new(0);
static EGRESS_IFACE: OnceLock<RwLock<Option<EgressIface>>> = OnceLock::new();
static PROTECT_FD_CB: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

/// Platform FFI callback invoked on each Unix egress socket fd before connect or bind.
/// Contract: return `0` on success (e.g. Android `VpnService.protect(fd)` returned `true`),
/// and a non-zero value on failure.
pub type ProtectFdCallback = extern "C" fn(i32) -> i32;

/// Per-instance platform FFI callback with opaque `user_data` pointer.
pub type ProtectFdWithContextCallback = extern "C" fn(*mut c_void, i32) -> i32;

pub(crate) struct EgressState {
    mark: AtomicU32,
    iface: RwLock<Option<EgressIface>>,
    protect_cb: AtomicPtr<()>,
    protect_ctx_cb: AtomicPtr<()>,
    protect_ctx_user: AtomicUsize,
}

impl EgressState {
    pub(crate) fn new() -> Self {
        Self {
            mark: AtomicU32::new(0),
            iface: RwLock::new(None),
            protect_cb: AtomicPtr::new(std::ptr::null_mut()),
            protect_ctx_cb: AtomicPtr::new(std::ptr::null_mut()),
            protect_ctx_user: AtomicUsize::new(0),
        }
    }

    pub(crate) fn set_protect_ctx(
        &self,
        cb: Option<ProtectFdWithContextCallback>,
        user_data: *mut c_void,
    ) {
        self.protect_ctx_user
            .store(user_data as usize, Ordering::Release);
        let ptr = match cb {
            Some(f) => f as *mut (),
            None => std::ptr::null_mut(),
        };
        self.protect_ctx_cb.store(ptr, Ordering::Release);
    }

    pub(crate) fn set_protect_legacy(&self, cb: Option<ProtectFdCallback>) {
        let ptr = match cb {
            Some(f) => f as *mut (),
            None => std::ptr::null_mut(),
        };
        self.protect_cb.store(ptr, Ordering::Release);
    }

    pub(crate) fn set_mark(&self, mark: u32) {
        self.mark.store(mark, Ordering::Relaxed);
    }

    pub(crate) fn mark(&self) -> u32 {
        self.mark.load(Ordering::Relaxed)
    }

    pub(crate) fn set_iface(&self, iface: Option<EgressIface>) {
        *self
            .iface
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = iface;
    }

    pub(crate) fn iface(&self) -> Option<EgressIface> {
        self.iface
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

fn egress_iface_slot() -> &'static RwLock<Option<EgressIface>> {
    EGRESS_IFACE.get_or_init(|| RwLock::new(None))
}

fn resolve_egress_iface(iface: &str) -> io::Result<EgressIface> {
    if iface.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name must not contain NUL bytes",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if iface.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name '{iface}' exceeds IFNAMSIZ"),
        ));
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let index = resolve_apple_if_index(iface)?;
    #[cfg(windows)]
    let index = resolve_windows_if_index(iface)?;
    Ok(EgressIface {
        name: iface.to_string(),
        #[cfg(any(target_os = "macos", target_os = "ios", windows))]
        index,
    })
}

pub fn set_egress_iface(iface: Option<String>) -> io::Result<()> {
    let cleaned = iface
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resolved = match cleaned {
        Some(name) => Some(resolve_egress_iface(&name)?),
        None => None,
    };
    if let Some(ctx) = crate::context::current() {
        ctx.egress.set_iface(resolved);
        return Ok(());
    }
    *egress_iface_slot()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = resolved;
    Ok(())
}

pub fn egress_iface() -> Option<String> {
    if let Some(ctx) = crate::context::current() {
        return ctx.egress.iface().map(|entry| entry.name);
    }
    egress_iface_slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(|entry| entry.name.clone())
}

pub fn iface_configured() -> bool {
    if let Some(ctx) = crate::context::current() {
        return ctx.egress.iface().is_some();
    }
    egress_iface_slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
}

fn current_egress_iface() -> Option<EgressIface> {
    if let Some(ctx) = crate::context::current() {
        return ctx.egress.iface();
    }
    egress_iface_slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

pub fn register_protect_fd_callback(cb: Option<ProtectFdCallback>) {
    if let Some(ctx) = crate::context::current() {
        ctx.egress.set_protect_legacy(cb);
        return;
    }
    let ptr = match cb {
        Some(f) => f as *mut (),
        None => std::ptr::null_mut(),
    };
    PROTECT_FD_CB.store(ptr, Ordering::Release);
}

/// Registers or clears the C callback invoked to protect newly opened Unix egress sockets.
/// The callback must return `0` on success and non-zero on failure.
#[no_mangle]
pub extern "C" fn aether_register_protect_fd_cb(cb: Option<ProtectFdCallback>) {
    register_protect_fd_callback(cb);
}

fn apply_egress_protection(socket: &SockRef<'_>) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        let mut invoked = false;
        if let Some(ctx) = crate::context::current() {
            let ctx_ptr = ctx.egress.protect_ctx_cb.load(Ordering::Acquire);
            if !ctx_ptr.is_null() {
                invoked = true;
                let user = ctx.egress.protect_ctx_user.load(Ordering::Acquire) as *mut c_void;
                let cb: ProtectFdWithContextCallback = unsafe { std::mem::transmute(ctx_ptr) };
                let rc = cb(user, fd);
                if rc != 0 {
                    return Err(io::Error::other(format!(
                        "protect_fd callback rejected socket fd (rc={rc})"
                    )));
                }
            } else {
                let leg_ptr = ctx.egress.protect_cb.load(Ordering::Acquire);
                if !leg_ptr.is_null() {
                    invoked = true;
                    let cb: ProtectFdCallback = unsafe { std::mem::transmute(leg_ptr) };
                    let rc = cb(fd);
                    if rc != 0 {
                        return Err(io::Error::other(format!(
                            "protect_fd callback rejected socket fd (rc={rc})"
                        )));
                    }
                }
            }
        }
        if !invoked {
            let cb_ptr = PROTECT_FD_CB.load(Ordering::Acquire);
            if !cb_ptr.is_null() {
                let cb: ProtectFdCallback = unsafe { std::mem::transmute(cb_ptr) };
                let rc = cb(fd);
                if rc != 0 {
                    return Err(io::Error::other(format!(
                        "protect_fd callback rejected socket fd (rc={rc})"
                    )));
                }
            }
        }
    }

    let Some(target) = current_egress_iface() else {
        return Ok(());
    };
    bind_socket_to_interface(socket, &target)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_socket_to_interface(socket: &SockRef<'_>, target: &EgressIface) -> io::Result<()> {
    socket.bind_device(Some(target.name.as_bytes()))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn resolve_apple_if_index(iface: &str) -> io::Result<u32> {
    use std::ffi::CString;

    if let Ok(num) = iface.parse::<u32>() {
        if num == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface index must be non-zero",
            ));
        }
        return Ok(num);
    }
    let cname = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let raw = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if raw == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface '{iface}' not found"),
        ));
    }
    Ok(raw)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn bind_socket_to_interface(socket: &SockRef<'_>, target: &EgressIface) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let idx = target.index;
    let fd = socket.as_raw_fd();

    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc_name = unsafe {
        libc::getsockname(
            fd,
            (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut len,
        )
    };
    if rc_name != 0 {
        return Err(io::Error::last_os_error());
    }

    let set_v4 = || -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&idx as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    let set_v6 = || -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                (&idx as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    match storage.ss_family as i32 {
        libc::AF_INET => set_v4()?,
        libc::AF_INET6 => {
            set_v6()?;
            if !socket.only_v6().unwrap_or(true) {
                set_v4()?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(windows)]
fn resolve_windows_if_index(iface: &str) -> io::Result<u32> {
    if let Ok(num) = iface.parse::<u32>() {
        if num == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface index must be non-zero",
            ));
        }
        return Ok(num);
    }

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
        fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
    }

    let wide: Vec<u16> = OsStr::new(iface).encode_wide().chain(Some(0)).collect();
    let mut luid: u64 = 0;
    let rc = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    if rc != 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("windows interface '{iface}' not found (err={rc})"),
        ));
    }
    let mut index: u32 = 0;
    let rc2 = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if rc2 != 0 || index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("windows interface '{iface}' index lookup failed (err={rc2})"),
        ));
    }
    Ok(index)
}

#[cfg(windows)]
fn bind_socket_to_interface(socket: &SockRef<'_>, target: &EgressIface) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    const SOL_SOCKET: i32 = 0xffff;
    const SO_PROTOCOL_INFOW: i32 = 0x2005;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    #[repr(C)]
    struct WsaProtocolInfoW {
        dw_service_flags: [u32; 4],
        dw_provider_flags: u32,
        provider_id: [u8; 16],
        dw_catalog_entry_id: u32,
        chain_len: i32,
        chain_entries: [u32; 7],
        i_version: i32,
        i_address_family: i32,
        _rest: [u32; 9],
        _sz_protocol: [u16; 256],
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn getsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *mut u8,
            optlen: *mut i32,
        ) -> i32;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    let idx = target.index;
    let raw = socket.as_raw_socket() as usize;

    let mut info: WsaProtocolInfoW = unsafe { std::mem::zeroed() };
    let mut info_len = std::mem::size_of::<WsaProtocolInfoW>() as i32;
    let rc_info = unsafe {
        getsockopt(
            raw,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            (&mut info as *mut WsaProtocolInfoW).cast::<u8>(),
            &mut info_len,
        )
    };
    if rc_info != 0 {
        return Err(io::Error::last_os_error());
    }

    let set_v4 = || -> io::Result<()> {
        let v4_val = idx.to_be_bytes();
        let rc = unsafe { setsockopt(raw, IPPROTO_IP, IP_UNICAST_IF, v4_val.as_ptr(), 4) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    let set_v6 = || -> io::Result<()> {
        let v6_val = idx.to_ne_bytes();
        let rc = unsafe { setsockopt(raw, IPPROTO_IPV6, IPV6_UNICAST_IF, v6_val.as_ptr(), 4) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    match info.i_address_family {
        AF_INET => set_v4()?,
        AF_INET6 => {
            set_v6()?;
            if !socket.only_v6().unwrap_or(true) {
                set_v4()?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn bind_socket_to_interface(_socket: &SockRef<'_>, _target: &EgressIface) -> io::Result<()> {
    Ok(())
}

pub(crate) const MAX_TRANSIENT_RECV_ERRORS: u32 = 64;
pub(crate) const TRANSIENT_RECV_BACKOFF: Duration = Duration::from_millis(50);

pub fn is_transient_socket_error(error: &io::Error) -> bool {
    use std::io::ErrorKind;

    if matches!(
        error.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
    ) {
        return true;
    }

    // Transient OS socket buffer exhaustion under high-throughput UDP bursts must never tear down a tunnel.
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10055 | 10035)) {
        return true;
    }
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM)) {
        return true;
    }

    false
}

pub fn init() -> Result<()> {
    let iface = crate::settings::var("AETHER_EGRESS_IFACE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    match iface {
        Some(name) => {
            let target = resolve_egress_iface(&name).map_err(|error| {
                EgressError::CannotBindInterface {
                    iface: name.clone(),
                    error,
                }
            })?;
            let probe = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
            bind_socket_to_interface(&SockRef::from(&probe), &target).map_err(|error| {
                EgressError::CannotBindInterface {
                    iface: name.clone(),
                    error,
                }
            })?;
            if let Some(ctx) = crate::context::current() {
                ctx.egress.set_iface(Some(target));
            } else {
                *egress_iface_slot()
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(target);
            }
            log::info!("[+] outgoing sockets bound to egress interface '{name}'");
        }
        None => {
            let _ = set_egress_iface(None);
        }
    }

    let set_mark_val = |m: u32| {
        if let Some(ctx) = crate::context::current() {
            ctx.egress.set_mark(m);
        } else {
            MARK.store(m, Ordering::Relaxed);
        }
    };

    let raw = match crate::settings::var("AETHER_MARK") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            set_mark_val(0);
            return Ok(());
        }
    };

    let mark = parse_mark(&raw).ok_or_else(|| EgressError::NotAMark(raw.trim().to_string()))?;

    if mark == 0 {
        set_mark_val(0);
        return Ok(());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let probe = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        probe
            .set_mark(mark)
            .map_err(|error| EgressError::CannotMark { mark, error })?;
        set_mark_val(mark);
        log::info!("[+] outgoing sockets carry firewall mark {mark:#x}");
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    log::warn!("[-] --mark only works on Linux and Android; sockets stay unmarked here");

    Ok(())
}

fn parse_mark(raw: &str) -> Option<u32> {
    let text = raw.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse::<u32>().ok(),
    }
}

pub fn mark() -> u32 {
    if let Some(ctx) = crate::context::current() {
        return ctx.egress.mark();
    }
    MARK.load(Ordering::Relaxed)
}

/// Returns true when any egress hook (`protect_fd`, `SO_MARK`, or bound interface) is active.
pub fn has_socket_hook() -> bool {
    let base = mark() != 0 || iface_configured();
    #[cfg(unix)]
    {
        if base {
            return true;
        }
        if let Some(ctx) = crate::context::current() {
            if !ctx.egress.protect_ctx_cb.load(Ordering::Acquire).is_null()
                || !ctx.egress.protect_cb.load(Ordering::Acquire).is_null()
            {
                return true;
            }
        }
        !PROTECT_FD_CB.load(Ordering::Acquire).is_null()
    }
    #[cfg(not(unix))]
    {
        base
    }
}

/// Spawns a temporary loopback-only HTTP CONNECT forwarder whose outbound TCP sockets
/// go through `egress::tcp_connect` (triggering `VpnService.protect`, `SO_MARK`, and
/// `SO_BINDTODEVICE` for HTTP clients like `reqwest`).
#[allow(dead_code)]
pub(crate) async fn spawn_protected_http_proxy(
) -> io::Result<(SocketAddr, tokio::task::AbortHandle)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let local = listener.local_addr()?;
    let handle = crate::context::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            crate::context::spawn(async move {
                let mut head = Vec::with_capacity(512);
                let mut buf = [0u8; 512];
                loop {
                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 8192 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&head);
                let mut parts = text.lines().next().unwrap_or("").split_whitespace();
                let (Some(method), Some(authority)) = (parts.next(), parts.next()) else {
                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    return;
                };
                if !method.eq_ignore_ascii_case("CONNECT") {
                    let _ = client
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        .await;
                    return;
                }
                let Ok(mut addrs) = tokio::net::lookup_host(authority).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let mut upstream = None;
                for addr in addrs.by_ref() {
                    if let Ok(stream) = tcp_connect(addr).await {
                        upstream = Some(stream);
                        break;
                    }
                }
                let Some(mut upstream) = upstream else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    })
    .abort_handle();
    Ok((local, handle))
}

pub fn apply(socket: SockRef<'_>) -> io::Result<()> {
    apply_egress_protection(&socket)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mark = mark();
        if mark != 0 {
            socket.set_mark(mark)?;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = socket;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_NOTSENT_LOWAT_BYTES: u32 = 64 * 1024;

pub(crate) fn enable_tcp_keepalive(socket: SockRef<'_>) -> io::Result<()> {
    let idle = std::time::Duration::from_secs(30);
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
    socket.set_tcp_keepalive(&probes)
}

fn tune_tcp_socket(socket: &TcpSocket) {
    let sock_ref = SockRef::from(socket);
    let _ = sock_ref.set_tcp_nodelay(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = sock_ref.set_tcp_notsent_lowat(TCP_NOTSENT_LOWAT_BYTES);
    let _ = enable_tcp_keepalive(sock_ref);
}

/// Suppresses WSAECONNRESET on Windows UDP sockets when a prior send elicits ICMP port unreachable.
#[cfg(windows)]
pub fn disable_udp_connreset(socket: &impl std::os::windows::io::AsRawSocket) -> io::Result<()> {
    use std::ffi::c_void;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000c;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
            lp_completion_routine: *mut c_void,
        ) -> i32;
    }

    let enable: u32 = 0;
    let mut returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) fn disable_udp_connreset<S>(_: &S) -> io::Result<()> {
    Ok(())
}

pub async fn tcp_connect(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if !address.ip().is_loopback() {
        apply(SockRef::from(&socket))?;
    }
    tune_tcp_socket(&socket);
    socket.connect(address).await
}

/// How long a connection attempt runs alone before the next address is tried beside it
/// (RFC 8305, the Connection Attempt Delay).
const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// A TCP connection to `host`, a name or an IP address, on `port`. The addresses a name
/// resolves to are tried as RFC 8305 has it, so that one whose packets vanish, an IPv6 one on
/// a network whose IPv6 is broken say, holds the others up by a quarter of a second rather
/// than by the whole time the caller allows.
pub async fn tcp_connect_host(host: &str, port: u16) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host} did not resolve to any address"),
        ));
    }
    race(
        interleaved(addresses),
        CONNECTION_ATTEMPT_DELAY,
        tcp_connect,
    )
    .await
}

/// `addresses` in the order to try them: one of the family of the first, then one of the
/// other, by turns, each family in its own order (RFC 8305, 4).
fn interleaved(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(lead_v4) = addresses.first().map(SocketAddr::is_ipv4) else {
        return addresses;
    };
    let (mut lead, mut other): (VecDeque<_>, VecDeque<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv4() == lead_v4);
    let mut order = Vec::with_capacity(lead.len() + other.len());
    while !lead.is_empty() || !other.is_empty() {
        order.extend(lead.pop_front());
        order.extend(other.pop_front());
    }
    order
}

/// The first connection `connect` opens to one of `addresses`, tried in order: each attempt
/// runs alone for `delay`, or until it fails, before the next starts beside it, and the first
/// to connect wins (RFC 8305, 5); the others are dropped. When all of them fail, the error of
/// the last to fail.
async fn race<T, F, A>(addresses: Vec<SocketAddr>, delay: Duration, connect: F) -> io::Result<T>
where
    F: Fn(SocketAddr) -> A,
    A: Future<Output = io::Result<T>>,
{
    let mut waiting = addresses.into_iter().peekable();
    let mut attempts = FuturesUnordered::new();
    let mut last_error = None;
    loop {
        if attempts.is_empty() {
            match waiting.next() {
                Some(address) => attempts.push(connect(address)),
                None => {
                    return Err(last_error.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "no address to connect to")
                    }))
                }
            }
        }
        let has_waiting = waiting.peek().is_some();
        tokio::select! {
            Some(outcome) = attempts.next() => match outcome {
                Ok(stream) => return Ok(stream),
                // A failed attempt makes way for the next one at once.
                Err(error) => {
                    last_error = Some(error);
                    attempts.extend(waiting.next().map(&connect));
                }
            },
            _ = tokio::time::sleep(delay), if has_waiting => {
                attempts.extend(waiting.next().map(&connect));
            }
        }
    }
}

pub fn udp_bind(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if !address.ip().is_loopback() {
        apply(SockRef::from(&socket))?;
    }
    let buf_size = crate::sysprofile::udp_socket_buf_bytes();
    let _ = socket.set_recv_buffer_size(buf_size);
    let _ = socket.set_send_buffer_size(buf_size);
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn an_icmp_port_unreachable_is_treated_as_transient() {
        assert!(is_transient_socket_error(&Error::from(
            ErrorKind::ConnectionRefused
        )));
    }

    #[test]
    fn the_usual_transient_udp_errors_do_not_end_the_tunnel() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
        ] {
            assert!(
                is_transient_socket_error(&Error::from(kind)),
                "{kind:?} should be transient"
            );
        }
        #[cfg(windows)]
        assert!(
            is_transient_socket_error(&Error::from_raw_os_error(10055)),
            "WSAENOBUFS (10055) should be transient"
        );
        #[cfg(unix)]
        assert!(
            is_transient_socket_error(&Error::from_raw_os_error(libc::ENOBUFS)),
            "ENOBUFS should be transient"
        );
    }

    #[test]
    fn marks_are_read_in_decimal_and_in_hex() {
        assert_eq!(parse_mark("255"), Some(255));
        assert_eq!(parse_mark(" 0xff "), Some(255));
        assert_eq!(parse_mark("0X1F"), Some(31));
        assert_eq!(parse_mark("0"), Some(0));
        assert_eq!(parse_mark("mark"), None);
        assert_eq!(parse_mark("-1"), None);
        assert_eq!(parse_mark("0x1_0000_0000"), None);
    }

    #[tokio::test]
    async fn unmarked_sockets_still_connect_and_bind() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dialed, accepted) = tokio::join!(tcp_connect(address), listener.accept());
        assert!(dialed.is_ok() && accepted.is_ok());

        let host = tcp_connect_host("localhost", address.port());
        let (dialed, _) = tokio::join!(host, listener.accept());
        assert!(dialed.is_ok(), "a name resolves and connects");

        let socket = udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(socket.local_addr().unwrap().port() != 0);
    }

    fn at(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn the_addresses_of_a_name_are_tried_by_turns_of_family() {
        let (v6a, v6b) = (at("[2606:4700::1]:443"), at("[2606:4700::2]:443"));
        let (v4a, v4b, v4c) = (
            at("104.16.0.1:443"),
            at("104.16.0.2:443"),
            at("104.16.0.3:443"),
        );
        assert_eq!(
            interleaved(vec![v6a, v6b, v4a, v4b, v4c]),
            [v6a, v4a, v6b, v4b, v4c]
        );
        assert_eq!(interleaved(vec![v4a, v6a, v4b, v6b]), [v4a, v6a, v4b, v6b]);
        assert_eq!(interleaved(vec![v4a, v4b, v6a]), [v4a, v6a, v4b]);
        assert_eq!(interleaved(vec![v4a]), [v4a]);
        assert!(interleaved(Vec::new()).is_empty());
    }

    /// An attempt for `race` that never answers on port 1, fails at once on port 2, and
    /// connects at once on any other port, which it gives back.
    async fn attempt(address: SocketAddr) -> io::Result<u16> {
        match address.port() {
            1 => std::future::pending().await,
            2 => Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
            port => Ok(port),
        }
    }

    /// `race` over `addresses`, which has to end within five seconds.
    async fn raced(addresses: Vec<SocketAddr>, delay: Duration) -> io::Result<u16> {
        tokio::time::timeout(Duration::from_secs(5), race(addresses, delay, attempt))
            .await
            .expect("an end within five seconds")
    }

    #[tokio::test]
    async fn an_address_that_never_answers_holds_the_next_up_by_the_delay_alone() {
        let started = std::time::Instant::now();
        let delay = Duration::from_millis(100);
        let won = raced(vec![at("10.0.0.1:1"), at("10.0.0.2:443")], delay).await;
        assert_eq!(won.ok(), Some(443));
        assert!(started.elapsed() >= delay);
    }

    #[tokio::test]
    async fn a_failed_attempt_makes_way_for_the_next_at_once() {
        let delay = Duration::from_secs(30);
        let won = raced(vec![at("10.0.0.1:2"), at("10.0.0.2:443")], delay).await;
        assert_eq!(won.ok(), Some(443));
    }

    #[tokio::test]
    async fn the_first_to_connect_wins_and_the_rest_are_never_tried() {
        let tried = std::sync::Mutex::new(Vec::new());
        let addresses = vec![at("10.0.0.1:443"), at("10.0.0.2:8443")];
        let won = race(addresses, Duration::from_secs(30), |address| {
            tried.lock().unwrap().push(address);
            attempt(address)
        })
        .await;
        assert_eq!(won.ok(), Some(443));
        assert_eq!(*tried.lock().unwrap(), [at("10.0.0.1:443")]);
    }

    #[tokio::test]
    async fn when_every_attempt_fails_the_last_error_is_given() {
        let delay = Duration::from_millis(10);
        let failed = raced(vec![at("10.0.0.1:2"), at("10.0.0.2:2")], delay).await;
        assert_eq!(
            failed.expect_err("no connection").kind(),
            io::ErrorKind::ConnectionRefused
        );
        let none = raced(Vec::new(), delay).await;
        assert_eq!(
            none.expect_err("nothing to try").kind(),
            io::ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn race_with_no_waiting_addresses_completes_after_delay_without_rearming() {
        let delay = Duration::from_millis(20);
        let won = race(vec![at("10.0.0.1:443")], delay, |addr| async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            Ok(addr.port())
        })
        .await;
        assert_eq!(won.ok(), Some(443));
    }

    #[test]
    fn egress_iface_rejects_zero_nul_and_missing_names() {
        let nul = resolve_egress_iface("eth0\0evil").expect_err("NUL byte must fail");
        assert_eq!(nul.kind(), io::ErrorKind::InvalidInput);
        #[cfg(any(target_os = "macos", target_os = "ios", windows))]
        {
            let err = resolve_egress_iface("0").expect_err("zero index must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            let missing = resolve_egress_iface("__aether_missing_iface_9999__")
                .expect_err("unknown interface must fail");
            assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        }
        assert!(set_egress_iface(None).is_ok());
        assert!(!iface_configured());
        aether_register_protect_fd_cb(None);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_disable_udp_connreset_suppresses_connreset_on_closed_loopback_peer() {
        let dead = udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let sender = udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
        disable_udp_connreset(&sender).expect("WSAIoctl SIO_UDP_CONNRESET should succeed");
        sender.send_to(b"probe", dead_addr).await.unwrap();

        let peer = udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
        peer.send_to(b"ok", sender.local_addr().unwrap())
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), sender.recv_from(&mut buf))
            .await
            .expect("recv must not hang")
            .expect("SIO_UDP_CONNRESET must suppress WSAECONNRESET");
        assert_eq!(&buf[..n], b"ok");
        assert_eq!(from, peer.local_addr().unwrap());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn loopback_sockets_bypass_egress_interface_binding() {
        let _guard = crate::tls::hold_options().await;
        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetBestInterface(dest_addr: u32, best_if_index: *mut u32) -> u32;
        }
        let mut best_idx: u32 = 0;
        let rc = unsafe { GetBestInterface(u32::from_ne_bytes([1, 1, 1, 1]), &mut best_idx) };
        assert_eq!(rc, 0);
        set_egress_iface(Some(best_idx.to_string())).expect("set egress iface");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await });
        let client = tcp_connect(addr).await;
        let udp = udp_bind("127.0.0.1:0".parse().unwrap());
        set_egress_iface(None).expect("clear egress iface");

        assert!(client.is_ok(), "loopback tcp_connect must bypass egress iface: {client:?}");
        assert!(udp.is_ok(), "loopback udp_bind must bypass egress iface: {udp:?}");
        assert!(accept.await.unwrap().is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn windows_interface_binding_supports_ipv4_ipv6_and_dual_stack_sockets() {
        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetBestInterface(dest_addr: u32, best_if_index: *mut u32) -> u32;
        }
        let mut best_idx: u32 = 0;
        let dest = u32::from_ne_bytes([1, 1, 1, 1]);
        let rc = unsafe { GetBestInterface(dest, &mut best_idx) };
        assert_eq!(rc, 0, "GetBestInterface failed with {rc}");
        assert!(best_idx > 0);

        let target = resolve_egress_iface(&best_idx.to_string()).expect("numeric interface index");
        assert_eq!(target.index, best_idx);

        let v4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        bind_socket_to_interface(&SockRef::from(&v4), &target).expect("bind ipv4 socket");

        let v6_only = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        v6_only.set_only_v6(true).unwrap();
        bind_socket_to_interface(&SockRef::from(&v6_only), &target).expect("bind ipv6-only socket");

        let dual = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        dual.set_only_v6(false).unwrap();
        bind_socket_to_interface(&SockRef::from(&dual), &target).expect("bind dual-stack socket");
    }
}
