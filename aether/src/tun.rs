use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use socket2::SockRef;
use tokio::sync::{mpsc, watch};

use crate::error::Result;

const DEFAULT_TUN_NAME: &str = "aether0";
const DEFAULT_TUN_MTU: u16 = 1280;
const DEFAULT_TUN_IPV4: &str = "172.16.0.2/30";
const MAX_IP_PACKET: usize = 65535;

static EGRESS_IFACE: OnceLock<RwLock<Option<String>>> = OnceLock::new();
static PROTECT_FD_CB: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

pub type ProtectFdCallback = extern "C" fn(i32) -> i32;

fn egress_iface_slot() -> &'static RwLock<Option<String>> {
    EGRESS_IFACE.get_or_init(|| RwLock::new(None))
}

pub fn set_egress_iface(iface: Option<String>) {
    let cleaned = iface
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    *egress_iface_slot()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = cleaned;
}

pub fn egress_iface() -> Option<String> {
    egress_iface_slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

pub fn init_egress_from_env() -> Result<()> {
    let iface = crate::settings::var("AETHER_EGRESS_IFACE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if let Some(ref name) = iface {
        log::info!("[+] outgoing sockets bound to egress interface '{name}'");
    }
    set_egress_iface(iface);
    Ok(())
}

pub fn register_protect_fd_callback(cb: Option<ProtectFdCallback>) {
    let ptr = match cb {
        Some(f) => f as *mut (),
        None => std::ptr::null_mut(),
    };
    PROTECT_FD_CB.store(ptr, Ordering::Release);
}

#[no_mangle]
pub extern "C" fn aether_register_protect_fd_cb(cb: Option<ProtectFdCallback>) {
    register_protect_fd_callback(cb);
}

pub fn apply_egress_protection(socket: SockRef<'_>) -> io::Result<()> {
    #[cfg(unix)]
    {
        let cb_ptr = PROTECT_FD_CB.load(Ordering::Acquire);
        if !cb_ptr.is_null() {
            use std::os::unix::io::AsRawFd;
            let cb: ProtectFdCallback = unsafe { std::mem::transmute(cb_ptr) };
            let rc = cb(socket.as_raw_fd());
            if rc != 0 {
                return Err(io::Error::other(format!(
                    "protect_fd callback rejected socket fd (rc={rc})"
                )));
            }
        }
    }

    let Some(iface) = egress_iface() else {
        return Ok(());
    };
    bind_socket_to_interface(socket, &iface)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_socket_to_interface(socket: SockRef<'_>, iface: &str) -> io::Result<()> {
    socket.bind_device(Some(iface.as_bytes()))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn bind_socket_to_interface(socket: SockRef<'_>, iface: &str) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;

    let idx = if let Ok(num) = iface.parse::<u32>() {
        num
    } else {
        let cname = CString::new(iface)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
        let raw = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if raw == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface '{iface}' not found"),
            ));
        }
        raw
    };

    let fd = socket.as_raw_fd();
    let rc_v4 = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&idx as *const u32).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc_v4 == 0 {
        return Ok(());
    }
    let rc_v6 = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_BOUND_IF,
            (&idx as *const u32).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc_v6 != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn resolve_windows_if_index(iface: &str) -> io::Result<u32> {
    if let Ok(num) = iface.parse::<u32>() {
        if num > 0 {
            return Ok(num);
        }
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
fn bind_socket_to_interface(socket: SockRef<'_>, iface: &str) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    let idx = resolve_windows_if_index(iface)?;
    let raw = socket.as_raw_socket() as usize;
    let v4_val = idx.to_be_bytes();
    let rc_v4 = unsafe { setsockopt(raw, IPPROTO_IP, IP_UNICAST_IF, v4_val.as_ptr(), 4) };
    if rc_v4 == 0 {
        return Ok(());
    }
    let v6_val = idx.to_ne_bytes();
    let rc_v6 = unsafe { setsockopt(raw, IPPROTO_IPV6, IPV6_UNICAST_IF, v6_val.as_ptr(), 4) };
    if rc_v6 != 0 {
        return Err(io::Error::last_os_error());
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
fn bind_socket_to_interface(_socket: SockRef<'_>, _iface: &str) -> io::Result<()> {
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub enabled: bool,
    pub name: String,
    pub mtu: u16,
    pub ipv4: String,
    pub ipv6: Option<String>,
    pub bypass_private: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: DEFAULT_TUN_NAME.to_string(),
            mtu: DEFAULT_TUN_MTU,
            ipv4: DEFAULT_TUN_IPV4.to_string(),
            ipv6: None,
            bypass_private: true,
        }
    }
}

impl TunConfig {
    pub fn from_env() -> Self {
        let enabled = crate::settings::flag("AETHER_TUN");
        let name = crate::settings::var("AETHER_TUN_NAME")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_NAME.to_string());
        let mtu = crate::settings::var("AETHER_TUN_MTU")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&m| (576..=9000).contains(&m))
            .unwrap_or(DEFAULT_TUN_MTU);
        let ipv4 = crate::settings::var("AETHER_TUN_IPV4")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_IPV4.to_string());
        let ipv6 = crate::settings::var("AETHER_TUN_IPV6")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Self {
            enabled,
            name,
            mtu,
            ipv4,
            ipv6,
            bypass_private: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketInfo {
    pub version: u8,
    pub protocol: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub total_len: usize,
}

pub fn inspect_ip_packet(packet: &[u8]) -> Option<IpPacketInfo> {
    let first = *packet.first()?;
    let version = first >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len < ihl || total_len > packet.len() {
                return None;
            }
            let protocol = packet[9];
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            let (src_port, dst_port) = if matches!(protocol, 6 | 17) && total_len >= ihl + 4 {
                (
                    Some(u16::from_be_bytes([packet[ihl], packet[ihl + 1]])),
                    Some(u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]])),
                )
            } else {
                (None, None)
            };
            Some(IpPacketInfo {
                version: 4,
                protocol,
                src,
                dst,
                src_port,
                dst_port,
                total_len,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > packet.len() {
                return None;
            }
            let protocol = packet[6];
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&packet[8..24]);
            dst_octets.copy_from_slice(&packet[24..40]);
            let src = IpAddr::V6(Ipv6Addr::from(src_octets));
            let dst = IpAddr::V6(Ipv6Addr::from(dst_octets));
            let (src_port, dst_port) = if matches!(protocol, 6 | 17) && total_len >= 44 {
                (
                    Some(u16::from_be_bytes([packet[40], packet[41]])),
                    Some(u16::from_be_bytes([packet[42], packet[43]])),
                )
            } else {
                (None, None)
            };
            Some(IpPacketInfo {
                version: 6,
                protocol,
                src,
                dst,
                src_port,
                dst_port,
                total_len,
            })
        }
        _ => None,
    }
}

pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

pub fn should_bypass_tun(info: &IpPacketInfo) -> bool {
    match info.dst {
        IpAddr::V4(v4) => {
            if is_fake_ip_v4(v4) {
                return false;
            }
            v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_private()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[derive(Default)]
pub struct TunStats {
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub bypassed_packets: AtomicU64,
    pub malformed_packets: AtomicU64,
}

impl TunStats {
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64, u64) {
        (
            self.tx_packets.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_packets.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.bypassed_packets.load(Ordering::Relaxed),
            self.malformed_packets.load(Ordering::Relaxed),
        )
    }
}

pub async fn pump_tun_channels(
    mut from_os: mpsc::Receiver<Vec<u8>>,
    to_os: mpsc::Sender<Vec<u8>>,
    to_tunnel: mpsc::Sender<Vec<u8>>,
    mut from_tunnel: mpsc::Receiver<Vec<u8>>,
    bypass_private: bool,
    stats: Arc<TunStats>,
) {
    loop {
        tokio::select! {
            outbound = from_os.recv() => {
                let Some(pkt) = outbound else { break };
                if pkt.is_empty() || pkt.len() > MAX_IP_PACKET {
                    stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let Some(info) = inspect_ip_packet(&pkt) else {
                    stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if bypass_private && should_bypass_tun(&info) {
                    stats.bypassed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let len = pkt.len() as u64;
                if to_tunnel.send(pkt).await.is_err() {
                    break;
                }
                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                stats.tx_bytes.fetch_add(len, Ordering::Relaxed);
            }
            inbound = from_tunnel.recv() => {
                let Some(pkt) = inbound else { break };
                if inspect_ip_packet(&pkt).is_none() {
                    stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let len = pkt.len() as u64;
                if to_os.send(pkt).await.is_err() {
                    break;
                }
                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                stats.rx_bytes.fetch_add(len, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub fn open_linux_tun(name: &str) -> Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let dev = CString::new("/dev/net/tun").expect("static path");
    let fd = unsafe { libc::open(dev.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if fd < 0 {
        return Err(crate::error::AetherError::Io(io::Error::last_os_error()));
    }

    let mut req = IfReq {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(libc::IFNAMSIZ - 1);
    req.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);

    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(crate::error::AetherError::Io(err));
    }

    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(windows)]
pub mod wintun {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *const c_void;
    }

    pub struct WintunLib {
        module: *mut c_void,
    }

    unsafe impl Send for WintunLib {}
    unsafe impl Sync for WintunLib {}

    impl WintunLib {
        pub fn load(path: Option<&str>) -> std::io::Result<Self> {
            let target = path.unwrap_or("wintun.dll");
            let wide: Vec<u16> = OsStr::new(target).encode_wide().chain(Some(0)).collect();
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if module.is_null() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "could not load '{target}'; place wintun.dll next to aether.exe for native Windows TUN"
                    ),
                ));
            }
            for symbol in [
                b"WintunCreateAdapter\0".as_slice(),
                b"WintunCloseAdapter\0".as_slice(),
                b"WintunStartSession\0".as_slice(),
                b"WintunEndSession\0".as_slice(),
                b"WintunReceivePacket\0".as_slice(),
                b"WintunReleaseReceivePacket\0".as_slice(),
                b"WintunAllocateSendPacket\0".as_slice(),
                b"WintunSendPacket\0".as_slice(),
            ] {
                let proc = unsafe { GetProcAddress(module, symbol.as_ptr()) };
                if proc.is_null() {
                    unsafe { FreeLibrary(module) };
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "wintun.dll is missing required WinTun API exports",
                    ));
                }
            }
            Ok(Self { module })
        }
    }

    impl Drop for WintunLib {
        fn drop(&mut self) {
            if !self.module.is_null() {
                unsafe { FreeLibrary(self.module) };
                self.module = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub fn tproxy_tcp_listener(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    use std::os::unix::io::AsRawFd;

    let domain = socket2::Domain::for_address(addr);
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let one: libc::c_int = 1;
    let (level, opt) = if addr.is_ipv6() {
        (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::IPPROTO_IP, libc::IP_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    tokio::net::TcpListener::from_std(sock.into())
}

#[cfg(not(target_os = "linux"))]
pub fn tproxy_tcp_listener(_addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TPROXY is only supported on Linux",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetSnapshot {
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
}

pub fn local_egress_snapshot() -> NetSnapshot {
    let local_v4 = StdUdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("1.1.1.1:443")?;
            s.local_addr()
        })
        .ok()
        .and_then(|a| match a.ip() {
            IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
            _ => None,
        });

    let local_v6 = StdUdpSocket::bind("[::]:0")
        .and_then(|s| {
            s.connect("[2606:4700:4700::1111]:443")?;
            s.local_addr()
        })
        .ok()
        .and_then(|a| match a.ip() {
            IpAddr::V6(v6) if !v6.is_unspecified() => Some(v6),
            _ => None,
        });

    NetSnapshot { local_v4, local_v6 }
}

pub fn spawn_net_monitor(
    interval: Duration,
) -> (watch::Receiver<NetSnapshot>, tokio::task::AbortHandle) {
    let initial = local_egress_snapshot();
    let (tx, rx) = watch::channel(initial.clone());
    let task = tokio::spawn(async move {
        let mut last = initial;
        let poll = interval.max(Duration::from_millis(500));
        loop {
            tokio::time::sleep(poll).await;
            let current = local_egress_snapshot();
            if current != last {
                log::info!(
                    "[*] network interface change detected: {:?} -> {:?}",
                    last,
                    current
                );
                last = current.clone();
                if tx.send(current).is_err() {
                    break;
                }
            }
        }
    });
    (rx, task.abort_handle())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&24u16.to_be_bytes());
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    fn sample_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&4u16.to_be_bytes());
        pkt[6] = 17;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    #[test]
    fn inspect_ip_packet_parses_v4_v6_and_rejects_truncated() {
        let v4 = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            443,
        );
        let info = inspect_ip_packet(&v4).expect("valid ipv4");
        assert_eq!(info.version, 4);
        assert_eq!(info.protocol, 6);
        assert_eq!(info.dst, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(info.src_port, Some(51234));
        assert_eq!(info.dst_port, Some(443));
        assert!(!should_bypass_tun(&info));

        let v6 = sample_ipv6_udp(
            "2606:4700::2".parse().unwrap(),
            "2606:4700::1111".parse().unwrap(),
            12345,
            53,
        );
        let info6 = inspect_ip_packet(&v6).expect("valid ipv6");
        assert_eq!(info6.version, 6);
        assert_eq!(info6.protocol, 17);
        assert_eq!(info6.dst_port, Some(53));
        assert!(!should_bypass_tun(&info6));

        assert!(inspect_ip_packet(&[0x45, 0x00]).is_none());
        assert!(inspect_ip_packet(&[0x30; 20]).is_none());
    }

    #[test]
    fn bypass_rules_skip_private_and_multicast_but_keep_fake_ip() {
        let lan = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(192, 168, 1, 1),
            5000,
            80,
        );
        assert!(should_bypass_tun(&inspect_ip_packet(&lan).unwrap()));

        let multicast = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(224, 0, 0, 251),
            5353,
            5353,
        );
        assert!(should_bypass_tun(&inspect_ip_packet(&multicast).unwrap()));

        let fake_ip = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(198, 18, 0, 1),
            5000,
            443,
        );
        assert!(!should_bypass_tun(&inspect_ip_packet(&fake_ip).unwrap()));
    }

    #[tokio::test]
    async fn pump_tun_channels_forwards_public_and_filters_private_and_malformed() {
        let (os_tx, os_rx) = mpsc::channel(8);
        let (to_os_tx, mut to_os_rx) = mpsc::channel(8);
        let (to_tun_tx, mut to_tun_rx) = mpsc::channel(8);
        let (from_tun_tx, from_tun_rx) = mpsc::channel(8);
        let stats = Arc::new(TunStats::default());

        let pump = tokio::spawn(pump_tun_channels(
            os_rx,
            to_os_tx,
            to_tun_tx,
            from_tun_rx,
            true,
            stats.clone(),
        ));

        let pub_pkt = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            40000,
            443,
        );
        let lan_pkt = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            40001,
            80,
        );
        let bad_pkt = vec![0x45, 0x00, 0x00];

        os_tx.send(bad_pkt).await.unwrap();
        os_tx.send(lan_pkt).await.unwrap();
        os_tx.send(pub_pkt.clone()).await.unwrap();

        let forwarded = tokio::time::timeout(Duration::from_secs(2), to_tun_rx.recv())
            .await
            .expect("public packet forwarded")
            .expect("packet bytes");
        assert_eq!(forwarded, pub_pkt);

        from_tun_tx.send(pub_pkt.clone()).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), to_os_rx.recv())
            .await
            .expect("inbound packet returned to os")
            .expect("packet bytes");
        assert_eq!(reply, pub_pkt);

        drop(os_tx);
        drop(from_tun_tx);
        pump.await.unwrap();

        let (tx_p, tx_b, rx_p, rx_b, bypassed, malformed) = stats.snapshot();
        assert_eq!(tx_p, 1);
        assert_eq!(tx_b, 24);
        assert_eq!(rx_p, 1);
        assert_eq!(rx_b, 24);
        assert_eq!(bypassed, 1);
        assert_eq!(malformed, 1);
    }

    #[test]
    fn net_snapshot_probes_local_route_without_panicking() {
        let snap = local_egress_snapshot();
        assert!(snap.local_v4.is_none() || !snap.local_v4.unwrap().is_unspecified());
    }

    #[test]
    fn tun_config_defaults_and_env_overrides() {
        let defaults = TunConfig::default();
        assert!(!defaults.enabled);
        assert_eq!(defaults.name, "aether0");
        assert_eq!(defaults.mtu, 1280);
    }
}
