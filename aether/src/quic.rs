use std::collections::{HashMap, VecDeque};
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
use crate::opener::{KeptOpen, Opener};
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

const MAX_NET_BATCH: usize = 256;
const MAX_OUTBOUND_BATCH: usize = 256;
const MAX_PENDING_OUTBOUND: usize = 8192;
const MAX_PENDING_INBOUND: usize = 1024;
const PRIORITY_IP_MAX_LEN: usize = 160;
const MIN_QUIC_BULK_DGRAM_BYTES: usize = 96 * 1024;
const MAX_QUIC_BULK_DGRAM_BYTES: usize = 1536 * 1024;
const QUIC_BULK_DGRAM_HEADROOM: usize = 32 * 1024;
const BACKPRESSURE_WAKE: Duration = Duration::from_millis(2);
const PACING_COALESCE: Duration = Duration::from_millis(1);
const MAX_PACING_WAIT: Duration = Duration::from_millis(5);
const TRANSIENT_TX_BACKOFF: Duration = Duration::from_millis(1);
const MAX_CONSECUTIVE_ENOBUFS: u32 = 500;
const MAX_GSO_SEGMENTS: usize = 16;
const MAX_GSO_BYTES: usize = 63 * 1024;
const PTB_RATE_LIMIT: Duration = Duration::from_millis(50);
const MIGRATE_DRAIN_WINDOW: Duration = Duration::from_millis(1500);
const MAX_DRAINING_SOCKETS: usize = 4;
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

pub(crate) async fn bind_udp_fast(bind_addr: SocketAddr) -> Result<UdpSocket> {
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
    let udp = UdpSocket::from_std(sock.into()).map_err(AetherError::Io)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
        #[link(name = "ws2_32")]
        extern "system" {
            fn WSAIoctl(
                s: usize,
                dw_io_control_code: u32,
                lpv_in_buffer: *const std::ffi::c_void,
                cb_in_buffer: u32,
                lpv_out_buffer: *mut std::ffi::c_void,
                cb_out_buffer: u32,
                lpcb_bytes_returned: *mut u32,
                lp_overlapped: *mut std::ffi::c_void,
                lp_completion_routine: *mut std::ffi::c_void,
            ) -> i32;
        }
        let mut off: u32 = 0;
        let mut returned: u32 = 0;
        unsafe {
            let _ = WSAIoctl(
                udp.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                (&mut off as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }
    Ok(udp)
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
    pub opener: Opener,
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

fn outbound_queue() -> usize {
    match crate::sysprofile::tuning().tier {
        crate::sysprofile::Tier::Low => 256,
        crate::sysprofile::Tier::Medium => 512,
        crate::sysprofile::Tier::High => 1024,
    }
}

pub fn channels() -> (Channels, Internals) {
    let (outbound_tx, outbound_rx) = mpsc::channel(outbound_queue());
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
type NetBatch = Vec<NetPacket>;

/// High-resolution pacing timer for Windows BBR2 `send_info.at` sleeps.
/// Uses `CreateWaitableTimerExW(..., CREATE_WAITABLE_TIMER_HIGH_RESOLUTION)` on Windows 10 1803+
/// so pacing achieves sub-millisecond precision without locking the global OS tick via
/// `timeBeginPeriod(1)` (preserving CPU deep C-states / Modern Standby while idle).
/// Falls back to `timeBeginPeriod(1)` only on legacy Windows versions that lack high-res timers.
struct WinTimerGuard {
    #[cfg(windows)]
    inner: WinTimerBackend,
}

#[cfg(windows)]
enum WinTimerBackend {
    HighRes(WinHighResTimer),
    LegacyPeriod,
}

#[cfg(windows)]
struct WinHighResTimer {
    timer: *mut std::ffi::c_void,
    stop_event: *mut std::ffi::c_void,
    seq: Arc<std::sync::atomic::AtomicU64>,
    rx: tokio::sync::watch::Receiver<u64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
// SAFETY: Win32 waitable timer and event handles are thread-agnostic kernel handles closed only after joining the waiter thread in `Drop`.
unsafe impl Send for WinHighResTimer {}
#[cfg(windows)]
// SAFETY: `WinHighResTimer` is only mutated via `&mut self` (`sleep`/`drop`) and uses atomics for cross-thread signaling.
unsafe impl Sync for WinHighResTimer {}

#[cfg(windows)]
impl WinHighResTimer {
    fn try_new() -> Option<Self> {
        use std::ffi::c_void;
        use std::ptr::null_mut;
        use std::sync::atomic::{AtomicU64, Ordering};

        const CREATE_WAITABLE_TIMER_HIGH_RESOLUTION: u32 = 0x0000_0002;
        const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
        const INFINITE: u32 = 0xFFFF_FFFF;
        const WAIT_OBJECT_0: u32 = 0;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateWaitableTimerExW(
                attrs: *mut c_void,
                name: *const u16,
                flags: u32,
                desired_access: u32,
            ) -> *mut c_void;
            fn CreateEventW(
                attrs: *mut c_void,
                manual_reset: i32,
                initial_state: i32,
                name: *const u16,
            ) -> *mut c_void;
            fn WaitForMultipleObjects(
                count: u32,
                handles: *const *mut c_void,
                wait_all: i32,
                timeout_ms: u32,
            ) -> u32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        // SAFETY: Passing null security/name pointers to `CreateWaitableTimerExW` creates an unnamed timer; checked for null below.
        let timer = unsafe {
            CreateWaitableTimerExW(
                null_mut(),
                std::ptr::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        };
        if timer.is_null() {
            return None;
        }
        // SAFETY: Passing null security/name pointers to `CreateEventW` creates an unnamed manual-reset event; checked for null below.
        let stop_event = unsafe { CreateEventW(null_mut(), 1, 0, std::ptr::null()) };
        if stop_event.is_null() {
            // SAFETY: `timer` is a live handle owned locally and never shared because creation failed.
            unsafe { CloseHandle(timer) };
            return None;
        }

        let seq = Arc::new(AtomicU64::new(0));
        let (tx, rx) = tokio::sync::watch::channel(0u64);
        let t_timer = timer as usize;
        let t_stop = stop_event as usize;
        let t_seq = Arc::clone(&seq);

        let thread = match std::thread::Builder::new()
            .name("aether-quic-pacer".to_string())
            .spawn(move || {
                let handles = [t_timer as *mut c_void, t_stop as *mut c_void];
                loop {
                    // SAFETY: `WinHighResTimer::drop` signals `stop_event` and joins this thread before closing either handle.
                    let rc = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                    if rc == WAIT_OBJECT_0 {
                        let current = t_seq.load(Ordering::Acquire);
                        if tx.send(current).is_err() {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }) {
            Ok(h) => h,
            Err(_) => {
                // SAFETY: Thread spawn failed, so both handles are uniquely owned here and closed once.
                unsafe {
                    CloseHandle(timer);
                    CloseHandle(stop_event);
                }
                return None;
            }
        };

        Some(Self {
            timer,
            stop_event,
            seq,
            rx,
            thread: Some(thread),
        })
    }

    async fn sleep(&mut self, dur: Duration) {
        use std::ffi::c_void;
        use std::sync::atomic::Ordering;

        #[link(name = "kernel32")]
        extern "system" {
            fn SetWaitableTimer(
                timer: *mut c_void,
                due_time: *const i64,
                period: i32,
                completion_routine: *const c_void,
                arg: *mut c_void,
                resume: i32,
            ) -> i32;
        }

        let target = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let ticks_100ns = (dur.as_nanos() / 100).clamp(1, i64::MAX as u128) as i64;
        let due_time = -ticks_100ns;
        // SAFETY: `self.timer` is a live waitable timer owned by `self` and `&due_time` is valid for the call.
        let ok = unsafe {
            SetWaitableTimer(
                self.timer,
                &due_time,
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            tokio::time::sleep(dur).await;
            return;
        }
        let _ = self.rx.wait_for(|&v| v >= target).await;
    }
}

#[cfg(windows)]
impl Drop for WinHighResTimer {
    fn drop(&mut self) {
        use std::ffi::c_void;

        #[link(name = "kernel32")]
        extern "system" {
            fn SetEvent(handle: *mut c_void) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        // SAFETY: `self.stop_event` is still open until closed below after joining the wait thread.
        unsafe {
            SetEvent(self.stop_event);
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        // SAFETY: The waiter thread has exited, so both handles are uniquely owned and closed once.
        unsafe {
            CloseHandle(self.timer);
            CloseHandle(self.stop_event);
        }
    }
}

impl WinTimerGuard {
    fn acquire() -> Self {
        #[cfg(windows)]
        {
            if let Some(hr) = WinHighResTimer::try_new() {
                return Self {
                    inner: WinTimerBackend::HighRes(hr),
                };
            }
            #[link(name = "winmm")]
            extern "system" {
                fn timeBeginPeriod(u_period: u32) -> u32;
            }
            // SAFETY: Paired with `timeEndPeriod(1)` in `WinTimerGuard::drop` for `LegacyPeriod`.
            unsafe {
                timeBeginPeriod(1);
            }
            Self {
                inner: WinTimerBackend::LegacyPeriod,
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }

    async fn sleep_pacing(&mut self, timeout: Option<Duration>) {
        match timeout {
            None => std::future::pending::<()>().await,
            Some(d) if d.is_zero() => {}
            Some(d) => {
                #[cfg(windows)]
                {
                    if d <= Duration::from_millis(20) {
                        if let WinTimerBackend::HighRes(ref mut hr) = self.inner {
                            hr.sleep(d).await;
                            return;
                        }
                    }
                }
                tokio::time::sleep(d).await;
            }
        }
    }
}

impl Drop for WinTimerGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if matches!(self.inner, WinTimerBackend::LegacyPeriod) {
                #[link(name = "winmm")]
                extern "system" {
                    fn timeEndPeriod(u_period: u32) -> u32;
                }
                // SAFETY: Matches the `timeBeginPeriod(1)` call made when acquiring `LegacyPeriod`.
                unsafe {
                    timeEndPeriod(1);
                }
            }
        }
    }
}

mod udp_offload {
    use std::io;

    pub fn is_gso_unsupported(err: &io::Error) -> bool {
        if err.kind() == io::ErrorKind::Unsupported {
            return true;
        }
        #[cfg(windows)]
        {
            matches!(err.raw_os_error(), Some(10022 | 10042 | 10045))
        }
        #[cfg(unix)]
        {
            matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO)
            )
        }
        #[cfg(not(any(windows, unix)))]
        {
            false
        }
    }

    #[cfg(windows)]
    mod platform {
        use std::ffi::c_void;
        use std::io;
        use std::mem::{align_of, size_of};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::os::windows::io::AsRawSocket;
        use std::sync::OnceLock;
        use tokio::io::Interest;
        use tokio::net::UdpSocket;

        const IPPROTO_UDP: i32 = 17;
        const UDP_SEND_MSG_SIZE: i32 = 2;
        const UDP_RECV_MAX_COALESCED_SIZE: i32 = 3;
        const UDP_COALESCED_INFO: i32 = 3;
        const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Guid {
            data1: u32,
            data2: u16,
            data3: u16,
            data4: [u8; 8],
        }

        const WSAID_WSARECVMSG: Guid = Guid {
            data1: 0xf689_d7c8,
            data2: 0x6f1f,
            data3: 0x436b,
            data4: [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
        };

        const WSAID_WSASENDMSG: Guid = Guid {
            data1: 0xa441_e712,
            data2: 0x754f,
            data3: 0x43ca,
            data4: [0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d],
        };

        #[repr(C)]
        struct WsaBuf {
            len: u32,
            buf: *mut u8,
        }

        #[repr(C)]
        struct WsaMsg {
            name: *mut u8,
            namelen: i32,
            lp_buffers: *mut WsaBuf,
            dw_buffer_count: u32,
            control: WsaBuf,
            dw_flags: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct WsaCmsgHdr {
            cmsg_len: usize,
            cmsg_level: i32,
            cmsg_type: i32,
        }

        #[cfg(target_pointer_width = "64")]
        const _: () = {
            assert!(size_of::<WsaBuf>() == 16);
            assert!(size_of::<WsaMsg>() == 56);
            assert!(size_of::<WsaCmsgHdr>() == 16);
        };
        #[cfg(target_pointer_width = "32")]
        const _: () = {
            assert!(size_of::<WsaBuf>() == 8);
            assert!(size_of::<WsaMsg>() == 28);
            assert!(size_of::<WsaCmsgHdr>() == 12);
        };

        type WsaRecvMsgFn = unsafe extern "system" fn(
            usize,
            *mut WsaMsg,
            *mut u32,
            *mut c_void,
            *mut c_void,
        ) -> i32;

        type WsaSendMsgFn = unsafe extern "system" fn(
            usize,
            *mut WsaMsg,
            u32,
            *mut u32,
            *mut c_void,
            *mut c_void,
        ) -> i32;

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
            fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32)
                -> i32;
            fn WSAGetLastError() -> i32;
        }

        #[inline]
        const fn align_up(n: usize, align: usize) -> usize {
            (n + align - 1) & !(align - 1)
        }

        fn resolve_ext(sock: usize, guid: &Guid) -> Option<usize> {
            let mut ptr: usize = 0;
            let mut returned: u32 = 0;
            let rc = unsafe {
                WSAIoctl(
                    sock,
                    SIO_GET_EXTENSION_FUNCTION_POINTER,
                    (guid as *const Guid).cast(),
                    size_of::<Guid>() as u32,
                    (&mut ptr as *mut usize).cast(),
                    size_of::<usize>() as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            (rc == 0 && ptr != 0).then_some(ptr)
        }

        fn wsarecvmsg_fn(sock: usize) -> Option<WsaRecvMsgFn> {
            static FN: OnceLock<Option<usize>> = OnceLock::new();
            let addr = (*FN.get_or_init(|| resolve_ext(sock, &WSAID_WSARECVMSG)))?;
            Some(unsafe { std::mem::transmute::<usize, WsaRecvMsgFn>(addr) })
        }

        fn wsasendmsg_fn(sock: usize) -> Option<WsaSendMsgFn> {
            static FN: OnceLock<Option<usize>> = OnceLock::new();
            let addr = (*FN.get_or_init(|| resolve_ext(sock, &WSAID_WSASENDMSG)))?;
            Some(unsafe { std::mem::transmute::<usize, WsaSendMsgFn>(addr) })
        }

        fn last_wsa_err() -> io::Error {
            let code = unsafe { WSAGetLastError() };
            if code == 10035 {
                io::Error::from(io::ErrorKind::WouldBlock)
            } else {
                io::Error::from_raw_os_error(code)
            }
        }

        pub fn enable_udp_gro(sock: &UdpSocket) -> bool {
            let raw = sock.as_raw_socket() as usize;
            if wsarecvmsg_fn(raw).is_none() {
                return false;
            }
            let max_coalesced: u32 = 65_535;
            let rc = unsafe {
                setsockopt(
                    raw,
                    IPPROTO_UDP,
                    UDP_RECV_MAX_COALESCED_SIZE,
                    (&max_coalesced as *const u32).cast(),
                    size_of::<u32>() as i32,
                )
            };
            rc == 0
        }

        pub fn try_recv_gro(
            sock: &UdpSocket,
            buf: &mut [u8],
            out: &mut Vec<(SocketAddr, Vec<u8>)>,
        ) -> io::Result<()> {
            let raw = sock.as_raw_socket() as usize;
            let Some(recvmsg) = wsarecvmsg_fn(raw) else {
                return Err(io::Error::from(io::ErrorKind::Unsupported));
            };
            let hdr_aligned = align_up(size_of::<WsaCmsgHdr>(), align_of::<usize>());
            let (n, from, seg_size) = sock.try_io(Interest::READABLE, || {
                let mut data_buf = WsaBuf {
                    len: buf.len().min(u32::MAX as usize) as u32,
                    buf: buf.as_mut_ptr(),
                };
                let mut ctrl_storage = [0usize; 16];
                let ((bytes_recvd, seg_size), saddr) =
                    unsafe {
                        socket2::SockAddr::try_init(|storage, len_ptr| {
                            let mut msg = WsaMsg {
                                name: storage.cast(),
                                namelen: *len_ptr,
                                lp_buffers: &mut data_buf,
                                dw_buffer_count: 1,
                                control: WsaBuf {
                                    len: size_of::<[usize; 16]>() as u32,
                                    buf: ctrl_storage.as_mut_ptr().cast(),
                                },
                                dw_flags: 0,
                            };
                            let mut bytes_recvd: u32 = 0;
                            let rc = recvmsg(
                                raw,
                                &mut msg,
                                &mut bytes_recvd,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            );
                            if rc != 0 {
                                return Err(last_wsa_err());
                            }
                            *len_ptr = msg.namelen;
                            let ctrl_len =
                                (msg.control.len as usize).min(size_of::<[usize; 16]>());
                            let ctrl_bytes = std::slice::from_raw_parts(
                                ctrl_storage.as_ptr().cast::<u8>(),
                                ctrl_len,
                            );
                            let mut seg_size = 0usize;
                            let mut off = 0usize;
                            while off + size_of::<WsaCmsgHdr>() <= ctrl_bytes.len() {
                                let hdr = std::ptr::read_unaligned(
                                    ctrl_bytes.as_ptr().add(off).cast::<WsaCmsgHdr>(),
                                );
                                if hdr.cmsg_len < size_of::<WsaCmsgHdr>()
                                    || off + hdr.cmsg_len > ctrl_bytes.len()
                                {
                                    break;
                                }
                                if hdr.cmsg_level == IPPROTO_UDP
                                    && hdr.cmsg_type == UDP_COALESCED_INFO
                                    && hdr.cmsg_len >= hdr_aligned + 4
                                {
                                    let d = &ctrl_bytes[off + hdr_aligned..off + hdr_aligned + 4];
                                    seg_size = u32::from_ne_bytes([d[0], d[1], d[2], d[3]]) as usize;
                                    break;
                                }
                                let step = align_up(hdr.cmsg_len, align_of::<usize>());
                                if step == 0 {
                                    break;
                                }
                                off = off.saturating_add(step);
                            }
                            Ok((bytes_recvd as usize, seg_size))
                        })?
                    };
                let from = saddr
                    .as_socket()
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                Ok((bytes_recvd, from, seg_size))
            })?;

            if n == 0 {
                return Ok(());
            }
            if seg_size > 0 && seg_size < n {
                for chunk in buf[..n].chunks(seg_size) {
                    out.push((from, chunk.to_vec()));
                }
            } else {
                out.push((from, buf[..n].to_vec()));
            }
            Ok(())
        }

        pub async fn send_gso(
            sock: &UdpSocket,
            buf: &[u8],
            seg_size: usize,
            to: SocketAddr,
        ) -> io::Result<()> {
            let raw = sock.as_raw_socket() as usize;
            let Some(sendmsg) = wsasendmsg_fn(raw) else {
                return Err(io::Error::from(io::ErrorKind::Unsupported));
            };
            let hdr_aligned = align_up(size_of::<WsaCmsgHdr>(), align_of::<usize>());
            let cmsg_len = hdr_aligned + size_of::<u32>();
            let cmsg_space = hdr_aligned + align_up(size_of::<u32>(), align_of::<usize>());
            let mut ctrl_storage = [0usize; 8];
            let hdr = WsaCmsgHdr {
                cmsg_len,
                cmsg_level: IPPROTO_UDP,
                cmsg_type: UDP_SEND_MSG_SIZE,
            };
            unsafe {
                std::ptr::write(ctrl_storage.as_mut_ptr().cast::<WsaCmsgHdr>(), hdr);
                let base = ctrl_storage.as_mut_ptr().cast::<u8>();
                let val = (seg_size as u32).to_ne_bytes();
                std::ptr::copy_nonoverlapping(val.as_ptr(), base.add(hdr_aligned), 4);
            }
            let connected = sock.peer_addr().is_ok();
            let saddr = (!connected).then(|| socket2::SockAddr::from(to));

            loop {
                sock.writable().await?;
                match sock.try_io(Interest::WRITABLE, || {
                    let mut data_buf = WsaBuf {
                        len: buf.len().min(u32::MAX as usize) as u32,
                        buf: buf.as_ptr() as *mut u8,
                    };
                    let (name, namelen) = match saddr.as_ref() {
                        Some(sa) => (sa.as_ptr() as *mut u8, sa.len()),
                        None => (std::ptr::null_mut(), 0),
                    };
                    let mut msg = WsaMsg {
                        name,
                        namelen,
                        lp_buffers: &mut data_buf,
                        dw_buffer_count: 1,
                        control: WsaBuf {
                            len: cmsg_space as u32,
                            buf: ctrl_storage.as_ptr() as *mut u8,
                        },
                        dw_flags: 0,
                    };
                    let mut sent: u32 = 0;
                    let rc = unsafe {
                        sendmsg(
                            raw,
                            &mut msg,
                            0,
                            &mut sent,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                        )
                    };
                    if rc != 0 {
                        Err(last_wsa_err())
                    } else {
                        Ok(())
                    }
                }) {
                    Ok(()) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    mod platform {
        use std::io;
        use std::mem::{size_of, zeroed};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::os::unix::io::AsRawFd;
        use tokio::io::Interest;
        use tokio::net::UdpSocket;

        const UDP_SEGMENT: libc::c_int = 103;
        const UDP_GRO: libc::c_int = 104;

        pub fn enable_udp_gro(sock: &UdpSocket) -> bool {
            let enable: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_GRO,
                    (&enable as *const libc::c_int).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            rc == 0
        }

        pub fn try_recv_gro(
            sock: &UdpSocket,
            buf: &mut [u8],
            out: &mut Vec<(SocketAddr, Vec<u8>)>,
        ) -> io::Result<()> {
            let fd = sock.as_raw_fd();
            let (n, from, seg_size) = sock.try_io(Interest::READABLE, || {
                let mut iov = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                };
                let mut cbuf = [0usize; 8];
                let ((n, seg_size), saddr) =
                    unsafe {
                        socket2::SockAddr::try_init(|storage, len_ptr| {
                            let mut msg: libc::msghdr = zeroed();
                            msg.msg_name = storage.cast();
                            msg.msg_namelen = *len_ptr;
                            msg.msg_iov = &mut iov;
                            msg.msg_iovlen = 1;
                            msg.msg_control = cbuf.as_mut_ptr().cast();
                            msg.msg_controllen = size_of::<[usize; 8]>() as _;

                            let rc = libc::recvmsg(fd, &mut msg, 0);
                            if rc < 0 {
                                return Err(io::Error::last_os_error());
                            }
                            *len_ptr = msg.msg_namelen;
                            let mut seg_size = 0usize;
                            let min_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
                            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                            while !cmsg.is_null() {
                                let hdr = *cmsg;
                                if hdr.cmsg_level == libc::SOL_UDP
                                    && hdr.cmsg_type == UDP_GRO
                                    && hdr.cmsg_len >= min_len
                                {
                                    let ptr = libc::CMSG_DATA(cmsg);
                                    let val = std::ptr::read_unaligned(ptr.cast::<u16>());
                                    seg_size = val as usize;
                                    break;
                                }
                                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                            }
                            Ok((rc as usize, seg_size))
                        })?
                    };
                let from = saddr
                    .as_socket()
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                Ok((n, from, seg_size))
            })?;

            if n == 0 {
                return Ok(());
            }
            if seg_size > 0 && seg_size < n {
                for chunk in buf[..n].chunks(seg_size) {
                    out.push((from, chunk.to_vec()));
                }
            } else {
                out.push((from, buf[..n].to_vec()));
            }
            Ok(())
        }

        pub async fn send_gso(
            sock: &UdpSocket,
            buf: &[u8],
            seg_size: usize,
            to: SocketAddr,
        ) -> io::Result<()> {
            let fd = sock.as_raw_fd();
            let connected = sock.peer_addr().is_ok();
            let saddr = (!connected).then(|| socket2::SockAddr::from(to));
            let mut cbuf = [0usize; 8];
            let cspace = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) as usize };
            let clen = unsafe { libc::CMSG_LEN(size_of::<u16>() as u32) as usize };

            loop {
                sock.writable().await?;
                match sock.try_io(Interest::WRITABLE, || {
                    let mut iov = libc::iovec {
                        iov_base: buf.as_ptr() as *mut libc::c_void,
                        iov_len: buf.len(),
                    };
                    let mut msg: libc::msghdr = unsafe { zeroed() };
                    if let Some(sa) = saddr.as_ref() {
                        msg.msg_name = sa.as_ptr() as *mut libc::c_void;
                        msg.msg_namelen = sa.len();
                    }
                    msg.msg_iov = &mut iov;
                    msg.msg_iovlen = 1;
                    msg.msg_control = cbuf.as_mut_ptr().cast();
                    msg.msg_controllen = cspace as _;

                    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
                    if cmsg.is_null() {
                        return Err(io::Error::from(io::ErrorKind::Unsupported));
                    }
                    unsafe {
                        (*cmsg).cmsg_level = libc::SOL_UDP;
                        (*cmsg).cmsg_type = UDP_SEGMENT;
                        (*cmsg).cmsg_len = clen as _;
                        std::ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg).cast::<u16>(),
                            seg_size.min(u16::MAX as usize) as u16,
                        );
                    }
                    let rc = unsafe { libc::sendmsg(fd, &msg, 0) };
                    if rc < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                }) {
                    Ok(()) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    mod platform {
        use std::io;
        use std::net::SocketAddr;
        use tokio::net::UdpSocket;

        pub fn enable_udp_gro(_sock: &UdpSocket) -> bool {
            false
        }

        pub fn try_recv_gro(
            _sock: &UdpSocket,
            _buf: &mut [u8],
            _out: &mut Vec<(SocketAddr, Vec<u8>)>,
        ) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }

        pub async fn send_gso(
            _sock: &UdpSocket,
            _buf: &[u8],
            _seg_size: usize,
            _to: SocketAddr,
        ) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    pub use platform::{enable_udp_gro, send_gso, try_recv_gro};
}

pub(crate) fn bind_addr_for(peer: &SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    }
}

fn random_scid() -> [u8; 8] {
    let mut scid = [0u8; 8];
    rand::rng().fill_bytes(&mut scid);
    scid
}

const MAX_INITIAL_PAD_LEN: usize = 1280;

fn read_quic_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | (b as u64);
    }
    usize::try_from(v).ok().map(|n| (n, len))
}

/// True when `pkt` begins with a QUIC v1 Initial Long Header and contains only Long Header
/// packets (plus optional trailing zero padding), never a coalesced 1-RTT Short Header packet.
fn is_paddable_client_initial(pkt: &[u8]) -> bool {
    if pkt.len() < 7
        || (pkt[0] & 0x80) == 0
        || (pkt[0] & 0x30) != 0x00
        || pkt[1..5] != [0, 0, 0, 1]
    {
        return false;
    }
    let mut pos = 0;
    while pos < pkt.len() {
        if pkt[pos..].iter().all(|&b| b == 0) {
            return true;
        }
        let b0 = pkt[pos];
        if (b0 & 0x80) == 0 || pos + 6 > pkt.len() || pkt[pos + 1..pos + 5] != [0, 0, 0, 1] {
            return false;
        }
        let ty = (b0 & 0x30) >> 4;
        if ty == 3 {
            return false;
        }
        pos += 5;
        let dcid_len = pkt[pos] as usize;
        let Some(next) = pos.checked_add(1 + dcid_len) else {
            return false;
        };
        pos = next;
        if pos >= pkt.len() {
            return false;
        }
        let scid_len = pkt[pos] as usize;
        let Some(next) = pos.checked_add(1 + scid_len) else {
            return false;
        };
        pos = next;
        if ty == 0 {
            let Some((tok_len, consumed)) = pkt.get(pos..).and_then(read_quic_varint) else {
                return false;
            };
            let Some(next) = pos.checked_add(consumed).and_then(|p| p.checked_add(tok_len)) else {
                return false;
            };
            pos = next;
        }
        let Some((payload_len, consumed)) = pkt.get(pos..).and_then(read_quic_varint) else {
            return false;
        };
        let Some(next) = pos.checked_add(consumed).and_then(|p| p.checked_add(payload_len)) else {
            return false;
        };
        pos = next;
        if pos > pkt.len() {
            return false;
        }
    }
    pos == pkt.len()
}

/// Appends random RFC 9000 zero padding up to `budget.min(MAX_INITIAL_PAD_LEN)` on Client
/// Initial datagrams so they do not share quiche's fixed 1242-byte length fingerprint.
fn pad_client_initial(buf: &mut [u8], written: usize, budget: usize) -> usize {
    let cap = budget.min(MAX_INITIAL_PAD_LEN).min(buf.len());
    if written >= cap || !is_paddable_client_initial(&buf[..written]) {
        return written;
    }
    let extra = rand::rng().random_range(0..=(cap - written));
    if extra > 0 {
        buf[written..written + extra].fill(0);
    }
    written + extra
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
    // Never call conn.set_session() on MASQUE QUIC: Cloudflare mTLS edges always return
    // resumed=false, and re-offering a ~1.3 KB ticket bloats PQ ClientHello to 3 Initial packets.
    Ok(conn)
}

const QUIC_V2_VERSION: u32 = 0x6b33_43cf;
pub(crate) const QUIC_V2_BAIT_WAIT: Duration = Duration::from_millis(600);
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

fn primer_explicitly_configured() -> bool {
    crate::settings::var("AETHER_QUIC_PRIMER")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
        || crate::settings::var("AETHER_QUIC_V2")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
}

fn build_stun_primer() -> Vec<u8> {
    noize::build_stun_binding_request()
}

fn build_zero_rtt_primer() -> Vec<u8> {
    noize::build_quic_zero_rtt()
}

fn jittered_keepalive_delay(base_secs: u64) -> Duration {
    let base_ms = base_secs.saturating_mul(1000).max(1000);
    let spread = (base_ms / 4).max(250);
    let lo = base_ms.saturating_sub(spread);
    let hi = base_ms.saturating_add(spread);
    Duration::from_millis(rand::rng().random_range(lo..=hi))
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

fn opener_explicitly_configured() -> bool {
    crate::settings::var("AETHER_OPENER")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreHandshakeStrategy {
    Primer(QuicPrimer),
    Noize,
    Opener,
    None,
}

fn select_pre_handshake_strategy(
    primer_explicit: bool,
    primer: QuicPrimer,
    noize_enabled: bool,
    opener_explicit: bool,
) -> PreHandshakeStrategy {
    if primer_explicit && primer != QuicPrimer::Off {
        PreHandshakeStrategy::Primer(primer)
    } else if noize_enabled {
        PreHandshakeStrategy::Noize
    } else if !primer_explicit || opener_explicit {
        PreHandshakeStrategy::Opener
    } else {
        PreHandshakeStrategy::None
    }
}

/// Coordinated pre-handshake obfuscation pipeline: avoids emitting conflicting double openers
/// while letting an explicit `--opener` run even when `--quic-primer off` is also set.
#[allow(clippy::too_many_arguments)]
async fn send_pre_handshake_evasion(
    sock: &UdpSocket,
    target: SocketAddr,
    peer: SocketAddr,
    primer: QuicPrimer,
    opener: Opener,
    noize_cfg: &NoizeConfig,
    v2_wait: Duration,
    v2_tries: usize,
) {
    match select_pre_handshake_strategy(
        primer_explicitly_configured(),
        primer,
        noize_cfg.is_enabled(),
        opener_explicitly_configured(),
    ) {
        PreHandshakeStrategy::Primer(active) => {
            send_primer(sock, target, active, v2_wait, v2_tries).await;
        }
        PreHandshakeStrategy::Noize => {
            noize::pre_handshake(sock, peer, noize_cfg).await;
        }
        PreHandshakeStrategy::Opener => {
            opener.send(sock, target, v2_wait, v2_tries).await;
        }
        PreHandshakeStrategy::None => {}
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

pub(crate) async fn send_version_bait(
    sock: &UdpSocket,
    target: SocketAddr,
    wait: Duration,
    tries: usize,
) {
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
    tx: mpsc::Sender<NetBatch>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut transient_errors = 0u32;
        let mut gro_enabled = udp_offload::enable_udp_gro(&sock);
        let mut gro_pkts: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(MAX_NET_BATCH);
        let mut batch: NetBatch = Vec::with_capacity(MAX_NET_BATCH);
        loop {
            batch.clear();
            if gro_enabled {
                if sock.readable().await.is_err() {
                    break;
                }
                while batch.len() < MAX_NET_BATCH {
                    gro_pkts.clear();
                    match udp_offload::try_recv_gro(&sock, &mut buf, &mut gro_pkts) {
                        Ok(()) => {
                            transient_errors = 0;
                            for (obs, data) in gro_pkts.drain(..) {
                                let from = crate::upstream::real_source(actual_local, obs);
                                batch.push((gen, logical_local, from, data));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if udp_offload::is_gso_unsupported(&e) => {
                            log::debug!("udp gro unsupported ({e}); falling back to recv_from");
                            gro_enabled = false;
                            break;
                        }
                        Err(e)
                            if crate::egress::is_transient_socket_error(&e)
                                && transient_errors < crate::egress::MAX_TRANSIENT_RECV_ERRORS =>
                        {
                            transient_errors += 1;
                            log::debug!("transient gro recv error: {e}; retrying");
                            tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                            break;
                        }
                        Err(e) => {
                            log::debug!("gro recv error: {e}");
                            return;
                        }
                    }
                }
            } else {
                match sock.recv_from(&mut buf).await {
                    Ok((n, observed)) => {
                        transient_errors = 0;
                        let from = crate::upstream::real_source(actual_local, observed);
                        batch.push((gen, logical_local, from, buf[..n].to_vec()));
                        while batch.len() < MAX_NET_BATCH {
                            match sock.try_recv_from(&mut buf) {
                                Ok((n2, obs2)) => {
                                    let from2 = crate::upstream::real_source(actual_local, obs2);
                                    batch.push((gen, logical_local, from2, buf[..n2].to_vec()));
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
                        continue;
                    }
                    Err(e) => {
                        log::debug!("recv error: {e}");
                        break;
                    }
                }
            }
            if !batch.is_empty() {
                let send_batch = std::mem::replace(&mut batch, Vec::with_capacity(MAX_NET_BATCH));
                if tx.send(send_batch).await.is_err() {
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
    require_dgram_confirm: bool,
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
    let dgram_before = if require_dgram_confirm && pkt_gen == active_gen {
        conn.dgram_recv_queue_len()
    } else {
        0
    };
    let info = quiche::RecvInfo { from, to: to_local };
    match conn.recv(&mut data, info) {
        Ok(n) if n > 0 => {
            if pkt_gen == active_gen {
                // After passive UDP rebind on an established MASQUE tunnel, outer QUIC
                // ACKs can still arrive even when inner CONNECT-IP forwarding breaks;
                // require an inner DATAGRAM frame on the new socket before dropping the old one.
                if !require_dgram_confirm || conn.dgram_recv_queue_len() > dgram_before {
                    *active_gen_confirmed = true;
                }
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

#[inline]
fn is_priority_ip_packet(pkt: &[u8]) -> bool {
    pkt.len() <= PRIORITY_IP_MAX_LEN
}

/// Extracts a lightweight 5-tuple-derived flow key (proto + src/dst ports) from a raw IPv4/IPv6
/// packet so interactive flows (including >160B TLS ClientHello & HTTP GET) round-robin ahead
/// of a saturated bulk upload stream without head-of-line blocking.
fn ip_flow_key(pkt: &[u8]) -> u64 {
    let Some(&first) = pkt.first() else {
        return 0;
    };
    let (proto, l4_off) = match first >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return 4;
            }
            (pkt[9], ihl)
        }
        6 if pkt.len() >= 40 => (pkt[6], 40),
        _ => return 0,
    };
    if matches!(proto, 6 | 17) && pkt.len() >= l4_off + 4 {
        let ports = u32::from_be_bytes([
            pkt[l4_off],
            pkt[l4_off + 1],
            pkt[l4_off + 2],
            pkt[l4_off + 3],
        ]);
        ((proto as u64) << 32) | (ports as u64)
    } else {
        proto as u64
    }
}

/// Two-tier outbound scheduler: strict priority for small control packets (ACK/SYN/DNS <= 160B)
/// plus per-flow round-robin fair queueing for bulk packets so interactive handshakes never
/// queue behind a single saturated upload stream.
struct OutboundFairQueue {
    hi: VecDeque<Vec<u8>>,
    flows: HashMap<u64, VecDeque<Vec<u8>>>,
    active: VecDeque<u64>,
    bulk_len: usize,
    max_hi: usize,
    max_bulk: usize,
}

impl OutboundFairQueue {
    fn new() -> Self {
        Self::for_tier(crate::sysprofile::tuning().tier)
    }

    fn for_tier(tier: crate::sysprofile::Tier) -> Self {
        let (max_hi, max_bulk) = match tier {
            crate::sysprofile::Tier::Low => (256, 1024),
            crate::sysprofile::Tier::Medium => (512, 4096),
            crate::sysprofile::Tier::High => (MAX_PENDING_INBOUND, MAX_PENDING_OUTBOUND),
        };
        Self {
            hi: VecDeque::new(),
            flows: HashMap::new(),
            active: VecDeque::new(),
            bulk_len: 0,
            max_hi,
            max_bulk,
        }
    }

    fn is_empty(&self) -> bool {
        self.hi.is_empty() && self.bulk_len == 0
    }

    fn hi_len(&self) -> usize {
        self.hi.len()
    }

    fn bulk_len(&self) -> usize {
        self.bulk_len
    }

    fn push(&mut self, pkt: Vec<u8>) -> bool {
        if is_priority_ip_packet(&pkt) {
            if self.hi.len() < self.max_hi {
                self.hi.push_back(pkt);
                return true;
            }
            return false;
        }
        if self.bulk_len >= self.max_bulk {
            return false;
        }
        let key = ip_flow_key(&pkt);
        let q = self.flows.entry(key).or_default();
        let was_empty = q.is_empty();
        q.push_back(pkt);
        if was_empty {
            // New interactive flows get queued at the front of the round-robin wheel.
            self.active.push_front(key);
        }
        self.bulk_len += 1;
        true
    }

    fn pop_hi(&mut self) -> Option<Vec<u8>> {
        self.hi.pop_front()
    }

    fn push_hi_front(&mut self, pkt: Vec<u8>) {
        self.hi.push_front(pkt);
    }

    fn pop_bulk(&mut self) -> Option<(u64, Vec<u8>)> {
        while let Some(key) = self.active.pop_front() {
            if let Some(q) = self.flows.get_mut(&key) {
                if let Some(pkt) = q.pop_front() {
                    self.bulk_len -= 1;
                    if q.is_empty() {
                        self.flows.remove(&key);
                    } else {
                        self.active.push_back(key);
                    }
                    return Some((key, pkt));
                }
            }
            self.flows.remove(&key);
        }
        None
    }

    fn push_bulk_front(&mut self, key: u64, pkt: Vec<u8>) {
        let q = self.flows.entry(key).or_default();
        let was_empty = q.is_empty();
        q.push_front(pkt);
        if was_empty {
            self.active.push_front(key);
        }
        self.bulk_len += 1;
    }
}

fn push_dgram_or_ptb(
    conn: &mut quiche::Connection,
    sid: u64,
    hdr_len: usize,
    ip_packet: Vec<u8>,
    pending_inbound: &mut VecDeque<Vec<u8>>,
    last_ptb_at: &mut Option<Instant>,
) -> std::result::Result<(), Vec<u8>> {
    let Ok(encoded) = masque::encode_ip_datagram(sid, &ip_packet) else {
        return Ok(());
    };
    match conn.dgram_send_buf(encoded) {
        Ok(()) => Ok(()),
        Err(quiche::Error::Done) => Err(ip_packet),
        Err(quiche::Error::BufferTooShort) => {
            let now = Instant::now();
            let allow_ptb = last_ptb_at.is_none_or(|t| now.duration_since(t) >= PTB_RATE_LIMIT);
            if allow_ptb && pending_inbound.len() < MAX_PENDING_INBOUND {
                if let Some(max_dgram) = conn.dgram_max_writable_len() {
                    let max_ip = max_dgram
                        .saturating_sub(hdr_len)
                        .min(ip_packet.len().saturating_sub(1))
                        .clamp(68, 1500) as u16;
                    if let Some(ptb) = masque::synthesize_icmp_ptb(&ip_packet, max_ip) {
                        pending_inbound.push_back(ptb);
                        *last_ptb_at = Some(now);
                        log::debug!(
                            "[quic] oversized {}B IP packet exceeded QUIC PMTU; emitted ICMP PTB (mtu={max_ip})",
                            ip_packet.len()
                        );
                    }
                }
            }
            Ok(())
        }
        Err(e) => {
            log::trace!("dgram_send_buf: {e}");
            Ok(())
        }
    }
}

fn drain_pending_outbound(
    conn: &mut quiche::Connection,
    req_stream: Option<u64>,
    outbound: &mut OutboundFairQueue,
    pending_inbound: &mut VecDeque<Vec<u8>>,
    last_ptb_at: &mut Option<Instant>,
) {
    let Some(sid) = req_stream else {
        return;
    };
    let qsid = masque::quarter_stream_id(sid);
    let hdr_len = octets::varint_len(qsid) + octets::varint_len(consts::CONNECT_IP_CONTEXT_ID);

    // Always flush small interactive/control packets (ACK, SYN, DNS, ping) ahead of bulk upload.
    while let Some(ip_packet) = outbound.pop_hi() {
        if let Err(returned) =
            push_dgram_or_ptb(conn, sid, hdr_len, ip_packet, pending_inbound, last_ptb_at)
        {
            outbound.push_hi_front(returned);
            return;
        }
    }

    // Keep quiche's datagram send queue just above cwnd so BBR2 clears app_limited
    // (quiche requires dgram_send_queue_byte_size() > cwnd_available()) while bounding upload bloat.
    let cwnd = conn
        .path_stats()
        .next()
        .map_or(MIN_QUIC_BULK_DGRAM_BYTES, |p| p.cwnd);
    let bulk_byte_cap = cwnd
        .saturating_add(QUIC_BULK_DGRAM_HEADROOM)
        .clamp(MIN_QUIC_BULK_DGRAM_BYTES, MAX_QUIC_BULK_DGRAM_BYTES);
    while conn.dgram_send_queue_byte_size() <= bulk_byte_cap {
        let Some((key, ip_packet)) = outbound.pop_bulk() else {
            break;
        };
        if let Err(returned) =
            push_dgram_or_ptb(conn, sid, hdr_len, ip_packet, pending_inbound, last_ptb_at)
        {
            outbound.push_bulk_front(key, returned);
            break;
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

const DEFAULT_QUIC_MAX_LOSS_PCT: u8 = 25;
const LOSS_GUARD_MIN_PACKETS: usize = 40;
const LOSS_GUARD_SEVERE_PACKETS: usize = 80;

#[derive(Debug, Clone)]
struct LossGuard {
    prev_sent: usize,
    prev_lost: usize,
    high_loss_windows: u8,
    max_loss_pct: u8,
}

impl LossGuard {
    fn new(max_loss_pct: u8) -> Self {
        Self {
            prev_sent: 0,
            prev_lost: 0,
            high_loss_windows: 0,
            max_loss_pct: max_loss_pct.min(90),
        }
    }

    fn from_env() -> Self {
        let pct = crate::settings::var("AETHER_QUIC_MAX_LOSS_PCT")
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(DEFAULT_QUIC_MAX_LOSS_PCT);
        Self::new(pct)
    }

    fn observe(&mut self, sent: usize, lost: usize) -> Option<(u8, usize, usize)> {
        if self.max_loss_pct == 0 {
            return None;
        }
        let dsent = sent.saturating_sub(self.prev_sent);
        if dsent < LOSS_GUARD_MIN_PACKETS {
            return None;
        }
        let dlost = lost.saturating_sub(self.prev_lost).min(dsent);
        self.prev_sent = sent;
        self.prev_lost = lost;
        let pct = ((dlost.saturating_mul(100)) / dsent).min(100) as u8;
        let severe_threshold = self.max_loss_pct.saturating_add(10).min(95);
        if dsent >= LOSS_GUARD_SEVERE_PACKETS && pct >= severe_threshold {
            self.high_loss_windows = 0;
            return Some((pct, dlost, dsent));
        }
        if pct >= self.max_loss_pct {
            self.high_loss_windows = self.high_loss_windows.saturating_add(1);
            if self.high_loss_windows >= 2 {
                self.high_loss_windows = 0;
                return Some((pct, dlost, dsent));
            }
        } else {
            self.high_loss_windows = 0;
        }
        None
    }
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
    let mut ready_tx = ready_tx;
    let mut ready_fired = false;
    let mut validate_deadline: Option<Instant> = None;
    let mut validate_successes: u32 = 0;
    let primer = configured_primer();

    let init_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let init_detour = crate::upstream::attach_detour(&init_sock, peer).await?;
    let logical_local = init_sock.local_addr()?;
    let init_sock = Arc::new(init_sock);

    let target = crate::upstream::relay_target(logical_local, peer);
    send_pre_handshake_evasion(
        &init_sock,
        target,
        peer,
        primer,
        cfg.opener,
        &cfg.noize,
        QUIC_V2_BAIT_WAIT,
        2,
    )
    .await;

    let mut timer_guard = WinTimerGuard::acquire();
    let (net_tx, mut net_rx) = mpsc::channel::<NetBatch>(net_queue().max(256));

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
    // Preserve Chrome 154's 1472-byte recv payload TP unless caller explicitly clamped MTU.
    if datagram < MAX_DATAGRAM_SIZE {
        config.set_max_recv_udp_payload_size(datagram);
    }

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

    let mut h3_body_buf = vec![0u8; 65535];
    let mut enc_buf = Vec::with_capacity(datagram);
    let kept_opener = match select_pre_handshake_strategy(
        primer_explicitly_configured(),
        primer,
        cfg.noize.is_enabled(),
        opener_explicitly_configured(),
    ) {
        PreHandshakeStrategy::Opener => cfg.opener,
        PreHandshakeStrategy::Primer(_)
        | PreHandshakeStrategy::Noize
        | PreHandshakeStrategy::None => Opener::NONE,
    };
    let mut tx_pacer = PacedTx::new(datagram, kept_opener);
    let mut last_ptb_at: Option<Instant> = None;
    let mut outbound_fq = OutboundFairQueue::new();
    let mut pending_inbound: VecDeque<Vec<u8>> = VecDeque::new();
    let mut bulk_aqm_drops: u64 = 0;

    flush_ooo_initial_to(&mut conn, active_sock.as_ref(), active_local, peer, datagram).await?;
    tx_pacer
        .flush(&mut conn, &active_sock, active_local, active_gen)
        .await?;

    let keepalive_secs = crate::settings::var("AETHER_QUIC_KEEPALIVE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(5, 300))
        .unwrap_or(15);
    let mut next_keepalive = tokio::time::Instant::now() + jittered_keepalive_delay(keepalive_secs);
    let mut last_user_tx = Instant::now();

    let mut probe_interval = tokio::time::interval(Duration::from_millis(700));
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut ctrl_open = true;
    let mut outbound_open = true;
    let migrate_every = configured_migrate_interval();
    let mut next_migrate = migrate_every.map(next_migrate_at);
    let mut last_migrate_periodic = false;
    let mut loss_guard = LossGuard::from_env();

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
                    tx_pacer.clear_deferred();
                    let _ = conn.send_ack_eliciting();
                    let _ = tx_pacer
                        .flush(&mut conn, &active_sock, active_local, active_gen)
                        .await;
                    if last_migrate_periodic {
                        next_migrate = None;
                        log::warn!(
                            "migration to {failed_local} unconfirmed on data-plane after {}ms; rolled back to {active_local} and paused periodic migration for this session",
                            MIGRATE_DRAIN_WINDOW.as_millis()
                        );
                    } else {
                        log::warn!(
                            "migration to {failed_local} unconfirmed on data-plane after {}ms; rolled back to {active_local}",
                            MIGRATE_DRAIN_WINDOW.as_millis()
                        );
                    }
                    last_migrate_periodic = false;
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
                        cfg.opener,
                        &cfg.noize,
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
                        last_migrate_periodic = true;
                        tx_pacer.clear_deferred();
                        let _ = tx_pacer
                            .flush(&mut conn, &active_sock, active_local, active_gen)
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
        let mut aux_timeout: Option<Duration> = tx_pacer.next_wakeup(Instant::now());
        if !pending_inbound.is_empty() || !outbound_fq.is_empty() {
            aux_timeout = Some(aux_timeout.map_or(BACKPRESSURE_WAKE, |d| d.min(BACKPRESSURE_WAKE)));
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
            _ = tokio::time::sleep_until(next_keepalive) => {
                next_keepalive =
                    tokio::time::Instant::now() + jittered_keepalive_delay(keepalive_secs);
                if conn.is_established() {
                    if last_user_tx.elapsed() >= Duration::from_secs((keepalive_secs / 2).max(2)) {
                        if let Err(e) = conn.send_ack_eliciting() {
                            log::debug!("keepalive ping failed: {e}");
                        }
                    }
                    let st = conn.stats();
                    let path_stat = conn.path_stats().next();
                    if let Some(ps) = path_stat {
                        if log::log_enabled!(log::Level::Debug) {
                            log::debug!(
                                "[quic] telemetry rtt={}ms min_rtt={}ms cwnd={}KB pmtu={} rate={:.1}Mbps sent={} recv={} lost={} retrans={} dgram_q={} hi_q={} lo_q={} aqm_drop={}",
                                ps.rtt.as_millis(),
                                ps.min_rtt.map_or(0, |d| d.as_millis()),
                                ps.cwnd / 1024,
                                ps.pmtu,
                                (ps.delivery_rate as f64) * 8.0 / 1_000_000.0,
                                st.sent,
                                st.recv,
                                st.lost,
                                st.retrans,
                                conn.dgram_send_queue_len(),
                                outbound_fq.hi_len(),
                                outbound_fq.bulk_len(),
                                bulk_aqm_drops
                            );
                        }
                    }
                    if ready_fired && !peer.ip().is_loopback() {
                        if let Some((pct, dlost, dsent)) = loss_guard.observe(st.sent, st.lost) {
                            log::warn!(
                                "[-] [quic] sustained UDP packet loss {pct}% ({dlost}/{dsent} packets) on {peer}; closing H3 to allow fallback"
                            );
                            let _ = conn.close(true, 0x00, b"high-loss");
                            let _ = tx_pacer
                                .flush(&mut conn, &active_sock, active_local, active_gen)
                                .await;
                            return Err(AetherError::Masque(format!(
                                "quic degraded: sustained packet loss {pct}% ({dlost}/{dsent} packets)"
                            )));
                        }
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if let Some(sid) = req_stream {
                    let probe = masque::build_dns_probe_packet(cfg.local_ipv4);
                    if encode_ip_datagram_into(sid, &probe, &mut enc_buf).is_ok() {
                        if let Err(e) = conn.dgram_send(&enc_buf) {
                            log::trace!("data-plane probe send: {e}");
                        }
                    }
                }
            }

            Some(batch) = net_rx.recv() => {
                let require_dgram_confirm = ready_fired && req_stream.is_some() && !draining.is_empty();
                for (pkt_gen, to_local, from, data) in batch {
                    ingest_udp_packet(
                        &mut conn,
                        pkt_gen,
                        active_gen,
                        &mut active_gen_confirmed,
                        require_dgram_confirm,
                        &mut draining,
                        to_local,
                        from,
                        data,
                    );
                }
            }

            ctrl = internals.ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Migrate) => {
                        if !conn.is_established() {
                            log::debug!("ignoring migration request before handshake completes");
                        } else if let Err(e) = do_migrate(
                            &mut conn,
                            peer,
                            logical_local,
                            primer,
                            cfg.opener,
                            &cfg.noize,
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
                        } else {
                            last_migrate_periodic = false;
                            tx_pacer.clear_deferred();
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
                        last_user_tx = Instant::now();
                        if !outbound_fq.push(ip_packet) {
                            bulk_aqm_drops = bulk_aqm_drops.saturating_add(1);
                        }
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

            _ = timer_guard.sleep_pacing(aux_timeout) => {}
        }

        let mut net_extra = 0usize;
        let require_dgram_confirm = ready_fired && req_stream.is_some() && !draining.is_empty();
        while net_extra < MAX_NET_BATCH {
            match net_rx.try_recv() {
                Ok(batch) => {
                    for (pkt_gen2, to2, from2, data2) in batch {
                        ingest_udp_packet(
                            &mut conn,
                            pkt_gen2,
                            active_gen,
                            &mut active_gen_confirmed,
                            require_dgram_confirm,
                            &mut draining,
                            to2,
                            from2,
                            data2,
                        );
                        net_extra += 1;
                    }
                }
                Err(_) => break,
            }
        }

        let mut ob_extra = 0usize;
        while outbound_open && ob_extra < MAX_OUTBOUND_BATCH {
            match internals.outbound_rx.try_recv() {
                Ok(more) => {
                    if !outbound_fq.push(more) {
                        bulk_aqm_drops = bulk_aqm_drops.saturating_add(1);
                    }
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
            // Nothing goes over a handshake that went without the key it was given.
            if current_ech.is_some() && !tls::ech_accepted(&mut conn) {
                return Err(AetherError::Ech("the handshake went without ECH".into()));
            }
            established_ever = true;
            log_or_debug(
                quiet,
                format!(
                    "quic handshake established; alpn={} resumed={}",
                    String::from_utf8_lossy(conn.application_proto()),
                    conn.is_resumed()
                ),
            );
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&cfg.authority, &cfg.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            log_or_debug(quiet, format!("connect-ip request sent on stream {sid}"));
            req_stream = Some(sid);
            h3_conn = Some(h3c);

            // Clamp netstack MTU to QUIC's initial writable datagram before PMTUD finishes so
            // the first big TLS/HTTP/upload packets do not hit a PMTU blackhole.
            let qsid = masque::quarter_stream_id(sid);
            let hdr_len =
                octets::varint_len(qsid) + octets::varint_len(consts::CONNECT_IP_CONTEXT_ID);
            if let Some(max_dgram) = conn.dgram_max_writable_len() {
                let max_ip = max_dgram.saturating_sub(hdr_len).clamp(576, 1500) as u16;
                let initial_probe = masque::build_dns_probe_packet(cfg.local_ipv4);
                if let Some(ptb) = masque::synthesize_icmp_ptb(&initial_probe, max_ip) {
                    pending_inbound.push_back(ptb);
                    log::debug!(
                        "[quic] aligned initial netstack MTU to QUIC writable datagram ({max_ip}B)"
                    );
                }
            }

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
            let connect_ip_ready = poll_h3(
                &mut conn,
                h3c,
                sid,
                &mut capsules,
                &addr_tx,
                quiet,
                &mut h3_body_buf,
            )?;
            // Send first validation probe immediately upon connect-ip 200 instead of waiting 700ms.
            if connect_ip_ready && data_check && !ready_fired {
                let probe = masque::build_dns_probe_packet(cfg.local_ipv4);
                if encode_ip_datagram_into(sid, &probe, &mut enc_buf).is_ok() {
                    let _ = conn.dgram_send(&enc_buf);
                }
            }
        }

        drain_pending_outbound(
            &mut conn,
            req_stream,
            &mut outbound_fq,
            &mut pending_inbound,
            &mut last_ptb_at,
        );

        let got_data = drain_datagrams(
            &mut conn,
            req_stream,
            &internals.inbound_tx,
            &mut pending_inbound,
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
            } else if let Some(sid) = req_stream {
                // Chain a fresh probe immediately upon reply so edge/1.1.1.1 never deduplicates it.
                let probe = masque::build_dns_probe_packet(cfg.local_ipv4);
                if encode_ip_datagram_into(sid, &probe, &mut enc_buf).is_ok() {
                    let _ = conn.dgram_send(&enc_buf);
                }
            }
        }

        tx_pacer
            .flush(&mut conn, &active_sock, active_local, active_gen)
            .await?;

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
                flush_ooo_initial_to(&mut conn, active_sock.as_ref(), active_local, peer, datagram)
                    .await?;
                tx_pacer.clear_deferred();
                tx_pacer
                    .flush(&mut conn, &active_sock, active_local, active_gen)
                    .await?;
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

pub(crate) async fn sleep_opt(timeout: Option<Duration>) {
    match timeout {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

pub(crate) fn log_or_debug(quiet: bool, msg: String) {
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
) -> Result<bool> {
    let mut accepted = false;
    loop {
        match h3c.poll(conn) {
            Ok((stream_id, h3::Event::Headers { list, .. })) => {
                for h in &list {
                    if h.name() == b":status" {
                        let status = String::from_utf8_lossy(h.value()).to_string();
                        log_or_debug(quiet, format!("connect-ip status: {status}"));
                        if stream_id == req_stream {
                            if !status.starts_with('2') {
                                return Err(AetherError::Masque(format!(
                                    "the edge refused connect-ip with status {status}"
                                )));
                            }
                            accepted = true;
                        }
                        accepted |= stream_id == req_stream;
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

    Ok(accepted)
}

pub(crate) fn drain_capsules(
    capsules: &mut CapsuleParser,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
) {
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
) -> bool {
    let sid = match req_stream {
        Some(s) => s,
        None => return false,
    };

    let mut delivered = false;
    let mut backpressured = drain_pending_inbound(pending_inbound, inbound_tx);

    while pending_inbound.len() < MAX_PENDING_INBOUND {
        match conn.dgram_recv_buf() {
            Ok(raw) => match masque::decode_ip_datagram_owned(raw, sid) {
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
                log::trace!("dgram_recv_buf: {e}");
                break;
            }
        }
    }
    delivered
}

fn is_emsgsize(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        // WSAEMSGSIZE
        err.raw_os_error() == Some(10040)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

struct DeferredTx {
    at: Instant,
    to: SocketAddr,
    gen: u64,
    pkt: Vec<u8>,
}

/// Paced, GSO/USO-batched QUIC egress engine.
/// Honors `quiche::SendInfo::at` without blocking `tokio::select!` RX, coalescing packets due
/// within `PACING_COALESCE` into UDP GSO/USO batches and falling back cleanly when unsupported.
/// On transient `WSAENOBUFS`/`ENOBUFS` (e.g. a 100 Mbps NIC TX ring filling during a burst),
/// unsent datagrams are preserved in `retry_queue` and retried after 1ms instead of dropped.
struct PacedTx {
    datagram: usize,
    scratch: Vec<u8>,
    gso_buf: Vec<u8>,
    gso_enabled: bool,
    deferred: Option<DeferredTx>,
    retry_queue: VecDeque<(SocketAddr, Vec<u8>)>,
    retry_at: Option<Instant>,
    retry_gen: u64,
    consecutive_enobufs: u32,
    kept: KeptOpen,
}

impl PacedTx {
    fn new(datagram: usize, opener: Opener) -> Self {
        Self {
            datagram,
            scratch: vec![0u8; datagram],
            gso_buf: Vec::with_capacity(MAX_GSO_BYTES),
            gso_enabled: true,
            deferred: None,
            retry_queue: VecDeque::new(),
            retry_at: None,
            retry_gen: 0,
            consecutive_enobufs: 0,
            kept: KeptOpen::new(opener),
        }
    }

    fn clear_deferred(&mut self) {
        self.deferred = None;
        self.retry_queue.clear();
        self.retry_at = None;
        self.consecutive_enobufs = 0;
    }

    fn next_wakeup(&self, now: Instant) -> Option<Duration> {
        let paced = self
            .deferred
            .as_ref()
            .map(|d| d.at.saturating_duration_since(now));
        let retry = self.retry_at.map(|at| at.saturating_duration_since(now));
        match (paced, retry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn schedule_enobufs_retry(&mut self, active_gen: u64) {
        self.consecutive_enobufs = self.consecutive_enobufs.saturating_add(1);
        if self.consecutive_enobufs == 1 || self.consecutive_enobufs.is_multiple_of(128) {
            log::debug!(
                "[quic] OS UDP TX buffer busy (retries={}); deferring {} datagram(s) for 1ms",
                self.consecutive_enobufs,
                self.retry_queue.len()
            );
        }
        if self.consecutive_enobufs >= MAX_CONSECUTIVE_ENOBUFS {
            log::warn!(
                "[quic] OS UDP TX stalled for {} retries; dropping {} deferred datagram(s)",
                self.consecutive_enobufs,
                self.retry_queue.len()
            );
            self.retry_queue.clear();
            self.retry_at = None;
            self.consecutive_enobufs = 0;
            return;
        }
        self.retry_gen = active_gen;
        self.retry_at = Some(Instant::now() + TRANSIENT_TX_BACKOFF);
    }

    /// Returns `Ok(true)` when the datagram left (or was ignored for EMSGSIZE),
    /// and `Ok(false)` when the OS TX queue is transiently full (`WSAENOBUFS`/`ENOBUFS`).
    async fn send_single(sock: &UdpSocket, pkt: &[u8], to: SocketAddr) -> Result<bool> {
        if let Err(e) = sock.send_to(pkt, to).await {
            if is_emsgsize(&e) {
                log::trace!("ignoring EMSGSIZE on {}-byte UDP send to {to}", pkt.len());
                return Ok(true);
            }
            if crate::egress::is_transient_socket_error(&e) {
                return Ok(false);
            }
            return Err(AetherError::Io(e));
        }
        Ok(true)
    }

    /// Flushes `self.gso_buf`. Returns `Ok(true)` when all segments left, or `Ok(false)`
    /// if the OS TX buffer filled and unsent segments were queued into `self.retry_queue`.
    async fn flush_batch(
        &mut self,
        sock: &UdpSocket,
        to: SocketAddr,
        seg_size: usize,
        count: usize,
        active_gen: u64,
    ) -> Result<bool> {
        if count == 0 || self.gso_buf.is_empty() {
            return Ok(true);
        }
        self.kept.before_packet(sock, to).await;
        let step = seg_size.max(1);
        if count == 1 || !self.gso_enabled || seg_size == 0 {
            let mut chunks = self.gso_buf.chunks(step);
            while let Some(chunk) = chunks.next() {
                if !Self::send_single(sock, chunk, to).await? {
                    self.retry_queue.push_back((to, chunk.to_vec()));
                    for rest in chunks {
                        self.retry_queue.push_back((to, rest.to_vec()));
                    }
                    self.schedule_enobufs_retry(active_gen);
                    self.gso_buf.clear();
                    return Ok(false);
                }
                self.consecutive_enobufs = 0;
            }
            self.gso_buf.clear();
            return Ok(true);
        }

        match udp_offload::send_gso(sock, &self.gso_buf, seg_size, to).await {
            Ok(()) => {
                self.consecutive_enobufs = 0;
                self.gso_buf.clear();
                Ok(true)
            }
            Err(e) if udp_offload::is_gso_unsupported(&e) || is_emsgsize(&e) => {
                if udp_offload::is_gso_unsupported(&e) {
                    log::debug!(
                        "[quic] UDP GSO/USO unavailable ({e}); falling back to per-packet send"
                    );
                    self.gso_enabled = false;
                }
                let mut chunks = self.gso_buf.chunks(step);
                while let Some(chunk) = chunks.next() {
                    if !Self::send_single(sock, chunk, to).await? {
                        self.retry_queue.push_back((to, chunk.to_vec()));
                        for rest in chunks {
                            self.retry_queue.push_back((to, rest.to_vec()));
                        }
                        self.schedule_enobufs_retry(active_gen);
                        self.gso_buf.clear();
                        return Ok(false);
                    }
                    self.consecutive_enobufs = 0;
                }
                self.gso_buf.clear();
                Ok(true)
            }
            Err(e) if crate::egress::is_transient_socket_error(&e) => {
                for chunk in self.gso_buf.chunks(step) {
                    self.retry_queue.push_back((to, chunk.to_vec()));
                }
                self.schedule_enobufs_retry(active_gen);
                self.gso_buf.clear();
                Ok(false)
            }
            Err(e) => {
                self.gso_buf.clear();
                Err(AetherError::Io(e))
            }
        }
    }

    async fn flush(
        &mut self,
        conn: &mut quiche::Connection,
        sock: &Arc<UdpSocket>,
        active_local: SocketAddr,
        active_gen: u64,
    ) -> Result<()> {
        let now = Instant::now();
        if !self.retry_queue.is_empty() && self.retry_gen != active_gen {
            self.retry_queue.clear();
            self.retry_at = None;
            self.consecutive_enobufs = 0;
        }
        if let Some(at) = self.retry_at {
            if at > now {
                return Ok(());
            }
            self.retry_at = None;
        }
        while let Some((to, pkt)) = self.retry_queue.pop_front() {
            if !Self::send_single(sock.as_ref(), &pkt, to).await? {
                self.retry_queue.push_front((to, pkt));
                self.schedule_enobufs_retry(active_gen);
                return Ok(());
            }
            self.consecutive_enobufs = 0;
        }

        if let Some(ref d) = self.deferred {
            if d.gen != active_gen {
                self.deferred = None;
            } else if d.at > now + PACING_COALESCE {
                return Ok(());
            }
        }

        let quantum = conn.send_quantum().clamp(self.datagram, MAX_GSO_BYTES);
        self.gso_buf.clear();
        let mut batch_to: Option<SocketAddr> = None;
        let mut batch_seg: usize = 0;
        let mut batch_count: usize = 0;
        let mut burst_bytes: usize = 0;

        if let Some(d) = self.deferred.take() {
            batch_to = Some(d.to);
            batch_seg = d.pkt.len();
            batch_count = 1;
            burst_bytes = d.pkt.len();
            self.gso_buf.extend_from_slice(&d.pkt);
        }

        loop {
            match conn.send(&mut self.scratch) {
                Ok((raw_write, send_info)) => {
                    let write = if !conn.is_established() {
                        pad_client_initial(&mut self.scratch, raw_write, self.datagram)
                    } else {
                        raw_write
                    };
                    let to = crate::upstream::relay_target(active_local, send_info.to);
                    let now = Instant::now();
                    if send_info.at > now + PACING_COALESCE {
                        if let Some(prev_to) = batch_to.take() {
                            self.flush_batch(
                                sock.as_ref(),
                                prev_to,
                                batch_seg,
                                batch_count,
                                active_gen,
                            )
                            .await?;
                        }
                        let capped_at = send_info.at.min(now + MAX_PACING_WAIT);
                        self.deferred = Some(DeferredTx {
                            at: capped_at,
                            to,
                            gen: active_gen,
                            pkt: self.scratch[..write].to_vec(),
                        });
                        return Ok(());
                    }

                    let can_coalesce = batch_to == Some(to)
                        && batch_count < MAX_GSO_SEGMENTS
                        && write <= batch_seg
                        && self.gso_buf.len() + write <= quantum;

                    if !can_coalesce {
                        if let Some(prev_to) = batch_to.take() {
                            if !self
                                .flush_batch(
                                    sock.as_ref(),
                                    prev_to,
                                    batch_seg,
                                    batch_count,
                                    active_gen,
                                )
                                .await?
                            {
                                self.retry_queue
                                    .push_back((to, self.scratch[..write].to_vec()));
                                return Ok(());
                            }
                            batch_count = 0;
                        }
                        batch_to = Some(to);
                        batch_seg = write;
                    }

                    self.gso_buf.extend_from_slice(&self.scratch[..write]);
                    batch_count += 1;
                    burst_bytes += write;

                    // A shorter tail segment must end the GSO batch (UDP GSO/USO invariant).
                    if write < batch_seg || batch_count >= MAX_GSO_SEGMENTS || burst_bytes >= quantum
                    {
                        if let Some(prev_to) = batch_to.take() {
                            if !self
                                .flush_batch(
                                    sock.as_ref(),
                                    prev_to,
                                    batch_seg,
                                    batch_count,
                                    active_gen,
                                )
                                .await?
                            {
                                return Ok(());
                            }
                            batch_seg = 0;
                            batch_count = 0;
                        }
                        if burst_bytes >= quantum {
                            burst_bytes = 0;
                        }
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(AetherError::Quic(e)),
            }
        }

        if let Some(prev_to) = batch_to.take() {
            self.flush_batch(
                sock.as_ref(),
                prev_to,
                batch_seg,
                batch_count,
                active_gen,
            )
            .await?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn do_migrate(
    conn: &mut quiche::Connection,
    peer: SocketAddr,
    logical_local: SocketAddr,
    primer: QuicPrimer,
    opener: Opener,
    noize_cfg: &NoizeConfig,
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
    net_tx: &mpsc::Sender<NetBatch>,
    enc_buf: &mut Vec<u8>,
) -> Result<()> {
    let new_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let new_detour = crate::upstream::attach_detour(&new_sock, peer).await?;
    let new_local = new_sock.local_addr()?;
    let target = crate::upstream::relay_target(new_local, peer);
    send_pre_handshake_evasion(
        &new_sock,
        target,
        peer,
        primer,
        opener,
        noize_cfg,
        QUIC_V2_BAIT_WAIT,
        1,
    )
    .await;
    let new_sock = Arc::new(new_sock);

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
    while draining.len() > MAX_DRAINING_SOCKETS {
        draining.remove(0);
    }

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

pub fn masque_sni() -> Result<String> {
    crate::sni::current()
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
    pub opener: Opener,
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
    let mut connect_ip_ok = false;
    let mut last_probe = Instant::now();
    let mut dgram_buf = vec![0u8; 65535];
    let mut probe_successes: u32 = 0;

    let start = Instant::now();
    let deadline = start + p.timeout;

    send_pre_handshake_evasion(
        &sock,
        p.peer,
        p.peer,
        configured_primer(),
        p.opener,
        &p.noize,
        Duration::from_millis(500),
        1,
    )
    .await;

    let mut tx_out = vec![0u8; MAX_DATAGRAM_SIZE];
    flush_ooo_initial_connected(&mut conn, &sock).await?;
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
                                        let rtt = conn
                                            .path_stats()
                                            .next()
                                            .map(|ps| ps.rtt)
                                            .filter(|d| !d.is_zero())
                                            .unwrap_or_else(|| start.elapsed());
                                        return Ok(rtt);
                                    }
                                    connect_ip_ok = true;
                                    if let Some(sid) = req_stream {
                                        let probe = masque::build_dns_probe_packet(p.local_ipv4);
                                        if let Ok(framed) =
                                            masque::encode_ip_datagram(sid, &probe)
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
                    let probe = masque::build_dns_probe_packet(p.local_ipv4);
                    if let Ok(framed) = masque::encode_ip_datagram(sid, &probe) {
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
                                    let rtt = conn
                                        .path_stats()
                                        .next()
                                        .map(|ps| ps.rtt)
                                        .filter(|d| !d.is_zero())
                                        .unwrap_or_else(|| start.elapsed());
                                    return Ok(rtt);
                                }
                                let probe = masque::build_dns_probe_packet(p.local_ipv4);
                                if let Ok(framed) = masque::encode_ip_datagram(sid, &probe) {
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
        let budget = out.len();
        match conn.send(out) {
            Ok((raw_write, _info)) => {
                let write = if !conn.is_established() {
                    pad_client_initial(out, raw_write, budget)
                } else {
                    raw_write
                };
                if let Err(e) = sock.send(&out[..write]).await {
                    if is_emsgsize(&e) {
                        log::trace!("ignoring EMSGSIZE on {write}-byte connected UDP send");
                        continue;
                    }
                    return Err(AetherError::Io(e));
                }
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
            Ok((raw_written, _info)) => {
                let written = pad_client_initial(&mut out, raw_written, datagram);
                packets.push(out[..written].to_vec());
            }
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
        let len = pkt.len();
        if let Err(e) = send_one(pkt).await {
            if is_emsgsize(&e) {
                log::trace!("ignoring EMSGSIZE on {len}-byte out-of-order initial send");
                continue;
            }
            return Err(AetherError::Io(e));
        }
    }
    Ok(())
}

async fn flush_ooo_initial_to(
    conn: &mut quiche::Connection,
    sock: &UdpSocket,
    active_local: SocketAddr,
    peer: SocketAddr,
    datagram: usize,
) -> Result<()> {
    let target = crate::upstream::relay_target(active_local, peer);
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

        // Fingerprint::configured() stays unaffected for HTTPS/H2 callers when legacy is selected.
        crate::settings::set("AETHER_TLS_PROFILE", "chrome-legacy");
        assert!(!tls::Fingerprint::configured().groups.contains("MLKEM"));
        crate::settings::remove("AETHER_TLS_PROFILE");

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
mod quic_datapath_tests {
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
        spawn_mock_masque_server_opts(cid_limit, false).await
    }

    async fn spawn_mock_masque_server_opts(
        cid_limit: u64,
        drop_migrated_dgrams: bool,
    ) -> MockServerHandle {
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
            let mut last_from: Option<SocketAddr> = None;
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
                            last_from = Some(from);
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
                        let on_migrated_port =
                            initial_client.is_some() && last_from != initial_client;
                        while let Ok(dn) = c.dgram_recv(&mut dgram) {
                            if drop_migrated_dgrams && on_migrated_port {
                                continue;
                            }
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
            opener: Opener::NONE,
        }
    }

    #[test]
    fn primer_wire_formats_and_config_precedence() {
        let stun_a = build_stun_primer();
        let stun_b = build_stun_primer();
        assert!(stun_a.len() >= 20 && stun_a.len() <= 64);
        assert_eq!(&stun_a[0..2], &[0x00, 0x01]);
        assert_eq!(&stun_a[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        assert_ne!(&stun_a[8..20], &stun_b[8..20]);

        let zrtt_a = build_zero_rtt_primer();
        let zrtt_b = build_zero_rtt_primer();
        assert!(zrtt_a.len() >= 48 && zrtt_a.len() <= 220);
        assert_eq!(zrtt_a[0] & 0xfc, 0xd0);
        assert_eq!(&zrtt_a[1..5], &quiche::PROTOCOL_VERSION.to_be_bytes());
        assert!((8..=16).contains(&zrtt_a[5]));
        assert_ne!(&zrtt_a[6..14], &zrtt_b[6..14]);

        let mut ka_samples = std::collections::HashSet::new();
        for _ in 0..32 {
            let d = jittered_keepalive_delay(15);
            assert!(d >= Duration::from_millis(11_250) && d <= Duration::from_millis(18_750));
            ka_samples.insert(d.as_millis());
        }
        assert!(ka_samples.len() > 1, "keepalive delay must be jittered");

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
        assert!(first_on_new.len() >= 20 && first_on_new.len() <= 64);
        assert_eq!(&first_on_new[0..2], &[0x00, 0x01]);
        let stun_attr_len = u16::from_be_bytes([first_on_new[2], first_on_new[3]]) as usize;
        assert_eq!(20 + stun_attr_len, first_on_new.len());
        assert_eq!(&first_on_new[4..8], &[0x21, 0x12, 0xa4, 0x42]);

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn migration_rolls_back_when_outer_quic_acks_but_dataplane_is_dead() {
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_QUIC_PRIMER", "off");

        let server = spawn_mock_masque_server_opts(8, true).await;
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
        let p0 = make_tagged_ip_packet(11, 128);
        chans.outbound_tx.send(p0.clone()).await.expect("send p0");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), inbound.recv())
                .await
                .expect("p0 timeout")
                .expect("p0"),
            p0
        );

        // Migrate onto a port where the peer still ACKs outer QUIC frames but drops inner MASQUE
        // datagrams. Client must NOT confirm the new port and must roll back after drain window.
        chans
            .ctrl_tx
            .send(Control::Migrate)
            .await
            .expect("migrate");
        tokio::time::sleep(Duration::from_millis(1750)).await;

        let p1 = make_tagged_ip_packet(12, 128);
        chans.outbound_tx.send(p1.clone()).await.expect("send p1");
        let mut got_p1 = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            if let Ok(Some(p)) = tokio::time::timeout(rem, inbound.recv()).await {
                if p == p1 {
                    got_p1 = true;
                    break;
                }
            }
        }
        assert!(
            got_p1,
            "outer QUIC ACKs alone must not confirm migration when MASQUE datagrams stop"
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
            "AETHER_MASQUE_MTU",
            "AETHER_QUIC_MIGRATE_SECS",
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
                "--masque-mtu".into(),
                "1360".into(),
                "--quic-migrate-secs".into(),
                "120".into(),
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
            configured_migrate_interval(),
            Some(Duration::from_secs(120))
        );

        clear();
        assert_eq!(
            crate::cli::parse_args(vec![
                "--quic-primer".into(),
                "off".into(),
                "--no-quic-v2".into(),
                "--quic-migrate-secs".into(),
                u64::MAX.to_string(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_primer(), QuicPrimer::Off);
        assert_eq!(
            configured_migrate_interval(),
            Some(Duration::from_secs(MAX_MIGRATE_SECS))
        );

        for flag in [
            "--quic-primer",
            "--quic-cc",
            "--masque-mtu",
            "--quic-migrate-secs",
        ] {
            clear();
            assert!(crate::cli::parse_args(vec![flag.into()]).is_err());
        }
        clear();
    }

    #[test]
    fn is_emsgsize_matches_platform_errno_and_rejects_other_errors() {
        #[cfg(unix)]
        let emsgsize = std::io::Error::from_raw_os_error(libc::EMSGSIZE);
        #[cfg(windows)]
        let emsgsize = std::io::Error::from_raw_os_error(10040);

        assert!(is_emsgsize(&emsgsize));
        assert!(!is_emsgsize(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert!(!is_emsgsize(&std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        )));
    }

    #[tokio::test]
    async fn udp_gso_and_gro_loopback_roundtrip_delivers_all_segments_intact() {
        let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();
        let tx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let gro_on = udp_offload::enable_udp_gro(&rx_sock);
        let seg_size = 1200usize;
        let tail_size = 512usize;
        let full_count = 8usize;
        let mut expected: Vec<Vec<u8>> = Vec::with_capacity(full_count + 1);
        let mut coalesced = Vec::with_capacity(full_count * seg_size + tail_size);
        for i in 0..full_count {
            let pkt = vec![(i as u8).wrapping_add(1); seg_size];
            coalesced.extend_from_slice(&pkt);
            expected.push(pkt);
        }
        let tail = vec![0xeeu8; tail_size];
        coalesced.extend_from_slice(&tail);
        expected.push(tail);

        let mut pacer = PacedTx::new(MAX_DATAGRAM_SIZE, Opener::NONE);
        pacer.gso_buf.extend_from_slice(&coalesced);
        assert!(
            pacer
                .flush_batch(&tx_sock, rx_addr, seg_size, expected.len(), 1)
                .await
                .expect("GSO batch or fallback send must succeed")
        );

        let mut received: Vec<Vec<u8>> = Vec::new();
        let mut buf = vec![0u8; 65535];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while received.len() < expected.len() {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for UDP segments (got {}/{})",
                received.len(),
                expected.len()
            );
            if gro_on {
                tokio::time::timeout(rem, rx_sock.readable())
                    .await
                    .expect("readable")
                    .expect("readable ok");
                let mut pkts = Vec::new();
                match udp_offload::try_recv_gro(&rx_sock, &mut buf, &mut pkts) {
                    Ok(()) => {
                        for (_, data) in pkts {
                            received.push(data);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("try_recv_gro failed: {e}"),
                }
            } else {
                let (n, _) = tokio::time::timeout(rem, rx_sock.recv_from(&mut buf))
                    .await
                    .expect("recv_from")
                    .expect("recv_from ok");
                received.push(buf[..n].to_vec());
            }
        }
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        // When kernel GRO/URO is supported, GSO/USO must also succeed natively without fallback.
        if gro_on {
            assert!(
                pacer.gso_enabled,
                "kernel supports UDP GRO/URO, so UDP GSO/USO should succeed natively"
            );
        }
    }

    #[test]
    fn paced_tx_schedules_future_wakeup_and_clears_on_migration() {
        let mut pacer = PacedTx::new(MAX_DATAGRAM_SIZE, Opener::NONE);
        let now = Instant::now();
        assert_eq!(pacer.next_wakeup(now), None);
        pacer.deferred = Some(DeferredTx {
            at: now + Duration::from_millis(4),
            to: "127.0.0.1:443".parse().unwrap(),
            gen: 1,
            pkt: vec![0xaa; 64],
        });
        let wake = pacer.next_wakeup(now).expect("wakeup scheduled");
        assert!(wake <= Duration::from_millis(4) && wake >= Duration::from_millis(3));
        pacer.clear_deferred();
        assert_eq!(pacer.next_wakeup(now), None);
    }

    #[test]
    fn paced_tx_preserves_retry_queue_and_schedules_enobufs_wakeup() {
        let mut pacer = PacedTx::new(MAX_DATAGRAM_SIZE, Opener::NONE);
        let to: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        pacer.retry_queue.push_back((to, vec![1u8; 64]));
        pacer.retry_queue.push_back((to, vec![2u8; 64]));
        pacer.schedule_enobufs_retry(7);
        assert_eq!(pacer.retry_queue.len(), 2);
        assert_eq!(pacer.retry_gen, 7);
        assert!(pacer.next_wakeup(Instant::now()).is_some());
        pacer.clear_deferred();
        assert!(pacer.retry_queue.is_empty());
        assert_eq!(pacer.next_wakeup(Instant::now()), None);
    }

    #[test]
    fn outbound_priority_queue_separates_small_control_packets_and_bounds_bulk() {
        let mut fq = OutboundFairQueue::new();
        // Saturate bulk flow A (TCP port 50000 -> 443) with 200 packets.
        let mut flow_a = vec![0u8; 1200];
        flow_a[0] = 0x45;
        flow_a[9] = 6;
        flow_a[20..24].copy_from_slice(&[0xc3, 0x50, 0x01, 0xbb]);
        for _ in 0..200 {
            assert!(fq.push(flow_a.clone()));
        }
        // New interactive flow B (TCP port 50001 -> 443, 520B TLS ClientHello) must preempt flow A's backlog.
        let mut flow_b = vec![0u8; 520];
        flow_b[0] = 0x45;
        flow_b[9] = 6;
        flow_b[20..24].copy_from_slice(&[0xc3, 0x51, 0x01, 0xbb]);
        assert!(fq.push(flow_b.clone()));
        // Small 60B ACK goes strictly into hi queue.
        assert!(fq.push(vec![0x45; 60]));
        assert_eq!(fq.hi_len(), 1);
        assert_eq!(fq.pop_hi().unwrap().len(), 60);
        // Very first bulk pop must be flow B's 520B ClientHello ahead of all 200 flow A packets!
        let (_, first_bulk) = fq.pop_bulk().unwrap();
        assert_eq!(first_bulk.len(), 520);
        assert_eq!(fq.bulk_len(), 200);
    }

    #[test]
    fn client_initial_uses_8_byte_scid_and_safe_zero_padding_jitter() {
        assert_eq!(random_scid().len(), 8);

        // Construct a minimal valid QUIC v1 Initial packet padded to 1242 bytes.
        let mut init = vec![0u8; MAX_DATAGRAM_SIZE];
        init[0] = 0xc0; // Long Header, Initial
        init[1..5].copy_from_slice(&[0, 0, 0, 1]); // QUIC v1
        init[5] = 8; // dcid_len
        init[14] = 8; // scid_len
        init[23] = 0; // token_len = 0
        init[24] = 0x40 | 0x01; // 2-byte varint payload length = 256
        init[25] = 0x00;
        let base_len = 1242;
        assert!(is_paddable_client_initial(&init[..base_len]));

        let mut saw_padded = false;
        for _ in 0..32 {
            let mut buf = init.clone();
            let padded = pad_client_initial(&mut buf, base_len, MAX_DATAGRAM_SIZE);
            assert!((base_len..=MAX_INITIAL_PAD_LEN).contains(&padded));
            assert_eq!(&buf[..base_len], &init[..base_len]);
            assert!(buf[base_len..padded].iter().all(|&b| b == 0));
            if padded > base_len {
                saw_padded = true;
            }
        }
        assert!(saw_padded, "expected non-zero jitter within 32 samples");

        // Never pad if a Short Header (1-RTT) packet is coalesced after the Initial packet.
        let mut coalesced = init[..26 + 256 + 16].to_vec();
        coalesced[26 + 256] = 0x40; // Short Header (Fixed Bit set)
        assert!(!is_paddable_client_initial(&coalesced));
        let orig_len = coalesced.len();
        coalesced.resize(MAX_DATAGRAM_SIZE, 0xaa);
        assert_eq!(
            pad_client_initial(&mut coalesced, orig_len, MAX_DATAGRAM_SIZE),
            orig_len
        );
    }

    #[test]
    fn pre_handshake_strategy_and_loss_guard_cover_all_branches() {
        assert_eq!(
            select_pre_handshake_strategy(true, QuicPrimer::Off, false, false),
            PreHandshakeStrategy::None
        );
        assert_eq!(
            select_pre_handshake_strategy(true, QuicPrimer::Off, false, true),
            PreHandshakeStrategy::Opener
        );
        assert_eq!(
            select_pre_handshake_strategy(true, QuicPrimer::Off, true, true),
            PreHandshakeStrategy::Noize
        );
        assert_eq!(
            select_pre_handshake_strategy(true, QuicPrimer::Stun, true, true),
            PreHandshakeStrategy::Primer(QuicPrimer::Stun)
        );
        assert_eq!(
            select_pre_handshake_strategy(false, QuicPrimer::Stun, false, false),
            PreHandshakeStrategy::Opener
        );

        let mut g = LossGuard::new(25);
        assert_eq!(g.observe(20, 15), None);
        assert_eq!(g.observe(100, 10), None);
        assert_eq!(g.observe(150, 24), None);
        assert_eq!(g.observe(200, 39), Some((30, 15, 50)));
        assert_eq!(g.observe(300, 82), Some((43, 43, 100)));
        assert_eq!(LossGuard::new(0).observe(500, 450), None);
    }

    #[tokio::test]
    async fn win_timer_guard_high_res_pacing_sleep_wakes_and_drops_cleanly() {
        let mut guard = WinTimerGuard::acquire();
        let started = Instant::now();
        guard.sleep_pacing(Some(Duration::from_millis(3))).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(250),
            "pacing sleep took too long: {elapsed:?}"
        );
        guard.sleep_pacing(Some(Duration::from_millis(2))).await;
        drop(guard);
    }
}
