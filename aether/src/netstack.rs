use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Buf, BytesMut};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::sync::{mpsc, oneshot, Semaphore};

use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum NetstackError {
    #[error("netstack closed")]
    Closed,
    #[error("netstack dropped")]
    Dropped,
    #[error("{0}")]
    Connection(String),
    #[error("bad ipv4 {0}")]
    BadIpv4(String),
    #[error("bad ipv6 {0}")]
    BadIpv6(String),
}

fn tcp_rx_buf() -> usize {
    crate::sysprofile::netstack_tcp_rx_buf_bytes()
}

fn tcp_tx_buf() -> usize {
    crate::sysprofile::netstack_tcp_tx_buf_bytes()
}

fn udp_buf() -> usize {
    crate::sysprofile::netstack_udp_buf_bytes()
}

fn udp_meta() -> usize {
    match crate::sysprofile::tuning().tier {
        crate::sysprofile::Tier::Low => 64,
        crate::sysprofile::Tier::Medium => 128,
        crate::sysprofile::Tier::High => 256,
    }
}

fn app_queue() -> usize {
    crate::sysprofile::channel_capacity()
}

const MAX_INGEST_PER_TICK: usize = 512;
const MAX_RECV_CHUNKS: usize = 128;
const COALESCE_CHUNK_BYTES: usize = 64 * 1024;
const BACKPRESSURE_RETRY: std::time::Duration = std::time::Duration::from_millis(2);
const DROP_REPORT_STEP: usize = 512;
const MAX_IDLE_TICK: std::time::Duration = std::time::Duration::from_millis(250);

const ORPHAN_LINGER: std::time::Duration = std::time::Duration::from_secs(10);
const MIN_DYNAMIC_MTU_V4: usize = 576;
const MIN_DYNAMIC_MTU_V6: usize = 1280;
const MAX_DYNAMIC_MTU: usize = 9000;
// RFC 1191 §6.3 / RFC 8201 §4 / RFC 8899 §5.1.1: 10-minute PMTU raise timer.
const PMTU_INITIAL_RECOVERY: std::time::Duration = std::time::Duration::from_secs(600);
const PMTU_MAX_RECOVERY: std::time::Duration = std::time::Duration::from_secs(1200);
const PMTU_STABLE_RESET: std::time::Duration = std::time::Duration::from_secs(600);

fn max_tcp_pending_for(tx_buf: usize) -> usize {
    tx_buf.saturating_mul(2).max(64 * 1024)
}

pub(crate) fn tcp_keepalive() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_TCP_KEEPALIVE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(60);
    std::time::Duration::from_secs(secs)
}

fn tcp_connect_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_TCP_CONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(30);
    std::time::Duration::from_secs(secs)
}

fn smol_duration(duration: std::time::Duration) -> smoltcp::time::Duration {
    smoltcp::time::Duration::from_millis(duration.as_millis().min(u64::MAX as u128) as u64)
}

#[derive(Debug, Clone, Copy)]
struct TcpLimits {
    connect: std::time::Duration,
    keepalive: std::time::Duration,
    orphan_linger: std::time::Duration,
}

impl TcpLimits {
    fn from_env() -> Self {
        Self {
            connect: tcp_connect_timeout(),
            keepalive: tcp_keepalive(),
            orphan_linger: ORPHAN_LINGER,
        }
    }
}

type OpenTcpResp = oneshot::Sender<std::result::Result<TcpConn, String>>;
type OpenUdpResp = oneshot::Sender<std::result::Result<UdpConn, String>>;

const MAX_PACKET_POOL: usize = 128;
const MAX_POOLED_BUF_CAP: usize = 4096;

/// Scales per-socket smoltcp TCP RX/TX buffers down smoothly as active connections climb so
/// burst concurrency (e.g. 500+ sockets) stays within a bounded memory envelope.
fn adaptive_tcp_buf(active_conns: usize, base_rx: usize, base_tx: usize) -> (usize, usize) {
    let shift: u32 = match active_conns {
        0..=31 => 0,
        32..=127 => 1,
        128..=255 => 2,
        _ => 3,
    };
    let rx = (base_rx >> shift).max(8 * 1024);
    let tx = (base_tx >> shift).max(8 * 1024);
    (rx, tx)
}

pub struct StackDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    rx_recycle: Vec<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
    mtu: usize,
}

impl StackDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            rx_recycle: Vec::with_capacity(MAX_PACKET_POOL),
            tx_pool: Vec::with_capacity(MAX_PACKET_POOL),
            mtu,
        }
    }

    fn refill_tx_pool(&mut self) {
        while self.tx_pool.len() < MAX_PACKET_POOL {
            let Some(buf) = self.rx_recycle.pop() else {
                break;
            };
            self.tx_pool.push(buf);
        }
        self.rx_recycle.clear();
    }
}

pub struct StackRxToken<'a> {
    buf: Vec<u8>,
    recycle: &'a mut Vec<Vec<u8>>,
}

pub struct StackTxToken<'a> {
    tx: &'a mut VecDeque<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> RxToken for StackRxToken<'a> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let r = f(&self.buf);
        if self.recycle.len() < MAX_PACKET_POOL && self.buf.capacity() <= MAX_POOLED_BUF_CAP {
            self.buf.clear();
            self.recycle.push(self.buf);
        }
        r
    }
}

impl<'a> TxToken for StackTxToken<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = self.pool.pop().unwrap_or_else(|| Vec::with_capacity(len));
        buf.resize(len, 0);
        let r = f(&mut buf);
        self.tx.push_back(buf);
        r
    }
}

impl Device for StackDevice {
    type RxToken<'a> = StackRxToken<'a>;
    type TxToken<'a> = StackTxToken<'a>;

    fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.refill_tx_pool();
        let pkt = self.rx.pop_front()?;
        Some((
            StackRxToken {
                buf: pkt,
                recycle: &mut self.rx_recycle,
            },
            StackTxToken {
                tx: &mut self.tx,
                pool: &mut self.tx_pool,
            },
        ))
    }

    fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
        self.refill_tx_pool();
        Some(StackTxToken {
            tx: &mut self.tx,
            pool: &mut self.tx_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps
    }
}

pub enum Cmd {
    OpenTcp {
        dst: SocketAddr,
        rx_buf: Option<usize>,
        tx_buf: Option<usize>,
        resp: OpenTcpResp,
    },
    OpenUdp {
        buf: Option<usize>,
        meta: Option<usize>,
        resp: OpenUdpResp,
    },
    SetAddrs {
        v4: Option<(Ipv4Addr, u8)>,
        v6: Option<(Ipv6Addr, u8)>,
    },
    SetMtu(usize),
}

pub enum DataIn {
    Tcp(usize, Vec<u8>),
    TcpClose(usize),
    Udp(usize, SocketAddr, Vec<u8>),
    UdpClose(usize),
}

async fn send_tcp_budgeted(
    id: usize,
    data_in: &mpsc::Sender<DataIn>,
    tx_budget: &Arc<Semaphore>,
    max_pending: usize,
    data: Vec<u8>,
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() <= max_pending {
        let permits = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let permit = tx_budget
            .acquire_many(permits)
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))?;
        let slot = data_in
            .reserve()
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))?;
        permit.forget();
        slot.send(DataIn::Tcp(id, data));
        return Ok(());
    }
    for chunk in data.chunks(max_pending) {
        let permits = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
        let permit = tx_budget
            .acquire_many(permits)
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))?;
        let slot = data_in
            .reserve()
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))?;
        permit.forget();
        slot.send(DataIn::Tcp(id, chunk.to_vec()));
    }
    Ok(())
}

pub struct TcpConn {
    pub id: usize,
    pub from_stack: mpsc::Receiver<Vec<u8>>,
    data_in: mpsc::Sender<DataIn>,
    tx_budget: Arc<Semaphore>,
    max_pending: usize,
    split: bool,
}

impl TcpConn {
    pub async fn send(&self, data: Vec<u8>) -> Result<()> {
        send_tcp_budgeted(
            self.id,
            &self.data_in,
            &self.tx_budget,
            self.max_pending,
            data,
        )
        .await
    }

    pub async fn close(&self) {
        let _ = self.data_in.send(DataIn::TcpClose(self.id)).await;
    }

    pub fn into_split(mut self) -> (TcpSender, mpsc::Receiver<Vec<u8>>) {
        self.split = true;
        (
            TcpSender {
                id: self.id,
                data_in: self.data_in.clone(),
                tx_budget: Arc::clone(&self.tx_budget),
                max_pending: self.max_pending,
            },
            std::mem::replace(&mut self.from_stack, {
                let (_tx, rx) = mpsc::channel(1);
                rx
            }),
        )
    }
}

impl Drop for TcpConn {
    fn drop(&mut self) {
        if !self.split {
            let _ = self.data_in.try_send(DataIn::TcpClose(self.id));
        }
    }
}

pub struct TcpSender {
    id: usize,
    data_in: mpsc::Sender<DataIn>,
    tx_budget: Arc<Semaphore>,
    max_pending: usize,
}

impl TcpSender {
    pub async fn send(&self, data: Vec<u8>) -> Result<()> {
        send_tcp_budgeted(
            self.id,
            &self.data_in,
            &self.tx_budget,
            self.max_pending,
            data,
        )
        .await
    }

    pub async fn close(&self) {
        let _ = self.data_in.send(DataIn::TcpClose(self.id)).await;
    }
}

impl Drop for TcpSender {
    fn drop(&mut self) {
        let _ = self.data_in.try_send(DataIn::TcpClose(self.id));
    }
}

pub struct UdpConn {
    pub id: usize,
    pub from_stack: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    data_in: mpsc::Sender<DataIn>,
    split: bool,
}

impl UdpConn {
    pub async fn send_to(&self, dst: SocketAddr, data: Vec<u8>) -> Result<()> {
        self.data_in
            .send(DataIn::Udp(self.id, dst, data))
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))
    }

    pub async fn close(&self) {
        let _ = self.data_in.send(DataIn::UdpClose(self.id)).await;
    }

    pub fn into_split(mut self) -> (UdpSender, mpsc::Receiver<(SocketAddr, Vec<u8>)>) {
        self.split = true;
        (
            UdpSender {
                id: self.id,
                data_in: self.data_in.clone(),
            },
            std::mem::replace(&mut self.from_stack, {
                let (_tx, rx) = mpsc::channel(1);
                rx
            }),
        )
    }
}

impl Drop for UdpConn {
    fn drop(&mut self) {
        if !self.split {
            let _ = self.data_in.try_send(DataIn::UdpClose(self.id));
        }
    }
}

pub struct UdpSender {
    id: usize,
    data_in: mpsc::Sender<DataIn>,
}

impl UdpSender {
    pub async fn send_to(&self, dst: SocketAddr, data: Vec<u8>) -> Result<()> {
        self.data_in
            .send(DataIn::Udp(self.id, dst, data))
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))
    }

    pub async fn close(&self) {
        let _ = self.data_in.send(DataIn::UdpClose(self.id)).await;
    }
}

impl Drop for UdpSender {
    fn drop(&mut self) {
        let _ = self.data_in.try_send(DataIn::UdpClose(self.id));
    }
}

#[derive(Clone)]
pub struct StackHandle {
    cmd_tx: mpsc::Sender<Cmd>,
}

impl StackHandle {
    pub async fn open_tcp(&self, dst: SocketAddr) -> Result<TcpConn> {
        self.open_tcp_sized(dst, None, None).await
    }

    pub async fn open_tcp_tunnel(&self, dst: SocketAddr) -> Result<TcpConn> {
        self.open_tcp_sized(
            dst,
            Some(crate::sysprofile::tunnel_tcp_rx_buf_bytes()),
            Some(crate::sysprofile::tunnel_tcp_tx_buf_bytes()),
        )
        .await
    }

    async fn open_tcp_sized(
        &self,
        dst: SocketAddr,
        rx_buf: Option<usize>,
        tx_buf: Option<usize>,
    ) -> Result<TcpConn> {
        let (resp_tx, resp_rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::OpenTcp {
                dst,
                rx_buf,
                tx_buf,
                resp: resp_tx,
            })
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))?;
        resp_rx
            .await
            .map_err(|_| AetherError::from(NetstackError::Dropped))?
            .map_err(|reason| NetstackError::Connection(reason).into())
    }

    pub async fn open_udp(&self) -> Result<UdpConn> {
        self.open_udp_sized(None, None).await
    }

    pub async fn open_udp_tunnel(&self) -> Result<UdpConn> {
        self.open_udp_sized(
            Some(crate::sysprofile::tunnel_udp_buf_bytes()),
            Some(crate::sysprofile::tunnel_udp_meta_count()),
        )
        .await
    }

    async fn open_udp_sized(&self, buf: Option<usize>, meta: Option<usize>) -> Result<UdpConn> {
        let (resp_tx, resp_rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::OpenUdp {
                buf,
                meta,
                resp: resp_tx,
            })
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))?;
        resp_rx
            .await
            .map_err(|_| AetherError::from(NetstackError::Dropped))?
            .map_err(|reason| NetstackError::Connection(reason).into())
    }

    pub async fn set_addrs(
        &self,
        v4: Option<(Ipv4Addr, u8)>,
        v6: Option<(Ipv6Addr, u8)>,
    ) -> Result<()> {
        self.cmd_tx
            .send(Cmd::SetAddrs { v4, v6 })
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))
    }

    pub async fn set_mtu(&self, mtu: usize) -> Result<()> {
        self.cmd_tx
            .send(Cmd::SetMtu(mtu))
            .await
            .map_err(|_| AetherError::from(NetstackError::Closed))
    }
}

struct TcpState {
    handle: SocketHandle,
    to_app: mpsc::Sender<Vec<u8>>,
    from_stack_rx: Option<mpsc::Receiver<Vec<u8>>>,
    connect_resp: Option<OpenTcpResp>,
    connect_deadline: std::time::Instant,
    pending: BytesMut,
    max_pending: usize,
    tx_budget: Arc<Semaphore>,
    established: bool,
    half_closed: bool,
    orphaned_at: Option<std::time::Instant>,
    aborted: bool,
}

impl Drop for TcpState {
    fn drop(&mut self) {
        // Wake any sender blocked on per-connection TX budget when the socket or stack ends.
        self.tx_budget.close();
    }
}

struct UdpState {
    handle: SocketHandle,
    to_app: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    pending_tx: VecDeque<(SocketAddr, Vec<u8>)>,
    max_pending_tx: usize,
}

pub struct NetStack {
    iface: Interface,
    device: StackDevice,
    sockets: SocketSet<'static>,
    tcp_conns: HashMap<usize, TcpState>,
    udp_conns: HashMap<usize, UdpState>,
    tcp_ids_scratch: Vec<usize>,
    udp_ids_scratch: Vec<usize>,
    next_id: usize,
    next_port: u16,
    data_in_tx: mpsc::Sender<DataIn>,
    tcp_limits: TcpLimits,
    base_mtu: usize,
    pmtu_probe_at: Option<std::time::Instant>,
    pmtu_recovered_at: Option<std::time::Instant>,
    pmtu_backoff: std::time::Duration,
}

// RFC 6335 §6 IANA dynamic/private ephemeral port range (49152-65535).
const EPHEMERAL_PORT_MIN: u16 = 49152;
const EPHEMERAL_PORT_MAX: u16 = 65535;
const EPHEMERAL_PORT_COUNT: usize = (EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN) as usize + 1;

fn socket_local_port(sock: &smoltcp::socket::Socket<'_>) -> Option<u16> {
    match sock {
        smoltcp::socket::Socket::Tcp(t) => t.local_endpoint().map(|ep| ep.port),
        smoltcp::socket::Socket::Udp(u) => match u.endpoint().port {
            0 => None,
            port => Some(port),
        },
    }
}

fn alloc_unused_port(p: &mut u16, sockets: &SocketSet<'_>) -> Option<u16> {
    let first = alloc_port(p);
    let mut occupied = false;
    let mut bound_count = 0usize;
    for (_, sock) in sockets.iter() {
        if let Some(port) = socket_local_port(sock) {
            bound_count += 1;
            if port == first {
                occupied = true;
            }
        }
    }
    if !occupied {
        return Some(first);
    }

    let mut active = std::collections::HashSet::with_capacity(bound_count);
    for (_, sock) in sockets.iter() {
        if let Some(port) = socket_local_port(sock) {
            active.insert(port);
        }
    }
    for _ in 1..EPHEMERAL_PORT_COUNT {
        let candidate = alloc_port(p);
        if !active.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn strip_cidr(s: &str) -> &str {
    match s.split_once('/') {
        Some((ip, _)) => ip,
        None => s,
    }
}

fn to_ip_address(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn to_ip_endpoint(addr: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(to_ip_address(addr.ip()), addr.port())
}

fn cidr_prefix(s: &str) -> Option<u8> {
    s.split_once('/').and_then(|(_, p)| p.parse().ok())
}

fn parse_v4(s: &str) -> Result<Option<(Ipv4Addr, u8)>> {
    if s.is_empty() {
        return Ok(None);
    }
    let ip: Ipv4Addr = strip_cidr(s)
        .parse()
        .map_err(|_| AetherError::from(NetstackError::BadIpv4(s.to_string())))?;
    Ok(Some((ip, cidr_prefix(s).unwrap_or(32))))
}

fn parse_v6(s: &str) -> Result<Option<(Ipv6Addr, u8)>> {
    if s.is_empty() {
        return Ok(None);
    }
    let ip: Ipv6Addr = strip_cidr(s)
        .parse()
        .map_err(|_| AetherError::from(NetstackError::BadIpv6(s.to_string())))?;
    Ok(Some((ip, cidr_prefix(s).unwrap_or(128))))
}

fn routable_prefix_v4(p: u8) -> u8 {
    if p >= 31 {
        24
    } else {
        p
    }
}

fn routable_prefix_v6(p: u8) -> u8 {
    if p >= 127 {
        64
    } else {
        p
    }
}

fn apply_addrs(iface: &mut Interface, v4: Option<(Ipv4Addr, u8)>, v6: Option<(Ipv6Addr, u8)>) {
    iface.update_ip_addrs(|addrs| {
        addrs.clear();
        if let Some((ip, p)) = v4 {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip), routable_prefix_v4(p)));
        }
        if let Some((ip, p)) = v6 {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(ip), routable_prefix_v6(p)));
        }
    });

    if let Some((ip, _)) = v4 {
        let o = ip.octets();
        let host = if o[3] == 1 { 2 } else { 1 };
        let gw = Ipv4Address::new(o[0], o[1], o[2], host);
        let _ = iface.routes_mut().add_default_ipv4_route(gw);
    }
    if let Some((ip, _)) = v6 {
        let mut o = ip.octets();
        o[15] = if o[15] == 1 { 2 } else { 1 };
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::from(o));
    }
}

type AddrPair = (Option<(Ipv4Addr, u8)>, Option<(Ipv6Addr, u8)>);

fn current_addrs(iface: &Interface) -> AddrPair {
    let mut v4 = None;
    let mut v6 = None;
    for cidr in iface.ip_addrs() {
        match cidr {
            IpCidr::Ipv4(c) => v4 = Some((c.address(), c.prefix_len())),
            IpCidr::Ipv6(c) => v6 = Some((c.address(), c.prefix_len())),
        }
    }
    (v4, v6)
}

fn endpoint_to_socketaddr(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, ep.port)
}

pub fn spawn(
    ipv4: &str,
    ipv6: &str,
    mtu: usize,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
) -> Result<StackHandle> {
    spawn_with_limits(
        ipv4,
        ipv6,
        mtu,
        inbound_rx,
        outbound_tx,
        TcpLimits::from_env(),
    )
}

fn spawn_with_limits(
    ipv4: &str,
    ipv6: &str,
    mtu: usize,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    tcp_limits: TcpLimits,
) -> Result<StackHandle> {
    let mut device = StackDevice::new(mtu);

    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, &mut device, Instant::now());

    let v4 = parse_v4(ipv4)?;
    let v6 = parse_v6(ipv6)?;
    apply_addrs(&mut iface, v4, v6);

    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    let (data_in_tx, data_in_rx) = mpsc::channel(app_queue());

    let stack = NetStack {
        iface,
        device,
        sockets: SocketSet::new(Vec::new()),
        tcp_conns: HashMap::new(),
        udp_conns: HashMap::new(),
        tcp_ids_scratch: Vec::new(),
        udp_ids_scratch: Vec::new(),
        next_id: 1,
        next_port: EPHEMERAL_PORT_MIN,
        data_in_tx: data_in_tx.clone(),
        tcp_limits,
        base_mtu: mtu,
        pmtu_probe_at: None,
        pmtu_recovered_at: None,
        pmtu_backoff: PMTU_INITIAL_RECOVERY,
    };

    tokio::spawn(run(stack, cmd_rx, data_in_rx, inbound_rx, outbound_tx));

    Ok(StackHandle { cmd_tx })
}

fn alloc_port(p: &mut u16) -> u16 {
    let port = if *p < EPHEMERAL_PORT_MIN {
        EPHEMERAL_PORT_MIN
    } else {
        *p
    };
    *p = if port == EPHEMERAL_PORT_MAX {
        EPHEMERAL_PORT_MIN
    } else {
        port + 1
    };
    port
}

/// Parses an RFC 1191 ICMPv4 Fragmentation Needed (Type 3 Code 4) or RFC 4443 ICMPv6
/// Packet Too Big (Type 2 Code 0) addressed to our local tunnel IP and quoting one of our
/// own outbound packets, returning the validated next-hop MTU.
fn extract_icmp_ptb_mtu(
    pkt: &[u8],
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) -> Option<usize> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            if pkt.len() < 20 || pkt[9] != 1 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 + 20 {
                return None;
            }
            if pkt[ihl] != 3 || pkt[ihl + 1] != 4 {
                return None;
            }
            let local = local_v4?.octets();
            if pkt[16..20] != local {
                return None;
            }
            let quoted = &pkt[ihl + 8..];
            if (quoted[0] >> 4) != 4 || quoted[12..16] != local {
                return None;
            }
            let mtu = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]) as usize;
            (mtu >= MIN_DYNAMIC_MTU_V4).then_some(mtu)
        }
        6 => {
            if pkt.len() < 48 + 40 || pkt[6] != 58 {
                return None;
            }
            if pkt[40] != 2 || pkt[41] != 0 {
                return None;
            }
            let local = local_v6?.octets();
            if pkt[24..40] != local {
                return None;
            }
            let quoted = &pkt[48..];
            if (quoted[0] >> 4) != 6 || quoted[8..24] != local {
                return None;
            }
            let mtu = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]) as usize;
            (mtu >= MIN_DYNAMIC_MTU_V6).then_some(mtu)
        }
        _ => None,
    }
}

/// Rebuilds the smoltcp `Interface` so its cached `caps.max_transmission_unit` reflects `new_mtu`
/// while preserving all active sockets in `s.sockets` and all configured IP addresses/routes.
fn apply_mtu(s: &mut NetStack, new_mtu: usize) {
    let clamped = new_mtu.clamp(MIN_DYNAMIC_MTU_V4, MAX_DYNAMIC_MTU);
    if clamped == s.device.mtu {
        return;
    }
    let (v4, v6) = current_addrs(&s.iface);
    s.device.mtu = clamped;
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, &mut s.device, Instant::now());
    apply_addrs(&mut iface, v4, v6);
    s.iface = iface;
}

fn ingest_inbound(s: &mut NetStack, pkt: Vec<u8>) {
    // Fast check before inspecting ICMP PTB so normal TCP/UDP packets pay only 2 byte checks.
    let maybe_icmp = matches!(
        (pkt.first().map(|b| b >> 4), pkt.get(9), pkt.get(6)),
        (Some(4), Some(1), _) | (Some(6), _, Some(58))
    );
    if maybe_icmp {
        let (v4, v6) = current_addrs(&s.iface);
        if let Some(mtu) = extract_icmp_ptb_mtu(&pkt, v4.map(|(ip, _)| ip), v6.map(|(ip, _)| ip)) {
            if mtu < s.device.mtu {
                let prev = s.device.mtu;
                apply_mtu(s, mtu);
                let now = std::time::Instant::now();
                s.pmtu_probe_at = Some(now + s.pmtu_backoff);
                s.pmtu_recovered_at = None;
                s.pmtu_backoff = s.pmtu_backoff.saturating_mul(2).min(PMTU_MAX_RECOVERY);
                log::debug!(
                    "[netstack] ICMP PTB clamped MTU {} -> {} (base {})",
                    prev,
                    s.device.mtu,
                    s.base_mtu
                );
            }
        }
    }
    s.device.rx.push_back(pkt);
}

fn tick_pmtu_recovery(s: &mut NetStack) {
    let now = std::time::Instant::now();
    if let Some(probe_at) = s.pmtu_probe_at {
        if now >= probe_at {
            s.pmtu_probe_at = None;
            apply_mtu(s, s.base_mtu);
            s.pmtu_recovered_at = Some(now);
            log::debug!("[netstack] probing PMTU recovery back to {}", s.base_mtu);
        }
    } else if let Some(recovered_at) = s.pmtu_recovered_at {
        if now.duration_since(recovered_at) >= PMTU_STABLE_RESET {
            s.pmtu_backoff = PMTU_INITIAL_RECOVERY;
            s.pmtu_recovered_at = None;
        }
    }
}

fn poll_iface(s: &mut NetStack) {
    let now = Instant::now();
    let poll_outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        s.iface.poll(now, &mut s.device, &mut s.sockets);
    }));
    if poll_outcome.is_err() {
        s.device.rx.clear();
        s.device.tx.clear();
    }
}

async fn run(
    mut s: NetStack,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut data_in_rx: mpsc::Receiver<DataIn>,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let mut tx_dropped: usize = 0;
    let mut next_drop_report: usize = DROP_REPORT_STEP;

    loop {
        tick_pmtu_recovery(&mut s);
        poll_iface(&mut s);
        let (tcp_busy, tcp_progress) = service_tcp(&mut s);
        let (udp_busy, udp_progress) = service_udp(&mut s);
        if tcp_progress || udp_progress {
            poll_iface(&mut s);
        }
        let dropped = flush_tx(&mut s, &outbound_tx);

        if dropped > 0 {
            tx_dropped = tx_dropped.saturating_add(dropped);
            if tx_dropped >= next_drop_report {
                next_drop_report = tx_dropped + DROP_REPORT_STEP;
                log::debug!("[netstack] dropped {tx_dropped} outbound packets under pressure");
            }
        }

        let delay = if tcp_busy || udp_busy {
            Some(BACKPRESSURE_RETRY)
        } else {
            let polled = s
                .iface
                .poll_delay(Instant::now(), &s.sockets)
                .map(|d| std::time::Duration::from_micros(d.total_micros()));

            if s.tcp_conns.is_empty() && s.udp_conns.is_empty() {
                polled
            } else {
                Some(polled.map_or(MAX_IDLE_TICK, |d| d.min(MAX_IDLE_TICK)))
            }
        };

        tokio::select! {
            biased;

            maybe = inbound_rx.recv() => {
                match maybe {
                    Some(pkt) => {
                        ingest_inbound(&mut s, pkt);
                        let mut n = 0;
                        while n < MAX_INGEST_PER_TICK {
                            match inbound_rx.try_recv() {
                                Ok(p) => { ingest_inbound(&mut s, p); n += 1; }
                                Err(_) => break,
                            }
                        }
                    }
                    None => return Ok(()),
                }
            }

            maybe = cmd_rx.recv() => {
                match maybe {
                    Some(cmd) => handle_cmd(&mut s, cmd),
                    None => return Ok(()),
                }
            }

            maybe = data_in_rx.recv() => {
                if let Some(d) = maybe {
                    handle_data(&mut s, d);
                    let mut n = 0;
                    while n < MAX_INGEST_PER_TICK {
                        match data_in_rx.try_recv() {
                            Ok(d2) => {
                                handle_data(&mut s, d2);
                                n += 1;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }

            _ = sleep_opt(delay) => {}
        }
    }
}

async fn sleep_opt(delay: Option<std::time::Duration>) {
    match delay {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

fn handle_cmd(s: &mut NetStack, cmd: Cmd) {
    match cmd {
        Cmd::OpenTcp {
            dst,
            rx_buf,
            tx_buf,
            resp,
        } => {
            let Some(local_port) = alloc_unused_port(&mut s.next_port, &s.sockets) else {
                let _ = resp.send(Err("ephemeral ports exhausted".into()));
                return;
            };
            let (auto_rx, auto_tx) = adaptive_tcp_buf(s.tcp_conns.len(), tcp_rx_buf(), tcp_tx_buf());
            let rx_size = rx_buf.unwrap_or(auto_rx);
            let tx_size = tx_buf.unwrap_or(auto_tx);
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; rx_size]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; tx_size]);
            let mut socket = tcp::Socket::new(rx_buf, tx_buf);
            socket.set_nagle_enabled(false);
            // 2ms delayed ACK cuts bulk-download ACK PPS in half while keeping interactive ping jitter <= 2ms.
            socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
            let keepalive = s.tcp_limits.keepalive;
            socket.set_keep_alive(Some(smol_duration(keepalive)));
            socket.set_timeout(Some(smol_duration(keepalive.saturating_mul(3))));

            let remote = to_ip_endpoint(dst);

            if let Err(e) = socket.connect(s.iface.context(), remote, local_port) {
                let _ = resp.send(Err(format!("connect: {e:?}")));
                return;
            }

            let handle = s.sockets.add(socket);
            let id = s.next_id;
            s.next_id += 1;

            let (to_app_tx, to_app_rx) = mpsc::channel(app_queue());
            let max_pending = max_tcp_pending_for(tx_size);
            let tx_budget = Arc::new(Semaphore::new(max_pending));

            s.tcp_conns.insert(
                id,
                TcpState {
                    handle,
                    to_app: to_app_tx,
                    from_stack_rx: Some(to_app_rx),
                    connect_resp: Some(resp),
                    connect_deadline: std::time::Instant::now() + s.tcp_limits.connect,
                    pending: BytesMut::new(),
                    max_pending,
                    tx_budget,
                    established: false,
                    half_closed: false,
                    orphaned_at: None,
                    aborted: false,
                },
            );
        }
        Cmd::OpenUdp { buf, meta, resp } => {
            let Some(local_port) = alloc_unused_port(&mut s.next_port, &s.sockets) else {
                let _ = resp.send(Err("ephemeral ports exhausted".into()));
                return;
            };
            let buf_size = buf.unwrap_or_else(udp_buf);
            let meta_count = meta.unwrap_or_else(udp_meta);
            let rx_meta = vec![udp::PacketMetadata::EMPTY; meta_count];
            let tx_meta = vec![udp::PacketMetadata::EMPTY; meta_count];
            let rx_buf = udp::PacketBuffer::new(rx_meta, vec![0u8; buf_size]);
            let tx_buf = udp::PacketBuffer::new(tx_meta, vec![0u8; buf_size]);
            let mut socket = udp::Socket::new(rx_buf, tx_buf);

            if let Err(e) = socket.bind(local_port) {
                let _ = resp.send(Err(format!("bind: {e:?}")));
                return;
            }

            let handle = s.sockets.add(socket);
            let id = s.next_id;
            s.next_id += 1;

            let (to_app_tx, to_app_rx) = mpsc::channel(app_queue());
            s.udp_conns.insert(
                id,
                UdpState {
                    handle,
                    to_app: to_app_tx,
                    pending_tx: VecDeque::new(),
                    max_pending_tx: meta_count.saturating_mul(2).max(64),
                },
            );

            let conn = UdpConn {
                id,
                from_stack: to_app_rx,
                data_in: s.data_in_tx.clone(),
                split: false,
            };
            let _ = resp.send(Ok(conn));
        }
        Cmd::SetAddrs { v4, v6 } => {
            let (current_v4, current_v6) = current_addrs(&s.iface);
            apply_addrs(&mut s.iface, v4.or(current_v4), v6.or(current_v6));
            log::info!("netstack addresses synchronized from edge capsule");
        }
        Cmd::SetMtu(mtu) => {
            let clamped = mtu.clamp(MIN_DYNAMIC_MTU_V4, MAX_DYNAMIC_MTU);
            s.base_mtu = clamped;
            s.pmtu_probe_at = None;
            s.pmtu_recovered_at = None;
            s.pmtu_backoff = PMTU_INITIAL_RECOVERY;
            apply_mtu(s, clamped);
            log::info!("netstack MTU updated to {}", s.device.mtu);
        }
    }
}

fn handle_data(s: &mut NetStack, d: DataIn) {
    match d {
        DataIn::Tcp(id, data) => {
            if let Some(st) = s.tcp_conns.get_mut(&id) {
                st.pending.extend_from_slice(&data);
            }
        }
        DataIn::TcpClose(id) => {
            if let Some(st) = s.tcp_conns.get_mut(&id) {
                st.half_closed = true;
            }
        }
        DataIn::Udp(id, dst, data) => {
            if let Some(st) = s.udp_conns.get_mut(&id) {
                let sock = s.sockets.get_mut::<udp::Socket>(st.handle);
                if data.len() > sock.payload_send_capacity() {
                    return;
                }
                if st.pending_tx.is_empty() {
                    if let Err(udp::SendError::BufferFull) =
                        sock.send_slice(&data, to_ip_endpoint(dst))
                    {
                        if st.pending_tx.len() < st.max_pending_tx {
                            st.pending_tx.push_back((dst, data));
                        }
                    }
                } else if st.pending_tx.len() < st.max_pending_tx {
                    st.pending_tx.push_back((dst, data));
                }
            }
        }
        DataIn::UdpClose(id) => {
            if let Some(st) = s.udp_conns.remove(&id) {
                s.sockets.remove(st.handle);
            }
        }
    }
}

fn service_tcp(s: &mut NetStack) -> (bool, bool) {
    let mut backpressured = false;
    let mut progress = false;
    let mut ids = std::mem::take(&mut s.tcp_ids_scratch);
    ids.clear();
    ids.extend(s.tcp_conns.keys().copied());
    let now = std::time::Instant::now();

    for &id in &ids {
        let handle = match s.tcp_conns.get(&id) {
            Some(st) => st.handle,
            None => continue,
        };

        if s.tcp_conns[&id].aborted {
            s.sockets.remove(handle);
            s.tcp_conns.remove(&id);
            continue;
        }

        let state = s.sockets.get_mut::<tcp::Socket>(handle).state();
        let data_in_tx = s.data_in_tx.clone();

        let connected = matches!(state, tcp::State::Established | tcp::State::CloseWait);
        if !s.tcp_conns[&id].established && connected {
            if let Some(st) = s.tcp_conns.get_mut(&id) {
                st.established = true;
                if let (Some(resp), Some(rx)) = (st.connect_resp.take(), st.from_stack_rx.take()) {
                    let conn = TcpConn {
                        id,
                        from_stack: rx,
                        data_in: data_in_tx.clone(),
                        tx_budget: Arc::clone(&st.tx_budget),
                        max_pending: st.max_pending,
                        split: false,
                    };
                    let _ = resp.send(Ok(conn));
                }
            }
        }

        if !s.tcp_conns[&id].established
            && matches!(state, tcp::State::Closed | tcp::State::TimeWait)
        {
            if let Some(st) = s.tcp_conns.get_mut(&id) {
                if let Some(resp) = st.connect_resp.take() {
                    let _ = resp.send(Err("connection refused".into()));
                }
            }
            s.sockets.remove(handle);
            s.tcp_conns.remove(&id);
            continue;
        }

        if !s.tcp_conns[&id].established {
            let Some(st) = s.tcp_conns.get_mut(&id) else {
                continue;
            };
            let abandoned = st.connect_resp.as_ref().is_none_or(|resp| resp.is_closed());
            if abandoned || now >= st.connect_deadline {
                if let Some(resp) = st.connect_resp.take() {
                    let _ = resp.send(Err("connection timed out".into()));
                }
                s.sockets.remove(handle);
                s.tcp_conns.remove(&id);
            }
            continue;
        }

        {
            let socket = s.sockets.get_mut::<tcp::Socket>(handle);
            if socket.can_send() {
                if let Some(st) = s.tcp_conns.get_mut(&id) {
                    if !st.pending.is_empty() {
                        let sent = socket.send_slice(&st.pending).unwrap_or(0);
                        if sent > 0 {
                            progress = true;
                            st.pending.advance(sent);
                            st.tx_budget.add_permits(sent);
                            if st.pending.is_empty() && st.pending.capacity() > 256 * 1024 {
                                st.pending = BytesMut::new();
                            }
                        }
                    }
                }
            }
        }

        {
            let pending_empty = s.tcp_conns[&id].pending.is_empty();
            let half = s.tcp_conns[&id].half_closed;
            if half && pending_empty {
                let socket = s.sockets.get_mut::<tcp::Socket>(handle);
                if matches!(socket.state(), tcp::State::Established | tcp::State::CloseWait) {
                    socket.close();
                    progress = true;
                }
            }
        }

        let to_app = s.tcp_conns[&id].to_app.clone();
        let mut app_gone = false;
        let mut delivered = 0;

        while delivered < MAX_RECV_CHUNKS {
            let permit = match to_app.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(())) => {
                    backpressured = true;
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    app_gone = true;
                    break;
                }
            };

            let socket = s.sockets.get_mut::<tcp::Socket>(handle);
            if !socket.can_recv() {
                break;
            }
            let mut coalesced = Vec::with_capacity(socket.recv_queue().min(COALESCE_CHUNK_BYTES));
            while coalesced.len() < COALESCE_CHUNK_BYTES && socket.can_recv() {
                let want = COALESCE_CHUNK_BYTES - coalesced.len();
                let took = socket
                    .recv(|buf| {
                        let n = buf.len().min(want);
                        if n > 0 {
                            coalesced.extend_from_slice(&buf[..n]);
                        }
                        (n, n)
                    })
                    .unwrap_or_default();
                if took == 0 {
                    break;
                }
            }
            if coalesced.is_empty() {
                break;
            }
            permit.send(coalesced);
            delivered += 1;
            progress = true;
        }
        if delivered == MAX_RECV_CHUNKS && s.sockets.get_mut::<tcp::Socket>(handle).can_recv() {
            backpressured = true;
        }

        if app_gone {
            let Some(st) = s.tcp_conns.get_mut(&id) else {
                continue;
            };
            let socket = s.sockets.get_mut::<tcp::Socket>(handle);
            let orphaned_at = *st.orphaned_at.get_or_insert(now);
            if socket.can_recv() || now.duration_since(orphaned_at) >= s.tcp_limits.orphan_linger {
                if socket.state() != tcp::State::Closed {
                    socket.abort();
                    progress = true;
                }
                st.aborted = true;
                st.tx_budget.close();
                continue;
            }
            if matches!(socket.state(), tcp::State::Established | tcp::State::CloseWait) {
                socket.close();
                progress = true;
            }
        }

        let st_state = s.sockets.get_mut::<tcp::Socket>(handle).state();
        if matches!(st_state, tcp::State::CloseWait) {
            s.sockets.get_mut::<tcp::Socket>(handle).close();
            progress = true;
        }
        if matches!(st_state, tcp::State::Closed | tcp::State::TimeWait) {
            if let Some(st) = s.tcp_conns.get_mut(&id) {
                st.pending = BytesMut::new();
                st.tx_budget.close();
            }
        }
        if matches!(st_state, tcp::State::Closed | tcp::State::TimeWait)
            && s.tcp_conns[&id].established
        {
            if s.sockets.get_mut::<tcp::Socket>(handle).can_recv() {
                backpressured = true;
            } else {
                s.sockets.remove(handle);
                s.tcp_conns.remove(&id);
            }
        }
    }

    s.tcp_ids_scratch = ids;
    (backpressured, progress)
}

fn service_udp(s: &mut NetStack) -> (bool, bool) {
    let mut backpressured = false;
    let mut progress = false;
    let mut ids = std::mem::take(&mut s.udp_ids_scratch);
    ids.clear();
    ids.extend(s.udp_conns.keys().copied());

    for &id in &ids {
        let handle = match s.udp_conns.get(&id) {
            Some(st) => st.handle,
            None => continue,
        };

        if let Some(st) = s.udp_conns.get_mut(&id) {
            let sock = s.sockets.get_mut::<udp::Socket>(handle);
            let max_payload = sock.payload_send_capacity();
            while let Some((dst, data)) = st.pending_tx.front() {
                if data.len() > max_payload {
                    st.pending_tx.pop_front();
                    continue;
                }
                match sock.send_slice(data, to_ip_endpoint(*dst)) {
                    Ok(()) => {
                        st.pending_tx.pop_front();
                        progress = true;
                    }
                    Err(udp::SendError::Unaddressable) => {
                        st.pending_tx.pop_front();
                    }
                    Err(udp::SendError::BufferFull) => {
                        backpressured = true;
                        break;
                    }
                }
            }
        }

        let to_app = s.udp_conns[&id].to_app.clone();
        let mut delivered = 0;
        let mut app_gone = false;

        while delivered < MAX_RECV_CHUNKS {
            let permit = match to_app.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(())) => {
                    backpressured = true;
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    app_gone = true;
                    break;
                }
            };

            let socket = s.sockets.get_mut::<udp::Socket>(handle);
            if !socket.can_recv() {
                break;
            }
            match socket.recv() {
                Ok((data, meta)) => {
                    permit.send((endpoint_to_socketaddr(meta.endpoint), data.to_vec()));
                    delivered += 1;
                    progress = true;
                }
                Err(_) => break,
            }
        }
        if delivered == MAX_RECV_CHUNKS && s.sockets.get_mut::<udp::Socket>(handle).can_recv() {
            backpressured = true;
        }

        if app_gone {
            if let Some(st) = s.udp_conns.remove(&id) {
                s.sockets.remove(st.handle);
            }
        }
    }

    s.udp_ids_scratch = ids;
    (backpressured, progress)
}

fn flush_tx(s: &mut NetStack, outbound_tx: &mpsc::Sender<Vec<u8>>) -> usize {
    let mut dropped = 0;
    while let Some(pkt) = s.device.tx.pop_front() {
        match outbound_tx.try_send(pkt) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => dropped += 1,
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration as StdDuration;

    fn udp_ip_packet(payload_len: usize) -> Vec<u8> {
        let total = 20 + 8 + payload_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2] = (total >> 8) as u8;
        pkt[3] = (total & 0xff) as u8;
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 9]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 1]);
        pkt[20..22].copy_from_slice(&5555u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&9999u16.to_be_bytes());
        let udp_len = (8 + payload_len) as u16;
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netstack_keeps_draining_inbound_when_outbound_is_never_read() {
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(4);
        let (outbound_tx, _outbound_rx_never_read) = mpsc::channel::<Vec<u8>>(1);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let udp = stack.open_udp().await.expect("udp socket should open");
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        for _ in 0..64 {
            let _ = udp.send_to(dst, vec![0u8; 64]).await;
        }

        tokio::time::sleep(StdDuration::from_millis(120)).await;

        for index in 0..64 {
            let send = inbound_tx.send(udp_ip_packet(32));
            tokio::time::timeout(StdDuration::from_secs(3), send)
                .await
                .unwrap_or_else(|_| {
                    panic!("netstack stopped draining inbound at packet {index}: deadlock")
                })
                .expect("inbound channel should stay open");
        }
    }

    fn checksum16(data: &[u8], initial: u32) -> u16 {
        let mut sum = initial;
        let (pairs, rest) = data.as_chunks::<2>();
        for pair in pairs {
            sum += u16::from_be_bytes(*pair) as u32;
        }
        if let Some(&last) = rest.first() {
            sum += (last as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    struct Segment {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        flags: u8,
    }

    fn parse_tcp(pkt: &[u8]) -> Option<Segment> {
        if pkt.len() < 20 || pkt[0] >> 4 != 4 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if pkt[9] != 6 || pkt.len() < ihl + 20 {
            return None;
        }
        let tcp = &pkt[ihl..];
        Some(Segment {
            src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
            seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            flags: tcp[13],
        })
    }

    fn build_tcp(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
        flags: u8,
    ) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src.1.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.1.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src.0.octets());
        pseudo.extend_from_slice(&dst.0.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&tcp);
        let tcp_sum = checksum16(&pseudo, 0);
        tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

        let total = 20 + tcp.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&src.0.octets());
        ip[16..20].copy_from_slice(&dst.0.octets());
        let ip_sum = checksum16(&ip, 0);
        ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        ip.extend_from_slice(&tcp);
        ip
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_vanished_app_makes_the_netstack_tear_the_connection_down() {
        let local = Ipv4Addr::new(198, 18, 0, 1);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let remote_port = 80u16;

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let dst = SocketAddr::new(IpAddr::V4(remote), remote_port);
        let connect = {
            let stack = stack.clone();
            tokio::spawn(async move { stack.open_tcp(dst).await })
        };

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);

        let (client_port, client_seq) = loop {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .expect("the netstack should emit a syn")
                .expect("outbound channel stays open");

            if let Some(seg) = parse_tcp(&pkt) {
                if seg.dst_port == remote_port && seg.flags & 0x02 != 0 && seg.flags & 0x10 == 0 {
                    break (seg.src_port, seg.seq);
                }
            }
        };

        let syn_ack = build_tcp(
            (remote, remote_port),
            (local, client_port),
            5000,
            client_seq.wrapping_add(1),
            0x12,
        );
        inbound_tx
            .send(syn_ack)
            .await
            .expect("inbound accepts the syn-ack");

        let conn = tokio::time::timeout(StdDuration::from_secs(5), connect)
            .await
            .expect("the connect call should finish")
            .expect("the connect task should not panic")
            .expect("the connection should be established");

        drop(conn);

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);
        let mut saw_teardown = false;

        while let Ok(Some(pkt)) = tokio::time::timeout_at(deadline, outbound_rx.recv()).await {
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.flags & 0x01 != 0 || seg.flags & 0x04 != 0 {
                    saw_teardown = true;
                    break;
                }
            }
        }

        assert!(
            saw_teardown,
            "the netstack never closed the socket after the app went away, so it leaks"
        );
    }

    fn quick_limits() -> TcpLimits {
        TcpLimits {
            connect: StdDuration::from_millis(300),
            keepalive: StdDuration::from_secs(60),
            orphan_linger: StdDuration::from_millis(300),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connect_nobody_answers_fails_instead_of_hanging() {
        let (_inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, _outbound_rx) = mpsc::channel::<Vec<u8>>(256);
        let stack = spawn_with_limits(
            "198.18.0.1",
            "fc00::1",
            1400,
            inbound_rx,
            outbound_tx,
            quick_limits(),
        )
        .expect("netstack should start");

        let dst: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let outcome = tokio::time::timeout(StdDuration::from_secs(5), stack.open_tcp(dst))
            .await
            .expect("a connect that is never answered must fail, not hang");

        match outcome {
            Ok(_) => panic!("nothing answered, so the connect cannot succeed"),
            Err(error) => assert!(error.to_string().contains("timed out"), "{error}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_orphan_whose_far_end_never_closes_is_reset() {
        let local = Ipv4Addr::new(198, 18, 0, 1);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let remote_port = 80u16;

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);
        let stack = spawn_with_limits(
            "198.18.0.1",
            "fc00::1",
            1400,
            inbound_rx,
            outbound_tx,
            quick_limits(),
        )
        .expect("netstack should start");

        let dst = SocketAddr::new(IpAddr::V4(remote), remote_port);
        let connect = {
            let stack = stack.clone();
            tokio::spawn(async move { stack.open_tcp(dst).await })
        };

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);
        let (client_port, client_seq) = loop {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .expect("the netstack should emit a syn")
                .expect("outbound channel stays open");
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.dst_port == remote_port && seg.flags & 0x02 != 0 && seg.flags & 0x10 == 0 {
                    break (seg.src_port, seg.seq);
                }
            }
        };

        let syn_ack = build_tcp(
            (remote, remote_port),
            (local, client_port),
            5000,
            client_seq.wrapping_add(1),
            0x12,
        );
        inbound_tx
            .send(syn_ack)
            .await
            .expect("inbound accepts the syn-ack");

        let conn = tokio::time::timeout(StdDuration::from_secs(5), connect)
            .await
            .expect("the connect call should finish")
            .expect("the connect task should not panic")
            .expect("the connection should be established");
        drop(conn);

        let fin_seq = loop {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .expect("the netstack should send a fin")
                .expect("outbound channel stays open");
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.flags & 0x01 != 0 {
                    break seg.seq;
                }
            }
        };
        let ack = build_tcp(
            (remote, remote_port),
            (local, client_port),
            5001,
            fin_seq.wrapping_add(1),
            0x10,
        );
        inbound_tx.send(ack).await.expect("inbound accepts the ack");

        let mut saw_reset = false;
        while let Ok(Some(pkt)) = tokio::time::timeout_at(deadline, outbound_rx.recv()).await {
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.flags & 0x04 != 0 {
                    saw_reset = true;
                    break;
                }
            }
        }
        assert!(
            saw_reset,
            "an orphaned connection whose far end never closes must be reset, not kept"
        );
    }

    #[tokio::test]
    async fn an_address_assigned_for_one_family_keeps_the_other() {
        let mut device = StackDevice::new(1400);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        apply_addrs(
            &mut iface,
            Some(("172.16.0.2".parse().unwrap(), 32)),
            Some(("2606:4700:110:8a36::1".parse().unwrap(), 128)),
        );
        let mut stack = NetStack {
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            tcp_conns: HashMap::new(),
            udp_conns: HashMap::new(),
            tcp_ids_scratch: Vec::new(),
            udp_ids_scratch: Vec::new(),
            next_id: 0,
            next_port: 40000,
            data_in_tx: mpsc::channel(1).0,
            tcp_limits: TcpLimits::from_env(),
            base_mtu: 1400,
            pmtu_probe_at: None,
            pmtu_recovered_at: None,
            pmtu_backoff: PMTU_INITIAL_RECOVERY,
        };

        handle_cmd(
            &mut stack,
            Cmd::SetAddrs {
                v4: Some(("172.16.0.9".parse().unwrap(), 32)),
                v6: None,
            },
        );
        handle_cmd(
            &mut stack,
            Cmd::SetAddrs {
                v4: None,
                v6: Some(("2606:4700:110:8a36::9".parse().unwrap(), 128)),
            },
        );

        let (v4, v6) = current_addrs(&stack.iface);
        assert_eq!(v4.map(|(ip, _)| ip), Some("172.16.0.9".parse().unwrap()));
        assert_eq!(
            v6.map(|(ip, _)| ip),
            Some("2606:4700:110:8a36::9".parse().unwrap())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_tx_drops_instead_of_blocking_when_outbound_is_full() {
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(2);
        let mut stack = NetStack {
            iface: {
                let mut device = StackDevice::new(1400);
                let config = Config::new(HardwareAddress::Ip);
                Interface::new(config, &mut device, Instant::now())
            },
            device: StackDevice::new(1400),
            sockets: SocketSet::new(Vec::new()),
            tcp_conns: HashMap::new(),
            udp_conns: HashMap::new(),
            tcp_ids_scratch: Vec::new(),
            udp_ids_scratch: Vec::new(),
            next_id: 0,
            next_port: 40000,
            data_in_tx: mpsc::channel(1).0,
            tcp_limits: TcpLimits::from_env(),
            base_mtu: 1400,
            pmtu_probe_at: None,
            pmtu_recovered_at: None,
            pmtu_backoff: PMTU_INITIAL_RECOVERY,
        };

        for _ in 0..10 {
            stack.device.tx.push_back(vec![1, 2, 3]);
        }

        let dropped = flush_tx(&mut stack, &outbound_tx);

        assert!(stack.device.tx.is_empty(), "the tx queue must be drained");
        assert_eq!(
            dropped, 8,
            "everything past the channel capacity is dropped"
        );
        assert_eq!(outbound_rx.len(), 2, "the channel keeps what fits");
    }

    fn bound_udp(port: u16) -> udp::Socket<'static> {
        let rx = udp::PacketBuffer::new(Vec::new(), Vec::new());
        let tx = udp::PacketBuffer::new(Vec::new(), Vec::new());
        let mut sock = udp::Socket::new(rx, tx);
        sock.bind(port).expect("udp bind");
        sock
    }

    #[test]
    fn alloc_unused_port_skips_occupied_wraps_around_and_detects_exhaustion() {
        let mut device = StackDevice::new(1400);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        apply_addrs(&mut iface, Some((Ipv4Addr::new(198, 18, 0, 1), 32)), None);

        let mut sockets = SocketSet::new(Vec::new());
        let mut tcp_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(Vec::new()),
            tcp::SocketBuffer::new(Vec::new()),
        );
        tcp_sock
            .connect(
                iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 80),
                EPHEMERAL_PORT_MAX,
            )
            .expect("tcp connect");
        sockets.add(tcp_sock);
        sockets.add(bound_udp(EPHEMERAL_PORT_MIN));

        let mut next_port = EPHEMERAL_PORT_MAX - 1;
        assert_eq!(
            alloc_unused_port(&mut next_port, &sockets),
            Some(EPHEMERAL_PORT_MAX - 1)
        );
        // EPHEMERAL_PORT_MAX (TCP) and EPHEMERAL_PORT_MIN (UDP) are occupied; wraps to MIN + 1.
        assert_eq!(
            alloc_unused_port(&mut next_port, &sockets),
            Some(EPHEMERAL_PORT_MIN + 1)
        );
        assert_eq!(next_port, EPHEMERAL_PORT_MIN + 2);

        let mut full = SocketSet::new(Vec::with_capacity(EPHEMERAL_PORT_COUNT));
        for port in EPHEMERAL_PORT_MIN..=EPHEMERAL_PORT_MAX {
            full.add(bound_udp(port));
        }
        let mut exhausted_cursor = EPHEMERAL_PORT_MIN;
        assert_eq!(alloc_unused_port(&mut exhausted_cursor, &full), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saturated_tcp_uploader_does_not_block_concurrent_udp_traffic() {
        let local = Ipv4Addr::new(198, 18, 0, 1);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let remote_port = 443u16;

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let dst = SocketAddr::new(IpAddr::V4(remote), remote_port);
        let connect = {
            let stack = stack.clone();
            tokio::spawn(async move {
                stack
                    .open_tcp_sized(dst, Some(64 * 1024), Some(32 * 1024))
                    .await
            })
        };

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);
        let (client_port, client_seq) = loop {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.dst_port == remote_port && seg.flags & 0x02 != 0 && seg.flags & 0x10 == 0 {
                    break (seg.src_port, seg.seq);
                }
            }
        };

        let syn_ack = build_tcp(
            (remote, remote_port),
            (local, client_port),
            5000,
            client_seq.wrapping_add(1),
            0x12,
        );
        inbound_tx.send(syn_ack).await.unwrap();

        let tcp_conn = tokio::time::timeout(StdDuration::from_secs(5), connect)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let flood = tokio::spawn(async move {
            let chunk = vec![0xaa; 32 * 1024];
            for _ in 0..8 {
                if tcp_conn.send(chunk.clone()).await.is_err() {
                    break;
                }
            }
        });

        tokio::time::sleep(StdDuration::from_millis(40)).await;

        let udp = stack.open_udp().await.unwrap();
        let dns_dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        udp.send_to(dns_dst, b"dns-query".to_vec()).await.unwrap();

        let udp_deadline = tokio::time::Instant::now() + StdDuration::from_secs(2);
        let mut saw_udp = false;
        while let Ok(Some(pkt)) = tokio::time::timeout_at(udp_deadline, outbound_rx.recv()).await {
            if pkt.len() >= 28 && pkt[0] >> 4 == 4 && pkt[9] == 17 && pkt[16..20] == [1, 1, 1, 1] {
                saw_udp = true;
                break;
            }
        }
        assert!(
            saw_udp,
            "UDP/DNS must not be head-of-line blocked by a stalled TCP uploader"
        );
        flood.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_netstack_unblocks_stalled_tcp_send() {
        let local = Ipv4Addr::new(198, 18, 0, 1);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let remote_port = 443u16;

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let dst = SocketAddr::new(IpAddr::V4(remote), remote_port);
        let connect = {
            let stack = stack.clone();
            tokio::spawn(async move {
                stack
                    .open_tcp_sized(dst, Some(64 * 1024), Some(32 * 1024))
                    .await
            })
        };

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);
        let (client_port, client_seq) = loop {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.dst_port == remote_port && seg.flags & 0x02 != 0 && seg.flags & 0x10 == 0 {
                    break (seg.src_port, seg.seq);
                }
            }
        };

        inbound_tx
            .send(build_tcp(
                (remote, remote_port),
                (local, client_port),
                5000,
                client_seq.wrapping_add(1),
                0x12,
            ))
            .await
            .unwrap();

        let tcp_conn = tokio::time::timeout(StdDuration::from_secs(5), connect)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let stalled = tokio::spawn(async move {
            let chunk = vec![0xbb; 32 * 1024];
            for _ in 0..8 {
                tcp_conn.send(chunk.clone()).await?;
            }
            Ok::<(), AetherError>(())
        });

        tokio::time::sleep(StdDuration::from_millis(50)).await;
        // Shut down the netstack while the uploader is blocked on tx_budget permits.
        drop(inbound_tx);
        drop(stack);

        let outcome = tokio::time::timeout(StdDuration::from_secs(2), stalled)
            .await
            .expect("stalled send must wake up when netstack exits")
            .unwrap();
        assert!(outcome.is_err(), "send must return Closed error");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_burst_past_socket_buffer_is_deferred_without_silent_drops() {
        let (_inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(2048);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let udp = stack
            .open_udp_sized(Some(16 * 1024), Some(16))
            .await
            .unwrap();
        let dst: SocketAddr = "1.1.1.1:5353".parse().unwrap();

        let total = 40usize;
        for i in 0..total {
            let mut payload = vec![0u8; 1024];
            payload[0] = i as u8;
            udp.send_to(dst, payload).await.unwrap();
        }

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(3);
        while received.len() < total {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .expect("all burst UDP packets must be emitted without silent drops")
                .unwrap();
            if pkt.len() >= 28 + 1024 && pkt[9] == 17 {
                received.push(pkt[28]);
            }
        }
        let expected: Vec<u8> = (0..total as u8).collect();
        assert_eq!(received, expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unaddressable_udp_packet_does_not_stall_valid_packets() {
        let (_inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let udp = stack
            .open_udp_sized(Some(2048), Some(2))
            .await
            .unwrap();
        let bad_dst: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let good_dst: SocketAddr = "1.1.1.1:5353".parse().unwrap();

        udp.send_to(bad_dst, b"bad-1".to_vec()).await.unwrap();
        udp.send_to(good_dst, b"ok-1".to_vec()).await.unwrap();

        for _ in 0..4 {
            udp.send_to(good_dst, vec![0x11; 512]).await.unwrap();
        }
        udp.send_to(bad_dst, b"bad-2".to_vec()).await.unwrap();
        udp.send_to(good_dst, vec![0x22; 4096]).await.unwrap();
        udp.send_to(good_dst, b"ok-2".to_vec()).await.unwrap();

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(3);
        let (mut saw_first, mut saw_second) = (false, false);
        while !(saw_first && saw_second) {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .expect("valid UDP packets must not be blocked by 0.0.0.0:0 or oversized payloads")
                .unwrap();
            if pkt.len() >= 28 && pkt[9] == 17 {
                let payload = &pkt[28..];
                if payload == b"ok-1" {
                    saw_first = true;
                } else if payload == b"ok-2" {
                    saw_second = true;
                }
            }
        }
    }

    #[test]
    fn tcp_socket_uses_cubic_congestion_control_by_default() {
        let sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        assert_eq!(sock.congestion_control(), tcp::CongestionControl::Cubic);
    }

    #[test]
    fn extract_icmp_ptb_mtu_validates_v4_v6_and_rejects_spoofed_or_undersized() {
        let local_v4 = Ipv4Addr::new(172, 16, 0, 2);
        let remote_v4 = Ipv4Addr::new(1, 1, 1, 1);
        let mut orig_v4 = vec![0u8; 1400];
        orig_v4[0] = 0x45;
        orig_v4[2..4].copy_from_slice(&1400u16.to_be_bytes());
        orig_v4[9] = 6;
        orig_v4[12..16].copy_from_slice(&local_v4.octets());
        orig_v4[16..20].copy_from_slice(&remote_v4.octets());

        let mut ptb4 = vec![0u8; 20 + 8 + 28];
        ptb4[0] = 0x45;
        ptb4[9] = 1;
        ptb4[12..16].copy_from_slice(&remote_v4.octets());
        ptb4[16..20].copy_from_slice(&local_v4.octets());
        ptb4[20] = 3;
        ptb4[21] = 4;
        ptb4[26..28].copy_from_slice(&1220u16.to_be_bytes());
        ptb4[28..].copy_from_slice(&orig_v4[..28]);

        assert_eq!(extract_icmp_ptb_mtu(&ptb4, Some(local_v4), None), Some(1220));
        // Wrong local IP (spoofed/unrelated destination) must be ignored.
        assert_eq!(
            extract_icmp_ptb_mtu(&ptb4, Some(Ipv4Addr::new(172, 16, 0, 99)), None),
            None
        );
        // Undersized MTU below 576 must be ignored.
        let mut tiny4 = ptb4.clone();
        tiny4[26..28].copy_from_slice(&200u16.to_be_bytes());
        assert_eq!(extract_icmp_ptb_mtu(&tiny4, Some(local_v4), None), None);

        let local_v6: Ipv6Addr = "fd00::2".parse().unwrap();
        let remote_v6: Ipv6Addr = "2606:4700::1".parse().unwrap();
        let mut orig_v6 = vec![0u8; 48];
        orig_v6[0] = 0x60;
        orig_v6[6] = 6;
        orig_v6[8..24].copy_from_slice(&local_v6.octets());
        orig_v6[24..40].copy_from_slice(&remote_v6.octets());

        let mut ptb6 = vec![0u8; 40 + 8 + 48];
        ptb6[0] = 0x60;
        ptb6[6] = 58;
        ptb6[8..24].copy_from_slice(&remote_v6.octets());
        ptb6[24..40].copy_from_slice(&local_v6.octets());
        ptb6[40] = 2;
        ptb6[41] = 0;
        ptb6[44..48].copy_from_slice(&1280u32.to_be_bytes());
        ptb6[48..].copy_from_slice(&orig_v6);

        assert_eq!(extract_icmp_ptb_mtu(&ptb6, None, Some(local_v6)), Some(1280));
        let mut tiny6 = ptb6.clone();
        tiny6[44..48].copy_from_slice(&1200u32.to_be_bytes());
        assert_eq!(extract_icmp_ptb_mtu(&tiny6, None, Some(local_v6)), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn icmp_ptb_dynamically_clamps_established_tcp_segment_size() {
        let local = Ipv4Addr::new(198, 18, 0, 1);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let remote_port = 443u16;

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);

        let stack = spawn("198.18.0.1", "fc00::1", 1400, inbound_rx, outbound_tx)
            .expect("netstack should start");

        let dst = SocketAddr::new(IpAddr::V4(remote), remote_port);
        let connect = {
            let stack = stack.clone();
            tokio::spawn(async move {
                stack
                    .open_tcp_sized(dst, Some(64 * 1024), Some(64 * 1024))
                    .await
            })
        };

        let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);
        let (client_port, client_seq) = loop {
            let pkt = tokio::time::timeout_at(deadline, outbound_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let Some(seg) = parse_tcp(&pkt) {
                if seg.dst_port == remote_port && seg.flags & 0x02 != 0 && seg.flags & 0x10 == 0 {
                    break (seg.src_port, seg.seq);
                }
            }
        };

        // Build a SYN-ACK advertising MSS=1460 so effective_mss is bounded by our local interface MTU.
        let syn_ack = {
            let mut tcp = vec![0u8; 24];
            tcp[0..2].copy_from_slice(&remote_port.to_be_bytes());
            tcp[2..4].copy_from_slice(&client_port.to_be_bytes());
            tcp[4..8].copy_from_slice(&5000u32.to_be_bytes());
            tcp[8..12].copy_from_slice(&client_seq.wrapping_add(1).to_be_bytes());
            tcp[12] = 6 << 4; // 24-byte header (20 + 4-byte MSS option)
            tcp[13] = 0x12; // SYN+ACK
            tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
            tcp[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS = 1460
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&remote.octets());
            pseudo.extend_from_slice(&local.octets());
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            pseudo.extend_from_slice(&tcp);
            let tcp_sum = checksum16(&pseudo, 0);
            tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());
            let total = 20 + tcp.len();
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&remote.octets());
            ip[16..20].copy_from_slice(&local.octets());
            let ip_sum = checksum16(&ip, 0);
            ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            ip.extend_from_slice(&tcp);
            ip
        };
        inbound_tx.send(syn_ack).await.unwrap();

        let tcp_conn = tokio::time::timeout(StdDuration::from_secs(5), connect)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // Helper: drain `len` TCP payload bytes while ACKing each segment like a real TCP peer,
        // returning the maximum IP packet length emitted for data segments in this phase.
        async fn pump_and_ack(
            inbound_tx: &mpsc::Sender<Vec<u8>>,
            outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
            local: (Ipv4Addr, u16),
            remote: (Ipv4Addr, u16),
            seq_end: &mut u32,
            target_bytes: u32,
        ) -> usize {
            let target = seq_end.wrapping_add(target_bytes);
            let mut max_len = 0usize;
            let dl = tokio::time::Instant::now() + StdDuration::from_secs(3);
            while *seq_end != target {
                let pkt = tokio::time::timeout_at(dl, outbound_rx.recv())
                    .await
                    .expect("expected TCP data segment before timeout")
                    .unwrap();
                if pkt.len() > 40 && pkt[0] >> 4 == 4 && pkt[9] == 6 {
                    if let Some(seg) = parse_tcp(&pkt) {
                        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                        let tcp_hdr_len = ((pkt[ihl + 12] >> 4) as usize) * 4;
                        let payload_len = pkt.len().saturating_sub(ihl + tcp_hdr_len) as u32;
                        if payload_len > 0 {
                            max_len = max_len.max(pkt.len());
                            let end = seg.seq.wrapping_add(payload_len);
                            if end.wrapping_sub(*seq_end) < 0x8000_0000 {
                                *seq_end = end;
                            }
                            inbound_tx
                                .send(build_tcp(remote, local, 5001, *seq_end, 0x10))
                                .await
                                .unwrap();
                        }
                    }
                }
            }
            max_len
        }

        let mut seq_end = client_seq.wrapping_add(1);

        // Phase 1: Baseline MTU=1400 emits full 1400B IP packets (> 1180B).
        tcp_conn.send(vec![0x11; 4096]).await.unwrap();
        let max_phase1 = pump_and_ack(
            &inbound_tx,
            &mut outbound_rx,
            (local, client_port),
            (remote, remote_port),
            &mut seq_end,
            4096,
        )
        .await;
        assert!(
            max_phase1 > 1180 && max_phase1 <= 1400,
            "baseline 1400B MTU should emit segments > 1180B (got max {max_phase1}B)"
        );

        // Phase 2: Inject an RFC 1191 ICMPv4 PTB lowering MTU from 1400 -> 1180 while live.
        let mut ptb = vec![0u8; 20 + 8 + 28];
        let ptb_len = ptb.len() as u16;
        ptb[0] = 0x45;
        ptb[2..4].copy_from_slice(&ptb_len.to_be_bytes());
        ptb[8] = 64;
        ptb[9] = 1;
        ptb[12..16].copy_from_slice(&remote.octets());
        ptb[16..20].copy_from_slice(&local.octets());
        ptb[20] = 3;
        ptb[21] = 4;
        ptb[26..28].copy_from_slice(&1180u16.to_be_bytes());
        ptb[28] = 0x45;
        ptb[37] = 6;
        ptb[40..44].copy_from_slice(&local.octets());
        ptb[44..48].copy_from_slice(&remote.octets());
        inbound_tx.send(ptb).await.unwrap();
        // Barrier: biased select drains inbound_rx before cmd_rx, so open_udp returns only after PTB ran.
        let _barrier1 = stack.open_udp().await.unwrap();

        tcp_conn.send(vec![0x5a; 4096]).await.unwrap();
        let max_phase2 = pump_and_ack(
            &inbound_tx,
            &mut outbound_rx,
            (local, client_port),
            (remote, remote_port),
            &mut seq_end,
            4096,
        )
        .await;
        assert!(
            max_phase2 <= 1180 && max_phase2 > 1000,
            "PTB-clamped MTU 1180B must bound every TCP segment <= 1180B (got max {max_phase2}B)"
        );

        // Phase 3: Explicit SetMtu(1340) grows segments on the same live TCP socket.
        stack.set_mtu(1340).await.unwrap();
        let _barrier2 = stack.open_udp().await.unwrap();
        tcp_conn.send(vec![0x7b; 4096]).await.unwrap();
        let max_phase3 = pump_and_ack(
            &inbound_tx,
            &mut outbound_rx,
            (local, client_port),
            (remote, remote_port),
            &mut seq_end,
            4096,
        )
        .await;
        assert!(
            max_phase3 > 1180 && max_phase3 <= 1340,
            "TCP segment should grow up to new 1340B MTU after SetMtu (got max {max_phase3}B)"
        );
    }
}
