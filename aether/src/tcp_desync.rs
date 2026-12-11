//! Unprivileged TCP Out-Of-Band (`MSG_OOB`) and TLS ClientHello record desync
//! (`--tcp-oob`, `--tls-record-merge`, `--tls-0len`) for MASQUE HTTP/2 and WARP API
//! TLS handshakes.
//!
//! All three mechanisms are opt-in and inert when unset:
//! - `--tls-record-merge`: splits a TLS ClientHello Handshake record at byte 1 and
//!   the SNI midpoint into multiple valid TLS Handshake records coalesced into a
//!   single TCP write (0 ms delay).
//! - `--tls-0len`: prepends a 5-byte zero-length TLS Handshake record
//!   (`16 <ver> 00 00`) coalesced ahead of the ClientHello in the same TCP write.
//!   Note: RFC 8446 section 5.1 forbids zero-length Handshake fragments; keep opt-in.
//! - `--tcp-oob <spec>`: appends one urgent byte (`MSG_OOB`) to leading TCP writes
//!   (without root/Admin privileges) and waits for peer ACK before any second+
//!   urgent write so the peer's single TCP urgent mark is never overwritten.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;

use crate::error::{AetherError, Result};

const ACK_POLL_INTERVAL: Duration = Duration::from_millis(10);
const ACK_WAIT_DEADLINE: Duration = Duration::from_secs(2);
const FALLBACK_OOB_SPLIT_OFFSET: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobStep {
    Byte(u8),
    Passthrough,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpDesyncConfig {
    pub oob: Vec<OobStep>,
    pub tls_record_merge: bool,
    pub tls_0len: bool,
}

impl TcpDesyncConfig {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn from_env() -> Result<Self> {
        let oob = match crate::settings::var("AETHER_TCP_OOB") {
            Ok(raw) if !raw.trim().is_empty() => parse_oob_spec(&raw)?,
            _ => Vec::new(),
        };
        let tls_record_merge = crate::settings::flag("AETHER_TLS_RECORD_MERGE");
        let tls_0len = crate::settings::flag("AETHER_TLS_0LEN");
        Ok(Self {
            oob,
            tls_record_merge,
            tls_0len,
        })
    }

    /// Reads desync settings for a specific TCP dial path.
    /// When dialing through an upstream proxy (`direct_tcp == false`), TCP `MSG_OOB`
    /// is suppressed so the local proxy tunnel is never corrupted, while TLS record
    /// shaping (`--tls-record-merge`, `--tls-0len`) remains active.
    pub fn from_env_for_path(direct_tcp: bool) -> Self {
        let mut cfg = Self::from_env().unwrap_or_default();
        if !direct_tcp {
            cfg.oob.clear();
        }
        cfg
    }

    pub fn is_active(&self) -> bool {
        !self.oob.is_empty() || self.tls_record_merge || self.tls_0len
    }
}

/// Validates `--tcp-oob` eagerly at startup so malformed specs fail before dialing.
pub fn check_config() -> Result<()> {
    let _ = TcpDesyncConfig::from_env()?;
    Ok(())
}

/// Parses a comma-separated `--tcp-oob` specification such as `"0"`, `"0,32"`, or `"0,_,12"`.
pub fn parse_oob_spec(raw: &str) -> Result<Vec<OobStep>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AetherError::Other(
            "invalid --tcp-oob '': expected comma-separated bytes 0..=255 or '_'".to_string(),
        ));
    }
    let mut steps = Vec::new();
    let mut has_byte = false;
    for part in trimmed.split(',') {
        let token = part.trim();
        if token == "_" {
            steps.push(OobStep::Passthrough);
            continue;
        }
        let byte: u8 = token.parse().map_err(|_| {
            AetherError::Other(format!(
                "invalid --tcp-oob token '{token}': expected integer 0..=255 or '_'"
            ))
        })?;
        has_byte = true;
        steps.push(OobStep::Byte(byte));
    }
    if !has_byte {
        return Err(AetherError::Other(format!(
            "invalid --tcp-oob '{trimmed}': at least one byte value 0..=255 is required"
        )));
    }
    Ok(steps)
}

/// Transforms a TLS ClientHello record according to `tls_0len` and `tls_record_merge`,
/// coalescing all emitted TLS records into a single buffer for one TCP write.
/// Returns `None` if neither flag is set or `buf` is not a complete TLS ClientHello record.
pub fn shape_client_hello(buf: &[u8], tls_0len: bool, tls_record_merge: bool) -> Option<Vec<u8>> {
    if (!tls_0len && !tls_record_merge) || buf.len() <= 5 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let record_end = 5usize.checked_add(payload_len)?;
    if payload_len == 0 || record_end > buf.len() {
        return None;
    }

    let hdr = &buf[..3];
    let payload = &buf[5..record_end];
    let trailing = &buf[record_end..];

    let mut out = Vec::with_capacity(buf.len() + 20);
    if tls_0len {
        out.extend_from_slice(hdr);
        out.extend_from_slice(&[0x00, 0x00]);
    }

    if tls_record_merge {
        let mut cuts = Vec::with_capacity(2);
        if payload.len() > 1 {
            cuts.push(1usize);
        }
        if let Some((start, end)) = crate::fragment::sni_host_range(&buf[..record_end]) {
            let sni_mid = (start + (end - start) / 2).saturating_sub(5);
            if sni_mid > 1 && sni_mid < payload.len() {
                cuts.push(sni_mid);
            }
        } else if payload.len() > 2 {
            let mid = payload.len() / 2;
            if mid > 1 {
                cuts.push(mid);
            }
        }
        let mut prev = 0usize;
        for cut in cuts {
            if cut > prev && cut < payload.len() {
                write_tls_record(&mut out, hdr, &payload[prev..cut]);
                prev = cut;
            }
        }
        write_tls_record(&mut out, hdr, &payload[prev..]);
    } else {
        out.extend_from_slice(&buf[..record_end]);
    }

    out.extend_from_slice(trailing);
    Some(out)
}

fn write_tls_record(out: &mut Vec<u8>, hdr: &[u8], chunk: &[u8]) {
    let mut offset = 0usize;
    while offset < chunk.len() {
        let take = (chunk.len() - offset).min(16384);
        out.extend_from_slice(hdr);
        out.extend_from_slice(&(take as u16).to_be_bytes());
        out.extend_from_slice(&chunk[offset..offset + take]);
        offset += take;
    }
}

/// Splits a TLS ClientHello at the SNI midpoint (falling back to byte 24) so a
/// standalone `--tcp-oob` urgent write desynchronizes DPI right across the SNI.
pub fn split_client_hello_for_oob(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() <= 6 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let split = match crate::fragment::sni_host_range(buf) {
        Some((start, end)) if end > start + 1 => start + (end - start) / 2,
        _ => FALLBACK_OOB_SPLIT_OFFSET.min(buf.len() / 2),
    };
    if split == 0 || split >= buf.len() {
        return None;
    }
    Some(buf.split_at(split))
}

struct OutChunk {
    data: Vec<u8>,
    oob: Option<u8>,
    written: usize,
}

struct PendingDesync {
    chunks: VecDeque<OutChunk>,
    original_len: usize,
}

/// Innermost TCP stream wrapper applying optional TLS ClientHello record shaping
/// (`--tls-0len`, `--tls-record-merge`) and unprivileged TCP `MSG_OOB` urgent
/// bytes (`--tcp-oob`) during the initial handshake, then becoming a zero-overhead
/// pass-through once the handshake writes complete or the peer responds.
pub struct TcpDesyncStream {
    inner: TcpStream,
    cfg: TcpDesyncConfig,
    active: bool,
    hello_shaped: bool,
    oob_idx: usize,
    urgent_sent: bool,
    bytes_sent: u64,
    pending: Option<PendingDesync>,
    ack_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    ack_deadline: Option<tokio::time::Instant>,
}

impl TcpDesyncStream {
    pub fn new(inner: TcpStream, cfg: TcpDesyncConfig) -> Self {
        let active = cfg.is_active();
        Self {
            inner,
            cfg,
            active,
            hello_shaped: false,
            oob_idx: 0,
            urgent_sent: false,
            bytes_sent: 0,
            pending: None,
            ack_sleep: None,
            ack_deadline: None,
        }
    }

    fn enqueue_write(&mut self, buf: &[u8]) -> bool {
        let mut chunks = VecDeque::new();

        let shaped = if !self.hello_shaped && (self.cfg.tls_0len || self.cfg.tls_record_merge) {
            shape_client_hello(buf, self.cfg.tls_0len, self.cfg.tls_record_merge)
        } else {
            None
        };

        if let Some(shaped_bytes) = shaped {
            self.hello_shaped = true;
            if let Some(&step) = self.cfg.oob.get(self.oob_idx) {
                self.oob_idx = self.cfg.oob.len();
                if let OobStep::Byte(b) = step {
                    chunks.push_back(OutChunk {
                        data: Vec::new(),
                        oob: Some(b),
                        written: 0,
                    });
                }
            }
            chunks.push_back(OutChunk {
                data: shaped_bytes,
                oob: None,
                written: 0,
            });
            self.pending = Some(PendingDesync {
                chunks,
                original_len: buf.len(),
            });
            return true;
        }

        if self.oob_idx < self.cfg.oob.len() {
            if !self.hello_shaped && self.oob_idx == 0 {
                if let Some((head, tail)) = split_client_hello_for_oob(buf) {
                    self.hello_shaped = true;
                    let step0 = self.cfg.oob[0];
                    let step1 = self.cfg.oob.get(1).copied();
                    self.oob_idx = self.cfg.oob.len();
                    chunks.push_back(OutChunk {
                        data: head.to_vec(),
                        oob: match step0 {
                            OobStep::Byte(b) => Some(b),
                            OobStep::Passthrough => None,
                        },
                        written: 0,
                    });
                    chunks.push_back(OutChunk {
                        data: tail.to_vec(),
                        oob: match step1 {
                            Some(OobStep::Byte(b)) => Some(b),
                            _ => None,
                        },
                        written: 0,
                    });
                    self.pending = Some(PendingDesync {
                        chunks,
                        original_len: buf.len(),
                    });
                    return true;
                }
            }

            let step = self.cfg.oob[self.oob_idx];
            self.oob_idx += 1;
            if let OobStep::Byte(b) = step {
                chunks.push_back(OutChunk {
                    data: buf.to_vec(),
                    oob: Some(b),
                    written: 0,
                });
                self.pending = Some(PendingDesync {
                    chunks,
                    original_len: buf.len(),
                });
                return true;
            }
        }

        false
    }

    fn maybe_deactivate(&mut self) {
        let oob_done = self.oob_idx >= self.cfg.oob.len();
        let tls_done = (!self.cfg.tls_0len && !self.cfg.tls_record_merge) || self.hello_shaped;
        if oob_done && tls_done && self.pending.is_none() {
            self.active = false;
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            let next_oob = match self.pending.as_ref().and_then(|p| p.chunks.front()) {
                Some(chunk) => chunk.oob,
                None => {
                    let original_len = self.pending.take().map_or(0, |p| p.original_len);
                    self.maybe_deactivate();
                    return Poll::Ready(Ok(original_len));
                }
            };

            if let Some(oob_byte) = next_oob {
                if self.urgent_sent {
                    let deadline = *self
                        .ack_deadline
                        .get_or_insert_with(|| tokio::time::Instant::now() + ACK_WAIT_DEADLINE);
                    if tokio::time::Instant::now() < deadline
                        && !peer_acked_all(&self.inner, self.bytes_sent)
                    {
                        let sleep = self
                            .ack_sleep
                            .get_or_insert_with(|| Box::pin(tokio::time::sleep(ACK_POLL_INTERVAL)));
                        match sleep.as_mut().poll(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(()) => {
                                self.ack_sleep = None;
                                continue;
                            }
                        }
                    }
                    self.ack_sleep = None;
                    self.ack_deadline = None;
                }

                let mut frame = {
                    let chunk = match self.pending.as_ref().and_then(|p| p.chunks.front()) {
                        Some(c) => c,
                        None => continue,
                    };
                    let mut v = Vec::with_capacity(chunk.data.len() + 1);
                    v.extend_from_slice(&chunk.data);
                    v.push(oob_byte);
                    v
                };

                match send_oob_nonblocking(&self.inner, &frame) {
                    Ok(n) => {
                        self.urgent_sent = true;
                        self.bytes_sent = self.bytes_sent.saturating_add(n as u64);
                        if let Some(p) = self.pending.as_mut() {
                            p.chunks.pop_front();
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match self.inner.poll_write_ready(cx) {
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(err)) => {
                                self.pending = None;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    Err(e) if is_oob_unsupported(&e) => {
                        log::debug!("tcp_desync: MSG_OOB unsupported on socket ({e}); falling back to normal write");
                        frame.pop();
                        if let Some(chunk) = self.pending.as_mut().and_then(|p| p.chunks.front_mut())
                        {
                            chunk.oob = None;
                            if chunk.data.is_empty() {
                                if let Some(p) = self.pending.as_mut() {
                                    p.chunks.pop_front();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        self.pending = None;
                        return Poll::Ready(Err(e));
                    }
                }
            } else {
                let Some(pending) = self.pending.as_mut() else {
                    return Poll::Ready(Ok(0));
                };
                let Some(chunk) = pending.chunks.front_mut() else {
                    continue;
                };
                if chunk.written >= chunk.data.len() {
                    pending.chunks.pop_front();
                    continue;
                }
                match Pin::new(&mut self.inner).poll_write(cx, &chunk.data[chunk.written..]) {
                    Poll::Ready(Ok(0)) => {
                        self.pending = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tcp_desync: zero-byte write on underlying stream",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        chunk.written += n;
                        self.bytes_sent = self.bytes_sent.saturating_add(n as u64);
                        if chunk.written >= chunk.data.len() {
                            pending.chunks.pop_front();
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        self.pending = None;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

impl AsyncRead for TcpDesyncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending.is_none() {
            this.active = false;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpDesyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.pending.is_some() {
            return this.poll_drain_pending(cx);
        }

        if buf.is_empty() || !this.active {
            return match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    this.bytes_sent = this.bytes_sent.saturating_add(n as u64);
                    Poll::Ready(Ok(n))
                }
                other => other,
            };
        }

        if this.enqueue_write(buf) {
            return this.poll_drain_pending(cx);
        }

        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.bytes_sent = this.bytes_sent.saturating_add(n as u64);
                this.maybe_deactivate();
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending.is_some() {
            match this.poll_drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(unix)]
fn send_oob_nonblocking(tcp: &TcpStream, data: &[u8]) -> io::Result<usize> {
    use std::os::unix::io::AsRawFd;

    if data.is_empty() {
        return Ok(0);
    }
    let fd = tcp.as_raw_fd();
    tcp.try_io(Interest::WRITABLE, || {
        // SAFETY: `fd` is a live TCP socket owned by `tcp`, and `data` is a valid
        // readable byte slice for the duration of this non-blocking `send(2)` call.
        let rc = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_OOB) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let sent = rc as usize;
        if sent != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short TCP OOB urgent write ({sent}/{} bytes)", data.len()),
            ));
        }
        Ok(sent)
    })
}

#[cfg(windows)]
fn send_oob_nonblocking(tcp: &TcpStream, data: &[u8]) -> io::Result<usize> {
    use std::os::windows::io::AsRawSocket;

    const MSG_OOB: i32 = 0x1;
    const SOCKET_ERROR: i32 = -1;
    const WSAEWOULDBLOCK: i32 = 10035;

    #[link(name = "ws2_32")]
    extern "system" {
        fn send(s: usize, buf: *const i8, len: i32, flags: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    if data.is_empty() {
        return Ok(0);
    }
    let len = i32::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TCP OOB payload too large"))?;
    let sock = tcp.as_raw_socket() as usize;
    tcp.try_io(Interest::WRITABLE, || {
        // SAFETY: `sock` is a live Winsock TCP socket owned by `tcp`, and `data` is a
        // valid readable buffer of `len` bytes for the duration of this non-blocking call.
        let rc = unsafe { send(sock, data.as_ptr().cast(), len, MSG_OOB) };
        if rc == SOCKET_ERROR {
            // SAFETY: Thread-local Winsock error query immediately after `SOCKET_ERROR`.
            let code = unsafe { WSAGetLastError() };
            return if code == WSAEWOULDBLOCK {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            } else {
                Err(io::Error::from_raw_os_error(code))
            };
        }
        let sent = rc as usize;
        if sent != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short TCP OOB urgent write ({sent}/{} bytes)", data.len()),
            ));
        }
        Ok(sent)
    })
}

#[cfg(not(any(unix, windows)))]
fn send_oob_nonblocking(_tcp: &TcpStream, _data: &[u8]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "MSG_OOB unsupported on this platform",
    ))
}

fn is_oob_unsupported(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error()
            .is_some_and(|c| c == libc::EOPNOTSUPP || c == libc::EINVAL)
    }
    #[cfg(windows)]
    {
        // WSAEOPNOTSUPP (10045), WSAEINVAL (10022)
        err.raw_os_error().is_some_and(|c| c == 10045 || c == 10022)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Reports whether the peer has acknowledged all bytes sent so far on `tcp`.
/// Returns `true` when the connection is no longer established or the OS cannot report it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_acked_all(tcp: &TcpStream, _bytes_sent: u64) -> bool {
    use std::os::unix::io::AsRawFd;

    const TCP_ESTABLISHED: u8 = 1;
    const TCP_CLOSE_WAIT: u8 = 8;

    // SAFETY: `libc::tcp_info` is a plain C POD struct valid when zero-initialized.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `tcp.as_raw_fd()` is a live socket and `info` points to `len` writable bytes.
    let rc = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return true;
    }
    if info.tcpi_state != TCP_ESTABLISHED && info.tcpi_state != TCP_CLOSE_WAIT {
        return true;
    }
    info.tcpi_unacked == 0
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn peer_acked_all(tcp: &TcpStream, _bytes_sent: u64) -> bool {
    use std::os::unix::io::AsRawFd;

    const SO_NWRITE: libc::c_int = 0x1024;
    let mut nwrite: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `tcp.as_raw_fd()` is a live socket and `nwrite` is a writable `c_int`.
    let rc = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NWRITE,
            (&mut nwrite as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return true;
    }
    nwrite == 0
}

#[cfg(windows)]
fn peer_acked_all(tcp: &TcpStream, bytes_sent: u64) -> bool {
    use std::os::windows::io::AsRawSocket;

    const SIO_TCP_INFO: u32 = 0xD800_0027;
    const TCP_STATE_ESTABLISHED: u32 = 4;
    const TCP_STATE_CLOSE_WAIT: u32 = 7;

    #[repr(C)]
    #[derive(Default)]
    struct TcpInfoV0 {
        state: u32,
        mss: u32,
        connection_time_ms: u64,
        timestamps_enabled: u8,
        rtt_us: u32,
        min_rtt_us: u32,
        bytes_in_flight: u32,
        cwnd: u32,
        snd_wnd: u32,
        rcv_wnd: u32,
        rcv_buf: u32,
        bytes_out: u64,
        bytes_in: u64,
        bytes_reordered: u32,
        bytes_retrans: u32,
        fast_retrans: u32,
        dup_acks_in: u32,
        timeout_episodes: u32,
        syn_retrans: u8,
    }
    const _: () = assert!(std::mem::size_of::<TcpInfoV0>() == 88);

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u8,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut u8,
            lp_completion_routine: *const u8,
        ) -> i32;
    }

    let version: u32 = 0;
    let mut info = TcpInfoV0::default();
    let mut returned: u32 = 0;
    // SAFETY: `version` and `info` are valid stack buffers with exact byte sizes matching
    // `mstcpip.h` `TCP_INFO_v0` (88 bytes); no overlapped completion is requested.
    let rc = unsafe {
        WSAIoctl(
            tcp.as_raw_socket() as usize,
            SIO_TCP_INFO,
            (&version as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            (&mut info as *mut TcpInfoV0).cast(),
            std::mem::size_of::<TcpInfoV0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return true;
    }
    if info.state != TCP_STATE_ESTABLISHED && info.state != TCP_STATE_CLOSE_WAIT {
        return true;
    }
    info.bytes_in_flight == 0 && info.bytes_out >= bytes_sent.saturating_add(u64::from(info.bytes_retrans))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn peer_acked_all(_tcp: &TcpStream, _bytes_sent: u64) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_client_hello(host: &str) -> Vec<u8> {
        let mut sni = vec![0x00];
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());

        let mut list = (sni.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&sni);

        let mut ext = vec![0x00, 0x00];
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn parse_tls_records(mut raw: &[u8]) -> Vec<(&[u8], &[u8])> {
        let mut out = Vec::new();
        while raw.len() >= 5 {
            let hdr = &raw[..3];
            let len = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
            assert!(5 + len <= raw.len(), "truncated TLS record");
            out.push((hdr, &raw[5..5 + len]));
            raw = &raw[5 + len..];
        }
        assert!(raw.is_empty(), "trailing unparsed bytes: {}", raw.len());
        out
    }

    #[test]
    fn parse_oob_spec_accepts_valid_and_rejects_malformed() {
        assert_eq!(parse_oob_spec("0").unwrap(), vec![OobStep::Byte(0)]);
        assert_eq!(
            parse_oob_spec("0, _, 255").unwrap(),
            vec![OobStep::Byte(0), OobStep::Passthrough, OobStep::Byte(255)]
        );
        assert!(parse_oob_spec("").is_err());
        assert!(parse_oob_spec("_").is_err());
        assert!(parse_oob_spec("_,_").is_err());
        assert!(parse_oob_spec("256").is_err());
        assert!(parse_oob_spec("-1").is_err());
        assert!(parse_oob_spec("0,").is_err());
        assert!(parse_oob_spec("abc").is_err());
    }

    #[test]
    fn shape_client_hello_tls_0len_prepends_empty_handshake_record() {
        let hello = sample_client_hello("cloudflareaccess.com");
        let shaped = shape_client_hello(&hello, true, false).expect("shaped");
        assert_eq!(&shaped[..5], &[0x16, 0x03, 0x01, 0x00, 0x00]);
        assert_eq!(&shaped[5..], hello.as_slice());
    }

    #[test]
    fn shape_client_hello_tls_record_merge_splits_byte1_and_sni_and_reassembles() {
        let hello = sample_client_hello("consumer-masque.cloudflareclient.com");
        let shaped = shape_client_hello(&hello, false, true).expect("shaped");
        let recs = parse_tls_records(&shaped);
        assert_eq!(recs.len(), 3, "expected byte-1, pre-SNI-mid, post-SNI-mid records");
        assert_eq!(recs[0].1.len(), 1);
        assert!(
            !recs
                .iter()
                .any(|(_, p)| p.windows(b"consumer-masque.cloudflareclient.com".len()).any(|w| w == b"consumer-masque.cloudflareclient.com")),
            "full SNI must be split across records"
        );
        let mut reassembled = Vec::new();
        for (hdr, payload) in recs {
            assert_eq!(hdr, &[0x16, 0x03, 0x01]);
            reassembled.extend_from_slice(payload);
        }
        assert_eq!(reassembled, &hello[5..]);
    }

    #[test]
    fn shape_client_hello_combined_0len_and_merge_preserves_trailing_bytes() {
        let mut hello = sample_client_hello("api.devices.cloudflare.com");
        let tail = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        hello.extend_from_slice(&tail);

        let shaped = shape_client_hello(&hello, true, true).expect("shaped");
        assert_eq!(&shaped[..5], &[0x16, 0x03, 0x01, 0x00, 0x00]);
        assert_eq!(&shaped[shaped.len() - tail.len()..], &tail);
    }

    #[test]
    fn shape_client_hello_ignores_non_client_hello_or_truncated_records() {
        assert!(shape_client_hello(b"", true, true).is_none());
        assert!(shape_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x02, 0x01, 0x02], true, true).is_none());
        let hello = sample_client_hello("example.com");
        assert!(shape_client_hello(&hello[..hello.len() - 1], true, true).is_none());
        assert!(shape_client_hello(&hello, false, false).is_none());
    }

    #[test]
    fn from_env_for_path_suppresses_oob_behind_upstream_proxy() {
        let _guard = crate::settings::fresh();
        crate::settings::set("AETHER_TCP_OOB", "0,9");
        crate::settings::set("AETHER_TLS_RECORD_MERGE", "1");
        crate::settings::set("AETHER_TLS_0LEN", "1");

        let direct = TcpDesyncConfig::from_env_for_path(true);
        assert_eq!(direct.oob, vec![OobStep::Byte(0), OobStep::Byte(9)]);
        assert!(direct.tls_record_merge);
        assert!(direct.tls_0len);

        let proxied = TcpDesyncConfig::from_env_for_path(false);
        assert!(proxied.oob.is_empty());
        assert!(proxied.tls_record_merge);
        assert!(proxied.tls_0len);
    }

    #[tokio::test]
    async fn loopback_tls_0len_and_merge_deliver_valid_records() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = sample_client_hello("cloudflareaccess.com");

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            sock.read_to_end(&mut got).await.unwrap();
            got
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = TcpDesyncStream::new(
            tcp,
            TcpDesyncConfig {
                oob: Vec::new(),
                tls_record_merge: true,
                tls_0len: true,
            },
        );
        stream.write_all(&hello).await.unwrap();
        stream.write_all(b"POST_HELLO").await.unwrap();
        stream.shutdown().await.unwrap();

        let got = srv.await.unwrap();
        let expected_prefix = shape_client_hello(&hello, true, true).unwrap();
        assert_eq!(&got[..expected_prefix.len()], expected_prefix.as_slice());
        assert_eq!(&got[expected_prefix.len()..], b"POST_HELLO");
    }

    #[tokio::test]
    async fn loopback_tcp_oob_single_step_splits_sni_and_strips_urgent_byte() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = sample_client_hello("consumer-masque.cloudflareclient.com");
        let expected = [hello.as_slice(), b"AFTER_OOB"].concat();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
            }
            got
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut stream = TcpDesyncStream::new(
            tcp,
            TcpDesyncConfig {
                oob: vec![OobStep::Byte(0)],
                tls_record_merge: false,
                tls_0len: false,
            },
        );
        stream.write_all(&hello).await.unwrap();
        stream.write_all(b"AFTER_OOB").await.unwrap();
        stream.shutdown().await.unwrap();

        let got = srv.await.unwrap();
        assert_eq!(got, expected, "kernel must strip OOB byte cleanly from TCP stream");
    }

    #[tokio::test]
    async fn loopback_tcp_oob_two_step_waits_for_ack_and_strips_both_urgent_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let part1 = b"FIRST_TCP_SEGMENT_";
        let part2 = b"SECOND_TCP_SEGMENT";
        let part3 = b"_TAIL";
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 64];
            let mut signaled = Some(tx);
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
                if got.len() >= part1.len() {
                    if let Some(ch) = signaled.take() {
                        let _ = ch.send(());
                    }
                }
            }
            got
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut stream = TcpDesyncStream::new(
            tcp,
            TcpDesyncConfig {
                oob: vec![OobStep::Byte(0), OobStep::Byte(9)],
                tls_record_merge: false,
                tls_0len: false,
            },
        );
        stream.write_all(part1).await.unwrap();
        // Wait until the peer application has consumed the first segment (avoiding
        // the 0.05ms localhost race where urgent mark #2 overwrites unread mark #1).
        rx.await.unwrap();
        stream.write_all(part2).await.unwrap();
        stream.write_all(part3).await.unwrap();
        stream.shutdown().await.unwrap();

        let got = srv.await.unwrap();
        let expected = [part1.as_slice(), part2.as_slice(), part3.as_slice()].concat();
        assert_eq!(got, expected);
    }

    #[test]
    fn cli_parses_tcp_desync_flags_into_settings() {
        let _guard = crate::settings::fresh();
        let parsed = crate::cli::parse_args(vec![
            "--tcp-oob".to_string(),
            "0,_,9".to_string(),
            "--tls-record-merge".to_string(),
            "--tls-0len".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed, crate::cli::Parsed::Run);
        let cfg = TcpDesyncConfig::from_env().unwrap();
        assert_eq!(
            cfg.oob,
            vec![OobStep::Byte(0), OobStep::Passthrough, OobStep::Byte(9)]
        );
        assert!(cfg.tls_record_merge);
        assert!(cfg.tls_0len);
    }

    #[tokio::test]
    async fn loopback_tcp_oob_combined_with_0len_and_merge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = sample_client_hello("cloudflareaccess.com");

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            sock.read_to_end(&mut got).await.unwrap();
            got
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut stream = TcpDesyncStream::new(
            tcp,
            TcpDesyncConfig {
                oob: vec![OobStep::Byte(0)],
                tls_record_merge: true,
                tls_0len: true,
            },
        );
        stream.write_all(&hello).await.unwrap();
        stream.shutdown().await.unwrap();

        let got = srv.await.unwrap();
        let expected = shape_client_hello(&hello, true, true).unwrap();
        assert_eq!(got, expected);
    }
}
