use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_TLS_PLAINTEXT_LEN: usize = 16384;
const ECH_SPLIT_GAP: Duration = Duration::from_millis(2);

/// Classifies TLS handshake errors caused by on-path DPI (TCP RST, early EOF, handshake timeout)
/// while explicitly excluding cryptographic verification failures (MITM / pin mismatch / ECH reject).
pub(crate) fn is_dpi_handshake_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("certificate_verify_failed")
        || lower.contains("certificate verify failed")
        || lower.contains("ech_rejected")
        || lower.contains("ech_required")
        || lower.contains("unknown ca")
        || lower.contains("self signed")
        || lower.contains("hostname mismatch")
    {
        return false;
    }
    lower.contains("10054")
        || lower.contains("forcibly closed")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("early eof")
        || lower.contains("aborted")
        || lower.contains("timed out")
        || lower.contains("did not answer within")
        || lower.contains("tls handshake failed")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentMode {
    TlsRecord,
    Tcp,
    Oob,
}

#[derive(Debug, Clone, Copy)]
pub struct FragmentConfig {
    pub enabled: bool,
    pub mode: FragmentMode,
    pub size_min: usize,
    pub size_max: usize,
    pub delay_min_ms: u64,
    pub delay_max_ms: u64,
    pub sni_split: bool,
    pub header_split: usize,
}

impl FragmentConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            mode: FragmentMode::Tcp,
            size_min: 1,
            size_max: 1,
            delay_min_ms: 0,
            delay_max_ms: 0,
            sni_split: false,
            header_split: 0,
        }
    }

    /// Single unmodified TLS record split at TCP byte 1 (`0x16`) and then at the SNI midpoint.
    /// Avoids emitting a truncated `0x16 0x03 ...` ClientHello header in segment 1, which
    /// anti-fragmentation DPIs reset immediately, while still splitting the SNI across segments.
    pub fn tcp_header_sni() -> Self {
        Self {
            enabled: true,
            mode: FragmentMode::Tcp,
            size_min: 8,
            size_max: 16,
            delay_min_ms: 2,
            delay_max_ms: 4,
            sni_split: true,
            header_split: 1,
        }
    }

    /// Single unmodified TLS record split strictly into 2 TCP segments: `[..bytes]` and `[bytes..]`.
    pub fn tcp_header_only(bytes: usize) -> Self {
        Self {
            enabled: true,
            mode: FragmentMode::Tcp,
            size_min: usize::MAX,
            size_max: usize::MAX,
            delay_min_ms: 2,
            delay_max_ms: 3,
            sni_split: false,
            header_split: bytes.clamp(1, 4),
        }
    }

    /// Single TLS record split at byte 1 (`0x16`) with a 1-byte TCP `MSG_OOB` urgent marker.
    pub fn tcp_oob_byte1() -> Self {
        Self {
            enabled: true,
            mode: FragmentMode::Oob,
            size_min: usize::MAX,
            size_max: usize::MAX,
            delay_min_ms: 2,
            delay_max_ms: 3,
            sni_split: false,
            header_split: 1,
        }
    }

    /// Multi-record TLS split at payload byte 1 (`0x16 0x03 0x01 0x00 0x01 0x01` + rest).
    pub fn tls_record_byte1() -> Self {
        Self {
            enabled: true,
            mode: FragmentMode::TlsRecord,
            size_min: 1,
            size_max: 1,
            delay_min_ms: 2,
            delay_max_ms: 3,
            sni_split: false,
            header_split: 1,
        }
    }

    pub fn from_env() -> Self {
        let enabled = crate::settings::flag("AETHER_MASQUE_H2_FRAGMENT");
        let mode = match crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_MODE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "tls" => FragmentMode::TlsRecord,
            "oob" => FragmentMode::Oob,
            _ => FragmentMode::Tcp,
        };

        let default_size = match mode {
            FragmentMode::TlsRecord => (64, 128),
            FragmentMode::Tcp | FragmentMode::Oob => (8, 16),
        };
        let (size_min, size_max) = parse_range(
            &crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").unwrap_or_default(),
            default_size,
        );
        let (delay_min_ms, delay_max_ms) = parse_range(
            &crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_DELAY").unwrap_or_default(),
            (2, 10),
        );

        let size_min = size_min.clamp(1, 16_384) as usize;
        let size_max = size_max.clamp(size_min as u64, 16_384) as usize;
        let delay_min_ms = delay_min_ms.min(60_000);
        let delay_max_ms = delay_max_ms.clamp(delay_min_ms, 60_000);

        let sni_split = if enabled && mode != FragmentMode::Oob {
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SNI")
                .map(|v| crate::settings::is_truthy(&v))
                .unwrap_or(true)
        } else {
            false
        };
        let header_split = if enabled && matches!(mode, FragmentMode::Tcp | FragmentMode::Oob) {
            match crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_HEADER") {
                Ok(v) => {
                    let trimmed = v.trim();
                    if trimmed.is_empty() {
                        1
                    } else if matches!(
                        trimmed.to_ascii_lowercase().as_str(),
                        "0" | "off" | "false" | "no"
                    ) {
                        0
                    } else {
                        trimmed.parse::<usize>().unwrap_or(1).min(4)
                    }
                }
                Err(_) => 1,
            }
        } else {
            0
        };

        Self {
            enabled,
            mode,
            size_min,
            size_max,
            delay_min_ms,
            delay_max_ms,
            sni_split,
            header_split,
        }
    }

    fn pick_chunk_len(&self, remaining: usize) -> usize {
        let hi = self.size_max.max(1).min(remaining);
        let lo = self.size_min.max(1).min(hi);
        if lo >= hi {
            hi
        } else {
            rand::rng().random_range(lo..=hi)
        }
    }

    fn pick_delay(&self) -> Duration {
        if self.delay_max_ms == 0 {
            return Duration::ZERO;
        }
        let ms = if self.delay_max_ms <= self.delay_min_ms {
            self.delay_min_ms
        } else {
            rand::rng().random_range(self.delay_min_ms..=self.delay_max_ms)
        };
        Duration::from_millis(ms)
    }
}

fn parse_range(spec: &str, default: (u64, u64)) -> (u64, u64) {
    let spec = spec.trim();
    if spec.is_empty() {
        return default;
    }
    match spec.split_once('-') {
        Some((a, b)) => {
            let lo = a.trim().parse().unwrap_or(default.0);
            let hi = b.trim().parse().unwrap_or(default.1);
            if hi < lo {
                (hi, lo)
            } else {
                (lo, hi)
            }
        }
        None => {
            let v = spec.parse().unwrap_or(default.0);
            (v, v)
        }
    }
}

fn is_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 && buf[5] == 0x01
}

fn starts_with_app_data(buf: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 5 <= buf.len() && buf[off] == 0x14 {
        let rec_len = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
        match off.checked_add(5).and_then(|n| n.checked_add(rec_len)) {
            Some(next) => off = next,
            None => return false,
        }
    }
    buf.get(off) == Some(&0x17)
}

fn find_client_hello_record(buf: &[u8]) -> Option<(usize, usize)> {
    let mut off = 0usize;
    while off + 5 <= buf.len() {
        let content_type = buf[off];
        let rec_len = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
        let end = off.checked_add(5)?.checked_add(rec_len)?;
        if end > buf.len() {
            if is_client_hello(&buf[off..]) {
                return Some((off, buf.len()));
            }
            return None;
        }
        if rec_len > 0 && is_client_hello(&buf[off..end]) {
            return Some((off, end));
        }
        if content_type == 0x14 {
            off = end;
            continue;
        }
        return None;
    }
    None
}

pub fn sni_host_range(buf: &[u8]) -> Option<(usize, usize)> {
    let take = |at: usize, n: usize| -> Option<usize> {
        let end = at.checked_add(n)?;
        let slice = buf.get(at..end)?;
        Some(slice.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize))
    };

    if !is_client_hello(buf) {
        return None;
    }

    let record_len = take(3, 2)?;
    let record_end = 5usize.checked_add(record_len)?.min(buf.len());
    let hello_len = take(6, 3)?;
    let hello_end = 9usize.checked_add(hello_len)?.min(record_end);

    let mut at = 43usize;
    let session_len = take(at, 1)?;
    at = at.checked_add(1)?.checked_add(session_len)?;
    let cipher_len = take(at, 2)?;
    at = at.checked_add(2)?.checked_add(cipher_len)?;
    let comp_len = take(at, 1)?;
    at = at.checked_add(1)?.checked_add(comp_len)?;

    let ext_len = take(at, 2)?;
    at = at.checked_add(2)?;
    let extensions_end = at.checked_add(ext_len)?.min(hello_end);

    while at.checked_add(4).is_some_and(|e| e <= extensions_end) {
        let kind = take(at, 2)?;
        let len = take(at + 2, 2)?;
        let body = at + 4;
        let body_end = body.checked_add(len)?;
        if body_end > extensions_end {
            return None;
        }
        if kind == 0x0000 {
            let list_len = take(body, 2)?;
            let mut entry = body.checked_add(2)?;
            let list_end = entry.checked_add(list_len)?.min(body_end);
            while entry.checked_add(3).is_some_and(|e| e <= list_end) {
                let name_type = take(entry, 1)?;
                let host_len = take(entry + 1, 2)?;
                let host = entry + 3;
                let host_end = host.checked_add(host_len)?;
                if host_end > list_end {
                    return None;
                }
                if name_type == 0 {
                    return (host_len > 0).then_some((host, host_end));
                }
                entry = host_end;
            }
            return None;
        }
        at = body_end;
    }

    None
}

fn push_tls_records(out: &mut Vec<Vec<u8>>, version: [u8; 2], mut slice: &[u8]) {
    while !slice.is_empty() {
        let take = slice.len().min(MAX_TLS_PLAINTEXT_LEN);
        let mut rec = Vec::with_capacity(5 + take);
        rec.push(0x16);
        rec.extend_from_slice(&version);
        rec.extend_from_slice(&(take as u16).to_be_bytes());
        rec.extend_from_slice(&slice[..take]);
        out.push(rec);
        slice = &slice[take..];
    }
}

pub fn fragment_tls_record(buf: &[u8], cfg: &FragmentConfig) -> Option<Vec<Vec<u8>>> {
    let (ch_start, ch_end) = find_client_hello_record(buf)?;
    let record = &buf[ch_start..ch_end];
    if record.len() < 6 || !is_client_hello(record) {
        return None;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record_len <= 1 || 5usize.checked_add(record_len) != Some(record.len()) {
        return None;
    }

    let version = [record[1], record[2]];
    let payload = &record[5..];
    let mut records = Vec::new();
    if ch_start > 0 {
        records.push(buf[..ch_start].to_vec());
    }

    let mut split_done = false;
    if cfg.sni_split {
        if let Some((sni_start, sni_end)) = sni_host_range(record) {
            let p_start = sni_start.checked_sub(5)?;
            let p_end = sni_end.checked_sub(5)?;
            let mid = p_start + (p_end - p_start) / 2;
            if mid > 0 && mid < payload.len() {
                push_tls_records(&mut records, version, &payload[..mid]);
                let mut pos = mid;
                while pos < p_end {
                    let step = cfg.pick_chunk_len(p_end - pos);
                    push_tls_records(&mut records, version, &payload[pos..pos + step]);
                    pos += step;
                }
                if pos < payload.len() {
                    push_tls_records(&mut records, version, &payload[pos..]);
                }
                split_done = true;
            }
        }
    }

    if !split_done {
        let mut pos = 0;
        while pos < payload.len() {
            let step = cfg.pick_chunk_len(payload.len() - pos);
            push_tls_records(&mut records, version, &payload[pos..pos + step]);
            pos += step;
        }
    }

    if ch_end < buf.len() {
        records.push(buf[ch_end..].to_vec());
    }
    Some(records)
}

pub fn split_tls_record_at_one(buf: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if buf.len() < 7 || buf[0] != 0x16 {
        return None;
    }
    let plen = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if plen < 2 || 5usize.checked_add(plen)? > buf.len() {
        return None;
    }
    let payload = &buf[5..5 + plen];
    let first = vec![0x16, buf[1], buf[2], 0x00, 0x01, payload[0]];
    let rem = plen - 1;
    let mut second = Vec::with_capacity(buf.len() + 5);
    second.extend_from_slice(&[0x16, buf[1], buf[2]]);
    second.extend_from_slice(&(rem as u16).to_be_bytes());
    second.extend_from_slice(&payload[1..]);
    if 5 + plen < buf.len() {
        second.extend_from_slice(&buf[5 + plen..]);
    }
    Some((first, second))
}

fn fragment_tcp_client_hello(buf: &[u8], cfg: &FragmentConfig) -> Option<Vec<Vec<u8>>> {
    if cfg.header_split == 0 {
        return None;
    }
    let (ch_start, ch_end) = find_client_hello_record(buf)?;
    let ch_len = ch_end.checked_sub(ch_start)?;
    if ch_len < 2 {
        return None;
    }
    let hdr = cfg.header_split.min(ch_len - 1).max(1);
    let mut chunks = Vec::new();
    if ch_start > 0 {
        chunks.push(buf[..ch_start].to_vec());
    }
    chunks.push(buf[ch_start..ch_start + hdr].to_vec());

    let after_hdr = ch_start + hdr;
    if cfg.sni_split {
        let sni_mid = sni_host_range(&buf[ch_start..ch_end]).map(|(s, e)| ch_start + s + (e - s) / 2);
        if let Some(mid) = sni_mid.filter(|&m| m > after_hdr && m < ch_end) {
            chunks.push(buf[after_hdr..mid].to_vec());
            chunks.push(buf[mid..ch_end].to_vec());
        } else {
            chunks.push(buf[after_hdr..ch_end].to_vec());
        }
    } else if cfg.size_max == usize::MAX {
        chunks.push(buf[after_hdr..ch_end].to_vec());
    } else {
        let mut pos = after_hdr;
        while pos < ch_end {
            let step = cfg.pick_chunk_len(ch_end - pos);
            chunks.push(buf[pos..pos + step].to_vec());
            pos += step;
        }
    }

    if ch_end < buf.len() {
        chunks.push(buf[ch_end..].to_vec());
    }
    Some(chunks)
}

fn fragment_client_hello_at_one(buf: &[u8], cfg: &FragmentConfig) -> Option<Vec<Vec<u8>>> {
    let (ch_start, ch_end) = find_client_hello_record(buf)?;
    let (first, second) = split_tls_record_at_one(&buf[ch_start..ch_end])?;
    let mut chunks = Vec::new();
    if ch_start > 0 {
        chunks.push(buf[..ch_start].to_vec());
    }
    chunks.push(first);
    if cfg.enabled && cfg.mode == FragmentMode::Tcp {
        let mut pos = 0;
        while pos < second.len() {
            let step = cfg.pick_chunk_len(second.len() - pos);
            chunks.push(second[pos..pos + step].to_vec());
            pos += step;
        }
    } else {
        chunks.push(second);
    }
    if ch_end < buf.len() {
        chunks.push(buf[ch_end..].to_vec());
    }
    Some(chunks)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpFragmentState {
    Fresh,
    BeforeSniMid {
        remaining_to_mid: usize,
        remaining_to_end: usize,
    },
    InsideSni {
        remaining_to_end: usize,
    },
    PastSni,
    Raw,
}

pub struct FragmentingStream<S> {
    inner: S,
    cfg: FragmentConfig,
    ech_record_split: bool,
    fragmenting: bool,
    handshake_done: bool,
    client_hellos_seen: u8,
    tcp_state: TcpFragmentState,
    inflight_record_write: bool,
    queued: VecDeque<Vec<u8>>,
    current: Vec<u8>,
    current_off: usize,
    pending_delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> FragmentingStream<S> {
    pub fn new(inner: S, cfg: FragmentConfig) -> Self {
        Self {
            inner,
            ech_record_split: false,
            fragmenting: cfg.enabled,
            handshake_done: false,
            client_hellos_seen: 0,
            cfg,
            tcp_state: TcpFragmentState::Fresh,
            inflight_record_write: false,
            queued: VecDeque::new(),
            current: Vec::new(),
            current_off: 0,
            pending_delay: None,
        }
    }

    pub fn with_ech_record_split(mut self, enabled: bool) -> Self {
        self.ech_record_split = enabled;
        if enabled {
            self.fragmenting = true;
        }
        self
    }

    fn reset_inflight(&mut self) {
        self.inflight_record_write = false;
        self.queued.clear();
        self.current.clear();
        self.current_off = 0;
        self.pending_delay = None;
    }

    fn note_client_hello(&mut self) {
        self.client_hellos_seen = self.client_hellos_seen.saturating_add(1);
        if self.client_hellos_seen >= 2 {
            self.handshake_done = true;
        }
    }
}

impl<S: AsyncWrite + Unpin> FragmentingStream<S> {
    fn poll_finish_queued(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.inflight_record_write || self.current_off < self.current.len() || !self.queued.is_empty() {
            match self.poll_drain_queued(cx) {
                Poll::Ready(Ok(())) => self.inflight_record_write = false,
                Poll::Ready(Err(e)) => {
                    self.reset_inflight();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain_queued(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.current_off < self.current.len() {
                if let Some(sleep) = self.pending_delay.as_mut() {
                    match sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => self.pending_delay = None,
                        Poll::Pending => return Poll::Pending,
                    }
                }
                match Pin::new(&mut self.inner).poll_write(cx, &self.current[self.current_off..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "fragment write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.current_off += n;
                        if self.current_off >= self.current.len() {
                            self.current.clear();
                            self.current_off = 0;
                            if !self.queued.is_empty() {
                                let delay = if self.cfg.enabled {
                                    self.cfg.pick_delay()
                                } else if self.ech_record_split {
                                    ECH_SPLIT_GAP
                                } else {
                                    Duration::ZERO
                                };
                                if !delay.is_zero() {
                                    self.pending_delay = Some(Box::pin(tokio::time::sleep(delay)));
                                }
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            } else if let Some(next) = self.queued.pop_front() {
                self.current = next;
                self.current_off = 0;
            } else {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S> AsyncRead for FragmentingStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.fragmenting = false;
        this.tcp_state = TcpFragmentState::Fresh;
        if !this.inflight_record_write {
            this.pending_delay = None;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for FragmentingStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.inflight_record_write {
            match this.poll_drain_queued(cx) {
                Poll::Ready(Ok(())) => {
                    this.inflight_record_write = false;
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(e)) => {
                    this.reset_inflight();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !this.handshake_done
            && (!this.fragmenting || this.tcp_state == TcpFragmentState::Fresh)
            && starts_with_app_data(buf)
        {
            this.handshake_done = true;
            this.fragmenting = false;
        }

        if !this.handshake_done
            && (this.cfg.enabled || this.ech_record_split)
            && !this.fragmenting
            && find_client_hello_record(buf).is_some()
        {
            this.fragmenting = true;
            this.tcp_state = TcpFragmentState::Fresh;
        }

        if !this.fragmenting {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if this.ech_record_split
            || (this.cfg.mode == FragmentMode::TlsRecord && this.cfg.header_split == 1)
        {
            if let Some(records) = fragment_client_hello_at_one(buf, &this.cfg) {
                this.note_client_hello();
                this.fragmenting = false;
                this.queued.extend(records);
                this.inflight_record_write = true;
                return match this.poll_drain_queued(cx) {
                    Poll::Ready(Ok(())) => {
                        this.inflight_record_write = false;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        this.reset_inflight();
                        Poll::Ready(Err(e))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
            if !this.cfg.enabled {
                this.fragmenting = false;
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
        }

        if this.cfg.mode == FragmentMode::TlsRecord {
            if let Some(records) = fragment_tls_record(buf, &this.cfg) {
                this.note_client_hello();
                this.fragmenting = false;
                this.queued.extend(records);
                this.inflight_record_write = true;
                return match this.poll_drain_queued(cx) {
                    Poll::Ready(Ok(())) => {
                        this.inflight_record_write = false;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        this.reset_inflight();
                        Poll::Ready(Err(e))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
        }

        if matches!(this.cfg.mode, FragmentMode::Tcp | FragmentMode::Oob)
            && this.cfg.header_split > 0
        {
            if let Some(chunks) = fragment_tcp_client_hello(buf, &this.cfg) {
                this.note_client_hello();
                this.fragmenting = false;
                this.queued.extend(chunks);
                this.inflight_record_write = true;
                return match this.poll_drain_queued(cx) {
                    Poll::Ready(Ok(())) => {
                        this.inflight_record_write = false;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        this.reset_inflight();
                        Poll::Ready(Err(e))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
        }

        if let Some(sleep) = this.pending_delay.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => this.pending_delay = None,
                Poll::Pending => return Poll::Pending,
            }
        }

        if this.tcp_state == TcpFragmentState::Fresh {
            let ch = find_client_hello_record(buf);
            if ch.is_some() {
                this.note_client_hello();
            }
            this.tcp_state = if this.cfg.sni_split {
                let sni = ch.and_then(|(ch_start, ch_end)| {
                    sni_host_range(&buf[ch_start..ch_end])
                        .map(|(s, e)| (ch_start + s, ch_start + e))
                });
                match sni {
                    Some((start, end)) => {
                        let mid = start + (end - start) / 2;
                        if mid > 0 && mid < buf.len() {
                            TcpFragmentState::BeforeSniMid {
                                remaining_to_mid: mid,
                                remaining_to_end: end,
                            }
                        } else {
                            TcpFragmentState::Raw
                        }
                    }
                    None => TcpFragmentState::Raw,
                }
            } else {
                TcpFragmentState::Raw
            };
        }

        let chunk_len = match this.tcp_state {
            TcpFragmentState::BeforeSniMid {
                remaining_to_mid, ..
            } => remaining_to_mid.min(buf.len()),
            TcpFragmentState::InsideSni { remaining_to_end } => {
                this.cfg.pick_chunk_len(remaining_to_end.min(buf.len()))
            }
            TcpFragmentState::PastSni => buf.len(),
            TcpFragmentState::Raw | TcpFragmentState::Fresh => this.cfg.pick_chunk_len(buf.len()),
        };

        match Pin::new(&mut this.inner).poll_write(cx, &buf[..chunk_len]) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.tcp_state = match this.tcp_state {
                        TcpFragmentState::BeforeSniMid {
                            remaining_to_mid,
                            remaining_to_end,
                        } => {
                            if n < remaining_to_mid {
                                TcpFragmentState::BeforeSniMid {
                                    remaining_to_mid: remaining_to_mid - n,
                                    remaining_to_end: remaining_to_end.saturating_sub(n),
                                }
                            } else {
                                let rem_end = remaining_to_end.saturating_sub(n);
                                if rem_end > 0 {
                                    TcpFragmentState::InsideSni {
                                        remaining_to_end: rem_end,
                                    }
                                } else {
                                    TcpFragmentState::PastSni
                                }
                            }
                        }
                        TcpFragmentState::InsideSni { remaining_to_end } => {
                            let rem_end = remaining_to_end.saturating_sub(n);
                            if rem_end > 0 {
                                TcpFragmentState::InsideSni {
                                    remaining_to_end: rem_end,
                                }
                            } else {
                                TcpFragmentState::PastSni
                            }
                        }
                        other => other,
                    };
                    if n < buf.len() {
                        let delay = this.cfg.pick_delay();
                        if !delay.is_zero() {
                            this.pending_delay = Some(Box::pin(tokio::time::sleep(delay)));
                        }
                    }
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_finish_queued(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_finish_queued(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        ((!self.cfg.enabled && !self.ech_record_split) || self.handshake_done)
            && !self.fragmenting
            && !self.inflight_record_write
            && self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if ((!this.cfg.enabled && !this.ech_record_split) || this.handshake_done)
            && !this.fragmenting
            && !this.inflight_record_write
        {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map(|b| &**b)
            .unwrap_or(&[]);
        Pin::new(this).poll_write(cx, first)
    }
}

#[cfg(windows)]
fn send_oob_raw(stream: &tokio::net::TcpStream, byte: u8) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const MSG_OOB: i32 = 1;
    #[link(name = "ws2_32")]
    extern "system" {
        fn send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32;
    }
    let ret = unsafe { send(stream.as_raw_socket() as usize, &byte, 1, MSG_OOB) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else if ret == 0 {
        Err(io::Error::new(io::ErrorKind::WriteZero, "oob write zero"))
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn send_oob_raw(stream: &tokio::net::TcpStream, byte: u8) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let ret = unsafe {
        libc::send(
            stream.as_raw_fd(),
            (&byte as *const u8).cast(),
            1,
            libc::MSG_OOB,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else if ret == 0 {
        Err(io::Error::new(io::ErrorKind::WriteZero, "oob write zero"))
    } else {
        Ok(())
    }
}

enum OobState {
    Ready {
        sent_hellos: u8,
    },
    WritingFirst {
        first: u8,
        tail: Vec<u8>,
        sent_hellos: u8,
    },
    SendingOob {
        tail: Vec<u8>,
        sent_hellos: u8,
    },
    Sleeping {
        sleep: Pin<Box<tokio::time::Sleep>>,
        tail: Vec<u8>,
        sent_hellos: u8,
    },
    WritingTail {
        tail: Vec<u8>,
        off: usize,
        sent_hellos: u8,
    },
    Done,
}

/// Sends byte 0 of a TLS ClientHello (`0x16`), inserts a 1-byte TCP `MSG_OOB` urgent byte
/// (silently skipped by receivers without `SO_OOBINLINE`), waits briefly, then sends the tail.
pub struct OobByte1Stream {
    inner: tokio::net::TcpStream,
    delay: Duration,
    state: OobState,
}

impl OobByte1Stream {
    pub fn new(inner: tokio::net::TcpStream, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            state: OobState::Ready { sent_hellos: 0 },
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        loop {
            match &mut self.state {
                OobState::Ready { .. } | OobState::Done => return Poll::Ready(Ok(None)),
                OobState::WritingFirst { first, .. } => {
                    let b = [*first];
                    match Pin::new(&mut self.inner).poll_write(cx, &b) {
                        Poll::Ready(Ok(0)) => {
                            self.state = OobState::Done;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "oob first byte write zero",
                            )));
                        }
                        Poll::Ready(Ok(_)) => {
                            let prev = std::mem::replace(&mut self.state, OobState::Done);
                            if let OobState::WritingFirst {
                                tail, sent_hellos, ..
                            } = prev
                            {
                                self.state = OobState::SendingOob { tail, sent_hellos };
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            self.state = OobState::Done;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                OobState::SendingOob { .. } => {
                    match self.inner.try_io(tokio::io::Interest::WRITABLE, || {
                        send_oob_raw(&self.inner, b'X')
                    }) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            match self.inner.poll_write_ready(cx) {
                                Poll::Ready(Ok(())) => continue,
                                Poll::Ready(Err(err)) => {
                                    self.state = OobState::Done;
                                    return Poll::Ready(Err(err));
                                }
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        Err(e) => {
                            log::debug!("[fragment] MSG_OOB send skipped ({e}); continuing byte-1 TCP split");
                        }
                    }
                    let prev = std::mem::replace(&mut self.state, OobState::Done);
                    if let OobState::SendingOob { tail, sent_hellos } = prev {
                        if self.delay.is_zero() {
                            self.state = OobState::WritingTail {
                                tail,
                                off: 0,
                                sent_hellos,
                            };
                        } else {
                            self.state = OobState::Sleeping {
                                sleep: Box::pin(tokio::time::sleep(self.delay)),
                                tail,
                                sent_hellos,
                            };
                        }
                    }
                }
                OobState::Sleeping { sleep, .. } => match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        let prev = std::mem::replace(&mut self.state, OobState::Done);
                        if let OobState::Sleeping {
                            tail, sent_hellos, ..
                        } = prev
                        {
                            self.state = OobState::WritingTail {
                                tail,
                                off: 0,
                                sent_hellos,
                            };
                        }
                    }
                    Poll::Pending => return Poll::Pending,
                },
                OobState::WritingTail {
                    tail,
                    off,
                    sent_hellos,
                } => {
                    while *off < tail.len() {
                        match Pin::new(&mut self.inner).poll_write(cx, &tail[*off..]) {
                            Poll::Ready(Ok(0)) => {
                                self.state = OobState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "oob tail write zero",
                                )));
                            }
                            Poll::Ready(Ok(n)) => *off += n,
                            Poll::Ready(Err(e)) => {
                                self.state = OobState::Done;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let total = 1 + tail.len();
                    let next = sent_hellos.saturating_add(1);
                    self.state = if next >= 2 {
                        OobState::Done
                    } else {
                        OobState::Ready { sent_hellos: next }
                    };
                    return Poll::Ready(Ok(Some(total)));
                }
            }
        }
    }
}

impl AsyncRead for OobByte1Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for OobByte1Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(done) = std::task::ready!(this.poll_drain(cx))? {
            return Poll::Ready(Ok(done));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let OobState::Ready { sent_hellos } = this.state {
            if starts_with_app_data(buf) {
                this.state = OobState::Done;
            } else if buf.len() >= 2 && is_client_hello(buf) {
                this.state = OobState::WritingFirst {
                    first: buf[0],
                    tail: buf[1..].to_vec(),
                    sent_hellos,
                };
                if let Some(done) = std::task::ready!(this.poll_drain(cx))? {
                    return Poll::Ready(Ok(done));
                }
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

enum TcpFragmentInner {
    Standard(FragmentingStream<tokio::net::TcpStream>),
    Oob(OobByte1Stream),
}

pub struct TcpFragmentStream(TcpFragmentInner);

impl TcpFragmentStream {
    pub fn new(tcp: tokio::net::TcpStream, cfg: FragmentConfig, allow_oob: bool) -> Self {
        if cfg.enabled && cfg.mode == FragmentMode::Oob && allow_oob {
            Self(TcpFragmentInner::Oob(OobByte1Stream::new(
                tcp,
                cfg.pick_delay(),
            )))
        } else {
            let effective = if cfg.enabled && cfg.mode == FragmentMode::Oob {
                FragmentConfig::tcp_header_only(1)
            } else {
                cfg
            };
            Self(TcpFragmentInner::Standard(FragmentingStream::new(
                tcp, effective,
            )))
        }
    }

    pub fn with_ech_record_split(self, enabled: bool) -> Self {
        match self.0 {
            TcpFragmentInner::Standard(s) => {
                Self(TcpFragmentInner::Standard(s.with_ech_record_split(enabled)))
            }
            TcpFragmentInner::Oob(s) => Self(TcpFragmentInner::Oob(s)),
        }
    }
}

impl AsyncRead for TcpFragmentStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            TcpFragmentInner::Standard(s) => Pin::new(s).poll_read(cx, buf),
            TcpFragmentInner::Oob(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TcpFragmentStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            TcpFragmentInner::Standard(s) => Pin::new(s).poll_write(cx, buf),
            TcpFragmentInner::Oob(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            TcpFragmentInner::Standard(s) => Pin::new(s).poll_flush(cx),
            TcpFragmentInner::Oob(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            TcpFragmentInner::Standard(s) => Pin::new(s).poll_shutdown(cx),
            TcpFragmentInner::Oob(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn client_hello_with_tail(host: &str, tail_len: usize) -> Vec<u8> {
        let mut sni = vec![0x00];
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());

        let mut list = (sni.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&sni);

        let mut ext = vec![0x00, 0x00];
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);

        if tail_len > 0 {
            ext.extend_from_slice(&[0x00, 0x15]);
            ext.extend_from_slice(&(tail_len as u16).to_be_bytes());
            ext.extend(std::iter::repeat_n(0xab, tail_len));
        }

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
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

    fn client_hello(host: &str) -> Vec<u8> {
        client_hello_with_tail(host, 0)
    }

    struct RecordingWriter {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        max_per_write: usize,
        read_chunks: VecDeque<Vec<u8>>,
    }

    impl RecordingWriter {
        fn new(max_per_write: usize) -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
            let writes = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    writes: Arc::clone(&writes),
                    max_per_write,
                    read_chunks: VecDeque::new(),
                },
                writes,
            )
        }
    }

    impl AsyncRead for RecordingWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Some(chunk) = this.read_chunks.pop_front() {
                buf.put_slice(&chunk);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let n = buf.len().min(this.max_per_write);
            this.writes.lock().unwrap().push(buf[..n].to_vec());
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn self_signed_cert() -> (
        boring::x509::X509,
        boring::pkey::PKey<boring::pkey::Private>,
    ) {
        let rsa = boring::rsa::Rsa::generate(2048).unwrap();
        let pkey = boring::pkey::PKey::from_rsa(rsa).unwrap();
        let mut name = boring::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "api.cloudflareclient.com")
            .unwrap();
        let name = name.build();
        let mut cert = boring::x509::X509Builder::new().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&pkey).unwrap();
        let not_before = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let not_after = boring::asn1::Asn1Time::days_from_now(7).unwrap();
        cert.set_not_before(&not_before).unwrap();
        cert.set_not_after(&not_after).unwrap();
        cert.sign(&pkey, boring::hash::MessageDigest::sha256())
            .unwrap();
        (cert.build(), pkey)
    }

    fn parse_tls_records(wire: &[u8]) -> Vec<(u8, [u8; 2], Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at + 5 <= wire.len() {
            let content_type = wire[at];
            let ver = [wire[at + 1], wire[at + 2]];
            let len = u16::from_be_bytes([wire[at + 3], wire[at + 4]]) as usize;
            assert!(at + 5 + len <= wire.len());
            out.push((content_type, ver, wire[at + 5..at + 5 + len].to_vec()));
            at += 5 + len;
        }
        assert_eq!(at, wire.len());
        out
    }

    #[test]
    fn the_server_name_is_located_inside_a_client_hello() {
        let host = "api.cloudflareclient.com";
        let hello = client_hello(host);
        let (start, end) = sni_host_range(&hello).expect("the name is in there");
        assert_eq!(&hello[start..end], host.as_bytes());
    }

    #[test]
    fn a_split_lands_in_the_middle_of_the_server_name() {
        let host = "api.cloudflareclient.com";
        let hello = client_hello(host);
        let (start, end) = sni_host_range(&hello).expect("the name is in there");
        let split = start + (end - start) / 2;
        assert!(split > start && split < end);
    }

    #[test]
    fn anything_that_is_not_a_client_hello_is_left_alone() {
        assert!(sni_host_range(b"").is_none());
        assert!(sni_host_range(&[0x17, 0x03, 0x03, 0x00, 0x05, 0x01]).is_none());
        let truncated = &client_hello("example.com")[..20];
        assert!(sni_host_range(truncated).is_none());
        let mut bad_ext = client_hello("example.com");
        let (sni_start, _) = sni_host_range(&bad_ext).unwrap();
        bad_ext[sni_start - 7] = 0xff;
        bad_ext[sni_start - 6] = 0xff;
        assert!(sni_host_range(&bad_ext).is_none());
    }

    fn clear_fragment_settings() {
        for key in [
            "AETHER_MASQUE_H2_FRAGMENT",
            "AETHER_MASQUE_H2_FRAGMENT_MODE",
            "AETHER_MASQUE_H2_FRAGMENT_SNI",
            "AETHER_MASQUE_H2_FRAGMENT_HEADER",
            "AETHER_MASQUE_H2_FRAGMENT_SIZE",
            "AETHER_MASQUE_H2_FRAGMENT_DELAY",
        ] {
            crate::settings::remove(key);
        }
    }

    #[tokio::test]
    async fn targeted_splitting_is_on_by_default_once_fragmenting_is_asked_for() {
        assert!(!FragmentConfig::disabled().sni_split);
        let _options = crate::tls::hold_options().await;
        clear_fragment_settings();
        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
        let cfg = FragmentConfig::from_env();
        assert!(cfg.enabled);
        assert!(cfg.sni_split);
        assert_eq!(cfg.mode, FragmentMode::Tcp);
        assert_eq!(cfg.header_split, 1);

        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_HEADER", "0");
        let sni_only = FragmentConfig::from_env();
        assert!(sni_only.sni_split);
        assert_eq!(sni_only.header_split, 0);
        crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_HEADER");

        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SNI", "0");
        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_MODE", "tls");
        let tls_cfg = FragmentConfig::from_env();
        assert!(!tls_cfg.sni_split);
        assert_eq!(tls_cfg.mode, FragmentMode::TlsRecord);
        assert_eq!(tls_cfg.header_split, 0);

        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_MODE", "oob");
        let oob_cfg = FragmentConfig::from_env();
        assert_eq!(oob_cfg.mode, FragmentMode::Oob);
        assert_eq!(oob_cfg.header_split, 1);
        assert!(!oob_cfg.sni_split);
        clear_fragment_settings();
    }

    #[test]
    fn tls_record_fragmentation_splits_sni_and_keeps_post_sni_tail_intact() {
        let host = "api.cloudflareclient.com";
        let hello = client_hello_with_tail(host, 900);
        let cfg = FragmentConfig {
            enabled: true,
            mode: FragmentMode::TlsRecord,
            size_min: 64,
            size_max: 128,
            delay_min_ms: 0,
            delay_max_ms: 0,
            sni_split: true,
            header_split: 0,
        };
        let records = fragment_tls_record(&hello, &cfg).expect("reframed");
        assert_eq!(records.len(), 3);
        let mut reassembled = Vec::new();
        for rec in &records {
            assert_eq!(rec[0], 0x16);
            assert_eq!(&rec[1..3], &hello[1..3]);
            let len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
            assert_eq!(len + 5, rec.len());
            assert!(crate::sniff::tls_sni(rec).is_none());
            assert!(!rec.windows(host.len()).any(|w| w == host.as_bytes()));
            reassembled.extend_from_slice(&rec[5..]);
        }
        assert_eq!(reassembled, &hello[5..]);
    }

    #[tokio::test]
    async fn tcp_header_sni_breaks_tls_header_first_and_splits_sni_without_multi_record() {
        let host = "api.devices.cloudflare.com";
        let hello = client_hello_with_tail(host, 1400);
        let (writer, writes) = RecordingWriter::new(usize::MAX);
        let cfg = FragmentConfig {
            delay_min_ms: 0,
            delay_max_ms: 0,
            ..FragmentConfig::tcp_header_sni()
        };
        let mut stream = FragmentingStream::new(writer, cfg);
        stream.write_all(&hello).await.unwrap();

        let chunks = writes.lock().unwrap().clone();
        assert_eq!(chunks.len(), 3, "expected [0..1], [1..sni_mid], [sni_mid..]");
        assert_eq!(chunks[0], vec![0x16], "segment 1 must break 5-byte TLS header");
        for chunk in &chunks {
            assert!(
                !chunk.windows(host.len()).any(|w| w == host.as_bytes()),
                "full SNI must not appear in a single TCP segment"
            );
        }
        let reassembled: Vec<u8> = chunks.into_iter().flatten().collect();
        assert_eq!(reassembled, hello, "single unmodified TLS record preserved");
    }

    #[tokio::test]
    async fn tcp_header_only_emits_two_segments_even_for_pq_sized_client_hello() {
        let host = "cloudflare-ech.com";
        let hello = client_hello_with_tail(host, 1500);
        for split_bytes in [1usize, 2] {
            let (writer, writes) = RecordingWriter::new(usize::MAX);
            let cfg = FragmentConfig {
                delay_min_ms: 0,
                delay_max_ms: 0,
                ..FragmentConfig::tcp_header_only(split_bytes)
            };
            let mut stream = FragmentingStream::new(writer, cfg);
            stream.write_all(&hello).await.unwrap();

            let chunks = writes.lock().unwrap().clone();
            assert_eq!(chunks.len(), 2);
            assert_eq!(chunks[0], &hello[..split_bytes]);
            assert_eq!(chunks[1], &hello[split_bytes..]);
        }
    }

    #[tokio::test]
    async fn tcp_mode_survives_partial_writes_and_sends_post_sni_tail_at_once() {
        let host = "api.cloudflareclient.com";
        let hello = client_hello_with_tail(host, 600);
        let (start, end) = sni_host_range(&hello).unwrap();
        let mid = start + (end - start) / 2;

        let (writer, writes) = RecordingWriter::new(25);
        let cfg = FragmentConfig {
            enabled: true,
            mode: FragmentMode::Tcp,
            size_min: 8,
            size_max: 8,
            delay_min_ms: 0,
            delay_max_ms: 0,
            sni_split: true,
            header_split: 0,
        };
        let mut stream = FragmentingStream::new(writer, cfg);
        stream.write_all(&hello).await.unwrap();

        let chunks = writes.lock().unwrap().clone();
        let mut offset = 0usize;
        let mut saw_mid_boundary = false;
        let mut saw_end_boundary = false;
        let mut post_sni_writes = 0usize;
        for chunk in &chunks {
            assert!(!chunk.windows(host.len()).any(|w| w == host.as_bytes()));
            if offset >= end {
                post_sni_writes += 1;
            }
            offset += chunk.len();
            if offset == mid {
                saw_mid_boundary = true;
            }
            if offset == end {
                saw_end_boundary = true;
            }
        }
        assert_eq!(offset, hello.len());
        assert!(saw_mid_boundary);
        assert!(saw_end_boundary);
        let tail_len = hello.len() - end;
        let expected_tail_writes = tail_len.div_ceil(25);
        assert_eq!(post_sni_writes, expected_tail_writes);
    }

    #[tokio::test]
    async fn poll_read_clears_pending_delay_and_hrr_rearms_fragmentation() {
        let host = "api.cloudflareclient.com";
        let hello = client_hello_with_tail(host, 200);
        let (mut writer, writes) = RecordingWriter::new(usize::MAX);
        writer
            .read_chunks
            .push_back(vec![0x16, 0x03, 0x03, 0x00, 0x01, 0x02]);
        let cfg = FragmentConfig {
            enabled: true,
            mode: FragmentMode::TlsRecord,
            size_min: 64,
            size_max: 64,
            delay_min_ms: 5,
            delay_max_ms: 5,
            sni_split: true,
            header_split: 0,
        };
        let mut stream = FragmentingStream::new(writer, cfg);
        stream.write_all(&hello).await.unwrap();
        assert!(stream.pending_delay.is_none());

        let mut resp = [0u8; 6];
        let n = stream.read(&mut resp).await.unwrap();
        assert_eq!(n, 6);
        assert!(!stream.fragmenting);
        assert!(stream.pending_delay.is_none());

        let first_count = writes.lock().unwrap().len();
        stream.write_all(&hello).await.unwrap();
        let all = writes.lock().unwrap().clone();
        let second_hello_writes = &all[first_count..];
        assert!(second_hello_writes.len() >= 2);
        for chunk in second_hello_writes {
            assert!(!chunk.windows(host.len()).any(|w| w == host.as_bytes()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_boringssl_tls13_and_hrr_handshakes_succeed_with_record_fragmentation() {
        let (cert, pkey) = self_signed_cert();
        let host = "api.cloudflareclient.com";

        for force_hrr in [false, true] {
            let mut acceptor =
                boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                    .unwrap();
            acceptor.set_certificate(&cert).unwrap();
            acceptor.set_private_key(&pkey).unwrap();
            if force_hrr {
                acceptor.set_curves_list("P-384").unwrap();
            }
            let acceptor = acceptor.build();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
                let mut ping = [0u8; 4];
                tls.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"ping");
                tls.write_all(b"pong").await.unwrap();
                tls.flush().await.unwrap();
                // Wait for client close before dropping the Windows loopback socket
                // (an unread OOB byte in Winsock causes RST on immediate socket close).
                let _ = tls.read(&mut [0u8; 1]).await;
            });

            let mut connector =
                boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
            connector.set_verify(boring::ssl::SslVerifyMode::NONE);
            if force_hrr {
                connector.set_curves_list("X25519:P-384").unwrap();
            }
            let mut config = connector.build().configure().unwrap();
            config.set_verify_hostname(false);

            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            tcp.set_nodelay(true).unwrap();

            let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let cap_clone = Arc::clone(&captured);

            struct TapStream<S> {
                inner: S,
                writes: Arc<Mutex<Vec<Vec<u8>>>>,
            }
            impl<S: AsyncRead + Unpin> AsyncRead for TapStream<S> {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
                }
            }
            impl<S: AsyncWrite + Unpin> AsyncWrite for TapStream<S> {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    let this = self.get_mut();
                    match Pin::new(&mut this.inner).poll_write(cx, buf) {
                        Poll::Ready(Ok(n)) => {
                            if n > 0 {
                                this.writes.lock().unwrap().push(buf[..n].to_vec());
                            }
                            Poll::Ready(Ok(n))
                        }
                        other => other,
                    }
                }
                fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.get_mut().inner).poll_flush(cx)
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
                }
            }

            let cfg = FragmentConfig {
                enabled: true,
                mode: FragmentMode::TlsRecord,
                size_min: 64,
                size_max: 128,
                delay_min_ms: 1,
                delay_max_ms: 2,
                sni_split: true,
                header_split: 0,
            };
            let stream = FragmentingStream::new(
                TapStream {
                    inner: tcp,
                    writes: cap_clone,
                },
                cfg,
            );
            let mut tls = tokio_boring::connect(config, host, stream)
                .await
                .map_err(|e| e.to_string())
                .unwrap();
            tls.write_all(b"ping").await.unwrap();
            tls.flush().await.unwrap();
            let mut pong = [0u8; 4];
            tls.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"pong");
            drop(tls);
            server_task.await.unwrap();

            let writes = captured.lock().unwrap().clone();
            let mut handshake_writes = 0usize;
            for w in &writes {
                assert!(
                    !w.windows(host.len()).any(|s| s == host.as_bytes()),
                    "full SNI exposed in single wire write (force_hrr={force_hrr})"
                );
                if w.first() == Some(&0x16) {
                    let parsed = parse_tls_records(w);
                    assert!(!parsed.is_empty());
                    handshake_writes += 1;
                }
            }
            if force_hrr {
                assert!(
                    handshake_writes >= 4,
                    "expected fragmented initial + HRR ClientHello"
                );
            } else {
                assert!(
                    handshake_writes >= 2,
                    "expected fragmented ClientHello records"
                );
            }
        }
    }

    #[tokio::test]
    async fn size_and_delay_bounds_prevent_32bit_wrap_and_overflow() {
        let _options = crate::tls::hold_options().await;
        clear_fragment_settings();
        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "4294967296-8589934592");
        crate::settings::set(
            "AETHER_MASQUE_H2_FRAGMENT_DELAY",
            "18446744073709551615-18446744073709551615",
        );
        let cfg = FragmentConfig::from_env();
        assert_eq!(cfg.size_min, 16_384);
        assert_eq!(cfg.size_max, 16_384);
        assert_eq!(cfg.delay_min_ms, 60_000);
        assert_eq!(cfg.delay_max_ms, 60_000);

        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "0-0");
        let zero = FragmentConfig::from_env();
        assert_eq!(zero.size_min, 1);
        assert_eq!(zero.size_max, 1);

        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "200-50");
        let inverted = FragmentConfig::from_env();
        assert_eq!(inverted.size_min, 50);
        assert_eq!(inverted.size_max, 200);
        clear_fragment_settings();
    }

    #[tokio::test]
    async fn fragment_cli_flags_enable_fragmentation_and_reject_missing_values() {
        let _options = crate::tls::hold_options().await;

        clear_fragment_settings();
        assert_eq!(
            crate::cli::parse_args(vec!["--fragment-tcp".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        let cfg = FragmentConfig::from_env();
        assert!(cfg.enabled);
        assert_eq!(cfg.mode, FragmentMode::Tcp);
        assert!(cfg.sni_split);

        clear_fragment_settings();
        assert_eq!(
            crate::cli::parse_args(vec![
                "--fragment-mode".into(),
                "tls".into(),
                "--no-fragment-sni".into(),
                "--fragment-size".into(),
                "32-96".into(),
                "--fragment-delay".into(),
                "1-5".into(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        let cfg = FragmentConfig::from_env();
        assert!(cfg.enabled);
        assert_eq!(cfg.mode, FragmentMode::TlsRecord);
        assert!(!cfg.sni_split);
        assert_eq!(cfg.size_min, 32);
        assert_eq!(cfg.size_max, 96);
        assert_eq!(cfg.delay_min_ms, 1);
        assert_eq!(cfg.delay_max_ms, 5);

        clear_fragment_settings();
        assert_eq!(
            crate::cli::parse_args(vec!["--no-fragment-sni".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        let cfg = FragmentConfig::from_env();
        assert!(!cfg.enabled);
        assert!(!cfg.sni_split);

        clear_fragment_settings();
        assert_eq!(
            crate::cli::parse_args(vec!["--fragment-sni".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        let cfg = FragmentConfig::from_env();
        assert!(cfg.enabled);
        assert!(cfg.sni_split);

        for flag in ["--fragment-mode", "--fragment-size", "--fragment-delay"] {
            clear_fragment_settings();
            assert!(crate::cli::parse_args(vec![flag.into()]).is_err());
        }

        clear_fragment_settings();
        assert!(
            crate::cli::parse_args(vec!["--fragment-mode".into(), "bogus".into()]).is_err()
        );
        assert!(!FragmentConfig::from_env().enabled);
        clear_fragment_settings();
    }

    #[tokio::test]
    async fn app_data_marks_handshake_done_and_stops_fragmenting_ciphertext() {
        assert!(!is_client_hello(&[0x16, 0x04, 0x01, 0x00, 0x10, 0x01]));
        assert!(!is_client_hello(&[0x16, 0x03, 0x05, 0x00, 0x10, 0x01]));
        assert!(is_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x10, 0x01]));

        let (writer, writes) = RecordingWriter::new(usize::MAX);
        let cfg = FragmentConfig {
            enabled: true,
            mode: FragmentMode::TlsRecord,
            size_min: 4,
            size_max: 4,
            delay_min_ms: 0,
            delay_max_ms: 0,
            sni_split: true,
            header_split: 0,
        };
        let mut stream = FragmentingStream::new(writer, cfg);

        let app_data = [0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        stream.write_all(&app_data).await.unwrap();

        let mut ciphertext = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01];
        ciphertext.extend_from_slice(&[0xaa; 15]);
        stream.write_all(&ciphertext).await.unwrap();

        let recorded = writes.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0], app_data);
        assert_eq!(recorded[1], ciphertext);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_boringssl_tls13_handshake_succeeds_with_tcp_header_sni_and_oob_byte1() {
        let (cert, pkey) = self_signed_cert();
        let host = "api.cloudflareclient.com";

        for use_oob in [false, true] {
            let mut acceptor =
                boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                    .unwrap();
            acceptor.set_certificate(&cert).unwrap();
            acceptor.set_private_key(&pkey).unwrap();
            let acceptor = acceptor.build();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
                let mut ping = [0u8; 4];
                tls.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"ping");
                tls.write_all(b"pong").await.unwrap();
                tls.flush().await.unwrap();
                // Wait for client close before dropping the Windows loopback socket
                // (an unread OOB byte in Winsock causes RST on immediate socket close).
                let _ = tls.read(&mut [0u8; 1]).await;
            });

            let mut connector =
                boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
            connector.set_verify(boring::ssl::SslVerifyMode::NONE);
            let mut config = connector.build().configure().unwrap();
            config.set_verify_hostname(false);

            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            tcp.set_nodelay(true).unwrap();

            let cfg = if use_oob {
                FragmentConfig::tcp_oob_byte1()
            } else {
                FragmentConfig::tcp_header_sni()
            };
            let stream = TcpFragmentStream::new(tcp, cfg, true);
            let mut tls = tokio_boring::connect(config, host, stream)
                .await
                .map_err(|e| e.to_string())
                .unwrap();
            tls.write_all(b"ping").await.unwrap();
            tls.flush().await.unwrap();
            let mut pong = [0u8; 4];
            tls.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"pong");
            drop(tls);
            server_task.await.unwrap();
        }
    }
}
