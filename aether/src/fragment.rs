use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_TLS_PLAINTEXT_LEN: usize = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentMode {
    TlsRecord,
    Tcp,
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
        }
    }

    pub fn from_env() -> Self {
        let enabled = crate::settings::flag("AETHER_MASQUE_H2_FRAGMENT");
        let mode = if crate::settings::flag("AETHER_MASQUE_H2_FRAGMENT_TCP")
            || crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_MODE")
                .map(|v| v.trim().eq_ignore_ascii_case("tcp"))
                .unwrap_or(false)
        {
            FragmentMode::Tcp
        } else {
            FragmentMode::TlsRecord
        };

        let default_size = match mode {
            FragmentMode::TlsRecord => (64, 128),
            FragmentMode::Tcp => (8, 16),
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

        let sni_split = if enabled {
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SNI")
                .map(|v| crate::settings::is_truthy(&v))
                .unwrap_or(true)
        } else {
            false
        };

        Self {
            enabled,
            mode,
            size_min,
            size_max,
            delay_min_ms,
            delay_max_ms,
            sni_split,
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
    buf.first() == Some(&0x16) && buf.get(5) == Some(&0x01)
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
        if content_type == 0x16 && rec_len > 0 && buf.get(off + 5) == Some(&0x01) {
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
    fragmenting: bool,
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
            fragmenting: cfg.enabled,
            cfg,
            tcp_state: TcpFragmentState::Fresh,
            inflight_record_write: false,
            queued: VecDeque::new(),
            current: Vec::new(),
            current_off: 0,
            pending_delay: None,
        }
    }
}

impl<S: AsyncWrite + Unpin> FragmentingStream<S> {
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
                                let delay = self.cfg.pick_delay();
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
        this.pending_delay = None;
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
                    this.inflight_record_write = false;
                    this.queued.clear();
                    this.current.clear();
                    this.current_off = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.cfg.enabled && !this.fragmenting && find_client_hello_record(buf).is_some() {
            this.fragmenting = true;
            this.tcp_state = TcpFragmentState::Fresh;
        }

        if !this.fragmenting {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if this.cfg.mode == FragmentMode::TlsRecord {
            if let Some(records) = fragment_tls_record(buf, &this.cfg) {
                this.queued.extend(records);
                this.inflight_record_write = true;
                return match this.poll_drain_queued(cx) {
                    Poll::Ready(Ok(())) => {
                        this.inflight_record_write = false;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        this.inflight_record_write = false;
                        this.queued.clear();
                        this.current.clear();
                        this.current_off = 0;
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
            this.tcp_state = if this.cfg.sni_split {
                let sni = find_client_hello_record(buf).and_then(|(ch_start, ch_end)| {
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
        if this.current_off < this.current.len() || !this.queued.is_empty() {
            match this.poll_drain_queued(cx) {
                Poll::Ready(Ok(())) => this.inflight_record_write = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        !self.fragmenting && !self.inflight_record_write && self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.fragmenting && !this.inflight_record_write {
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
            "AETHER_MASQUE_H2_FRAGMENT_TCP",
            "AETHER_MASQUE_H2_FRAGMENT_SNI",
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
        assert_eq!(cfg.mode, FragmentMode::TlsRecord);

        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SNI", "0");
        crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_MODE", "tcp");
        let tcp_cfg = FragmentConfig::from_env();
        assert!(!tcp_cfg.sni_split);
        assert_eq!(tcp_cfg.mode, FragmentMode::Tcp);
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
    }
}
