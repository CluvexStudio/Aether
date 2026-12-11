use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::{Rng, RngExt};
use tokio::net::UdpSocket;

/// RFC-authentic UDP opener selected for MASQUE HTTP/3 (QUIC) pre-handshake obfuscation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3DecoyOpener {
    Off,
    /// Polymorphic fast RFC opener (STUN Binding Request or variable-length QUIC 0-RTT).
    PolymorphicFast,
    /// Polymorphic balanced RFC opener (STUN, variable QUIC 0-RTT, or NTPv4).
    PolymorphicBalanced,
    /// Multi-protocol aggressive opener (STUN, QUIC 0-RTT, or NTPv4) paired with follow-ups.
    PolymorphicAggressive,
    Stun,
    ZeroRtt,
    Dtls12,
    Dns,
    Ntp,
    IkeV2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoizeConfig {
    pub opener: H3DecoyOpener,
    pub followup_count: usize,
    pub pad_min: usize,
    pub pad_max: usize,
    pub delay_min_ms: u64,
    pub delay_max_ms: u64,
    pub custom_cps: Option<String>,
}

impl NoizeConfig {
    pub fn off() -> Self {
        Self {
            opener: H3DecoyOpener::Off,
            followup_count: 0,
            pad_min: 0,
            pad_max: 0,
            delay_min_ms: 0,
            delay_max_ms: 0,
            custom_cps: None,
        }
    }

    /// Single RFC opener (STUN or variable QUIC 0-RTT) + short random jitter, zero raw junk.
    pub fn stealth() -> Self {
        Self {
            opener: H3DecoyOpener::PolymorphicFast,
            followup_count: 0,
            pad_min: 40,
            pad_max: 112,
            delay_min_ms: 2,
            delay_max_ms: 8,
            custom_cps: None,
        }
    }

    pub fn light() -> Self {
        Self::stealth()
    }

    /// Default balanced H3 profile: RFC opener + 1 protocol-coherent/entropy-safe follow-up.
    pub fn firewall() -> Self {
        Self {
            opener: H3DecoyOpener::PolymorphicBalanced,
            followup_count: 1,
            pad_min: 48,
            pad_max: 168,
            delay_min_ms: 3,
            delay_max_ms: 12,
            custom_cps: None,
        }
    }

    pub fn balanced() -> Self {
        Self::firewall()
    }

    /// Strict-DPI profile: RFC opener + 3 coherent/entropy-safe follow-ups to clear multi-packet
    /// stateful inspection windows without emitting high-entropy random bursts.
    pub fn gfw() -> Self {
        Self {
            opener: H3DecoyOpener::PolymorphicAggressive,
            followup_count: 3,
            pad_min: 56,
            pad_max: 240,
            delay_min_ms: 4,
            delay_max_ms: 16,
            custom_cps: None,
        }
    }

    pub fn for_opener(opener: H3DecoyOpener, followup_count: usize) -> Self {
        Self {
            opener,
            followup_count,
            pad_min: 48,
            pad_max: 168,
            delay_min_ms: 3,
            delay_max_ms: 12,
            custom_cps: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.opener != H3DecoyOpener::Off || self.followup_count > 0 || self.custom_cps.is_some()
    }
}

pub fn from_profile(name: &str) -> NoizeConfig {
    let mut cfg = match name.trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "0" | "false" => NoizeConfig::off(),
        "light" | "stealth" | "clean" => NoizeConfig::stealth(),
        "gfw" | "aggressive" | "heavy" => NoizeConfig::gfw(),
        "stun" => NoizeConfig::for_opener(H3DecoyOpener::Stun, 1),
        "0rtt" | "zerortt" | "zero-rtt" => NoizeConfig::for_opener(H3DecoyOpener::ZeroRtt, 0),
        "dtls" | "webrtc" => NoizeConfig::for_opener(H3DecoyOpener::Dtls12, 1),
        "dns" => NoizeConfig::for_opener(H3DecoyOpener::Dns, 1),
        "ntp" => NoizeConfig::for_opener(H3DecoyOpener::Ntp, 1),
        "ikev2" => NoizeConfig::for_opener(H3DecoyOpener::IkeV2, 1),
        _ => NoizeConfig::firewall(),
    };
    if cfg.is_enabled() {
        if let Ok(raw) = std::env::var("AETHER_NOIZE_CPS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.custom_cps = Some(trimmed.to_string());
            }
        }
    }
    cfg
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

const STUN_SOFTWARE_LABELS: &[&[u8]] = &[
    b"libwebrtc",
    b"Chrome/154",
    b"Coturn-4.6",
    b"pion/stun",
    b"Mozilla/160",
];

/// RFC 5389/8489 STUN Binding Request with variable shapes (20B, 28B, or 36..56B with CRC-32 FINGERPRINT).
pub(crate) fn build_stun_binding_request() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut txid = [0u8; 12];
    rng.fill_bytes(&mut txid);
    let shape: u8 = rng.random_range(0..3);

    let mut attrs = Vec::with_capacity(32);
    if shape == 2 {
        let label = STUN_SOFTWARE_LABELS[rng.random_range(0..STUN_SOFTWARE_LABELS.len())];
        attrs.extend_from_slice(&[0x80, 0x22]);
        attrs.extend_from_slice(&(label.len() as u16).to_be_bytes());
        attrs.extend_from_slice(label);
        let pad = (4 - (label.len() % 4)) % 4;
        attrs.resize(attrs.len() + pad, 0);
    }
    let with_fingerprint = shape >= 1;
    let total_attr_len = attrs.len() + if with_fingerprint { 8 } else { 0 };

    let mut pkt = Vec::with_capacity(20 + total_attr_len);
    pkt.extend_from_slice(&[0x00, 0x01]);
    pkt.extend_from_slice(&(total_attr_len as u16).to_be_bytes());
    pkt.extend_from_slice(&0x2112_a442u32.to_be_bytes());
    pkt.extend_from_slice(&txid);
    pkt.extend_from_slice(&attrs);
    if with_fingerprint {
        let fp = crc32_ieee(&pkt) ^ 0x5354_554e;
        pkt.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
        pkt.extend_from_slice(&fp.to_be_bytes());
    }
    pkt
}

fn build_stun_binding_indication() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut txid = [0u8; 12];
    rng.fill_bytes(&mut txid);
    let with_fp = rng.random::<bool>();
    let attr_len: u16 = if with_fp { 8 } else { 0 };
    let mut pkt = Vec::with_capacity(20 + attr_len as usize);
    pkt.extend_from_slice(&[0x00, 0x11]);
    pkt.extend_from_slice(&attr_len.to_be_bytes());
    pkt.extend_from_slice(&0x2112_a442u32.to_be_bytes());
    pkt.extend_from_slice(&txid);
    if with_fp {
        let fp = crc32_ieee(&pkt) ^ 0x5354_554e;
        pkt.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
        pkt.extend_from_slice(&fp.to_be_bytes());
    }
    pkt
}

/// RFC 9000 §17.2.3 QUIC v1 0-RTT Long Header with variable CID lengths and payload size (48..220B).
pub(crate) fn build_quic_zero_rtt() -> Vec<u8> {
    let mut rng = rand::rng();
    let dcid_len = rng.random_range(8..=16usize);
    let scid_len = rng.random_range(0..=8usize);
    let payload_len = rng.random_range(32..=180usize);
    let mut pkt = Vec::with_capacity(7 + dcid_len + scid_len + 2 + payload_len);
    pkt.push(0xd0 | (rng.random::<u8>() & 0x03));
    pkt.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    pkt.push(dcid_len as u8);
    let dcid_start = pkt.len();
    pkt.resize(dcid_start + dcid_len, 0);
    rng.fill_bytes(&mut pkt[dcid_start..]);
    pkt.push(scid_len as u8);
    if scid_len > 0 {
        let scid_start = pkt.len();
        pkt.resize(scid_start + scid_len, 0);
        rng.fill_bytes(&mut pkt[scid_start..]);
    }
    pkt.extend_from_slice(&((payload_len as u16) | 0x4000).to_be_bytes());
    let pay_start = pkt.len();
    pkt.resize(pay_start + payload_len, 0);
    rng.fill_bytes(&mut pkt[pay_start..]);
    pkt
}

fn build_quic_short_header_decoy(min_len: usize, max_len: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let lo = min_len.max(36);
    let hi = max_len.max(lo);
    let len = if hi == lo {
        lo
    } else {
        rng.random_range(lo..=hi)
    };
    let mut pkt = vec![0u8; len];
    rng.fill_bytes(&mut pkt);
    pkt[0] = 0x40 | (pkt[0] & 0x3f);
    pkt
}

fn build_dtls12_client_hello() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let with_session_id = rng.random::<bool>();
    let pad_ext_len: usize = rng.random_range(0..=48);

    let mut body = Vec::with_capacity(160 + pad_ext_len);
    body.extend_from_slice(&[0xfe, 0xfd]);
    body.extend_from_slice(&random);
    if with_session_id {
        body.push(32);
        let sid_start = body.len();
        body.resize(sid_start + 32, 0);
        rng.fill_bytes(&mut body[sid_start..]);
    } else {
        body.push(0);
    }
    body.push(0);
    let ciphers: [u16; 4] = [0xc02b, 0xc02f, 0xcca9, 0xcca8];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);
    let base_exts: &[u8] = &[
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x0b, 0x00, 0x02, 0x01,
        0x00, 0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x07, 0x00, 0x00, 0x17, 0x00, 0x00,
    ];
    let total_exts_len = base_exts.len() + if pad_ext_len > 0 { 4 + pad_ext_len } else { 0 };
    body.extend_from_slice(&(total_exts_len as u16).to_be_bytes());
    body.extend_from_slice(base_exts);
    if pad_ext_len > 0 {
        body.extend_from_slice(&0x0015u16.to_be_bytes());
        body.extend_from_slice(&(pad_ext_len as u16).to_be_bytes());
        body.resize(body.len() + pad_ext_len, 0);
    }

    let bl = body.len() as u32;
    let mut hs = Vec::with_capacity(12 + body.len());
    hs.push(0x01);
    hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    hs.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
    hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(13 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_rtcp_keepalive() -> Vec<u8> {
    let mut rng = rand::rng();
    let extra_words = rng.random_range(0..=6usize);
    let len = 28 + extra_words * 4;
    let mut pkt = vec![0u8; len];
    pkt[0] = 0x80;
    pkt[1] = 201;
    let words_minus_one = ((len / 4) - 1) as u16;
    pkt[2..4].copy_from_slice(&words_minus_one.to_be_bytes());
    rng.fill_bytes(&mut pkt[4..]);
    pkt
}

const DNS_DECOY_DOMAINS: &[&str] = &[
    "ocsp.digicert.com",
    "time.apple.com",
    "crl.globalsign.com",
    "ocsp.sectigo.com",
    "www.cloudflare.com",
];

fn build_dns_query() -> Vec<u8> {
    let mut rng = rand::rng();
    let domain = DNS_DECOY_DOMAINS[rng.random_range(0..DNS_DECOY_DOMAINS.len())];
    let pad_len: usize = if rng.random::<bool>() {
        rng.random_range(8..=48)
    } else {
        0
    };
    let txid_hi = rng.random_range(0x10..=0x7fu8);
    let txid_lo: u8 = rng.random();
    let mut q = Vec::with_capacity(48 + domain.len() + pad_len);
    q.extend_from_slice(&[txid_hi, txid_lo]);
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    for label in domain.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    let rdlen: u16 = if pad_len > 0 { (4 + pad_len) as u16 } else { 0 };
    q.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00]);
    q.extend_from_slice(&rdlen.to_be_bytes());
    if pad_len > 0 {
        q.extend_from_slice(&12u16.to_be_bytes());
        q.extend_from_slice(&(pad_len as u16).to_be_bytes());
        q.resize(q.len() + pad_len, 0);
    }
    q
}

fn build_ntp_v4_request() -> Vec<u8> {
    let mut pkt = vec![0u8; 48];
    pkt[0] = 0x23;
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + 2_208_988_800;
    pkt[40..44].copy_from_slice(&(secs as u32).to_be_bytes());
    let frac: u32 = rand::random();
    pkt[44..48].copy_from_slice(&frac.to_be_bytes());
    pkt
}

fn build_ikev2_init() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut initiator_spi = [0u8; 8];
    rng.fill_bytes(&mut initiator_spi);
    let sa_body: [u8; 36] = [
        0x00, 0x00, 0x00, 0x24, 0x01, 0x01, 0x00, 0x03, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00,
        0x14, 0x80, 0x0e, 0x01, 0x00, 0x03, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x05, 0x00, 0x00,
        0x00, 0x08, 0x04, 0x00, 0x00, 0x1f,
    ];
    let mut ke_data = [0u8; 32];
    rng.fill_bytes(&mut ke_data);
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let mut nat_hash = [0u8; 20];
    rng.fill_bytes(&mut nat_hash);

    let sa_len = (4 + sa_body.len()) as u16;
    let ke_len = (8 + ke_data.len()) as u16;
    let ni_len = (4 + nonce.len()) as u16;
    let nat_len = (8 + nat_hash.len()) as u16;
    let total_length = 28u32 + sa_len as u32 + ke_len as u32 + ni_len as u32 + nat_len as u32;

    let mut pkt = Vec::with_capacity(total_length as usize);
    pkt.extend_from_slice(&initiator_spi);
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.extend_from_slice(&[33, 0x20, 34, 0x08, 0, 0, 0, 0]);
    pkt.extend_from_slice(&total_length.to_be_bytes());
    pkt.extend_from_slice(&[34, 0x00]);
    pkt.extend_from_slice(&sa_len.to_be_bytes());
    pkt.extend_from_slice(&sa_body);
    pkt.extend_from_slice(&[40, 0x00]);
    pkt.extend_from_slice(&ke_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x1f, 0x00, 0x00]);
    pkt.extend_from_slice(&ke_data);
    pkt.extend_from_slice(&[41, 0x00]);
    pkt.extend_from_slice(&ni_len.to_be_bytes());
    pkt.extend_from_slice(&nonce);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&nat_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x04]);
    pkt.extend_from_slice(&nat_hash);
    pkt
}

const PRINTABLE_ASCII: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-._~/:=?& ";

fn entropy_safe_pad(min_size: usize, max_size: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let lo = min_size.max(24);
    let hi = max_size.max(lo);
    let size = if hi == lo {
        lo
    } else {
        rng.random_range(lo..=hi)
    };
    let mut buf = vec![0u8; size];
    for b in &mut buf {
        *b = PRINTABLE_ASCII[rng.random_range(0..PRINTABLE_ASCII.len())];
    }
    if (buf[0] & 0xc0) == 0xc0 {
        buf[0] = b'a';
    }
    buf
}

fn is_quic_v1_initial(pkt: &[u8]) -> bool {
    pkt.len() >= 5 && (pkt[0] & 0xf0) == 0xc0 && pkt[1..5] == [0x00, 0x00, 0x00, 0x01]
}

#[derive(Clone, Copy)]
enum OpenerKind {
    Stun,
    ZeroRtt,
    Dtls12,
    Dns,
    Ntp,
    IkeV2,
}

fn build_opener(opener: H3DecoyOpener) -> Option<(OpenerKind, Vec<u8>)> {
    let mut rng = rand::rng();
    match opener {
        H3DecoyOpener::Off => None,
        H3DecoyOpener::PolymorphicFast => {
            if rng.random::<bool>() {
                Some((OpenerKind::Stun, build_stun_binding_request()))
            } else {
                Some((OpenerKind::ZeroRtt, build_quic_zero_rtt()))
            }
        }
        H3DecoyOpener::PolymorphicBalanced | H3DecoyOpener::PolymorphicAggressive => {
            match rng.random_range(0..3u8) {
                0 => Some((OpenerKind::Stun, build_stun_binding_request())),
                1 => Some((OpenerKind::ZeroRtt, build_quic_zero_rtt())),
                _ => Some((OpenerKind::Ntp, build_ntp_v4_request())),
            }
        }
        H3DecoyOpener::Stun => Some((OpenerKind::Stun, build_stun_binding_request())),
        H3DecoyOpener::ZeroRtt => Some((OpenerKind::ZeroRtt, build_quic_zero_rtt())),
        H3DecoyOpener::Dtls12 => Some((OpenerKind::Dtls12, build_dtls12_client_hello())),
        H3DecoyOpener::Dns => Some((OpenerKind::Dns, build_dns_query())),
        H3DecoyOpener::Ntp => Some((OpenerKind::Ntp, build_ntp_v4_request())),
        H3DecoyOpener::IkeV2 => Some((OpenerKind::IkeV2, build_ikev2_init())),
    }
}

fn build_followup(kind: OpenerKind, min_size: usize, max_size: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    match kind {
        OpenerKind::Stun if rng.random::<bool>() => build_stun_binding_indication(),
        OpenerKind::ZeroRtt if rng.random::<bool>() => {
            build_quic_short_header_decoy(min_size, max_size)
        }
        OpenerKind::Dtls12 if rng.random::<bool>() => build_rtcp_keepalive(),
        OpenerKind::Dns if rng.random::<bool>() => build_dns_query(),
        _ => entropy_safe_pad(min_size, max_size),
    }
}

fn parse_cps(spec: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let end = match spec[i..].find('>') {
            Some(e) => i + e,
            None => break,
        };
        let inner = spec[i + 1..end].trim();
        let mut parts = inner.splitn(2, char::is_whitespace);
        let tag = parts.next().unwrap_or("");
        let data = parts.next().unwrap_or("").trim();

        match tag {
            "b" => {
                let hexstr: String = data.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(decoded) = hex::decode(&hexstr) {
                    out.extend_from_slice(&decoded);
                }
            }
            "t" => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            "n" => {
                let nonce: u64 = rand::random();
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            "r" => {
                let len: usize = data.parse().unwrap_or(0).min(1024);
                if len > 0 {
                    let mut r = vec![0u8; len];
                    rand::rng().fill_bytes(&mut r);
                    out.extend_from_slice(&r);
                }
            }
            _ => {}
        }

        i = end + 1;
    }
    out
}

pub(crate) fn build_pre_handshake_packets(cfg: &NoizeConfig) -> Vec<Vec<u8>> {
    if !cfg.is_enabled() {
        return Vec::new();
    }
    let mut packets = Vec::with_capacity(
        1 + cfg.followup_count + usize::from(cfg.custom_cps.is_some()),
    );
    let mut kind = OpenerKind::Stun;
    if let Some((k, opener_pkt)) = build_opener(cfg.opener) {
        kind = k;
        debug_assert!(!is_quic_v1_initial(&opener_pkt));
        packets.push(opener_pkt);
    }
    if let Some(cps) = &cfg.custom_cps {
        let pkt = parse_cps(cps);
        if !pkt.is_empty() && !is_quic_v1_initial(&pkt) {
            packets.push(pkt);
        }
    }
    for _ in 0..cfg.followup_count {
        let mut pkt = build_followup(kind, cfg.pad_min, cfg.pad_max);
        if is_quic_v1_initial(&pkt) {
            pkt[0] = 0x40 | (pkt[0] & 0x3f);
        }
        packets.push(pkt);
    }
    packets
}

async fn sleep_jitter(min_ms: u64, max_ms: u64) {
    let hi = max_ms.max(min_ms);
    if hi == 0 {
        return;
    }
    let ms = if hi == min_ms {
        min_ms
    } else {
        rand::rng().random_range(min_ms..=hi)
    };
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

async fn send_datagram(sock: &UdpSocket, peer: SocketAddr, pkt: &[u8]) -> std::io::Result<usize> {
    if sock.peer_addr().is_ok() {
        return sock.send(pkt).await;
    }
    let target = match sock.local_addr() {
        Ok(local) => crate::upstream::relay_target(local, peer),
        Err(_) => peer,
    };
    sock.send_to(pkt, target).await
}

pub async fn pre_handshake(sock: &UdpSocket, peer: SocketAddr, cfg: &NoizeConfig) {
    let packets = build_pre_handshake_packets(cfg);
    if packets.is_empty() {
        return;
    }
    log::trace!("sending {} RFC pre-handshake decoy packet(s)", packets.len());
    for (idx, pkt) in packets.iter().enumerate() {
        match send_datagram(sock, peer, pkt).await {
            Ok(n) => log::trace!("h3_decoy[{idx}] sent {n} bytes"),
            Err(e) => log::debug!("h3_decoy[{idx}] send failed: {e}"),
        }
        sleep_jitter(cfg.delay_min_ms, cfg.delay_max_ms).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_the_app_offers_maps_to_a_distinct_config() {
        let off = from_profile("off");
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(!off.is_enabled());
        assert!(light.is_enabled());
        assert!(balanced.is_enabled());
        assert!(aggressive.is_enabled());

        assert_ne!(light.opener, balanced.opener);
        assert_ne!(balanced.followup_count, aggressive.followup_count);
    }

    #[test]
    fn noise_grows_with_the_profile_level() {
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(light.followup_count < balanced.followup_count);
        assert!(balanced.followup_count < aggressive.followup_count);
        assert!(light.pad_max < balanced.pad_max);
        assert!(balanced.pad_max < aggressive.pad_max);
    }

    #[test]
    fn the_legacy_profile_names_still_work() {
        assert_eq!(from_profile("firewall"), from_profile("balanced"));
        assert_eq!(from_profile("gfw"), from_profile("aggressive"));
        assert_eq!(from_profile("stealth"), from_profile("light"));
        assert!(!from_profile("none").is_enabled());
    }

    #[test]
    fn an_unknown_profile_falls_back_to_the_balanced_default() {
        assert_eq!(from_profile("something-else"), from_profile("balanced"));
    }

    #[test]
    fn builtin_profiles_never_emit_legacy_crlf_signature_or_quic_v1_initial() {
        for name in [
            "light",
            "stealth",
            "firewall",
            "balanced",
            "gfw",
            "aggressive",
            "stun",
            "0rtt",
            "dtls",
            "dns",
            "ntp",
            "ikev2",
        ] {
            let cfg = from_profile(name);
            for _ in 0..32 {
                let pkts = build_pre_handshake_packets(&cfg);
                assert!(!pkts.is_empty(), "profile {name} must emit >=1 decoy");
                for p in pkts {
                    assert!(
                        !is_quic_v1_initial(&p),
                        "profile {name} collided with QUIC v1 Initial"
                    );
                    assert!(
                        !p.windows(4).any(|w| w == [0x0d, 0x0a, 0x0d, 0x0a]),
                        "profile {name} emitted legacy 0d0a0d0a signature"
                    );
                }
            }
        }
    }
}
