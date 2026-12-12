use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::{Rng, RngExt};
use ring::{aead, hkdf};
use tokio::net::UdpSocket;

/// WireGuard message lengths that must never be imitated by auxiliary padding packets.
const WG_SIGNATURE_LENS: [usize; 4] = [32, 64, 92, 148];

/// RFC-compliant UDP decoy protocol emitted before WireGuard Handshake Initiation / Rekey
/// and matched during idle keepalive intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyProtocol {
    Off,
    /// Complete RFC 7296 IKE_SA_INIT with DH Group 31 (X25519, 32B KE) + NAT-D.
    IkeV2X25519,
    /// Complete RFC 7296 IKE_SA_INIT with DH Group 14 (2048-bit MODP, 256B KE) + NAT-D.
    IkeV2Group14,
    /// RFC 6347 DTLS 1.2 WebRTC ClientHello (`16 fe fd`) with `use_srtp`.
    Dtls12,
    /// RFC 9000/9001 QUIC v1 Initial (1200B) carrying an AEAD-protected TLS 1.3 ClientHello + SNI.
    QuicInitial,
    /// RFC 5389/8489 STUN Binding Request with magic cookie and CRC-32 FINGERPRINT.
    Stun,
    /// RFC 1035 DNS A query with EDNS0 OPT record.
    Dns,
    /// RFC 5905 NTPv4 48-byte client request.
    Ntp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AetherNoizeConfig {
    pub protocol: DecoyProtocol,
    pub pre_pad_count: usize,
    pub jc_after_hs: usize,
    pub pad_min: usize,
    pub pad_max: usize,
    pub delay_min_ms: u64,
    pub delay_max_ms: u64,
    pub keepalive_decoy: bool,
}

impl AetherNoizeConfig {
    pub fn off() -> Self {
        Self {
            protocol: DecoyProtocol::Off,
            pre_pad_count: 0,
            jc_after_hs: 0,
            pad_min: 0,
            pad_max: 0,
            delay_min_ms: 0,
            delay_max_ms: 0,
            keepalive_decoy: false,
        }
    }

    /// Minimal RFC 7296 IKEv2 (X25519) opener + 4 safe non-WG pads without keepalive decoy.
    pub fn light() -> Self {
        Self {
            protocol: DecoyProtocol::IkeV2X25519,
            pre_pad_count: 4,
            jc_after_hs: 0,
            pad_min: 48,
            pad_max: 190,
            delay_min_ms: 4,
            delay_max_ms: 9,
            keepalive_decoy: false,
        }
    }

    /// Default anti-DPI profile: complete RFC 7296 IKE_SA_INIT (X25519 + NAT-D) followed by 7
    /// safe non-WG padding packets (8 packets total before WireGuard Type 1, clearing typical
    /// first-N-packet stateful DPI windows) with jittered delay and RFC 3948 NAT-keepalive.
    pub fn ikev2() -> Self {
        Self {
            protocol: DecoyProtocol::IkeV2X25519,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    pub fn firewall() -> Self {
        Self::ikev2()
    }

    pub fn balanced() -> Self {
        Self::ikev2()
    }

    /// Heavier RFC 7296 IKE_SA_INIT (DH Group 14, 256B KE) + 9 safe non-WG padding packets.
    pub fn aggressive() -> Self {
        Self {
            protocol: DecoyProtocol::IkeV2Group14,
            pre_pad_count: 9,
            jc_after_hs: 2,
            pad_min: 72,
            pad_max: 340,
            delay_min_ms: 10,
            delay_max_ms: 18,
            keepalive_decoy: true,
        }
    }

    /// RFC 6347 DTLS 1.2 WebRTC ClientHello (`16 fe fd`) + 7 safe pads and RTCP keepalive decoy.
    pub fn dtls() -> Self {
        Self {
            protocol: DecoyProtocol::Dtls12,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    pub fn gfw() -> Self {
        // Empirical DPI testing showed DTLS 1.2 (16 fe fd) is actively blocked on some networks;
        // RFC STUN Binding Request is used as the strict-DPI profile instead.
        Self::stun()
    }

    /// RFC 9000/9001 QUIC v1 Initial (1200B) with AEAD-protected TLS 1.3 ClientHello + SNI + 7 pads.
    pub fn quic() -> Self {
        Self {
            protocol: DecoyProtocol::QuicInitial,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    /// RFC 5389/8489 STUN Binding Request with CRC-32 FINGERPRINT + 7 pads + STUN Indication keepalive.
    pub fn stun() -> Self {
        Self {
            protocol: DecoyProtocol::Stun,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    /// RFC 1035 DNS A query with EDNS0 OPT record + 7 safe pads.
    pub fn dns() -> Self {
        Self {
            protocol: DecoyProtocol::Dns,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    /// RFC 5905 NTPv4 48-byte client request + 7 safe pads.
    pub fn ntp() -> Self {
        Self {
            protocol: DecoyProtocol::Ntp,
            pre_pad_count: 7,
            jc_after_hs: 1,
            pad_min: 64,
            pad_max: 280,
            delay_min_ms: 8,
            delay_max_ms: 14,
            keepalive_decoy: true,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.protocol != DecoyProtocol::Off
    }
}

pub fn from_profile(name: &str) -> AetherNoizeConfig {
    match name.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => AetherNoizeConfig::off(),
        "light" => AetherNoizeConfig::light(),
        "ikev2" | "firewall" | "balanced" => AetherNoizeConfig::ikev2(),
        "aggressive" | "heavy" | "ikev2-grp14" => AetherNoizeConfig::aggressive(),
        "gfw" => AetherNoizeConfig::gfw(),
        "dtls" | "webrtc" => {
            log::warn!(
                "[!] --noize dtls emits DTLS 1.2 (16 fe fd), which some ISP DPIs actively block; prefer 'stun', 'gfw', or 'ikev2' if handshakes stall"
            );
            AetherNoizeConfig::dtls()
        }
        "quic" | "h3" => AetherNoizeConfig::quic(),
        "stun" => AetherNoizeConfig::stun(),
        "dns" => AetherNoizeConfig::dns(),
        "ntp" => AetherNoizeConfig::ntp(),
        _ => AetherNoizeConfig::firewall(),
    }
}

/// Complete RFC 7296 IKE_SA_INIT: HDR (28B) -> SAi1 (33) -> KEi (34) -> Ni (40) -> Notify NAT-D (41)
/// with optional second NAT_DETECTION_DESTINATION_IP (0x4005) for natural length variation.
pub(crate) fn build_ikev2_init(dh_group: u16, ke_bytes: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut initiator_spi = [0u8; 8];
    rng.fill_bytes(&mut initiator_spi);
    let dh_be = dh_group.to_be_bytes();
    let include_dst_natd = rng.random::<bool>();

    let sa_body: [u8; 36] = [
        0x00, 0x00, 0x00, 0x24, 0x01, 0x01, 0x00, 0x03, // Last=0, Len=36, Prop#1, IKE, SPI=0, 3 transforms
        0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x14, 0x80, 0x0e, 0x01, 0x00, // ENCR_AES_GCM_16 256-bit
        0x03, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x05, // PRF_HMAC_SHA2_256
        0x00, 0x00, 0x00, 0x08, 0x04, 0x00, dh_be[0], dh_be[1], // DH Group
    ];
    let mut ke_data = vec![0u8; ke_bytes];
    rng.fill_bytes(&mut ke_data);
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let mut nat_src_hash = [0u8; 20];
    rng.fill_bytes(&mut nat_src_hash);
    let mut nat_dst_hash = [0u8; 20];
    rng.fill_bytes(&mut nat_dst_hash);

    let sa_len = (4 + sa_body.len()) as u16;
    let ke_len = (8 + ke_data.len()) as u16;
    let ni_len = (4 + nonce.len()) as u16;
    let nat_len = (8 + nat_src_hash.len()) as u16;
    let total_length = 28u32
        + sa_len as u32
        + ke_len as u32
        + ni_len as u32
        + nat_len as u32
        + if include_dst_natd { nat_len as u32 } else { 0 };

    let mut pkt = Vec::with_capacity(total_length as usize);
    // IKE Header (28B): Next=33 (SA), Version=2.0, Exchange=34 (IKE_SA_INIT), Flags=0x08 (Initiator)
    pkt.extend_from_slice(&initiator_spi);
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.extend_from_slice(&[33, 0x20, 34, 0x08, 0, 0, 0, 0]);
    pkt.extend_from_slice(&total_length.to_be_bytes());
    // SA payload (next=34 KE)
    pkt.extend_from_slice(&[34, 0x00]);
    pkt.extend_from_slice(&sa_len.to_be_bytes());
    pkt.extend_from_slice(&sa_body);
    // KE payload (next=40 Nonce)
    pkt.extend_from_slice(&[40, 0x00]);
    pkt.extend_from_slice(&ke_len.to_be_bytes());
    pkt.extend_from_slice(&dh_be);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&ke_data);
    // Nonce payload (next=41 Notify)
    pkt.extend_from_slice(&[41, 0x00]);
    pkt.extend_from_slice(&ni_len.to_be_bytes());
    pkt.extend_from_slice(&nonce);
    // Notify NAT_DETECTION_SOURCE_IP (type 16388 = 0x4004)
    pkt.extend_from_slice(&[if include_dst_natd { 41 } else { 0 }, 0x00]);
    pkt.extend_from_slice(&nat_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x04]);
    pkt.extend_from_slice(&nat_src_hash);
    if include_dst_natd {
        // Notify NAT_DETECTION_DESTINATION_IP (type 16389 = 0x4005, next=0)
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&nat_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x05]);
        pkt.extend_from_slice(&nat_dst_hash);
    }
    pkt
}

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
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

/// RFC 5389/8489 STUN Binding Request with variable real-world shapes:
/// bare 20B, FINGERPRINT-only 28B, or rotated SOFTWARE + CRC-32 FINGERPRINT (36..56B).
pub(crate) fn build_stun_binding_request() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut txid = [0u8; 12];
    rng.fill_bytes(&mut txid);
    let shape: u8 = rng.random_range(0..3);

    let mut attrs = Vec::with_capacity(32);
    if shape == 2 {
        let label = STUN_SOFTWARE_LABELS[rng.random_range(0..STUN_SOFTWARE_LABELS.len())];
        attrs.extend_from_slice(&[0x80, 0x22]); // SOFTWARE
        attrs.extend_from_slice(&(label.len() as u16).to_be_bytes());
        attrs.extend_from_slice(label);
        let pad = (4 - (label.len() % 4)) % 4;
        attrs.resize(attrs.len() + pad, 0);
    }
    let with_fingerprint = shape >= 1;
    let total_attr_len = attrs.len() + if with_fingerprint { 8 } else { 0 };

    let mut pkt = Vec::with_capacity(20 + total_attr_len);
    pkt.extend_from_slice(&[0x00, 0x01]); // Binding Request
    pkt.extend_from_slice(&(total_attr_len as u16).to_be_bytes());
    pkt.extend_from_slice(&0x2112_a442u32.to_be_bytes()); // Magic cookie
    pkt.extend_from_slice(&txid);
    pkt.extend_from_slice(&attrs);
    if with_fingerprint {
        let fp = crc32_ieee(&pkt) ^ 0x5354_554e;
        pkt.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]); // FINGERPRINT (len 4)
        pkt.extend_from_slice(&fp.to_be_bytes());
    }
    pkt
}

/// RFC 5389 STUN Binding Indication (20B or 28B with CRC-32 FINGERPRINT).
pub(crate) fn build_stun_binding_indication() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut txid = [0u8; 12];
    rng.fill_bytes(&mut txid);
    let with_fp = rng.random::<bool>();
    let attr_len: u16 = if with_fp { 8 } else { 0 };
    let mut pkt = Vec::with_capacity(20 + attr_len as usize);
    pkt.extend_from_slice(&[0x00, 0x11]); // Binding Indication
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
#[cfg(test)]
fn build_quic_zero_rtt() -> Vec<u8> {
    let mut rng = rand::rng();
    let dcid_len = rng.random_range(8..=16usize);
    let scid_len = rng.random_range(0..=8usize);
    let payload_len = rng.random_range(32..=180usize);
    let mut pkt = Vec::with_capacity(7 + dcid_len + scid_len + 2 + payload_len);
    pkt.push(0xd0 | (rng.random::<u8>() & 0x03)); // Long Header, Fixed=1, Type=01 (0-RTT)
    pkt.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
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
    // 2-byte QUIC variable-length integer for Length (valid for 0..=16383)
    pkt.extend_from_slice(&((payload_len as u16) | 0x4000).to_be_bytes());
    let pay_start = pkt.len();
    pkt.resize(pay_start + payload_len, 0);
    rng.fill_bytes(&mut pkt[pay_start..]);
    pkt
}

/// RFC 9000 §17.3 QUIC 1-RTT Short Header decoy (fixed bit = 1, never Long Header).
pub(crate) fn build_quic_short_header_decoy(min_len: usize, max_len: usize) -> Vec<u8> {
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

/// RFC 6347 DTLS 1.2 WebRTC ClientHello (`16 fe fd`) with `use_srtp` and natural length variation.
pub(crate) fn build_dtls12_client_hello() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let with_session_id = rng.random::<bool>();
    let pad_ext_len: usize = rng.random_range(0..=48);

    let mut body = Vec::with_capacity(160 + pad_ext_len);
    body.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    body.extend_from_slice(&random);
    if with_session_id {
        body.push(32);
        let sid_start = body.len();
        body.resize(sid_start + 32, 0);
        rng.fill_bytes(&mut body[sid_start..]);
    } else {
        body.push(0); // session_id_len
    }
    body.push(0); // cookie_len
    let ciphers: [u16; 4] = [0xc02b, 0xc02f, 0xcca9, 0xcca8];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    let base_exts: &[u8] = &[
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17, // supported_groups: x25519, p256
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats: uncompressed
        0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x07, 0x00, // use_srtp: AEAD_AES_128_GCM
        0x00, 0x17, 0x00, 0x00, // extended_master_secret
    ];
    let total_exts_len = base_exts.len() + if pad_ext_len > 0 { 4 + pad_ext_len } else { 0 };
    body.extend_from_slice(&(total_exts_len as u16).to_be_bytes());
    body.extend_from_slice(base_exts);
    if pad_ext_len > 0 {
        // RFC 7685 TLS Padding extension (type 0x0015, zero-filled)
        body.extend_from_slice(&0x0015u16.to_be_bytes());
        body.extend_from_slice(&(pad_ext_len as u16).to_be_bytes());
        body.resize(body.len() + pad_ext_len, 0);
    }

    let bl = body.len() as u32;
    let mut hs = Vec::with_capacity(12 + body.len());
    hs.push(0x01); // ClientHello
    hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    hs.extend_from_slice(&[0x00, 0x00]); // message_seq = 0
    hs.extend_from_slice(&[0x00, 0x00, 0x00]); // fragment_offset = 0
    hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(13 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    rec.extend_from_slice(&[0x00, 0x00]); // epoch 0
    rec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // seq 0
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// RFC 3550 short RTCP Receiver Report (28..52B) matching a DTLS/WebRTC session keepalive.
pub(crate) fn build_rtcp_keepalive() -> Vec<u8> {
    let mut rng = rand::rng();
    let extra_words = rng.random_range(0..=6usize);
    let len = 28 + extra_words * 4;
    let mut pkt = vec![0u8; len];
    pkt[0] = 0x80; // V=2, P=0, RC=0
    pkt[1] = 201; // PT=201 (RTCP Receiver Report)
    let words_minus_one = ((len / 4) - 1) as u16;
    pkt[2..4].copy_from_slice(&words_minus_one.to_be_bytes());
    rng.fill_bytes(&mut pkt[4..]);
    pkt
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let mut out = vec![0u8; len];
    let info_ref: [&[u8]; 1] = [&info];
    prk.expand(&info_ref, Len(len))
        .expect("fixed HKDF-Expand-Label length")
        .fill(&mut out)
        .expect("HKDF output fill");
    out
}

/// RFC 9000/9001 QUIC v1 Initial packet (1200B) carrying an AEAD-protected TLS 1.3 ClientHello
/// with Header Protection applied.
fn build_quic_v1_initial(sni: &str) -> Vec<u8> {
    const QUIC_V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    rand::rng().fill_bytes(&mut dcid);
    rand::rng().fill_bytes(&mut scid);

    let mut ch_body = Vec::with_capacity(128);
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    let mut random = [0u8; 32];
    rand::rng().fill_bytes(&mut random);
    ch_body.extend_from_slice(&random);
    ch_body.push(0); // legacy_session_id_len
    ch_body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression: null

    let mut exts = Vec::with_capacity(64);
    let sb = sni.as_bytes();
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI
    exts.extend_from_slice(&((sb.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sb.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sb.len() as u16).to_be_bytes());
    exts.extend_from_slice(sb);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions: TLS 1.3
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']); // ALPN: h3
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let cl = ch_body.len() as u32;
    let mut tls_hs = Vec::with_capacity(4 + ch_body.len());
    tls_hs.push(0x01); // ClientHello
    tls_hs.extend_from_slice(&[(cl >> 16) as u8, (cl >> 8) as u8, cl as u8]);
    tls_hs.extend_from_slice(&ch_body);

    let mut plaintext = Vec::with_capacity(1160);
    plaintext.push(0x06); // CRYPTO frame
    plaintext.push(0x00); // offset 0
    plaintext.extend_from_slice(&((tls_hs.len() as u16) | 0x4000).to_be_bytes());
    plaintext.extend_from_slice(&tls_hs);

    let hdr_before_pn_len = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2;
    let pn_len = 2usize;
    let tag_len = 16usize;
    plaintext.resize(1200 - hdr_before_pn_len - pn_len - tag_len, 0x00);

    let quic_len = (pn_len + plaintext.len() + tag_len) as u16;
    let mut hdr = Vec::with_capacity(hdr_before_pn_len + pn_len);
    hdr.push(0xc1); // Long Header, Initial, 2-byte PN
    hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(&dcid);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(&scid);
    hdr.push(0x00); // token length 0
    hdr.extend_from_slice(&(quic_len | 0x4000).to_be_bytes());
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&[0x00, 0x00]); // packet number 0

    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &QUIC_V1_SALT);
    let initial_secret = salt.extract(&dcid);
    let client_in = hkdf_expand_label(&initial_secret, b"client in", 32);
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_in);
    let key_bytes = hkdf_expand_label(&client_prk, b"quic key", 16);
    let iv_bytes = hkdf_expand_label(&client_prk, b"quic iv", 12);
    let hp_bytes = hkdf_expand_label(&client_prk, b"quic hp", 16);

    let key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key_bytes).expect("key"));
    let nonce = aead::Nonce::try_assume_unique_for_key(&iv_bytes).expect("12B nonce");
    let mut ct = plaintext;
    key.seal_in_place_append_tag(nonce, aead::Aad::from(&hdr), &mut ct)
        .expect("QUIC Initial seal");

    let mut pkt = hdr;
    pkt.extend_from_slice(&ct);

    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes)
        .expect("QUIC HP key");
    let sample_start = pn_offset + 4;
    let mask = hp_key
        .new_mask(&pkt[sample_start..sample_start + 16])
        .expect("16B HP sample");
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_offset] ^= mask[1];
    pkt[pn_offset + 1] ^= mask[2];
    pkt
}

const DNS_DECOY_DOMAINS: &[&str] = &[
    "ocsp.digicert.com",
    "time.apple.com",
    "crl.globalsign.com",
    "ocsp.sectigo.com",
    "www.cloudflare.com",
];

/// RFC 1035 DNS A query with rotated benign domain and optional RFC 7830 EDNS0 padding.
pub(crate) fn build_dns_query() -> Vec<u8> {
    let mut rng = rand::rng();
    let domain = DNS_DECOY_DOMAINS[rng.random_range(0..DNS_DECOY_DOMAINS.len())];
    let pad_len: usize = if rng.random::<bool>() {
        rng.random_range(8..=48)
    } else {
        0
    };
    // Keep txid high byte outside WG types (1..=4) and QUIC Long Header (>= 0xc0).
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
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    // EDNS0 OPT record (UDP payload 1232)
    let rdlen: u16 = if pad_len > 0 { (4 + pad_len) as u16 } else { 0 };
    q.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00]);
    q.extend_from_slice(&rdlen.to_be_bytes());
    if pad_len > 0 {
        q.extend_from_slice(&12u16.to_be_bytes()); // EDNS0 Padding option (RFC 7830)
        q.extend_from_slice(&(pad_len as u16).to_be_bytes());
        q.resize(q.len() + pad_len, 0);
    }
    q
}

/// RFC 5905 NTPv4 48-byte client request.
pub(crate) fn build_ntp_v4_request() -> Vec<u8> {
    let mut pkt = vec![0u8; 48];
    pkt[0] = 0x23; // LI=0, VN=4, Mode=3 (Client)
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

const PRINTABLE_ASCII: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-._~/:=?& ";

/// Generates an entropy-safe padding packet that stays below fully-encrypted UDP classifier
/// thresholds (printable-ASCII weighted, zero `0x0d0a0d0a`), never starts with WireGuard
/// message types `1..=4`, never uses WireGuard signature lengths `{32, 64, 92, 148}`, and
/// never collides with QUIC Long Header bits (`0xc0`).
pub(crate) fn safe_pad_packet(min_size: usize, max_size: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let lo = min_size.max(24);
    let hi = max_size.max(lo);
    let mut size = if hi == lo {
        lo
    } else {
        rng.random_range(lo..=hi)
    };
    if WG_SIGNATURE_LENS.contains(&size) {
        size += 5;
    }
    let mut buf = vec![0u8; size];
    // Printable ASCII prefix + weighted body satisfies USENIX '23 Ex1-Ex5 exemptions
    // (printable ASCII > 50%, first 6+ bytes printable) while keeping byte 0 in 0x30..0x7a.
    for b in &mut buf {
        *b = PRINTABLE_ASCII[rng.random_range(0..PRINTABLE_ASCII.len())];
    }
    // Guarantee byte 0 never collides with WG (1..=4) or QUIC Long Header (>= 0xc0).
    if (1..=4).contains(&buf[0]) || (buf[0] & 0xc0) == 0xc0 {
        buf[0] = b'a';
    }
    buf
}

/// Protocol-coherent follow-up packet for clearing multi-packet stateful DPI windows without
/// emitting raw high-entropy noise.
pub(crate) fn build_followup_packet(
    protocol: DecoyProtocol,
    min_size: usize,
    max_size: usize,
) -> Vec<u8> {
    let mut rng = rand::rng();
    match protocol {
        DecoyProtocol::Stun => {
            if rng.random::<bool>() {
                build_stun_binding_indication()
            } else {
                safe_pad_packet(min_size, max_size)
            }
        }
        DecoyProtocol::Dtls12 => {
            if rng.random::<bool>() {
                build_rtcp_keepalive()
            } else {
                safe_pad_packet(min_size, max_size)
            }
        }
        DecoyProtocol::Dns => {
            if rng.random::<bool>() {
                build_dns_query()
            } else {
                safe_pad_packet(min_size, max_size)
            }
        }
        DecoyProtocol::QuicInitial => {
            if rng.random::<bool>() {
                build_quic_short_header_decoy(min_size, max_size)
            } else {
                safe_pad_packet(min_size, max_size)
            }
        }
        _ => safe_pad_packet(min_size, max_size),
    }
}

fn build_opener_packet(protocol: DecoyProtocol) -> Option<Vec<u8>> {
    match protocol {
        DecoyProtocol::Off => None,
        DecoyProtocol::IkeV2X25519 => Some(build_ikev2_init(31, 32)),
        DecoyProtocol::IkeV2Group14 => Some(build_ikev2_init(14, 256)),
        DecoyProtocol::Dtls12 => Some(build_dtls12_client_hello()),
        DecoyProtocol::QuicInitial => Some(build_quic_v1_initial("www.cloudflare.com")),
        DecoyProtocol::Stun => Some(build_stun_binding_request()),
        DecoyProtocol::Dns => Some(build_dns_query()),
        DecoyProtocol::Ntp => Some(build_ntp_v4_request()),
    }
}

fn build_keepalive_decoy(protocol: DecoyProtocol) -> Option<Vec<u8>> {
    match protocol {
        DecoyProtocol::Off => None,
        // RFC 3948 §2.3 IPsec/IKEv2 NAT-Keepalive packet (single 0xff octet).
        DecoyProtocol::IkeV2X25519 | DecoyProtocol::IkeV2Group14 => Some(vec![0xff]),
        DecoyProtocol::Dtls12 => Some(build_rtcp_keepalive()),
        DecoyProtocol::QuicInitial => {
            let mut p = safe_pad_packet(44, 60);
            p[0] = 0x40 | (p[0] & 0x3f); // QUIC Short Header (fixed bit = 1)
            Some(p)
        }
        DecoyProtocol::Stun => Some(build_stun_binding_indication()),
        DecoyProtocol::Dns => Some(build_dns_query()),
        DecoyProtocol::Ntp => Some(build_ntp_v4_request()),
    }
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

async fn send_connected(sock: &UdpSocket, pkt: &[u8]) {
    let _ = sock.send(pkt).await;
}

pub async fn apply_obfuscation(sock: &UdpSocket, _peer: SocketAddr, cfg: &AetherNoizeConfig) {
    if !cfg.is_enabled() {
        return;
    }

    if let Some(opener) = build_opener_packet(cfg.protocol) {
        send_connected(sock, &opener).await;
    }

    for _ in 0..cfg.pre_pad_count {
        sleep_jitter(1, 3).await;
        let pad = build_followup_packet(cfg.protocol, cfg.pad_min, cfg.pad_max);
        send_connected(sock, &pad).await;
    }

    sleep_jitter(cfg.delay_min_ms, cfg.delay_max_ms).await;
}

pub async fn send_post_handshake_junk(
    sock: &UdpSocket,
    _peer: SocketAddr,
    cfg: &AetherNoizeConfig,
) {
    if !cfg.is_enabled() || cfg.jc_after_hs == 0 {
        return;
    }
    for _ in 0..cfg.jc_after_hs {
        sleep_jitter(2, 6).await;
        let pad = build_followup_packet(cfg.protocol, cfg.pad_min, cfg.pad_max);
        send_connected(sock, &pad).await;
    }
}

pub async fn send_keepalive_junk(sock: &UdpSocket, cfg: &AetherNoizeConfig) {
    if !cfg.is_enabled() || !cfg.keepalive_decoy {
        return;
    }
    if let Some(pkt) = build_keepalive_decoy(cfg.protocol) {
        send_connected(sock, &pkt).await;
        sleep_jitter(2, 9).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_resolve_to_distinct_rfc_protocols() {
        assert!(!from_profile("off").is_enabled());
        assert_eq!(from_profile("firewall").protocol, DecoyProtocol::IkeV2X25519);
        assert_eq!(from_profile("ikev2").protocol, DecoyProtocol::IkeV2X25519);
        assert_eq!(from_profile("balanced").protocol, DecoyProtocol::IkeV2X25519);
        assert_eq!(from_profile("light").protocol, DecoyProtocol::IkeV2X25519);
        assert!(!from_profile("light").keepalive_decoy);
        assert_eq!(from_profile("aggressive").protocol, DecoyProtocol::IkeV2Group14);
        assert_eq!(from_profile("  GFW  ").protocol, DecoyProtocol::Stun);
        assert_eq!(from_profile("dtls").protocol, DecoyProtocol::Dtls12);
        assert_eq!(from_profile("quic").protocol, DecoyProtocol::QuicInitial);
        assert_eq!(from_profile("stun").protocol, DecoyProtocol::Stun);
        assert_eq!(from_profile("dns").protocol, DecoyProtocol::Dns);
        assert_eq!(from_profile("ntp").protocol, DecoyProtocol::Ntp);
    }

    #[test]
    fn ikev2_builder_produces_complete_rfc7296_sa_ke_nonce_natd() {
        for (dh_group, ke_bytes) in [(31u16, 32usize), (14u16, 256usize)] {
            let pkt = build_ikev2_init(dh_group, ke_bytes);
            assert_eq!(&pkt[8..16], &[0u8; 8], "responder SPI must be zero");
            assert_eq!(pkt[16], 33, "next payload must be SA (33)");
            assert_eq!(pkt[17], 0x20, "version must be IKEv2 (2.0)");
            assert_eq!(pkt[18], 34, "exchange must be IKE_SA_INIT (34)");
            assert_eq!(pkt[19], 0x08, "initiator flag must be set");
            let total = u32::from_be_bytes(pkt[24..28].try_into().unwrap()) as usize;
            assert_eq!(total, pkt.len());

            // Walk payload chain: SA(33) -> KE(34) -> Nonce(40) -> Notify(41) -> 0
            let sa_off = 28;
            assert_eq!(pkt[sa_off], 34, "SA next payload must be KE (34)");
            let sa_len = u16::from_be_bytes([pkt[sa_off + 2], pkt[sa_off + 3]]) as usize;
            let ke_off = sa_off + sa_len;
            assert_eq!(pkt[ke_off], 40, "KE next payload must be Nonce (40)");
            let ke_len = u16::from_be_bytes([pkt[ke_off + 2], pkt[ke_off + 3]]) as usize;
            assert_eq!(ke_len, 8 + ke_bytes);
            assert_eq!(
                u16::from_be_bytes([pkt[ke_off + 4], pkt[ke_off + 5]]),
                dh_group
            );
            let ni_off = ke_off + ke_len;
            assert_eq!(pkt[ni_off], 41, "Nonce next payload must be Notify (41)");
            let ni_len = u16::from_be_bytes([pkt[ni_off + 2], pkt[ni_off + 3]]) as usize;
            let nat_off = ni_off + ni_len;
            let nat_len = u16::from_be_bytes([pkt[nat_off + 2], pkt[nat_off + 3]]) as usize;
            if pkt[nat_off] == 41 {
                let nat2_off = nat_off + nat_len;
                assert_eq!(pkt[nat2_off], 0, "second Notify must be final payload");
                let nat2_len = u16::from_be_bytes([pkt[nat2_off + 2], pkt[nat2_off + 3]]) as usize;
                assert_eq!(nat2_off + nat2_len, pkt.len());
            } else {
                assert_eq!(pkt[nat_off], 0, "Notify must be final payload");
                assert_eq!(nat_off + nat_len, pkt.len());
            }
        }
    }

    #[test]
    fn dtls12_quic_stun_dns_ntp_openers_match_rfc_wire_formats() {
        let mut dtls_lens = std::collections::HashSet::new();
        for _ in 0..16 {
            let dtls = build_dtls12_client_hello();
            assert_eq!(dtls[0], 0x16);
            assert_eq!(&dtls[1..3], &[0xfe, 0xfd]);
            let rec_len = u16::from_be_bytes([dtls[11], dtls[12]]) as usize;
            assert_eq!(13 + rec_len, dtls.len());
            assert_eq!(dtls[13], 0x01, "DTLS ClientHello");
            dtls_lens.insert(dtls.len());
        }
        assert!(dtls_lens.len() > 1, "DTLS opener length should vary");

        let quic = build_quic_v1_initial("www.cloudflare.com");
        assert_eq!(quic.len(), 1200, "RFC 9000 §14.1 minimum Initial UDP size");
        assert_eq!(quic[0] & 0xf0, 0xc0, "QUIC Long Header Initial");
        assert_eq!(&quic[1..5], &[0x00, 0x00, 0x00, 0x01], "QUIC v1");

        let mut zrtt_lens = std::collections::HashSet::new();
        for _ in 0..24 {
            let zrtt = build_quic_zero_rtt();
            assert_eq!(zrtt[0] & 0xfc, 0xd0, "QUIC 0-RTT Long Header");
            assert_eq!(&zrtt[1..5], &[0x00, 0x00, 0x00, 0x01], "QUIC v1");
            assert!(zrtt.len() >= 48 && zrtt.len() <= 220);
            zrtt_lens.insert(zrtt.len());
        }
        assert!(zrtt_lens.len() > 1, "0-RTT opener length should vary");

        let mut stun_lens = std::collections::HashSet::new();
        for _ in 0..32 {
            let stun = build_stun_binding_request();
            assert!(stun.len() >= 20 && stun.len() <= 64);
            assert_eq!(&stun[0..2], &[0x00, 0x01]);
            let attr_len = u16::from_be_bytes([stun[2], stun[3]]) as usize;
            assert_eq!(20 + attr_len, stun.len());
            assert_eq!(&stun[4..8], &0x2112_a442u32.to_be_bytes());
            if stun.len() >= 28
                && stun[stun.len() - 8..stun.len() - 4] == [0x80, 0x28, 0x00, 0x04]
            {
                let expected_fp = crc32_ieee(&stun[..stun.len() - 8]) ^ 0x5354_554e;
                assert_eq!(&stun[stun.len() - 4..], &expected_fp.to_be_bytes());
            }
            stun_lens.insert(stun.len());
        }
        assert!(stun_lens.len() > 1, "STUN opener shape should vary");

        let mut dns_lens = std::collections::HashSet::new();
        for _ in 0..24 {
            let dns = build_dns_query();
            assert_eq!(&dns[2..6], &[0x01, 0x00, 0x00, 0x01]);
            assert_eq!(&dns[10..12], &[0x00, 0x01], "EDNS0 OPT ARCOUNT=1");
            dns_lens.insert(dns.len());
        }
        assert!(dns_lens.len() > 1, "DNS decoy length should vary");

        let ntp = build_ntp_v4_request();
        assert_eq!(ntp.len(), 48);
        assert_eq!(ntp[0], 0x23);
    }

    #[test]
    fn safe_pad_never_emits_wireguard_type_or_signature_length() {
        for _ in 0..500 {
            let p = safe_pad_packet(32, 160);
            assert!(
                !(1..=4).contains(&p[0]),
                "pad first byte collided with WG type: {}",
                p[0]
            );
            assert_ne!(p[0] & 0xc0, 0xc0, "pad must not collide with QUIC Long Header");
            assert!(
                !WG_SIGNATURE_LENS.contains(&p.len()),
                "pad length collided with WG size: {}",
                p.len()
            );
            assert!(
                p.iter().all(|&b| (0x20..=0x7e).contains(&b)),
                "entropy-safe pad must stay printable ASCII"
            );
            assert!(!p.windows(4).any(|w| w == [0x0d, 0x0a, 0x0d, 0x0a]));
        }
    }

    #[test]
    fn keepalive_decoys_match_active_protocol_without_wg_collision() {
        assert_eq!(build_keepalive_decoy(DecoyProtocol::Off), None);
        assert_eq!(
            build_keepalive_decoy(DecoyProtocol::IkeV2X25519),
            Some(vec![0xff])
        );
        let stun_ka = build_keepalive_decoy(DecoyProtocol::Stun).unwrap();
        assert!(stun_ka.len() == 20 || stun_ka.len() == 28);
        assert_eq!(&stun_ka[0..2], &[0x00, 0x11]);
        let dtls_ka = build_keepalive_decoy(DecoyProtocol::Dtls12).unwrap();
        assert!(dtls_ka.len() >= 28 && dtls_ka.len().is_multiple_of(4));
        assert_eq!(dtls_ka[1], 201);
        let quic_ka = build_keepalive_decoy(DecoyProtocol::QuicInitial).unwrap();
        assert_eq!(quic_ka[0] & 0xc0, 0x40);
    }
}
