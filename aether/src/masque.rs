use std::net::Ipv4Addr;

use octets::{Octets, OctetsMut};
use quiche::h3;
use rand::RngExt;

use crate::consts;
use crate::error::{AetherError, Result};

pub(crate) const DATA_PROBE_REQUIRED_SUCCESSES: u32 = 2;

pub(crate) fn data_check_enabled() -> bool {
    crate::settings::var("AETHER_MASQUE_NO_DATA_CHECK").is_err()
}

pub(crate) fn validation_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_MASQUE_VALIDATE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
pub const CAPSULE_DATAGRAM: u64 = 0x00;

#[derive(Debug, Clone)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub ip_version: u8,
    pub address: Vec<u8>,
    pub prefix_len: u8,
}

#[derive(Debug, Clone)]
pub struct RouteAdvertisement {
    pub ip_version: u8,
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub protocol: u8,
}

#[derive(Debug, Clone)]
pub enum Capsule {
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest,
    Datagram(Vec<u8>),
    RouteAdvertisement(Vec<RouteAdvertisement>),
    Unknown { kind: u64, payload: Vec<u8> },
}

pub fn connect_ip_request(authority: &str, path: &str) -> Vec<h3::Header> {
    vec![
        h3::Header::new(b":method", b"CONNECT"),
        h3::Header::new(b":protocol", consts::CF_CONNECT_PROTOCOL.as_bytes()),
        h3::Header::new(b":scheme", b"https"),
        h3::Header::new(b":authority", authority.as_bytes()),
        h3::Header::new(b":path", path.as_bytes()),
        h3::Header::new(b"user-agent", b""),
        h3::Header::new(b"capsule-protocol", b"?1"),
    ]
}

pub fn quarter_stream_id(stream_id: u64) -> u64 {
    stream_id / 4
}

pub fn encode_ip_datagram(stream_id: u64, ip_packet: &[u8]) -> Result<Vec<u8>> {
    let qsid = quarter_stream_id(stream_id);
    let ctx = consts::CONNECT_IP_CONTEXT_ID;

    let cap = varint_len(qsid) + varint_len(ctx) + ip_packet.len();
    let mut out = vec![0u8; cap];

    {
        let mut b = OctetsMut::with_slice(&mut out);
        b.put_varint(qsid).map_err(oct)?;
        b.put_varint(ctx).map_err(oct)?;
        b.put_bytes(ip_packet).map_err(oct)?;
    }

    Ok(out)
}

pub fn decode_ip_datagram(datagram: &[u8], expect_stream_id: u64) -> Result<Option<Vec<u8>>> {
    let Some(offset) = ip_datagram_payload_offset(datagram, expect_stream_id)? else {
        return Ok(None);
    };
    Ok(Some(datagram[offset..].to_vec()))
}

pub fn decode_ip_datagram_owned(
    mut datagram: Vec<u8>,
    expect_stream_id: u64,
) -> Result<Option<Vec<u8>>> {
    let Some(offset) = ip_datagram_payload_offset(&datagram, expect_stream_id)? else {
        return Ok(None);
    };
    datagram.drain(0..offset);
    Ok(Some(datagram))
}

fn ip_datagram_payload_offset(datagram: &[u8], expect_stream_id: u64) -> Result<Option<usize>> {
    let mut b = Octets::with_slice(datagram);

    let qsid = b.get_varint().map_err(oct)?;
    if qsid != quarter_stream_id(expect_stream_id) {
        return Ok(None);
    }

    let ctx = b.get_varint().map_err(oct)?;
    if ctx != consts::CONNECT_IP_CONTEXT_ID {
        return Ok(None);
    }

    Ok(Some(datagram.len() - b.cap()))
}

fn internet_checksum_sum(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Synthesizes an RFC 1191 ICMPv4 Fragmentation Needed (Type 3 Code 4) or RFC 4443 ICMPv6
/// Packet Too Big (Type 2 Code 0) message for an oversized IP packet rejected by QUIC PMTU.
pub fn synthesize_icmp_ptb(orig_pkt: &[u8], next_hop_mtu: u16) -> Option<Vec<u8>> {
    let version = orig_pkt.first()? >> 4;
    match version {
        4 => {
            if orig_pkt.len() < 20 || next_hop_mtu < 68 || (next_hop_mtu as usize) >= orig_pkt.len()
            {
                return None;
            }
            let ihl = ((orig_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > orig_pkt.len() {
                return None;
            }
            // RFC 1122: never send ICMP errors for ICMP, non-initial fragments, unspecified,
            // multicast, or broadcast packets.
            let proto = orig_pkt[9];
            let frag_offset = u16::from_be_bytes([orig_pkt[6], orig_pkt[7]]) & 0x1fff;
            if proto == 1 || frag_offset != 0 {
                return None;
            }
            let src = &orig_pkt[12..16];
            let dst = &orig_pkt[16..20];
            if src == [0, 0, 0, 0]
                || dst == [0, 0, 0, 0]
                || (src[0] & 0xf0) == 0xe0
                || (dst[0] & 0xf0) == 0xe0
                || dst == [255, 255, 255, 255]
            {
                return None;
            }
            // RFC 1812: quote as much of the original packet as fits in the 576B min IPv4 MTU.
            let quote_len = orig_pkt.len().min(576 - 28);
            let total_len = 20 + 8 + quote_len;
            let mut out = vec![0u8; total_len];
            // IPv4 header
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            out[6] = 0x40; // DF
            out[8] = 64; // TTL
            out[9] = 1; // ICMP
            out[12..16].copy_from_slice(dst);
            out[16..20].copy_from_slice(src);
            let ip_csum = finish_checksum(internet_checksum_sum(0, &out[..20]));
            out[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            // ICMPv4 Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed)
            out[20] = 3;
            out[21] = 4;
            out[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
            out[28..].copy_from_slice(&orig_pkt[..quote_len]);
            let icmp_csum = finish_checksum(internet_checksum_sum(0, &out[20..]));
            out[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(out)
        }
        6 => {
            // RFC 8200 / RFC 9484: IPv6 minimum link MTU is 1280.
            let v6_mtu = next_hop_mtu.max(1280);
            if orig_pkt.len() < 40 || (v6_mtu as usize) >= orig_pkt.len() {
                return None;
            }
            let next_hdr = orig_pkt[6];
            if next_hdr == 58 {
                return None;
            }
            let src = &orig_pkt[8..24];
            let dst = &orig_pkt[24..40];
            if src == [0u8; 16] || dst == [0u8; 16] || src[0] == 0xff || dst[0] == 0xff {
                return None;
            }
            let quote_len = orig_pkt.len().min(1280 - 48);
            let icmp_len = 8 + quote_len;
            let mut out = vec![0u8; 40 + icmp_len];
            // IPv6 header
            out[0] = 0x60;
            out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out[6] = 58; // ICMPv6
            out[7] = 64; // Hop limit
            out[8..24].copy_from_slice(dst);
            out[24..40].copy_from_slice(src);
            // ICMPv6 Type 2 (Packet Too Big), Code 0
            out[40] = 2;
            out[41] = 0;
            out[44..48].copy_from_slice(&(v6_mtu as u32).to_be_bytes());
            out[48..].copy_from_slice(&orig_pkt[..quote_len]);

            let mut sum = internet_checksum_sum(0, &out[8..40]);
            sum = internet_checksum_sum(sum, &(icmp_len as u32).to_be_bytes());
            sum = internet_checksum_sum(sum, &[0, 0, 0, 58]);
            sum = internet_checksum_sum(sum, &out[40..]);
            let icmp_csum = finish_checksum(sum);
            out[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

pub fn encode_capsule(kind: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(capsule_len(kind, value));
    append_capsule(&mut out, kind, value);
    out
}

fn capsule_len(kind: u64, value: &[u8]) -> usize {
    varint_len(kind) + varint_len(value.len() as u64) + value.len()
}

/// Writes a capsule onto the end of `out` instead of into a buffer of its own,
/// so a caller with several packets in hand can put them all in one frame.
pub fn append_capsule(out: &mut Vec<u8>, kind: u64, value: &[u8]) {
    let start = out.len();
    out.resize(start + capsule_len(kind, value), 0);

    let mut b = OctetsMut::with_slice(&mut out[start..]);
    let _ = b.put_varint(kind);
    let _ = b.put_varint(value.len() as u64);
    let _ = b.put_bytes(value);
}

pub fn encode_address_request(request_id: u64, ip_version: u8, prefix_len: u8) -> Vec<u8> {
    let value_len = varint_len(request_id) + 1 + 1;
    let mut value = vec![0u8; value_len];
    {
        let mut b = OctetsMut::with_slice(&mut value);
        let _ = b.put_varint(request_id);
        let _ = b.put_u8(ip_version);
        let _ = b.put_u8(prefix_len);
    }
    encode_capsule(CAPSULE_ADDRESS_REQUEST, &value)
}

pub fn encode_datagram_capsule(ip_packet: &[u8]) -> Vec<u8> {
    encode_capsule(CAPSULE_DATAGRAM, ip_packet)
}

pub fn append_datagram_capsule(out: &mut Vec<u8>, ip_packet: &[u8]) {
    append_capsule(out, CAPSULE_DATAGRAM, ip_packet)
}

pub fn strip_datagram_context(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() {
        return None;
    }

    let mut b = Octets::with_slice(payload);
    if let Ok(ctx) = b.get_varint() {
        if ctx == consts::CONNECT_IP_CONTEXT_ID {
            let rest = b.cap();
            let consumed = payload.len() - rest;
            let inner = &payload[consumed..];
            if looks_like_ip_packet(inner) {
                return Some(inner.to_vec());
            }
        }
    }

    if looks_like_ip_packet(payload) {
        return Some(payload.to_vec());
    }

    None
}

fn looks_like_ip_packet(data: &[u8]) -> bool {
    match data.first() {
        Some(first) => matches!(first >> 4, 4 | 6) && data.len() >= 20,
        None => false,
    }
}

pub struct CapsuleParser {
    buf: Vec<u8>,
}

const MAX_CAPSULE_BUF: usize = 256 * 1024;

impl CapsuleParser {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push(&mut self, data: &[u8]) {
        if self.buf.len().saturating_add(data.len()) > MAX_CAPSULE_BUF {
            log::warn!("capsule parser buffer exceeded {MAX_CAPSULE_BUF} bytes; resetting");
            self.buf.clear();
            return;
        }
        self.buf.extend_from_slice(data);
    }

    pub fn next_capsule(&mut self) -> Result<Option<Capsule>> {
        let mut b = Octets::with_slice(&self.buf);

        let kind = match b.get_varint() {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let len = match b.get_varint() {
            Ok(v) => v as usize,
            Err(_) => return Ok(None),
        };
        if b.cap() < len {
            return Ok(None);
        }

        let value = b.get_bytes(len).map_err(oct)?.to_vec();
        let consumed = b.off();
        self.buf.drain(0..consumed);

        let capsule = match kind {
            CAPSULE_ADDRESS_ASSIGN => Capsule::AddressAssign(parse_address_assign(&value)?),
            CAPSULE_ADDRESS_REQUEST => Capsule::AddressRequest,
            CAPSULE_ROUTE_ADVERTISEMENT => {
                Capsule::RouteAdvertisement(parse_route_advertisement(&value)?)
            }
            CAPSULE_DATAGRAM => Capsule::Datagram(value),
            other => Capsule::Unknown {
                kind: other,
                payload: value,
            },
        };

        Ok(Some(capsule))
    }
}

impl Default for CapsuleParser {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_address_assign(value: &[u8]) -> Result<Vec<AssignedAddress>> {
    let mut b = Octets::with_slice(value);
    let mut out = Vec::new();

    while b.cap() > 0 {
        let request_id = b.get_varint().map_err(oct)?;
        let ip_version = b.get_u8().map_err(oct)?;
        let addr_len = match ip_version {
            4 => 4,
            6 => 16,
            _ => return Err(AetherError::Capsule(format!("bad ip version {ip_version}"))),
        };
        let address = b.get_bytes(addr_len).map_err(oct)?.to_vec();
        let prefix_len = b.get_u8().map_err(oct)?;

        out.push(AssignedAddress {
            request_id,
            ip_version,
            address,
            prefix_len,
        });
    }

    Ok(out)
}

fn parse_route_advertisement(value: &[u8]) -> Result<Vec<RouteAdvertisement>> {
    let mut b = Octets::with_slice(value);
    let mut out = Vec::new();

    while b.cap() > 0 {
        let ip_version = b.get_u8().map_err(oct)?;
        let addr_len = match ip_version {
            4 => 4,
            6 => 16,
            _ => return Err(AetherError::Capsule(format!("bad ip version {ip_version}"))),
        };
        let start = b.get_bytes(addr_len).map_err(oct)?.to_vec();
        let end = b.get_bytes(addr_len).map_err(oct)?.to_vec();
        let protocol = b.get_u8().map_err(oct)?;

        out.push(RouteAdvertisement {
            ip_version,
            start,
            end,
            protocol,
        });
    }

    Ok(out)
}

fn varint_len(v: u64) -> usize {
    if v < 64 {
        1
    } else if v < 16384 {
        2
    } else if v < 1_073_741_824 {
        4
    } else {
        8
    }
}

fn oct(e: octets::BufferTooShortError) -> AetherError {
    AetherError::Capsule(e.to_string())
}

pub fn build_dns_probe_packet(src: Ipv4Addr) -> Vec<u8> {
    let dns = crate::dns::probe_query();
    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;

    let mut pkt = Vec::with_capacity(total_len);

    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    let id: u16 = rand::random();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&crate::dns::probe_resolver().octets());
    let csum = ipv4_header_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    let sport: u16 = rand::rng().random_range(20000..60000);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);

    pkt.extend_from_slice(&dns);
    pkt
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_packet() -> Vec<u8> {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt
    }

    fn capsule_value(capsule: &[u8]) -> Vec<u8> {
        let mut b = Octets::with_slice(capsule);
        assert_eq!(b.get_varint().unwrap(), CAPSULE_DATAGRAM);
        let length = b.get_varint().unwrap() as usize;
        b.get_bytes(length).unwrap().to_vec()
    }

    #[test]
    fn the_h2_capsule_carries_the_bare_packet_that_the_cloudflare_edge_expects() {
        let packet = ip_packet();
        assert_eq!(capsule_value(&encode_datagram_capsule(&packet)), packet);
    }

    #[test]
    fn several_packets_appended_in_a_row_stay_separable() {
        let first = ip_packet();
        let mut second = ip_packet();
        second[19] = 9;

        let mut batch = Vec::new();
        append_datagram_capsule(&mut batch, &first);
        append_datagram_capsule(&mut batch, &second);

        assert_eq!(
            batch,
            [
                encode_datagram_capsule(&first),
                encode_datagram_capsule(&second)
            ]
            .concat(),
            "appending has to lay the capsules down exactly as encoding each one would"
        );

        let mut parser = CapsuleParser::new();
        parser.push(&batch);

        let mut seen = Vec::new();
        while let Ok(Some(capsule)) = parser.next_capsule() {
            if let Capsule::Datagram(payload) = capsule {
                seen.push(strip_datagram_context(&payload).expect("an ip packet"));
            }
        }

        assert_eq!(
            seen,
            vec![first, second],
            "both packets should come back out"
        );
    }

    #[test]
    fn a_capsule_round_trips_through_the_receive_path() {
        let packet = ip_packet();
        let value = capsule_value(&encode_datagram_capsule(&packet));
        assert_eq!(strip_datagram_context(&value), Some(packet));
    }

    #[test]
    fn a_payload_that_does_carry_a_context_id_is_also_accepted() {
        let packet = ip_packet();
        let mut framed = vec![0u8];
        framed.extend_from_slice(&packet);
        assert_eq!(strip_datagram_context(&framed), Some(packet));
    }

    #[test]
    fn a_payload_that_is_not_an_ip_packet_is_rejected() {
        assert_eq!(strip_datagram_context(&[]), None);
        assert_eq!(strip_datagram_context(&[0x00, 0x01, 0x02]), None);
        assert_eq!(strip_datagram_context(&[0xff; 40]), None);
    }

    #[test]
    fn the_h3_path_still_carries_the_context_id() {
        let packet = ip_packet();
        let h3 = encode_ip_datagram(8, &packet).expect("h3 encoding");
        let decoded = decode_ip_datagram(&h3, 8)
            .expect("h3 decoding")
            .expect("payload");
        assert_eq!(decoded, packet);
        let decoded_owned = decode_ip_datagram_owned(h3, 8)
            .expect("h3 owned decoding")
            .expect("payload");
        assert_eq!(decoded_owned, packet);
    }

    #[test]
    fn synthesize_icmp_ptb_produces_valid_ipv4_and_ipv6_packets_and_skips_icmp() {
        let mut v4 = vec![0u8; 1400];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&1400u16.to_be_bytes());
        v4[9] = 6; // TCP
        v4[12..16].copy_from_slice(&[172, 16, 0, 2]);
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let ptb4 = synthesize_icmp_ptb(&v4, 1240).expect("valid v4 PTB");
        assert_eq!(ptb4[0], 0x45);
        assert_eq!(ptb4[9], 1);
        assert!(ptb4.len() <= 576);
        assert_eq!(&ptb4[12..16], &[1, 1, 1, 1]);
        assert_eq!(&ptb4[16..20], &[172, 16, 0, 2]);
        assert_eq!(ptb4[20], 3);
        assert_eq!(ptb4[21], 4);
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1240);
        assert_eq!(finish_checksum(internet_checksum_sum(0, &ptb4[..20])), 0);
        assert_eq!(finish_checksum(internet_checksum_sum(0, &ptb4[20..])), 0);
        assert!(synthesize_icmp_ptb(&ptb4, 576).is_none(), "no ICMP-in-ICMP loop");
        assert!(synthesize_icmp_ptb(&v4, 1400).is_none(), "mtu >= packet len must not emit PTB");
        let mut v4_frag = v4.clone();
        v4_frag[7] = 1; // non-zero fragment offset
        assert!(synthesize_icmp_ptb(&v4_frag, 1240).is_none(), "no PTB for non-initial fragment");

        let mut v6 = vec![0u8; 1400];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&1360u16.to_be_bytes());
        v6[6] = 6; // TCP
        v6[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
        let ptb6 = synthesize_icmp_ptb(&v6, 1240).expect("valid v6 PTB");
        assert_eq!(ptb6[0] >> 4, 6);
        assert_eq!(ptb6[6], 58);
        assert!(ptb6.len() <= 1280);
        assert_eq!(ptb6[40], 2);
        assert_eq!(ptb6[41], 0);
        assert_eq!(u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]), 1280);
        let icmp6_len = (ptb6.len() - 40) as u32;
        let mut sum6 = internet_checksum_sum(0, &ptb6[8..40]);
        sum6 = internet_checksum_sum(sum6, &icmp6_len.to_be_bytes());
        sum6 = internet_checksum_sum(sum6, &[0, 0, 0, 58]);
        sum6 = internet_checksum_sum(sum6, &ptb6[40..]);
        assert_eq!(finish_checksum(sum6), 0);
        assert!(synthesize_icmp_ptb(&ptb6, 1280).is_none(), "no ICMPv6-in-ICMPv6 loop");
        assert!(synthesize_icmp_ptb(&v6[..1280], 1200).is_none(), "v6 <= 1280B must not emit PTB");
    }
}
