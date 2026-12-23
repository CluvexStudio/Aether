use std::net::Ipv4Addr;

use bytes::{Buf, BytesMut};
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
    let mut b = Octets::with_slice(datagram);

    let qsid = b.get_varint().map_err(oct)?;
    if qsid != quarter_stream_id(expect_stream_id) {
        return Ok(None);
    }

    let ctx = b.get_varint().map_err(oct)?;
    if ctx != consts::CONNECT_IP_CONTEXT_ID {
        return Ok(None);
    }

    let rest = b.cap();
    let payload = b.get_bytes(rest).map_err(oct)?;
    Ok(Some(payload.to_vec()))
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

pub fn append_capsule_bytes(out: &mut BytesMut, kind: u64, value: &[u8]) {
    let start = out.len();
    out.resize(start + capsule_len(kind, value), 0);

    let mut b = OctetsMut::with_slice(&mut out[start..]);
    let _ = b.put_varint(kind);
    let _ = b.put_varint(value.len() as u64);
    let _ = b.put_bytes(value);
}

pub fn append_datagram_capsule_bytes(out: &mut BytesMut, ip_packet: &[u8]) {
    append_capsule_bytes(out, CAPSULE_DATAGRAM, ip_packet);
}

pub fn append_datagram_capsule(out: &mut Vec<u8>, ip_packet: &[u8]) {
    append_capsule(out, CAPSULE_DATAGRAM, ip_packet)
}

pub fn strip_datagram_context_owned(mut payload: Vec<u8>) -> Option<Vec<u8>> {
    if payload.is_empty() {
        return None;
    }

    let consumed = {
        let mut b = Octets::with_slice(&payload);
        match b.get_varint() {
            Ok(ctx) if ctx == consts::CONNECT_IP_CONTEXT_ID => {
                let consumed = payload.len() - b.cap();
                if looks_like_ip_packet(&payload[consumed..]) {
                    Some(consumed)
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    if let Some(consumed) = consumed {
        payload.drain(0..consumed);
        return Some(payload);
    }

    if looks_like_ip_packet(&payload) {
        return Some(payload);
    }

    None
}

pub fn strip_datagram_context(payload: &[u8]) -> Option<Vec<u8>> {
    strip_datagram_context_owned(payload.to_vec())
}

fn looks_like_ip_packet(data: &[u8]) -> bool {
    match data.first() {
        Some(first) => matches!(first >> 4, 4 | 6) && data.len() >= 20,
        None => false,
    }
}

pub struct CapsuleParser {
    buf: BytesMut,
}

const MAX_CAPSULE_BUF: usize = 256 * 1024;
const MAX_CAPSULE_LEN: usize = 64 * 1024;

impl CapsuleParser {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Result<()> {
        if self.buf.len().saturating_add(data.len()) > MAX_CAPSULE_BUF {
            self.buf.clear();
            return Err(AetherError::Capsule(format!(
                "capsule parser buffer exceeded {MAX_CAPSULE_BUF} bytes"
            )));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn next_capsule(&mut self) -> Result<Option<Capsule>> {
        let mut b = Octets::with_slice(&self.buf);

        let kind = match b.get_varint() {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let raw_len = match b.get_varint() {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let len = usize::try_from(raw_len).map_err(|_| {
            AetherError::Capsule(format!("capsule length {raw_len} exceeds addressable size"))
        })?;
        if len > MAX_CAPSULE_LEN {
            return Err(AetherError::Capsule(format!(
                "capsule length {len} exceeds maximum {MAX_CAPSULE_LEN}"
            )));
        }
        if b.cap() < len {
            return Ok(None);
        }

        let value = b.get_bytes(len).map_err(oct)?.to_vec();
        let consumed = b.off();
        self.buf.advance(consumed);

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
    let dst = Ipv4Addr::new(1, 1, 1, 1);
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
    pkt.extend_from_slice(&dst.octets());
    let csum = ipv4_header_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    let sport: u16 = rand::rng().random_range(20000..60000);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);

    pkt.extend_from_slice(&dns);
    let udp_csum = udp_ipv4_checksum(src, dst, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += 17u32;
    sum += udp_segment.len() as u32;
    let mut i = 0;
    while i + 1 < udp_segment.len() {
        sum += u16::from_be_bytes([udp_segment[i], udp_segment[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_segment.len() {
        sum += (udp_segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xffff
    } else {
        res
    }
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
        parser.push(&batch).expect("push within limit");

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
    }

    #[test]
    fn capsule_parser_rejects_oversized_length_and_buffer_overflow() {
        let mut parser = CapsuleParser::new();
        let mut bad = vec![0u8; 16];
        let mut b = OctetsMut::with_slice(&mut bad);
        b.put_varint(CAPSULE_DATAGRAM).unwrap();
        b.put_varint((MAX_CAPSULE_LEN + 1) as u64).unwrap();
        let used = b.off();
        parser.push(&bad[..used]).unwrap();
        assert!(parser.next_capsule().is_err());

        let mut parser = CapsuleParser::new();
        let chunk = vec![0u8; MAX_CAPSULE_BUF / 2 + 1];
        parser.push(&chunk).unwrap();
        assert!(parser.push(&chunk).is_err());
    }

    #[test]
    fn capsule_parser_round_trips_byte_by_byte_and_bytes_mut_batch() {
        let first = ip_packet();
        let mut second = ip_packet();
        second[19] = 42;
        let mut batch = BytesMut::new();
        append_datagram_capsule_bytes(&mut batch, &first);
        append_datagram_capsule_bytes(&mut batch, &second);

        let mut parser = CapsuleParser::new();
        let mut seen = Vec::new();
        for byte in batch.as_ref() {
            parser.push(&[*byte]).unwrap();
            while let Some(capsule) = parser.next_capsule().unwrap() {
                if let Capsule::Datagram(payload) = capsule {
                    seen.push(strip_datagram_context_owned(payload).unwrap());
                }
            }
        }
        assert_eq!(seen, vec![first, second]);
    }

    fn udp_ipv4_raw_sum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in src
            .octets()
            .as_chunks::<2>()
            .0
            .iter()
            .chain(dst.octets().as_chunks::<2>().0.iter())
        {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
        sum += 17u32 + udp_segment.len() as u32;
        let (pairs, rest) = udp_segment.as_chunks::<2>();
        for pair in pairs {
            sum += u16::from_be_bytes(*pair) as u32;
        }
        if let Some(&last) = rest.first() {
            sum += (last as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    #[test]
    fn udp_ipv4_checksum_handles_odd_length_and_zero_to_ffff() {
        let src = Ipv4Addr::new(192, 0, 2, 1);
        let dst = Ipv4Addr::new(198, 51, 100, 2);
        let mut odd_seg = vec![0x04, 0xd2, 0x00, 0x35, 0x00, 0x09, 0x00, 0x00, 0xab];
        let csum = udp_ipv4_checksum(src, dst, &odd_seg);
        assert_eq!(csum, 0x639d);
        odd_seg[6..8].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(udp_ipv4_raw_sum(src, dst, &odd_seg), 0xffff);

        let zero_ip = Ipv4Addr::UNSPECIFIED;
        let mut zero_seg = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0xff, 0xda];
        let mapped = udp_ipv4_checksum(zero_ip, zero_ip, &zero_seg);
        assert_eq!(mapped, 0xffff);
        zero_seg[6..8].copy_from_slice(&mapped.to_be_bytes());
        assert_eq!(udp_ipv4_raw_sum(zero_ip, zero_ip, &zero_seg), 0xffff);
    }

    #[test]
    fn dns_probe_packet_targets_cloudflare_with_valid_rfc768_udp_checksum() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let pkt = build_dns_probe_packet(src);
        assert!(pkt.len() > 28);
        assert_eq!(pkt[0], 0x45);
        assert_eq!(pkt[9], 17);
        assert_eq!(&pkt[12..16], &src.octets());
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
        assert_eq!(ipv4_header_checksum(&pkt[0..20]), 0);
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 53);

        let udp_csum = u16::from_be_bytes([pkt[26], pkt[27]]);
        assert_ne!(udp_csum, 0);
        assert_eq!(
            udp_ipv4_raw_sum(src, Ipv4Addr::new(1, 1, 1, 1), &pkt[20..]),
            0xffff
        );
    }
}
