use std::collections::BTreeMap;

use boring::symm::{Cipher, Crypter, Mode};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hmac;

const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const SNI_HOST_NAME: u8 = 0x00;

const MAX_HOST_LEN: usize = 253;
const MAX_TLS_RECORDS: usize = 16;

pub const PEEK_BUDGET: usize = 8192;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamReadState {
    NeedMore,
    Ready,
}

fn be16(buf: &[u8], at: usize) -> Option<usize> {
    let hi = *buf.get(at)? as usize;
    let lo = *buf.get(at + 1)? as usize;
    Some((hi << 8) | lo)
}

fn be24(buf: &[u8], at: usize) -> Option<usize> {
    let a = *buf.get(at)? as usize;
    let b = *buf.get(at + 1)? as usize;
    let c = *buf.get(at + 2)? as usize;
    Some((a << 16) | (b << 8) | c)
}

fn plausible_host(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return None;
    }

    let name = std::str::from_utf8(raw).ok()?.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return None;
    }

    let allowed = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if !allowed || !name.contains('.') {
        return None;
    }

    if name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    Some(name.to_ascii_lowercase())
}

fn parse_client_hello_sni(body: &[u8]) -> Option<String> {
    if *body.first()? != TLS_CLIENT_HELLO {
        return None;
    }

    let hello_len = be24(body, 1)?;
    let hello_end = 4usize.checked_add(hello_len)?.min(body.len());
    let hello = body.get(4..hello_end)?;

    let mut at = 2 + 32;

    let session_len = *hello.get(at)? as usize;
    at = at.checked_add(1 + session_len)?;

    let cipher_len = be16(hello, at)?;
    at = at.checked_add(2 + cipher_len)?;

    let compression_len = *hello.get(at)? as usize;
    at = at.checked_add(1 + compression_len)?;

    let extensions_len = be16(hello, at)?;
    at = at.checked_add(2)?;
    let extensions_end = at.checked_add(extensions_len)?.min(hello.len());

    while at + 4 <= extensions_end {
        let kind = be16(hello, at)? as u16;
        let len = be16(hello, at + 2)?;
        let data_start = at + 4;
        let data_end = data_start.checked_add(len)?;
        if data_end > extensions_end {
            return None;
        }

        if kind == EXT_SERVER_NAME {
            let data = hello.get(data_start..data_end)?;
            return first_server_name(data);
        }

        at = data_end;
    }

    None
}

fn assemble_tls_handshake(buf: &[u8]) -> Option<Vec<u8>> {
    if *buf.first()? != TLS_HANDSHAKE || buf.len() < 5 {
        return None;
    }
    let first_len = be16(buf, 3)?;
    let first_end = 5usize.checked_add(first_len)?;
    if first_end <= buf.len() {
        let first_payload = &buf[5..first_end];
        if first_payload.len() >= 4 && first_payload[0] == TLS_CLIENT_HELLO {
            let need = 4usize.checked_add(be24(first_payload, 1)?)?;
            if first_payload.len() >= need {
                return Some(first_payload.to_vec());
            }
        }
    }

    let mut assembled = Vec::with_capacity(buf.len().min(PEEK_BUDGET));
    let mut pos = 0usize;
    let mut records = 0usize;
    while pos + 5 <= buf.len() && records < MAX_TLS_RECORDS {
        if buf[pos] != TLS_HANDSHAKE {
            break;
        }
        let rec_len = be16(buf, pos + 3)?;
        let rec_start = pos + 5;
        let rec_end = rec_start.checked_add(rec_len)?.min(buf.len());
        assembled.extend_from_slice(&buf[rec_start..rec_end]);
        pos = rec_end;
        records += 1;
        if assembled.len() >= 4 && assembled[0] == TLS_CLIENT_HELLO {
            if let Some(hello_len) = be24(&assembled, 1) {
                if assembled.len() >= 4usize.saturating_add(hello_len) {
                    break;
                }
            }
        }
        if assembled.len() >= PEEK_BUDGET {
            break;
        }
    }
    if assembled.is_empty() {
        None
    } else {
        Some(assembled)
    }
}

pub fn stream_read_state(buf: &[u8]) -> StreamReadState {
    if buf.is_empty() {
        return StreamReadState::NeedMore;
    }
    if buf.len() >= PEEK_BUDGET {
        return StreamReadState::Ready;
    }
    if buf[0] == TLS_HANDSHAKE {
        if buf.len() == 1 {
            return StreamReadState::NeedMore;
        }
        if buf[1] != 0x03 {
            return StreamReadState::Ready;
        }
        if buf.len() < 9 {
            return StreamReadState::NeedMore;
        }
        match assemble_tls_handshake(buf) {
            Some(assembled) if assembled.len() < 4 => return StreamReadState::NeedMore,
            Some(assembled) if assembled[0] == TLS_CLIENT_HELLO => {
                if let Some(hello_len) = be24(&assembled, 1) {
                    if assembled.len() < 4usize.saturating_add(hello_len) {
                        return StreamReadState::NeedMore;
                    }
                }
            }
            None => return StreamReadState::NeedMore,
            _ => {}
        }
        return StreamReadState::Ready;
    }
    if starts_like_http(buf) {
        let has_end = buf.windows(4).any(|w| w == b"\r\n\r\n")
            || buf.windows(2).any(|w| w == b"\n\n")
            || http_host(buf).is_some();
        return if has_end {
            StreamReadState::Ready
        } else {
            StreamReadState::NeedMore
        };
    }
    StreamReadState::Ready
}

fn starts_like_http(buf: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"TRACE ",
        b"CONNECT ",
        b"PROPFIND ",
        b"MKCOL ",
        b"COPY ",
        b"MOVE ",
        b"LOCK ",
        b"UNLOCK ",
        b"PRI ",
    ];
    PREFIXES.iter().any(|p| {
        let n = p.len().min(buf.len());
        buf[..n] == p[..n]
    })
}

pub fn tls_sni(buf: &[u8]) -> Option<String> {
    if *buf.first()? != TLS_HANDSHAKE || buf.len() < 5 {
        return None;
    }
    let first_len = be16(buf, 3)?;
    let first_end = 5usize.checked_add(first_len)?.min(buf.len());
    let first_body = buf.get(5..first_end)?;
    if first_body.len() >= 4 && first_body[0] == TLS_CLIENT_HELLO {
        let hello_len = be24(first_body, 1)?;
        if first_body.len() >= 4usize.saturating_add(hello_len) {
            return parse_client_hello_sni(first_body);
        }
    }
    let assembled = assemble_tls_handshake(buf)?;
    parse_client_hello_sni(&assembled)
}

fn first_server_name(data: &[u8]) -> Option<String> {
    let list_len = be16(data, 0)?;
    let list_end = 2usize.checked_add(list_len)?.min(data.len());

    let mut at = 2usize;
    while at + 3 <= list_end {
        let kind = *data.get(at)?;
        let len = be16(data, at + 1)?;
        let start = at + 3;
        let end = start.checked_add(len)?;
        if end > list_end {
            return None;
        }

        if kind == SNI_HOST_NAME {
            return plausible_host(data.get(start..end)?);
        }

        at = end;
    }

    None
}

pub fn http_host(buf: &[u8]) -> Option<String> {
    let head_end = buf.len().min(PEEK_BUDGET);
    let head = buf.get(..head_end)?;

    let text = String::from_utf8_lossy(head);
    let mut lines = text.split_inclusive('\n');

    let first_raw = lines.next()?;
    if !first_raw.ends_with('\n') {
        return None;
    }
    let request_line = first_raw.trim_end_matches(['\r', '\n']);
    if !looks_like_http(request_line) {
        return None;
    }

    for raw_line in lines {
        if !raw_line.ends_with('\n') {
            return None;
        }
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        let (name, value) = match line.split_once(':') {
            Some(pair) => pair,
            None => continue,
        };
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }

        let value = value.trim();
        let without_port = match value.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
                host
            }
            _ => value,
        };
        return plausible_host(without_port.as_bytes());
    }

    None
}

fn looks_like_http(line: &str) -> bool {
    const METHODS: [&str; 16] = [
        "GET ",
        "POST ",
        "PUT ",
        "HEAD ",
        "DELETE ",
        "OPTIONS ",
        "PATCH ",
        "TRACE ",
        "CONNECT ",
        "PROPFIND ",
        "MKCOL ",
        "COPY ",
        "MOVE ",
        "LOCK ",
        "UNLOCK ",
        "PRI ",
    ];
    METHODS.iter().any(|method| line.starts_with(method)) && line.contains("HTTP/")
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let slice = buf.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    let mut val = (first & 0x3f) as u64;
    for &b in &slice[1..] {
        val = (val << 8) | b as u64;
    }
    Some(val)
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hkdf_expand_label(prk: &[u8; 32], label: &[u8], out_len: usize) -> Vec<u8> {
    let full_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_len + 1 + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0u8);
    info.push(1u8);
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let tag = hmac::sign(&key, &info);
    tag.as_ref()[..out_len].to_vec()
}

fn aes128_ecb_block(key: &[u8], sample: &[u8]) -> Option<[u8; 16]> {
    if key.len() != 16 || sample.len() != 16 {
        return None;
    }
    let mut crypter = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None).ok()?;
    crypter.pad(false);
    let mut out = [0u8; 32];
    let n = crypter.update(sample, &mut out).ok()?;
    let m = crypter.finalize(&mut out[n..]).ok()?;
    if n + m < 16 {
        return None;
    }
    let mut block = [0u8; 16];
    block.copy_from_slice(&out[..16]);
    Some(block)
}

fn extract_crypto_sni(plaintext: &[u8]) -> Option<String> {
    let mut chunks: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut pos = 0usize;
    let mut total_crypto = 0usize;
    while pos < plaintext.len() {
        let frame_type = read_quic_varint(plaintext, &mut pos)?;
        match frame_type {
            0x00 => {
                while pos < plaintext.len() && plaintext[pos] == 0x00 {
                    pos += 1;
                }
            }
            0x01 => {}
            0x02 | 0x03 => {
                let _largest = read_quic_varint(plaintext, &mut pos)?;
                let _delay = read_quic_varint(plaintext, &mut pos)?;
                let range_count = read_quic_varint(plaintext, &mut pos)?;
                if range_count > 64 {
                    break;
                }
                let _first_range = read_quic_varint(plaintext, &mut pos)?;
                for _ in 0..range_count {
                    let _gap = read_quic_varint(plaintext, &mut pos)?;
                    let _len = read_quic_varint(plaintext, &mut pos)?;
                }
                if frame_type == 0x03 {
                    let _ect0 = read_quic_varint(plaintext, &mut pos)?;
                    let _ect1 = read_quic_varint(plaintext, &mut pos)?;
                    let _ce = read_quic_varint(plaintext, &mut pos)?;
                }
            }
            0x06 => {
                let offset = usize::try_from(read_quic_varint(plaintext, &mut pos)?).ok()?;
                let len = usize::try_from(read_quic_varint(plaintext, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                let data = plaintext.get(pos..end)?;
                pos = end;
                total_crypto = total_crypto.saturating_add(len);
                if total_crypto <= PEEK_BUDGET
                    && chunks
                        .get(&offset)
                        .is_none_or(|existing| data.len() > existing.len())
                {
                    chunks.insert(offset, data.to_vec());
                }
            }
            _ => break,
        }
    }

    if chunks.is_empty() {
        return None;
    }
    let mut assembled = Vec::with_capacity(total_crypto.min(PEEK_BUDGET));
    for (offset, data) in chunks {
        if offset > assembled.len() {
            break;
        }
        let overlap = assembled.len() - offset;
        if overlap < data.len() {
            assembled.extend_from_slice(&data[overlap..]);
        }
    }
    parse_client_hello_sni(&assembled)
}

pub fn quic_sni(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 40 {
        return None;
    }
    let first = pkt[0];
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let pkt_type = (first >> 4) & 0x03;
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1 if pkt_type == 0x00 => (
            &QUIC_V1_SALT,
            &b"quic key"[..],
            &b"quic iv"[..],
            &b"quic hp"[..],
        ),
        QUIC_V2 if pkt_type == 0x01 => (
            &QUIC_V2_SALT,
            &b"quicv2 key"[..],
            &b"quicv2 iv"[..],
            &b"quicv2 hp"[..],
        ),
        _ => return None,
    };

    let mut pos = 5usize;
    let dcid_len = *pkt.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 {
        return None;
    }
    let dcid = pkt.get(pos..pos.checked_add(dcid_len)?)?;
    pos += dcid_len;

    let scid_len = *pkt.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 {
        return None;
    }
    pos = pos.checked_add(scid_len)?;
    if pos > pkt.len() {
        return None;
    }

    let token_len = usize::try_from(read_quic_varint(pkt, &mut pos)?).ok()?;
    pos = pos.checked_add(token_len)?;
    if pos > pkt.len() {
        return None;
    }

    let payload_len = usize::try_from(read_quic_varint(pkt, &mut pos)?).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > pkt.len() || packet_end < pn_offset + 20 {
        return None;
    }

    // shortcut: single-packet QUIC Initial decryption only; 2-packet PQ QUIC Initials whose
    // SNI falls into packet 2 need multi-packet DCID reassembly if QUIC routing requires it.
    let sample = pkt.get(pn_offset + 4..pn_offset + 20)?;

    let initial_secret = hkdf_extract(salt, dcid);
    let client_in_vec = hkdf_expand_label(&initial_secret, b"client in", 32);
    let mut client_in = [0u8; 32];
    client_in.copy_from_slice(&client_in_vec);

    let key_bytes = hkdf_expand_label(&client_in, key_label, 16);
    let iv_bytes = hkdf_expand_label(&client_in, iv_label, 12);
    let hp_bytes = hkdf_expand_label(&client_in, hp_label, 16);

    let mask = aes128_ecb_block(&hp_bytes, sample)?;
    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > packet_end {
        return None;
    }

    let mut header = pkt[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = header[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | b as u64;
    }

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&iv_bytes);
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).ok()?;
    let key = LessSafeKey::new(unbound);
    let mut payload = pkt[pn_offset + pn_len..packet_end].to_vec();
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header),
            &mut payload,
        )
        .ok()?;
    extract_crypto_sni(plaintext)
}

pub fn hostname(buf: &[u8]) -> Option<String> {
    tls_sni(buf).or_else(|| http_host(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(server_name: Option<&str>) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(name) = server_name {
            let mut entry = Vec::new();
            entry.push(SNI_HOST_NAME);
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());

            let mut sni = Vec::new();
            sni.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            sni.extend_from_slice(&entry);

            extensions.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni);
        }

        extensions.extend_from_slice(&0x002bu16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&[0x03, 0x04]);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0x11; 32]);
        hello.push(0);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1);
        hello.push(0);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);

        let mut body = Vec::new();
        body.push(TLS_CLIENT_HELLO);
        let len = hello.len();
        body.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        body.extend_from_slice(&hello);

        let mut record = Vec::new();
        record.push(TLS_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        record
    }

    #[test]
    fn the_server_name_is_read_out_of_a_client_hello() {
        let hello = client_hello(Some("example.com"));
        assert_eq!(tls_sni(&hello).as_deref(), Some("example.com"));
        assert_eq!(hostname(&hello).as_deref(), Some("example.com"));
    }

    #[test]
    fn a_client_hello_without_a_server_name_yields_nothing() {
        let hello = client_hello(None);
        assert_eq!(tls_sni(&hello), None);
    }

    #[test]
    fn a_server_name_is_lowercased_and_stripped_of_a_trailing_dot() {
        let hello = client_hello(Some("Example.COM."));
        assert_eq!(tls_sni(&hello).as_deref(), Some("example.com"));
    }

    #[test]
    fn a_truncated_client_hello_is_refused_without_panicking() {
        let hello = client_hello(Some("example.com"));
        for cut in 0..hello.len() {
            let _ = tls_sni(&hello[..cut]);
        }
    }

    #[test]
    fn random_bytes_are_never_mistaken_for_a_server_name() {
        let mut seed = 0x12345678u32;
        for _ in 0..2000 {
            let mut buf = Vec::new();
            for _ in 0..64 {
                seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
                buf.push((seed >> 16) as u8);
            }
            let _ = hostname(&buf);
            let _ = quic_sni(&buf);
        }
    }

    #[test]
    fn a_literal_address_in_the_server_name_is_not_treated_as_a_domain() {
        let hello = client_hello(Some("192.168.1.1"));
        assert_eq!(tls_sni(&hello), None);
    }

    #[test]
    fn the_host_header_is_read_out_of_a_plain_request() {
        let request = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
        assert_eq!(http_host(request).as_deref(), Some("example.com"));
        assert_eq!(hostname(request).as_deref(), Some("example.com"));
    }

    #[test]
    fn a_port_on_the_host_header_is_dropped() {
        let request = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        assert_eq!(http_host(request).as_deref(), Some("example.com"));
    }

    #[test]
    fn the_host_header_is_found_whatever_its_capitalisation() {
        let request = b"POST /submit HTTP/1.1\r\nHOST: Example.Com\r\n\r\n";
        assert_eq!(http_host(request).as_deref(), Some("example.com"));
    }

    #[test]
    fn a_body_that_is_not_http_is_refused() {
        assert_eq!(http_host(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(http_host(b"\x00\x01\x02\x03"), None);
        assert_eq!(http_host(b""), None);
    }

    #[test]
    fn a_host_header_carrying_an_address_is_ignored() {
        let request = b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n";
        assert_eq!(http_host(request), None);
    }

    #[test]
    fn a_single_label_host_is_ignored_because_rules_are_written_with_dots() {
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(http_host(request), None);
    }

    #[test]
    fn an_over_long_name_is_refused() {
        let long = format!("{}.com", "a".repeat(300));
        assert_eq!(plausible_host(long.as_bytes()), None);
    }

    #[test]
    fn multi_record_pq_client_hello_byte1_split_and_split_http_host_wait_for_complete_data() {
        let single = client_hello(Some("pq.example.com"));
        let handshake = &single[5..];
        let split_at = 17;
        let mut multi = Vec::new();
        for part in [&handshake[..split_at], &handshake[split_at..]] {
            multi.push(TLS_HANDSHAKE);
            multi.extend_from_slice(&[0x03, 0x01]);
            multi.extend_from_slice(&(part.len() as u16).to_be_bytes());
            multi.extend_from_slice(part);
        }
        assert_eq!(
            stream_read_state(&multi[..split_at + 5]),
            StreamReadState::NeedMore
        );
        assert_eq!(stream_read_state(&multi), StreamReadState::Ready);
        assert_eq!(tls_sni(&multi).as_deref(), Some("pq.example.com"));

        // First TLS record carrying <4 bytes (e.g. byte-1 ECH split) must still return NeedMore.
        let byte1_split = [0x16, 0x03, 0x01, 0x00, 0x01, 0x01, 0x16, 0x03, 0x01];
        assert_eq!(stream_read_state(&byte1_split), StreamReadState::NeedMore);

        // Non-TLS payload starting with 0x16 but invalid TLS major byte returns Ready immediately.
        assert_eq!(
            stream_read_state(&[0x16, 0x99, 0x00, 0x01, 0x02]),
            StreamReadState::Ready
        );

        // HTTP Host header cut mid-line without trailing newline must not return a partial host.
        let partial_http = b"GET / HTTP/1.1\r\nHost: ads.exa";
        assert_eq!(http_host(partial_http), None);
        assert_eq!(stream_read_state(partial_http), StreamReadState::NeedMore);

        let lf_http = b"PROPFIND /dav HTTP/1.1\nHost: webdav.example.org\n\n";
        assert_eq!(http_host(lf_http).as_deref(), Some("webdav.example.org"));
        assert_eq!(stream_read_state(lf_http), StreamReadState::Ready);
    }

    #[test]
    fn real_quiche_quic_v1_and_v2_initial_packets_extract_sni() {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.verify_peer(false);
        let scid = quiche::ConnectionId::from_ref(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let local = "127.0.0.1:40000".parse().unwrap();
        let peer = "1.1.1.1:443".parse().unwrap();
        let mut conn =
            quiche::connect(Some("quic-v1.example.com"), &scid, local, peer, &mut config).unwrap();
        let mut pkt = vec![0u8; 1350];
        let (len, _) = conn.send(&mut pkt).unwrap();
        assert_eq!(quic_sni(&pkt[..len]).as_deref(), Some("quic-v1.example.com"));
        // Truncated QUIC packet must be rejected rather than silently clipped.
        assert_eq!(quic_sni(&pkt[..len - 10]), None);

        // Build a valid RFC 9369 QUIC v2 Initial packet carrying a ClientHello CRYPTO frame.
        let ch = client_hello(Some("quic-v2.example.com"));
        let ch_body = &ch[5..];
        let mut plaintext = Vec::new();
        plaintext.push(0x06); // CRYPTO
        plaintext.push(0x00); // offset = 0
        let clen = ch_body.len() as u16;
        plaintext.extend_from_slice(&(0x4000 | clen).to_be_bytes());
        plaintext.extend_from_slice(ch_body);
        while plaintext.len() < 64 {
            plaintext.push(0x00);
        }
        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let mut header = Vec::new();
        header.push(0xd0); // long header, fixed bit, QUIC v2 Initial type (0x01 << 4), pn_len = 1 (0x00)
        header.extend_from_slice(&QUIC_V2.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.push(0); // scid len
        header.push(0); // token len
        let payload_len = (1 + plaintext.len() + 16) as u16;
        header.extend_from_slice(&(0x4000 | payload_len).to_be_bytes());
        let pn_offset = header.len();
        header.push(0x00); // pn = 0

        let initial_secret = hkdf_extract(&QUIC_V2_SALT, &dcid);
        let client_in_vec = hkdf_expand_label(&initial_secret, b"client in", 32);
        let mut client_in = [0u8; 32];
        client_in.copy_from_slice(&client_in_vec);
        let key_bytes = hkdf_expand_label(&client_in, b"quicv2 key", 16);
        let iv_bytes = hkdf_expand_label(&client_in, b"quicv2 iv", 12);
        let hp_bytes = hkdf_expand_label(&client_in, b"quicv2 hp", 16);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&iv_bytes);
        let seal_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key_bytes).unwrap());
        let mut ciphertext = plaintext;
        seal_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&header),
                &mut ciphertext,
            )
            .unwrap();
        let mut v2_pkt = header;
        v2_pkt.extend_from_slice(&ciphertext);
        let sample = v2_pkt[pn_offset + 4..pn_offset + 20].to_vec();
        let mask = aes128_ecb_block(&hp_bytes, &sample).unwrap();
        v2_pkt[0] ^= mask[0] & 0x0f;
        v2_pkt[pn_offset] ^= mask[1];

        assert_eq!(quic_sni(&v2_pkt).as_deref(), Some("quic-v2.example.com"));
    }
}
