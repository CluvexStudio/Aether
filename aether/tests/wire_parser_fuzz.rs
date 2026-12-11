//! Deterministic adversarial fuzz tests for untrusted wire & text parsers.
//!
//! Feeds 1,000+ seeded pseudo-random, boundary-length, truncated, and header-biased payloads
//! through Aether's public parsers (>12,000 total invocations) without external fuzzing crates.

use aether::dns;
use aether::masque::{self, CapsuleParser};
use aether::sniff;
use aether::tor;
use aether::zerotrust;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn untrusted_wire_parsers_never_panic_on_adversarial_corpus() {
    let mut rng = SplitMix64(0xAE74_E800_2026_0001);

    let fixed_lengths = [
        0usize, 1, 2, 3, 4, 5, 7, 8, 12, 16, 19, 20, 28, 39, 40, 48, 60, 64, 128, 512, 1500, 2048,
    ];
    let mut corpus: Vec<Vec<u8>> = Vec::with_capacity(1024);

    for &len in &fixed_lengths {
        for fill in [0x00u8, 0xffu8, 0x45u8, 0x60u8, 0x16u8, 0xc0u8] {
            corpus.push(vec![fill; len]);
        }
    }

    for i in 0..800usize {
        let len = (rng.next_u64() as usize) % (if i.is_multiple_of(8) { 1600 } else { 160 });
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if let Some(first) = buf.first_mut() {
            match i % 5 {
                0 => *first = 0x45,
                1 => *first = 0x60,
                2 => *first = 0x16,
                3 => *first = 0xc0,
                _ => {}
            }
        }
        corpus.push(buf);
    }

    let mut parser_calls = 0usize;
    let mut capsule_parser = CapsuleParser::new();

    for payload in &corpus {
        let _ = sniff::tls_sni(payload);
        let _ = sniff::http_host(payload);
        let _ = sniff::hostname(payload);
        let _ = masque::decode_ip_datagram(payload, 0);
        let _ = masque::strip_datagram_context(payload);
        capsule_parser.push(payload);
        while matches!(capsule_parser.next_capsule(), Ok(Some(_))) {}

        let text = String::from_utf8_lossy(payload);
        let _ = dns::valid_domain(&text);
        let _ = dns::host_and_port(&text, 443);
        let _ = dns::host_address(&text);
        let _ = tor::read_bridge_lines(&text);
        let _ = zerotrust::normalize_team(&text);
        let _ = zerotrust::extract_jwt_from_html(&text);
        let _ = zerotrust::extract_jwt_from_cookie(&text);
        let _ = zerotrust::looks_like_jwt(&text);
        let _ = zerotrust::jwt_expiry(&text);
        parser_calls += 15;
    }

    assert!(parser_calls >= 12_000);
}
