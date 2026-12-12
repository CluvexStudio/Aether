//! A deterministic smoke test that feeds truncations, boundary-shaped bytes and pseudo-random
//! buffers to the parsers that are reachable without a network. It is only looking for panics,
//! not for wrong answers.

use aether::dns;
use aether::masque;
use aether::routing;
use aether::sniff;
use aether::socks;
use aether::upstream;

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 33) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn exercise(buf: &[u8]) {
    let _ = sniff::hostname(buf);
    let _ = masque::strip_datagram_context(buf);
    let _ = masque::decode_ip_datagram(buf, 0);
    let _ = upstream::decode_udp_header(buf);
    if let Ok(text) = std::str::from_utf8(buf) {
        let _ = socks::parse_authority(text, 443);
        let _ = socks::parse_request_line(text);
        let _ = dns::valid_domain(text);
        let _ = routing::RuleSet::parse(text, text);
        let _ = aether::sni::parse(text);
        let _ = aether::aethernoize::parse_cps(text);
    }
    let mut parser = masque::CapsuleParser::new();
    parser.push(buf);
    while let Ok(Some(_)) = parser.next_capsule() {}
}

#[test]
fn parsers_never_panic_on_boundary_and_random_bytes() {
    for len in 0..=512usize {
        let buf: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
        exercise(&buf);
        let mut inverted: Vec<u8> = buf.iter().map(|b| b ^ 0xff).collect();
        exercise(&inverted);
        inverted.reverse();
        exercise(&inverted);
    }

    let mut rng = Lcg(0x5eed_1234_abcd_ef01);
    for _ in 0..20_000 {
        let len = rng.below(1024);
        let buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        exercise(&buf);
    }
}
