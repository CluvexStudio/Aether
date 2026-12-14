use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use crate::error::{AetherError, Result};
use crate::exitloc::Policy;
use crate::netstack;

#[derive(Debug, thiserror::Error)]
pub enum Nat64Error {
    #[error("'{0}' is not a NAT64 setting; give auto, off, countries such as GB, or IPv6 /96 prefixes such as 2a00:1098:2b::1:0:0/96")]
    BadSetting(String),
    #[error("aether knows no NAT64 in {country}, only in {known}; name the /96 prefix of one there, or see if --handshake-via reaches it")]
    NoneThere { country: String, known: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    net: Ipv6Addr,
    country: Option<&'static str>,
}

impl Prefix {
    const fn public(country: &'static str, net: Ipv6Addr) -> Self {
        Self {
            net,
            country: Some(country),
        }
    }

    pub fn embed(&self, ip: Ipv4Addr) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.net) | u128::from(u32::from(ip)))
    }

    pub fn country(&self) -> Option<&'static str> {
        self.country
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/96", self.net)?;
        if let Some(country) = self.country {
            write!(f, " ({country})")?;
        }
        Ok(())
    }
}

const PUBLIC: [&[Prefix]; 3] = [
    &[
        Prefix::public("NL", Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0)),
        Prefix::public("GB", Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0)),
        // nat64.net / Hetzner DE
        Prefix::public("DE", Ipv6Addr::new(0x2a01, 0x4f8, 0xc2c, 0x123f, 0x64, 5, 0, 0)),
    ],
    &[Prefix::public(
        "FI",
        Ipv6Addr::new(0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0, 0, 0),
    )],
    &[
        Prefix::public("US", Ipv6Addr::new(0x2602, 0xfc59, 0x11, 0x64, 0, 0, 0, 0)),
        Prefix::public("US", Ipv6Addr::new(0x2602, 0xfc59, 0xb0, 0x64, 0, 0, 0, 0)),
    ],
];

// Additional public NAT64 gateways (e.g. tre.fi/kasper DE) used only when explicitly requested
// by country or via `--handshake-via nat64`.
const HANDSHAKE_EXTRA: &[Prefix] = &[Prefix::public(
    "DE",
    Ipv6Addr::new(0x2001, 0x67c, 0x2960, 0x6464, 0, 0, 0, 0),
)];

pub fn public_prefixes() -> Vec<Prefix> {
    PUBLIC
        .iter()
        .copied()
        .flatten()
        .chain(HANDSHAKE_EXTRA.iter())
        .copied()
        .collect()
}

pub fn for_handshake(spec: &str) -> Result<Vec<Prefix>> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        let mut out = Vec::new();
        for p in PUBLIC
            .iter()
            .copied()
            .flatten()
            .chain(HANDSHAKE_EXTRA.iter())
        {
            if p.country != Some("US") && !out.contains(p) {
                out.push(*p);
            }
        }
        return Ok(out);
    }
    let mut out = Vec::new();
    for item in spec.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(Nat64Error::BadSetting(spec.to_string()).into());
        }
        let found: Vec<Prefix> =
            if item.len() == 2 && item.bytes().all(|b| b.is_ascii_alphabetic()) {
                let cc = item.to_ascii_uppercase();
                let list: Vec<Prefix> = public_prefixes()
                    .into_iter()
                    .filter(|p| p.country == Some(cc.as_str()))
                    .collect();
                if list.is_empty() {
                    return Err(Nat64Error::NoneThere {
                        country: cc,
                        known: "NL, GB, DE, FI, US".into(),
                    }
                    .into());
                }
                list
            } else {
                let net = parse_prefix(item)
                    .ok_or_else(|| AetherError::from(Nat64Error::BadSetting(item.to_string())))?;
                vec![Prefix {
                    net,
                    country: country_of(net),
                }]
            };
        for p in found {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

pub fn is_public_unicast_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !cgnat
        && !benchmark
        && o[0] < 240
}

pub fn check_ingress_setting() -> Result<()> {
    ingress_setting().map(|_| ())
}

pub fn ingress_setting() -> Result<Option<Ipv6Addr>> {
    let raw = crate::settings::var("AETHER_INGRESS_NAT64").unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    match parse(trimmed)? {
        Setting::Auto => Ok(PUBLIC.first().and_then(|g| g.first()).map(|p| p.net)),
        Setting::Off => Ok(None),
        Setting::Prefixes(nets) => Ok(nets.into_iter().next()),
    }
}

pub fn apply_ingress(addr: SocketAddr) -> Result<SocketAddr> {
    let Some(net) = ingress_setting()? else {
        return Ok(addr);
    };
    let IpAddr::V4(v4) = addr.ip() else {
        return Ok(addr);
    };
    if !is_public_unicast_v4(v4) {
        return Ok(addr);
    }
    let p = Prefix {
        net,
        country: country_of(net),
    };
    let translated = SocketAddr::new(IpAddr::V6(p.embed(v4)), addr.port());
    log::info!("[+] ingress NAT64: dialing {addr} via {p} ({translated})");
    Ok(translated)
}

const NAT64_ANSWER_WAIT: Duration = Duration::from_secs(4);

pub async fn answers(outer: &netstack::StackHandle, prefix: &Prefix) -> bool {
    let through = IpAddr::V6(prefix.embed(Ipv4Addr::new(1, 1, 1, 1)));
    let dialled = outer.open_tcp(SocketAddr::new(through, 443));
    matches!(
        tokio::time::timeout(NAT64_ANSWER_WAIT, dialled).await,
        Ok(Ok(_))
    )
}

fn build_quic_vn_probe() -> [u8; 1200] {
    let mut pkt = [0u8; 1200];
    pkt[0] = 0xc0;
    pkt[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&[0x51, 0x55, 0x49, 0x43, 0x50, 0x52, 0x4f, 0x42]);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&[0x41, 0x45, 0x54, 0x48, 0x45, 0x52, 0x36, 0x34]);
    pkt
}

/// Probes NAT64 UDP reachability and 1200-byte MTU by sending a QUIC Version
/// Negotiation probe (`0x0a0a0a0a`) to `[prefix::target_v4]:port`.
pub async fn answers_udp(
    outer: &netstack::StackHandle,
    prefix: &Prefix,
    target_v4: Ipv4Addr,
    port: u16,
) -> bool {
    let Ok(udp) = outer.open_udp().await else {
        return false;
    };
    let (tx, mut rx) = udp.into_split();
    let dst = SocketAddr::new(IpAddr::V6(prefix.embed(target_v4)), port);
    if tx.send_to(dst, build_quic_vn_probe().to_vec()).await.is_err() {
        tx.close().await;
        return false;
    }
    let ok = match tokio::time::timeout(NAT64_ANSWER_WAIT, rx.recv()).await {
        Ok(Some((_src, data))) => data.len() >= 7 && data[1..5] == [0, 0, 0, 0],
        _ => false,
    };
    tx.close().await;
    ok
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Auto,
    Off,
    Prefixes(Vec<Ipv6Addr>),
}

pub fn check_setting() -> Result<()> {
    setting().map(|_| ())
}

pub fn setting() -> Result<Setting> {
    parse(&crate::settings::var("AETHER_NAT64").unwrap_or_default())
}

pub(crate) fn named() -> Result<bool> {
    Ok(matches!(setting()?, Setting::Prefixes(_)))
}

fn parse(raw: &str) -> Result<Setting> {
    let spec = raw.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        return Ok(Setting::Auto);
    }
    if spec.eq_ignore_ascii_case("off") {
        return Ok(Setting::Off);
    }

    let mut nets = Vec::new();
    for item in spec.split(',').map(str::trim) {
        let named = if item.len() == 2 && item.bytes().all(|b| b.is_ascii_alphabetic()) {
            in_country(item)?
        } else {
            let net = parse_prefix(item)
                .ok_or_else(|| AetherError::from(Nat64Error::BadSetting(item.to_string())))?;
            vec![net]
        };
        for net in named {
            if !nets.contains(&net) {
                nets.push(net);
            }
        }
    }
    Ok(Setting::Prefixes(nets))
}

fn in_country(code: &str) -> Result<Vec<Ipv6Addr>> {
    let country = code.to_ascii_uppercase();
    let public = || PUBLIC.iter().copied().flatten();
    let nets: Vec<Ipv6Addr> = public()
        .filter(|prefix| prefix.country == Some(country.as_str()))
        .map(|prefix| prefix.net)
        .collect();
    if nets.is_empty() {
        let mut known: Vec<&str> = public().filter_map(|prefix| prefix.country).collect();
        known.dedup();
        let known = known.join(", ");
        return Err(Nat64Error::NoneThere { country, known }.into());
    }
    Ok(nets)
}

fn country_of(net: Ipv6Addr) -> Option<&'static str> {
    PUBLIC
        .iter()
        .copied()
        .flatten()
        .chain(HANDSHAKE_EXTRA.iter())
        .find(|prefix| prefix.net == net)
        .and_then(|prefix| prefix.country)
}

fn parse_prefix(text: &str) -> Option<Ipv6Addr> {
    let (addr, len) = text.split_once('/').unwrap_or((text, "96"));
    if len.trim() != "96" {
        return None;
    }
    let addr = addr.trim().trim_start_matches('[').trim_end_matches(']');
    let net: Ipv6Addr = addr.parse().ok()?;
    Some(Ipv6Addr::from(u128::from(net) & !0xffff_ffff))
}

pub fn prefixes(setting: &Setting, policy: Option<&Policy>, seed: &str) -> Vec<Prefix> {
    order(setting, policy, spread(seed), last_good())
}

pub fn remember(prefix: &Prefix) {
    if let Ok(mut good) = LAST_GOOD.lock() {
        *good = Some(prefix.net);
    }
}

static LAST_GOOD: Mutex<Option<Ipv6Addr>> = Mutex::new(None);

fn last_good() -> Option<Ipv6Addr> {
    LAST_GOOD.lock().ok().and_then(|good| *good)
}

fn spread(seed: &str) -> u64 {
    seed.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn order(
    setting: &Setting,
    policy: Option<&Policy>,
    turn: u64,
    good: Option<Ipv6Addr>,
) -> Vec<Prefix> {
    let mut prefixes: Vec<Prefix> = match setting {
        Setting::Off => Vec::new(),
        Setting::Prefixes(nets) => nets
            .iter()
            .map(|&net| Prefix {
                net,
                country: country_of(net),
            })
            .collect(),
        Setting::Auto => PUBLIC
            .iter()
            .flat_map(|tier| {
                let mut group: Vec<Prefix> = tier
                    .iter()
                    .copied()
                    .filter(|prefix| match (policy, prefix.country) {
                        (Some(policy), Some(country)) => policy.accepts(country),
                        _ => true,
                    })
                    .collect();
                if !group.is_empty() {
                    let len = group.len() as u64;
                    group.rotate_left((turn % len) as usize);
                }
                group
            })
            .collect(),
    };

    if let Some(at) = good.and_then(|good| prefixes.iter().position(|p| p.net == good)) {
        let first = prefixes.remove(at);
        prefixes.insert(0, first);
    }
    prefixes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_unicast_guard_blocks_private_loopback_and_cgnat() {
        assert!(is_public_unicast_v4(Ipv4Addr::new(162, 159, 198, 2)));
        assert!(is_public_unicast_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::LOCALHOST));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(172, 16, 0, 2)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(169, 254, 169, 254)));
    }

    #[tokio::test]
    async fn apply_ingress_rewrites_public_v4_only_and_skips_loopback_and_v6() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_INGRESS_NAT64", "NL");

        let pub_v4: SocketAddr = "162.159.198.2:443".parse().unwrap();
        let translated = apply_ingress(pub_v4).expect("ingress rewrite");
        assert!(translated.is_ipv6());
        assert_eq!(translated.port(), 443);

        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert_eq!(apply_ingress(loopback).unwrap(), loopback);

        let v6: SocketAddr = "[2606:4700:d0::a29f:c602]:443".parse().unwrap();
        assert_eq!(apply_ingress(v6).unwrap(), v6);

        crate::settings::remove("AETHER_INGRESS_NAT64");
        assert_eq!(apply_ingress(pub_v4).unwrap(), pub_v4);
    }
}
