use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::error::{AetherError, Result};
use crate::exitloc::Policy;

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
    pub(crate) fn country(&self) -> Option<&'static str> {
        self.country
    }

    const fn public(country: &'static str, net: Ipv6Addr) -> Self {
        Self {
            net,
            country: Some(country),
        }
    }

    pub fn embed(&self, ip: Ipv4Addr) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.net) | u128::from(u32::from(ip)))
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

/// The NAT64s a handshake can leave through, the German ones first: the node
/// the handshake reaches has to be the one this line reaches, and the lines this
/// matters for mostly land in Frankfurt.
const FOR_HANDSHAKE: [Prefix; 5] = [
    Prefix::public(
        "DE",
        Ipv6Addr::new(0x2001, 0x67c, 0x2960, 0x6464, 0, 0, 0, 0),
    ),
    Prefix::public(
        "DE",
        Ipv6Addr::new(0x2a01, 0x4f8, 0xc2c, 0x123f, 0x64, 0, 0, 0),
    ),
    Prefix::public("NL", Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0)),
    Prefix::public(
        "FI",
        Ipv6Addr::new(0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0, 0, 0),
    ),
    Prefix::public("GB", Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0)),
];

/// The NAT64s `--handshake-via nat64:<spec>` names: nothing or `auto` for all of
/// [`FOR_HANDSHAKE`], or countries and `/96` prefixes separated by commas.
pub(crate) fn for_handshake(spec: &str) -> Result<Vec<Prefix>> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        return Ok(FOR_HANDSHAKE.to_vec());
    }
    let mut picked: Vec<Prefix> = Vec::new();
    for item in spec.split(',').map(str::trim) {
        let named: Vec<Prefix> = if item.len() == 2 && item.bytes().all(|b| b.is_ascii_alphabetic())
        {
            let country = item.to_ascii_uppercase();
            let there: Vec<Prefix> = FOR_HANDSHAKE
                .iter()
                .copied()
                .filter(|prefix| prefix.country == Some(country.as_str()))
                .collect();
            if there.is_empty() {
                let mut known: Vec<&str> = FOR_HANDSHAKE.iter().filter_map(|p| p.country).collect();
                known.dedup();
                return Err(Nat64Error::NoneThere {
                    country,
                    known: known.join(", "),
                }
                .into());
            }
            there
        } else {
            let net = parse_prefix(item)
                .ok_or_else(|| AetherError::from(Nat64Error::BadSetting(item.to_string())))?;
            vec![Prefix {
                net,
                country: country_of(net),
            }]
        };
        for prefix in named {
            if !picked.iter().any(|known| known.net == prefix.net) {
                picked.push(prefix);
            }
        }
    }
    Ok(picked)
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
