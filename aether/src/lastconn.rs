use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const RECENT_CAP: usize = 8;

pub const CARRIER_MASQUE_H3: &str = "masque-h3";
pub const CARRIER_MASQUE_H2: &str = "masque-h2";
pub const CARRIER_WIREGUARD: &str = "wireguard";
pub const CARRIER_GOOL: &str = "gool";
pub const CARRIER_MIM: &str = "mim";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeerRecord {
    pub addr: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub ewma_rtt_ms: u64,
    #[serde(default)]
    pub last_ok_unix: u64,
    #[serde(default)]
    pub fail_streak: u32,
    #[serde(default)]
    pub cooldown_until_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CarrierHistory {
    #[serde(default)]
    pub peer: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub recent: Vec<String>,
    #[serde(default)]
    pub records: Vec<PeerRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LastConnection {
    pub peer: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub carrier: String,
    #[serde(default)]
    pub recent: Vec<String>,
    #[serde(default)]
    pub carriers: BTreeMap<String, CarrierHistory>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_atomic(path: &str, contents: &str) -> std::io::Result<()> {
    let target = Path::new(path);
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = PathBuf::from(path);
    let name = tmp
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "lastconn.toml".to_string());
    tmp.set_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let outcome = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, target)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    outcome
}

pub fn load(path: &str) -> Option<LastConnection> {
    let text = std::fs::read_to_string(path).ok()?;
    toml::from_str(&text).ok()
}

pub fn save(path: &str, peer: &str, profile: &str, carrier: &str) {
    save_with_rtt(path, peer, profile, carrier, None);
}

pub fn save_with_rtt(path: &str, peer: &str, profile: &str, carrier: &str, rtt_ms: Option<u64>) {
    let mut conn = load(path).unwrap_or_default();
    if !conn.carrier.is_empty() && !conn.carriers.contains_key(&conn.carrier) {
        conn.carriers.insert(
            conn.carrier.clone(),
            CarrierHistory {
                peer: conn.peer.clone(),
                profile: conn.profile.clone(),
                recent: conn.recent.clone(),
                records: Vec::new(),
            },
        );
    }

    let entry = conn.carriers.entry(carrier.to_string()).or_default();
    let carried_over = if !entry.recent.is_empty() {
        entry.recent.clone()
    } else if conn.carrier.is_empty() || conn.carrier == carrier {
        conn.recent.clone()
    } else {
        Vec::new()
    };

    let mut recent: Vec<String> = vec![peer.to_string()];
    for item in carried_over {
        if item != peer && recent.len() < RECENT_CAP {
            recent.push(item);
        }
    }

    let now = now_unix();
    let existing_rtt = entry
        .records
        .iter()
        .find(|r| r.addr == peer)
        .map(|r| r.ewma_rtt_ms)
        .unwrap_or(0);
    let ewma = match rtt_ms {
        Some(sample) if existing_rtt > 0 => (existing_rtt * 7 + sample * 3) / 10,
        Some(sample) => sample,
        None => existing_rtt,
    };

    entry.records.retain(|r| r.addr != peer);
    entry.records.insert(
        0,
        PeerRecord {
            addr: peer.to_string(),
            profile: profile.to_string(),
            ewma_rtt_ms: ewma,
            last_ok_unix: now,
            fail_streak: 0,
            cooldown_until_unix: 0,
        },
    );
    entry.records.truncate(RECENT_CAP);
    entry.peer = peer.to_string();
    entry.profile = profile.to_string();
    entry.recent = recent.clone();

    conn.peer = peer.to_string();
    conn.profile = profile.to_string();
    conn.carrier = carrier.to_string();
    conn.recent = recent;

    match toml::to_string_pretty(&conn) {
        Ok(text) => {
            if let Err(e) = write_atomic(path, &text) {
                log::debug!("[lastconn] failed to save {path}: {e}");
            }
        }
        Err(e) => log::debug!("[lastconn] failed to encode: {e}"),
    }
}

pub fn record_failure(path: &str, peer: &str, carrier: &str, cooldown_secs: u64) {
    let Some(mut conn) = load(path) else {
        return;
    };
    let entry = conn.carriers.entry(carrier.to_string()).or_default();
    let now = now_unix();
    if let Some(rec) = entry.records.iter_mut().find(|r| r.addr == peer) {
        rec.fail_streak = rec.fail_streak.saturating_add(1);
        rec.cooldown_until_unix = now.saturating_add(cooldown_secs);
    } else {
        entry.records.push(PeerRecord {
            addr: peer.to_string(),
            profile: String::new(),
            ewma_rtt_ms: 0,
            last_ok_unix: 0,
            fail_streak: 1,
            cooldown_until_unix: now.saturating_add(cooldown_secs),
        });
        entry.records.truncate(RECENT_CAP);
    }
    if let Ok(text) = toml::to_string_pretty(&conn) {
        let _ = write_atomic(path, &text);
    }
}

pub fn profile_for(cached: &LastConnection, carrier: &str) -> String {
    if let Some(hist) = cached.carriers.get(carrier) {
        if !hist.profile.is_empty() {
            return hist.profile.clone();
        }
    }
    cached.profile.clone()
}

pub fn usable_peers(cached: &LastConnection, carrier: &str) -> Vec<SocketAddr> {
    let now = now_unix();
    if let Some(hist) = cached.carriers.get(carrier) {
        let cooled: HashSet<&str> = hist
            .records
            .iter()
            .filter(|r| r.cooldown_until_unix > now)
            .map(|r| r.addr.as_str())
            .collect();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for raw in std::iter::once(&hist.peer).chain(hist.recent.iter()) {
            if cooled.contains(raw.as_str()) {
                continue;
            }
            if let Ok(addr) = raw.parse::<SocketAddr>() {
                if seen.insert(addr) {
                    out.push(addr);
                }
            }
        }
        return out;
    }

    if !cached.carrier.is_empty() && cached.carrier != carrier {
        log::debug!(
            "[lastconn] ignoring gateways saved for {} while running {carrier}",
            cached.carrier
        );
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in std::iter::once(&cached.peer).chain(cached.recent.iter()) {
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    out
}

pub fn usable_peers_for_family(
    cached: &LastConnection,
    carrier: &str,
    ip_scan: crate::prober::IpScan,
) -> Vec<SocketAddr> {
    usable_peers(cached, carrier)
        .into_iter()
        .filter(|addr| match ip_scan {
            crate::prober::IpScan::V4 => addr.is_ipv4(),
            crate::prober::IpScan::V6 => addr.is_ipv6(),
            crate::prober::IpScan::Both => true,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> String {
        let mut path = std::env::temp_dir();
        path.push(format!("aether-lastconn-{tag}-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().to_string()
    }

    #[test]
    fn the_newest_gateway_leads_the_ring() {
        let path = scratch("ring");
        save(&path, "1.1.1.1:443", "gfw", CARRIER_MASQUE_H3);
        save(&path, "1.0.0.1:443", "gfw", CARRIER_MASQUE_H3);
        save(&path, "1.1.1.1:443", "gfw", CARRIER_MASQUE_H3);
        let loaded = load(&path).expect("it was just written");
        assert_eq!(loaded.peer, "1.1.1.1:443");
        assert_eq!(loaded.recent, vec!["1.1.1.1:443", "1.0.0.1:443"]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_ring_never_grows_past_its_cap() {
        let path = scratch("cap");
        for n in 0..20u8 {
            save(
                &path,
                &format!("10.0.0.{n}:443"),
                "balanced",
                CARRIER_WIREGUARD,
            );
        }
        let loaded = load(&path).expect("it was just written");
        assert_eq!(loaded.recent.len(), RECENT_CAP);
        assert_eq!(loaded.recent[0], "10.0.0.19:443");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_file_written_by_an_older_build_still_loads() {
        let path = scratch("legacy");
        std::fs::write(&path, "peer = \"1.1.1.1:443\"\nprofile = \"gfw\"\n").expect("write");
        let loaded = load(&path).expect("it was just written");
        assert_eq!(loaded.peer, "1.1.1.1:443");
        assert!(loaded.recent.is_empty());
        assert!(loaded.carrier.is_empty());
        assert_eq!(
            usable_peers(&loaded, CARRIER_MASQUE_H2),
            vec!["1.1.1.1:443".parse::<SocketAddr>().expect("an address")]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateways_proved_on_one_carrier_are_not_reused_on_another() {
        let cached = LastConnection {
            peer: "1.1.1.1:1701".to_string(),
            profile: String::new(),
            carrier: CARRIER_MASQUE_H3.to_string(),
            recent: vec!["1.1.1.1:1701".to_string()],
            carriers: BTreeMap::new(),
        };
        assert!(usable_peers(&cached, CARRIER_MASQUE_H2).is_empty());
        assert_eq!(usable_peers(&cached, CARRIER_MASQUE_H3).len(), 1);
    }

    #[test]
    fn unparsable_and_repeated_entries_are_dropped() {
        let cached = LastConnection {
            peer: "not-an-address".to_string(),
            profile: String::new(),
            carrier: String::new(),
            recent: vec!["1.1.1.1:443".to_string(), "1.1.1.1:443".to_string()],
            carriers: BTreeMap::new(),
        };
        assert_eq!(
            usable_peers(&cached, CARRIER_MASQUE_H3),
            vec!["1.1.1.1:443".parse::<SocketAddr>().expect("an address")]
        );
    }

    #[test]
    fn switching_carriers_preserves_history_and_honours_cooldown_and_ip_family() {
        let path = scratch("partition");
        save_with_rtt(
            &path,
            "162.159.199.2:443",
            "gfw",
            CARRIER_MASQUE_H3,
            Some(45),
        );
        save_with_rtt(
            &path,
            "[2606:4700:103::1]:443",
            "gfw",
            CARRIER_MASQUE_H3,
            Some(35),
        );
        save_with_rtt(
            &path,
            "162.159.199.2:4443",
            "firewall",
            CARRIER_MASQUE_H2,
            Some(60),
        );

        let loaded = load(&path).expect("loaded");
        assert_eq!(usable_peers(&loaded, CARRIER_MASQUE_H3).len(), 2);
        assert_eq!(usable_peers(&loaded, CARRIER_MASQUE_H2).len(), 1);
        assert_eq!(
            usable_peers_for_family(&loaded, CARRIER_MASQUE_H3, crate::prober::IpScan::V6),
            vec!["[2606:4700:103::1]:443".parse::<SocketAddr>().unwrap()]
        );

        record_failure(&path, "162.159.199.2:443", CARRIER_MASQUE_H3, 300);
        let after = load(&path).expect("after cooldown");
        assert_eq!(
            usable_peers(&after, CARRIER_MASQUE_H3),
            vec!["[2606:4700:103::1]:443".parse::<SocketAddr>().unwrap()]
        );
        let _ = std::fs::remove_file(&path);
    }
}
