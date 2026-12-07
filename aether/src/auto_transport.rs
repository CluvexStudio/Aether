use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::error::{AetherError, Result};
use crate::modes::masque::{masque_reconnect_delay, quick_verify_masque_peer, run_masque_tunnel};
use crate::modes::{Listeners, TunnelError};
use crate::{account, lastconn, noize, prober, tls};

pub const AUTO_PORTS_H3: &[u16] = &[4443, 8095, 8443];
pub const AUTO_PORTS_H2: &[u16] = &[4443, 8095, 443, 8443];

pub const AUTO_SNI_POOL: &[&str] = &[
    "chatgpt.com",
    "cdn.oaistatic.com",
    "gitlab.com",
    "cdnjs.cloudflare.com",
    "www.google.com",
    "connectivitycheck.gstatic.com",
    "ocsp.digicert.com",
    "cdn.jsdelivr.net",
    "www.cloudflare.com",
];

const IPV6_HAPPY_EYEBALLS_TIMEOUT: Duration = Duration::from_millis(300);
const HEALTHY_TUNNEL_SECS: u64 = 60;
const WAVE_CONCURRENCY: usize = 4;

pub fn enabled() -> bool {
    crate::settings::flag("AETHER_AUTO")
}

pub fn ip_auto_requested() -> bool {
    crate::settings::var("AETHER_IP")
        .map(|v| v.trim().eq_ignore_ascii_case("auto"))
        .unwrap_or(false)
}

pub async fn detect_ipv6_reachable(timeout: Duration) -> bool {
    if !prober::host_has_ipv6().await {
        return false;
    }
    let targets: [SocketAddr; 2] = [
        "[2606:4700:103::1]:4443".parse().unwrap(),
        "[2606:4700:103::2]:4443".parse().unwrap(),
    ];
    let mut set = JoinSet::new();
    for target in targets {
        set.spawn(async move { crate::masque_h2::dial(target).await.is_ok() });
    }
    let deadline = tokio::time::Instant::now() + timeout;
    while let Ok(Some(res)) = tokio::time::timeout_at(deadline, set.join_next()).await {
        if matches!(res, Ok(true)) {
            set.abort_all();
            return true;
        }
    }
    set.abort_all();
    false
}

pub fn apply_default_protocol() {
    if enabled() {
        let has_protocol = crate::settings::var("AETHER_PROTOCOL")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        if !has_protocol {
            crate::settings::set("AETHER_PROTOCOL", "masque");
        }
    }
}

/// Resolves `AETHER_IP=auto` (or unset `AETHER_IP` under `--auto`). Returns `true` when IPv6
/// was auto-selected so `--auto` can fall back to IPv4 if all IPv6 waves fail.
pub async fn prepare_ip_family() -> bool {
    let ip_unset = crate::settings::var("AETHER_IP")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true);
    if !(ip_auto_requested() || (enabled() && ip_unset)) {
        return false;
    }
    if crate::upstream::configured().is_some() {
        log::info!("[*] auto: upstream carrier active; skipping direct IPv6 probe and using IPv4");
        crate::settings::set("AETHER_IP", "v4");
        return false;
    }
    if detect_ipv6_reachable(IPV6_HAPPY_EYEBALLS_TIMEOUT).await {
        log::info!("[+] auto: IPv6 MASQUE reachable; preferring IPv6");
        crate::settings::set("AETHER_IP", "v6");
        true
    } else {
        log::info!("[*] auto: IPv6 unreachable on this network; using IPv4");
        crate::settings::set("AETHER_IP", "v4");
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportProfile {
    pub ip_family: String,
    pub transport: String,
    pub peer: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default = "default_frag_mode")]
    pub frag_mode: String,
    #[serde(default)]
    pub rtt_ms: u64,
}

fn default_frag_mode() -> String {
    "off".to_string()
}

impl TransportProfile {
    pub fn is_valid(&self) -> bool {
        let Ok(peer) = self.peer.parse::<SocketAddr>() else {
            return false;
        };
        let family_matches = match self.ip_family.as_str() {
            "v4" => peer.is_ipv4(),
            "v6" => peer.is_ipv6(),
            _ => false,
        };
        family_matches
            && matches!(self.transport.as_str(), "h2" | "h3")
            && matches!(self.frag_mode.as_str(), "off" | "sni" | "chunk")
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer.parse::<SocketAddr>().ok()
    }
}

pub fn strategy_path(lastconn_path: &str) -> String {
    if let Some(stem) = lastconn_path.strip_suffix(".toml") {
        format!("{stem}-strategy.toml")
    } else {
        format!("{lastconn_path}-strategy.toml")
    }
}

pub fn load_profile(path: &str) -> Option<TransportProfile> {
    let text = std::fs::read_to_string(path).ok()?;
    parse_profile(&text)
}

pub fn parse_profile(text: &str) -> Option<TransportProfile> {
    let profile: TransportProfile = toml::from_str(text).ok()?;
    profile.is_valid().then_some(profile)
}

pub fn save_profile(path: &str, profile: &TransportProfile) {
    if !profile.is_valid() {
        return;
    }
    match toml::to_string_pretty(profile) {
        Ok(text) => {
            if let Err(e) = std::fs::write(path, text) {
                log::debug!("[auto] failed to save transport profile {path}: {e}");
            }
        }
        Err(e) => log::debug!("[auto] failed to encode transport profile: {e}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyWave {
    pub label: &'static str,
    pub transport: &'static str,
    pub ports: Vec<u16>,
    pub snis: Vec<String>,
    pub frag_mode: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPreference {
    Any,
    H2Only,
    H3Only,
}

pub fn build_waves(
    transport_pref: TransportPreference,
    user_sni: Option<&str>,
    forced_peer: Option<SocketAddr>,
) -> Vec<StrategyWave> {
    let mut snis: Vec<String> = Vec::new();
    if let Some(custom) = user_sni.map(str::trim).filter(|s| !s.is_empty()) {
        snis.push(custom.to_string());
    }
    for entry in AUTO_SNI_POOL {
        if !snis.iter().any(|s| s == entry) {
            snis.push((*entry).to_string());
        }
    }

    let h3_ports = forced_peer
        .map(|p| vec![p.port()])
        .unwrap_or_else(|| AUTO_PORTS_H3.to_vec());
    let h2_dedicated = forced_peer
        .map(|p| vec![p.port()])
        .unwrap_or_else(|| vec![4443, 8095]);
    let h2_all = forced_peer
        .map(|p| vec![p.port()])
        .unwrap_or_else(|| AUTO_PORTS_H2.to_vec());

    let mut waves = Vec::new();
    if transport_pref != TransportPreference::H2Only {
        waves.push(StrategyWave {
            label: "h3-dedicated",
            transport: "h3",
            ports: h3_ports,
            snis: snis.iter().take(2).cloned().collect(),
            frag_mode: "off",
        });
    }
    if transport_pref != TransportPreference::H3Only {
        waves.push(StrategyWave {
            label: "h2-dedicated-clean",
            transport: "h2",
            ports: h2_dedicated,
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "off",
        });
        waves.push(StrategyWave {
            label: "h2-sni-fragment",
            transport: "h2",
            ports: h2_all.clone(),
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "sni",
        });
        waves.push(StrategyWave {
            label: "h2-chunk-fragment",
            transport: "h2",
            ports: h2_all,
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "chunk",
        });
    }
    waves
}

pub fn apply_profile_settings(profile: &TransportProfile) {
    crate::settings::set(
        "AETHER_MASQUE_HTTP2",
        if profile.transport == "h2" { "1" } else { "0" },
    );
    if !profile.sni.is_empty() {
        crate::settings::set("AETHER_MASQUE_SNI", &profile.sni);
    }
    match profile.frag_mode.as_str() {
        "sni" => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SNI", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "8-16");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_DELAY", "2-6");
        }
        "chunk" => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SNI", "0");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "8");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_DELAY", "2");
        }
        _ => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "0");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_SNI");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_SIZE");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_DELAY");
        }
    }
}

fn candidate_peers(
    ip_family: &str,
    ports: &[u16],
    forced_peer: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    if let Some(peer) = forced_peer {
        return vec![peer];
    }
    let hosts: Vec<IpAddr> = if ip_family == "v6" {
        prober::MASQUE_GATEWAYS_V6
            .iter()
            .chain(prober::MASQUE_SEEDS_V6.iter())
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect()
    } else {
        prober::MASQUE_VERIFIED_GATEWAYS
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect()
    };

    let mut out = Vec::new();
    for &port in ports {
        for &ip in &hosts {
            let addr = SocketAddr::new(ip, port);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

fn transport_preference_from_env() -> TransportPreference {
    match crate::settings::var("AETHER_MASQUE_HTTP2") {
        Ok(v) if crate::settings::is_truthy(&v) => TransportPreference::H2Only,
        Ok(v)
            if matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            ) =>
        {
            TransportPreference::H3Only
        }
        _ => TransportPreference::Any,
    }
}

fn configured_ip_families(
    ip_auto_v6: bool,
    forced_peer: Option<SocketAddr>,
) -> Vec<&'static str> {
    if let Some(peer) = forced_peer {
        return vec![if peer.is_ipv6() { "v6" } else { "v4" }];
    }
    let raw = crate::settings::var("AETHER_IP")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "dual" | "both" | "all" => vec!["v6", "v4"],
        "v6" | "6" | "ipv6" => {
            if ip_auto_v6 {
                vec!["v6", "v4"]
            } else {
                vec!["v6"]
            }
        }
        _ => vec!["v4"],
    }
}

fn profile_matches_constraints(
    saved: &TransportProfile,
    transport_pref: TransportPreference,
    user_sni: Option<&str>,
    forced_peer: Option<SocketAddr>,
    allowed_families: &[&str],
) -> bool {
    let transport_ok = match transport_pref {
        TransportPreference::Any => true,
        TransportPreference::H2Only => saved.transport == "h2",
        TransportPreference::H3Only => saved.transport == "h3",
    };
    let peer_ok = forced_peer.is_none_or(|p| p.to_string() == saved.peer);
    let sni_ok = user_sni.is_none_or(|s| saved.sni.eq_ignore_ascii_case(s));
    let family_ok = allowed_families.contains(&saved.ip_family.as_str());
    transport_ok && peer_ok && sni_ok && family_ok
}

fn configured_noize() -> (String, noize::NoizeConfig) {
    let profile = crate::settings::var("AETHER_NOIZE").unwrap_or_else(|_| "firewall".to_string());
    let cfg = noize::from_profile(&profile);
    (profile, cfg)
}

async fn probe_wave_step(
    identity: &account::Identity,
    peers: &[SocketAddr],
    noize_cfg: &noize::NoizeConfig,
) -> Option<(SocketAddr, u64)> {
    let limit = crate::sysprofile::cap_concurrency(WAVE_CONCURRENCY).max(1);
    let mut probing = stream::iter(peers.iter().copied())
        .map(|peer| {
            let id = identity.clone();
            let ech = tls::session_ech();
            let nz = noize_cfg.clone();
            async move {
                let started = Instant::now();
                let ok = quick_verify_masque_peer(&id, peer, ech, nz).await;
                (peer, ok, started.elapsed().as_millis() as u64)
            }
        })
        .buffer_unordered(limit);

    while let Some((peer, ok, rtt_ms)) = probing.next().await {
        if ok {
            return Some((peer, rtt_ms));
        }
    }
    None
}

async fn discover_profile(
    identity: &account::Identity,
    ip_families: &[&str],
    waves: &[StrategyWave],
    start_wave: usize,
    forced_peer: Option<SocketAddr>,
    noize_cfg: &noize::NoizeConfig,
) -> Option<(TransportProfile, usize)> {
    if waves.is_empty() || ip_families.is_empty() {
        return None;
    }
    for &ip_family in ip_families {
        for offset in 0..waves.len() {
            let wave_idx = (start_wave + offset) % waves.len();
            let wave = &waves[wave_idx];
            let peers = candidate_peers(ip_family, &wave.ports, forced_peer);
            if peers.is_empty() {
                continue;
            }
            log::info!(
                "[*] auto wave {} ({}/{}, frag={}): probing {} candidate(s)",
                wave.label,
                ip_family,
                wave.transport,
                wave.frag_mode,
                peers.len()
            );
            for sni in &wave.snis {
                let probe_profile = TransportProfile {
                    ip_family: ip_family.to_string(),
                    transport: wave.transport.to_string(),
                    peer: peers[0].to_string(),
                    sni: sni.clone(),
                    frag_mode: wave.frag_mode.to_string(),
                    rtt_ms: 0,
                };
                apply_profile_settings(&probe_profile);
                if let Some((winner, rtt_ms)) = probe_wave_step(identity, &peers, noize_cfg).await {
                    let profile = TransportProfile {
                        peer: winner.to_string(),
                        rtt_ms,
                        ..probe_profile
                    };
                    return Some((profile, wave_idx));
                }
            }
        }
    }
    None
}

pub(crate) async fn run(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
    ip_auto_v6: bool,
) -> Result<()> {
    let forced_peer = match crate::settings::var("AETHER_PEER") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            Some(
                trimmed
                    .parse::<SocketAddr>()
                    .map_err(|_| AetherError::from(TunnelError::BadPeer(trimmed.to_string())))?,
            )
        }
        _ => None,
    };

    let transport_pref = transport_preference_from_env();
    let user_sni = crate::settings::var("AETHER_MASQUE_SNI")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ip_families = configured_ip_families(ip_auto_v6, forced_peer);
    let (noize_profile, noize_cfg) = configured_noize();
    let profile_file = strategy_path(&lastconn_path);
    let waves = build_waves(transport_pref, user_sni.as_deref(), forced_peer);

    let mut active_profile: Option<TransportProfile> = None;
    if let Some(saved) = load_profile(&profile_file) {
        if profile_matches_constraints(
            &saved,
            transport_pref,
            user_sni.as_deref(),
            forced_peer,
            &ip_families,
        ) {
            if let Some(peer) = saved.peer_addr() {
                log::info!(
                    "[*] auto: verifying cached strategy ({}/{}, peer={}, sni={}, frag={})",
                    saved.ip_family,
                    saved.transport,
                    saved.peer,
                    saved.sni,
                    saved.frag_mode
                );
                apply_profile_settings(&saved);
                if quick_verify_masque_peer(&identity, peer, tls::session_ech(), noize_cfg.clone())
                    .await
                {
                    log::info!("[+] auto: cached strategy verified; skipping scan");
                    active_profile = Some(saved);
                } else {
                    log::warn!("[-] auto: cached strategy failed; escalating through waves");
                }
            }
        }
    }

    let mut next_wave = 0usize;
    let mut rapid_drops = 0u32;

    loop {
        let profile = match active_profile.clone() {
            Some(g) => g,
            None => match discover_profile(
                &identity,
                &ip_families,
                &waves,
                next_wave,
                forced_peer,
                &noize_cfg,
            )
            .await
            {
                Some((found, idx)) => {
                    log::info!(
                        "[+] auto selected transport: {}/{} peer={} sni={} frag={} ({}ms)",
                        found.ip_family,
                        found.transport,
                        found.peer,
                        found.sni,
                        found.frag_mode,
                        found.rtt_ms
                    );
                    save_profile(&profile_file, &found);
                    let carrier = if found.transport == "h2" {
                        lastconn::CARRIER_MASQUE_H2
                    } else {
                        lastconn::CARRIER_MASQUE_H3
                    };
                    if forced_peer.is_none() {
                        lastconn::save(&lastconn_path, &found.peer, &noize_profile, carrier);
                    }
                    next_wave = (idx + 1) % waves.len().max(1);
                    rapid_drops = 0;
                    active_profile = Some(found.clone());
                    found
                }
                None => {
                    log::warn!("[-] auto: no strategy answered across all waves; retrying");
                    tokio::time::sleep(masque_reconnect_delay()).await;
                    continue;
                }
            },
        };

        apply_profile_settings(&profile);
        let peer = match profile.peer_addr() {
            Some(p) => p,
            None => {
                active_profile = None;
                continue;
            }
        };

        let started = Instant::now();
        let ended = run_masque_tunnel(
            &identity,
            peer,
            tls::session_ech(),
            noize_cfg.clone(),
            &listeners,
        )
        .await;
        let lasted = started.elapsed();

        match ended {
            Ok(()) => log::warn!("[-] auto: MASQUE tunnel closed after {lasted:?}"),
            Err(e) => log::warn!("[-] auto: MASQUE tunnel ended after {lasted:?}: {e}"),
        }

        if lasted >= Duration::from_secs(HEALTHY_TUNNEL_SECS) {
            rapid_drops = 0;
        } else {
            rapid_drops = rapid_drops.saturating_add(1);
            if rapid_drops >= 2 {
                log::warn!(
                    "[-] auto: strategy failed {rapid_drops} times rapidly; rotating to next wave"
                );
                active_profile = None;
                rapid_drops = 0;
            }
        }

        tokio::time::sleep(masque_reconnect_delay()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_auto_env() {
        for key in [
            "AETHER_AUTO",
            "AETHER_IP",
            "AETHER_PROTOCOL",
            "AETHER_MASQUE_HTTP2",
            "AETHER_MASQUE_SNI",
            "AETHER_MASQUE_H2_FRAGMENT",
            "AETHER_MASQUE_H2_FRAGMENT_SNI",
            "AETHER_MASQUE_H2_FRAGMENT_SIZE",
            "AETHER_MASQUE_H2_FRAGMENT_DELAY",
            "AETHER_TLS_GROUPS",
        ] {
            crate::settings::remove(key);
        }
    }

    #[test]
    fn transport_profile_toml_roundtrip_and_fuzz_never_panics() {
        let profile = TransportProfile {
            ip_family: "v4".into(),
            transport: "h2".into(),
            peer: "162.159.199.2:4443".into(),
            sni: "chatgpt.com".into(),
            frag_mode: "sni".into(),
            rtt_ms: 88,
        };
        assert!(profile.is_valid());
        let encoded = toml::to_string_pretty(&profile).unwrap();
        assert_eq!(parse_profile(&encoded), Some(profile.clone()));

        let mut path = std::env::temp_dir();
        path.push(format!("aether-profile-test-{}.toml", std::process::id()));
        let path_str = path.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&path);
        save_profile(&path_str, &profile);
        assert_eq!(load_profile(&path_str), Some(profile));
        let _ = std::fs::remove_file(&path);

        assert_eq!(
            strategy_path("aether-masque-lastconn.toml"),
            "aether-masque-lastconn-strategy.toml"
        );
        assert_eq!(strategy_path("custom-state"), "custom-state-strategy.toml");

        assert!(
            parse_profile("peer = \"not-an-addr\"\nip_family = \"v4\"\ntransport = \"h2\"")
                .is_none()
        );
        assert!(
            parse_profile("peer = \"1.1.1.1:4443\"\nip_family = \"v6\"\ntransport = \"h2\"")
                .is_none(),
            "ip_family v6 must reject IPv4 peer"
        );
        assert!(
            parse_profile(
                "peer = \"[2606:4700:103::1]:4443\"\nip_family = \"v4\"\ntransport = \"h2\""
            )
            .is_none(),
            "ip_family v4 must reject IPv6 peer"
        );
        assert!(
            parse_profile("peer = \"1.1.1.1:4443\"\nip_family = \"v9\"\ntransport = \"h2\"")
                .is_none()
        );
        assert!(
            parse_profile("peer = \"1.1.1.1:4443\"\nip_family = \"v4\"\ntransport = \"wg\"")
                .is_none()
        );
        assert!(parse_profile(
            "peer = \"1.1.1.1:4443\"\nip_family = \"v4\"\ntransport = \"h2\"\nfrag_mode = \"bad\""
        )
        .is_none());

        let mut state: u64 = 0xa070_9110_beef_cafe;
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789.=:\"[]\n\r\t _-{}#,";
        for _ in 0..2_000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = ((state >> 32) as usize) % 96;
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let idx = ((state >> 32) as usize) % alphabet.len();
                s.push(alphabet[idx] as char);
            }
            let _ = parse_profile(&s);
        }
    }

    #[test]
    fn build_waves_orders_escalation_and_honors_user_preferences() {
        let all = build_waves(TransportPreference::Any, None, None);
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].label, "h3-dedicated");
        assert_eq!(all[1].label, "h2-dedicated-clean");
        assert_eq!(all[1].ports, vec![4443, 8095]);
        assert_eq!(all[2].label, "h2-sni-fragment");
        assert_eq!(all[2].frag_mode, "sni");
        assert_eq!(all[3].label, "h2-chunk-fragment");
        assert_eq!(all[3].frag_mode, "chunk");

        let h2_only = build_waves(
            TransportPreference::H2Only,
            Some("custom.example.com"),
            Some("162.159.199.2:8095".parse().unwrap()),
        );
        assert_eq!(h2_only.len(), 3);
        assert!(h2_only.iter().all(|w| w.transport == "h2"));
        assert!(h2_only.iter().all(|w| w.ports == vec![8095]));
        assert_eq!(h2_only[0].snis[0], "custom.example.com");

        let h3_only = build_waves(TransportPreference::H3Only, None, None);
        assert_eq!(h3_only.len(), 1);
        assert!(h3_only.iter().all(|w| w.transport == "h3"));
    }

    #[tokio::test]
    async fn cache_invalidation_ip_family_fallback_and_off_cleanup_work() {
        let _options = crate::tls::hold_options().await;
        clear_auto_env();

        let saved = TransportProfile {
            ip_family: "v6".into(),
            transport: "h2".into(),
            peer: "[2606:4700:103::1]:4443".into(),
            sni: "chatgpt.com".into(),
            frag_mode: "sni".into(),
            rtt_ms: 42,
        };
        assert!(profile_matches_constraints(
            &saved,
            TransportPreference::Any,
            None,
            None,
            &["v6", "v4"]
        ));
        assert!(
            !profile_matches_constraints(
                &saved,
                TransportPreference::Any,
                Some("custom.example.com"),
                None,
                &["v6", "v4"]
            ),
            "explicit --masque-sni must invalidate cached profile with different SNI"
        );
        assert!(
            !profile_matches_constraints(
                &saved,
                TransportPreference::H3Only,
                None,
                None,
                &["v6", "v4"]
            ),
            "explicit --h3 must invalidate cached h2 profile"
        );
        assert!(!profile_matches_constraints(
            &saved,
            TransportPreference::Any,
            None,
            None,
            &["v4"]
        ));

        crate::settings::set("AETHER_IP", "dual");
        assert_eq!(configured_ip_families(false, None), vec!["v6", "v4"]);
        crate::settings::set("AETHER_IP", "v6");
        assert_eq!(configured_ip_families(false, None), vec!["v6"]);
        assert_eq!(configured_ip_families(true, None), vec!["v6", "v4"]);

        apply_profile_settings(&saved);
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SNI").as_deref(),
            Ok("1")
        );
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").as_deref(),
            Ok("8-16")
        );

        let off_profile = TransportProfile {
            frag_mode: "off".into(),
            ..saved
        };
        apply_profile_settings(&off_profile);
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT").as_deref(),
            Ok("0")
        );
        assert!(crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SNI").is_err());
        assert!(crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").is_err());
        assert!(crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_DELAY").is_err());

        clear_auto_env();
    }

    #[tokio::test]
    async fn cli_flags_and_apply_profile_settings_leave_defaults_untouched() {
        let _options = crate::tls::hold_options().await;
        clear_auto_env();
        assert!(!enabled());
        assert!(!ip_auto_requested());

        assert_eq!(
            crate::cli::parse_args(vec!["--auto".into(), "--ip".into(), "auto".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert!(enabled());
        assert!(ip_auto_requested());

        let chunk_profile = TransportProfile {
            ip_family: "v4".into(),
            transport: "h2".into(),
            peer: "162.159.199.2:4443".into(),
            sni: "chatgpt.com".into(),
            frag_mode: "chunk".into(),
            rtt_ms: 55,
        };
        apply_profile_settings(&chunk_profile);
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_HTTP2").as_deref(),
            Ok("1")
        );
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SNI").as_deref(),
            Ok("0")
        );
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").as_deref(),
            Ok("8")
        );

        clear_auto_env();
    }
}
