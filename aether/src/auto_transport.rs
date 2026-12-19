use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::error::{AetherError, Result};
use crate::modes::masque::{
    h2_pool_extra_peers, masque_reconnect_delay, quick_verify_masque_peer_rtt,
    run_masque_tunnel_with_peers,
};
use crate::modes::{Listeners, TunnelError};
use crate::{account, lastconn, noize, prober, tls};

pub const AUTO_PORTS_H3: &[u16] = &[4443, 8095, 8443];
pub const AUTO_PORTS_H2: &[u16] = &[4443, 8095, 443, 8443];

pub const AUTO_SNI_POOL: &[&str] = &[
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "gitlab.com",
    "chatgpt.com",
    "cdn.oaistatic.com",
    "www.google.com",
    "connectivitycheck.gstatic.com",
    "ocsp.digicert.com",
];

const IPV6_HAPPY_EYEBALLS_TIMEOUT: Duration = Duration::from_millis(300);
const H3_UDP_PRECHECK_TIMEOUT: Duration = Duration::from_millis(1500);
const HEALTHY_TUNNEL_SECS: u64 = 60;
const WAVE_CONCURRENCY: usize = 4;
const MAX_CACHED_RTT_MS: u64 = 500;
const WAVE_RTT_GRACE: Duration = Duration::from_millis(400);
const WAVE_RTT_SAMPLES: usize = 3;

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
    pub noize_profile: String,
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
            && matches!(
                self.noize_profile.as_str(),
                "" | "off"
                    | "light"
                    | "stealth"
                    | "firewall"
                    | "balanced"
                    | "gfw"
                    | "aggressive"
                    | "stun"
                    | "0rtt"
                    | "dtls"
                    | "dns"
                    | "ntp"
                    | "ikev2"
            )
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
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if !profile.is_valid() {
        return;
    }
    let text = match toml::to_string_pretty(profile) {
        Ok(text) => text,
        Err(e) => {
            log::debug!("[auto] failed to encode transport profile: {e}");
            return;
        }
    };
    let target = Path::new(path);
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Err(e) = std::fs::create_dir_all(parent) {
            log::debug!("[auto] failed to create dir for {path}: {e}");
            return;
        }
    }
    let mut tmp = PathBuf::from(path);
    let name = tmp
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "strategy.toml".to_string());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    tmp.set_file_name(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let outcome = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, target)?;
        Ok(())
    })();
    if let Err(e) = outcome {
        let _ = std::fs::remove_file(&tmp);
        log::debug!("[auto] failed to save transport profile {path}: {e}");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyWave {
    pub label: &'static str,
    pub transport: &'static str,
    pub ports: Vec<u16>,
    pub snis: Vec<String>,
    pub frag_mode: &'static str,
    pub noize_profile: &'static str,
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
            ports: h3_ports.clone(),
            snis: snis.iter().take(2).cloned().collect(),
            frag_mode: "off",
            noize_profile: "stealth",
        });
        waves.push(StrategyWave {
            label: "h3-aggressive",
            transport: "h3",
            ports: h3_ports,
            snis: snis.iter().take(2).cloned().collect(),
            frag_mode: "off",
            noize_profile: "gfw",
        });
    }
    if transport_pref != TransportPreference::H3Only {
        waves.push(StrategyWave {
            label: "h2-dedicated-clean",
            transport: "h2",
            ports: h2_dedicated,
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "off",
            noize_profile: "",
        });
        waves.push(StrategyWave {
            label: "h2-sni-fragment",
            transport: "h2",
            ports: h2_all.clone(),
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "sni",
            noize_profile: "",
        });
        waves.push(StrategyWave {
            label: "h2-chunk-fragment",
            transport: "h2",
            ports: h2_all,
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "chunk",
            noize_profile: "",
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
    if profile.transport == "h3" && !profile.noize_profile.is_empty() {
        crate::settings::set("AETHER_NOIZE", &profile.noize_profile);
        if profile.noize_profile == "gfw" || profile.noize_profile == "aggressive" {
            crate::settings::set("AETHER_QUIC_OOO_INIT", "1");
        } else {
            crate::settings::remove("AETHER_QUIC_OOO_INIT");
        }
    }
    match profile.frag_mode.as_str() {
        "sni" => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SNI", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_HEADER", "0");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "64-128");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_DELAY", "1-3");
        }
        "chunk" => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SNI", "0");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_HEADER", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "8");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_DELAY", "2");
        }
        _ => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "0");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_SNI");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_HEADER");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_SIZE");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_DELAY");
        }
    }
}

const AUTO_FALLBACK_V4_EXTRA: usize = 12;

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
    // Append a diversified fallback slice from MASQUE_GATEWAYS_V4 behind the 4 fast anchors
    // so --auto recovers if the 4 primary IPs are targeted on a given ISP.
    if ip_family != "v6" {
        if let Some(&primary_port) = ports.first() {
            let mut added = 0usize;
            for raw in prober::MASQUE_GATEWAYS_V4 {
                if added >= AUTO_FALLBACK_V4_EXTRA {
                    break;
                }
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    if !hosts.contains(&ip) {
                        let addr = SocketAddr::new(ip, primary_port);
                        if !out.contains(&addr) {
                            out.push(addr);
                            added += 1;
                        }
                    }
                }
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
        _ if crate::oob_quic::enabled() => TransportPreference::H3Only,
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

fn cached_rtt_acceptable(rtt_ms: u64, forced_peer: Option<SocketAddr>) -> bool {
    forced_peer.is_some() || rtt_ms == 0 || rtt_ms <= MAX_CACHED_RTT_MS
}

async fn probe_wave_step(
    identity: &account::Identity,
    peers: &[SocketAddr],
    noize_cfg: &noize::NoizeConfig,
) -> Vec<(SocketAddr, u64)> {
    let limit = crate::sysprofile::cap_concurrency(WAVE_CONCURRENCY).max(1);
    let mut probing = stream::iter(peers.iter().copied())
        .map(|peer| {
            let id = identity.clone();
            let ech = tls::session_ech();
            let nz = noize_cfg.clone();
            async move {
                let rtt = quick_verify_masque_peer_rtt(&id, peer, ech, nz).await;
                (peer, rtt.map(|d| d.as_millis() as u64))
            }
        })
        .buffer_unordered(limit);

    let mut found: Vec<(SocketAddr, u64)> = Vec::new();
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        let next_item = match grace_deadline {
            Some(dl) => match tokio::time::timeout_at(dl, probing.next()).await {
                Ok(item) => item,
                Err(_) => break,
            },
            None => probing.next().await,
        };
        let Some((peer, maybe_rtt)) = next_item else {
            break;
        };
        let Some(rtt_ms) = maybe_rtt else {
            continue;
        };
        found.push((peer, rtt_ms));
        if found.len() >= WAVE_RTT_SAMPLES {
            break;
        }
        grace_deadline.get_or_insert_with(|| tokio::time::Instant::now() + WAVE_RTT_GRACE);
    }
    found.sort_by_key(|&(_, rtt)| rtt);
    let mut seen_ip = std::collections::HashSet::new();
    found
        .into_iter()
        .filter(|(addr, _)| seen_ip.insert(addr.ip()))
        .collect()
}

fn effective_noize_for_profile(
    profile: &TransportProfile,
    user_noize: Option<&str>,
    fallback: &noize::NoizeConfig,
) -> (String, noize::NoizeConfig) {
    if let Some(pinned) = user_noize {
        return (pinned.to_string(), noize::from_profile(pinned));
    }
    if !profile.noize_profile.is_empty() {
        return (
            profile.noize_profile.clone(),
            noize::from_profile(&profile.noize_profile),
        );
    }
    ("firewall".to_string(), fallback.clone())
}

async fn consumer_h3_udp_reachable() -> bool {
    let probes: [SocketAddr; 3] = [
        SocketAddr::from(([162, 159, 198, 2], 4443)),
        SocketAddr::from(([162, 159, 199, 2], 4443)),
        SocketAddr::from(([162, 159, 198, 2], 8095)),
    ];
    let mut set = JoinSet::new();
    for target in probes {
        set.spawn(async move {
            crate::quic::probe_quic_udp_open(target, H3_UDP_PRECHECK_TIMEOUT).await
        });
    }
    while let Some(res) = set.join_next().await {
        if matches!(res, Ok(true)) {
            set.abort_all();
            return true;
        }
    }
    false
}

async fn discover_profile(
    identity: &account::Identity,
    ip_families: &[&str],
    waves: &[StrategyWave],
    start_wave: usize,
    forced_peer: Option<SocketAddr>,
    user_noize: Option<&str>,
    noize_cfg: &noize::NoizeConfig,
) -> Option<(TransportProfile, usize, Vec<(SocketAddr, u64)>)> {
    if waves.is_empty() || ip_families.is_empty() {
        return None;
    }
    let has_h2_fallback = waves.iter().any(|w| w.transport == "h2");
    for &ip_family in ip_families {
        let skip_h3 = ip_family == "v4"
            && has_h2_fallback
            && forced_peer.is_none()
            && !prober::zero_trust_mode()
            && waves.iter().any(|w| w.transport == "h3")
            && !consumer_h3_udp_reachable().await;
        if skip_h3 {
            log::info!(
                "[*] auto: consumer UDP MASQUE path unreachable (0/3 QUIC replies in {}ms); skipping H3 waves to connect via H2",
                H3_UDP_PRECHECK_TIMEOUT.as_millis()
            );
        }
        for offset in 0..waves.len() {
            let wave_idx = (start_wave + offset) % waves.len();
            let wave = &waves[wave_idx];
            if skip_h3 && wave.transport == "h3" {
                continue;
            }
            let peers = candidate_peers(ip_family, &wave.ports, forced_peer);
            if peers.is_empty() {
                continue;
            }
            let wave_noize = if let Some(pinned) = user_noize {
                if wave.label == "h3-aggressive" {
                    "gfw".to_string()
                } else {
                    pinned.to_string()
                }
            } else {
                wave.noize_profile.to_string()
            };
            log::info!(
                "[*] auto wave {} ({}/{}, frag={}, noize={}): probing {} candidate(s)",
                wave.label,
                ip_family,
                wave.transport,
                wave.frag_mode,
                if wave_noize.is_empty() { "-" } else { wave_noize.as_str() },
                peers.len()
            );
            for sni in &wave.snis {
                let probe_profile = TransportProfile {
                    ip_family: ip_family.to_string(),
                    transport: wave.transport.to_string(),
                    peer: peers[0].to_string(),
                    sni: sni.clone(),
                    frag_mode: wave.frag_mode.to_string(),
                    noize_profile: wave_noize.clone(),
                    rtt_ms: 0,
                };
                apply_profile_settings(&probe_profile);
                let (_, step_noize) =
                    effective_noize_for_profile(&probe_profile, None, noize_cfg);
                let winners = probe_wave_step(identity, &peers, &step_noize).await;
                if let Some(&(winner, rtt_ms)) = winners.first() {
                    let profile = TransportProfile {
                        peer: winner.to_string(),
                        rtt_ms,
                        ..probe_profile
                    };
                    return Some((profile, wave_idx, winners));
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
    let user_noize = crate::settings::var("AETHER_NOIZE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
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
            if !cached_rtt_acceptable(saved.rtt_ms, forced_peer) {
                log::info!(
                    "[*] auto: cached strategy {} has high RTT ({}ms > {}ms); probing for a faster peer",
                    saved.peer,
                    saved.rtt_ms,
                    MAX_CACHED_RTT_MS
                );
            } else if let Some(peer) = saved.peer_addr() {
                log::info!(
                    "[*] auto: verifying cached strategy ({}/{}, peer={}, sni={}, frag={})",
                    saved.ip_family,
                    saved.transport,
                    saved.peer,
                    saved.sni,
                    saved.frag_mode
                );
                apply_profile_settings(&saved);
                let (_, verify_noize) =
                    effective_noize_for_profile(&saved, user_noize.as_deref(), &noize_cfg);
                if let Some(live_rtt_dur) = quick_verify_masque_peer_rtt(
                    &identity,
                    peer,
                    tls::session_ech(),
                    verify_noize,
                )
                .await
                {
                    let live_rtt = live_rtt_dur.as_millis() as u64;
                    if cached_rtt_acceptable(live_rtt, forced_peer) {
                        log::info!(
                            "[+] auto: cached strategy verified ({live_rtt}ms); skipping scan"
                        );
                        active_profile = Some(TransportProfile {
                            rtt_ms: live_rtt,
                            ..saved
                        });
                    } else {
                        log::info!(
                            "[*] auto: cached strategy verified slowly ({live_rtt}ms > {}ms); probing for a faster peer",
                            MAX_CACHED_RTT_MS
                        );
                    }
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
                user_noize.as_deref(),
                &noize_cfg,
            )
            .await
            {
                Some((found, idx, winners)) => {
                    log::info!(
                        "[+] auto selected transport: {}/{} peer={} sni={} frag={} noize={} ({}ms)",
                        found.ip_family,
                        found.transport,
                        found.peer,
                        found.sni,
                        found.frag_mode,
                        if found.noize_profile.is_empty() {
                            noize_profile.as_str()
                        } else {
                            found.noize_profile.as_str()
                        },
                        found.rtt_ms
                    );
                    save_profile(&profile_file, &found);
                    let carrier = if found.transport == "h2" {
                        lastconn::CARRIER_MASQUE_H2
                    } else {
                        lastconn::CARRIER_MASQUE_H3
                    };
                    let save_noize = if found.noize_profile.is_empty() {
                        noize_profile.as_str()
                    } else {
                        found.noize_profile.as_str()
                    };
                    if forced_peer.is_none() {
                        for &(addr, _) in winners.iter().take(3).rev() {
                            lastconn::save(
                                &lastconn_path,
                                &addr.to_string(),
                                save_noize,
                                carrier,
                            );
                        }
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
        let extra_peers = h2_pool_extra_peers(&lastconn_path, peer, forced_peer.is_some());
        let (_, run_noize) =
            effective_noize_for_profile(&profile, user_noize.as_deref(), &noize_cfg);
        let ended = run_masque_tunnel_with_peers(
            &identity,
            peer,
            &extra_peers,
            tls::session_ech(),
            run_noize,
            &listeners,
        )
        .await;
        let lasted = started.elapsed();

        let mut loss_degraded = false;
        match ended {
            Ok(()) => log::warn!("[-] auto: MASQUE tunnel closed after {lasted:?}"),
            Err(e) => {
                let msg = e.to_string();
                loss_degraded = is_quic_loss_degraded(&msg);
                log::warn!("[-] auto: MASQUE tunnel ended after {lasted:?}: {msg}");
            }
        }

        if loss_degraded && profile.transport == "h3" {
            if let Some(h2_idx) = first_h2_wave_index(&waves) {
                log::warn!(
                    "[-] auto: H3 tunnel degraded by sustained UDP packet loss; demoting directly to H2 wave {}",
                    waves[h2_idx].label
                );
                next_wave = h2_idx;
                active_profile = None;
                rapid_drops = 0;
                tokio::time::sleep(masque_reconnect_delay()).await;
                continue;
            }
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

fn is_quic_loss_degraded(err: &str) -> bool {
    err.contains("quic degraded: sustained packet loss")
}

fn first_h2_wave_index(waves: &[StrategyWave]) -> Option<usize> {
    waves.iter().position(|w| w.transport == "h2")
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
            "AETHER_H2_POOL",
            "AETHER_QUIC_OOB_H2",
            "AETHER_MASQUE_SNI",
            "AETHER_MASQUE_H2_FRAGMENT",
            "AETHER_MASQUE_H2_FRAGMENT_SNI",
            "AETHER_MASQUE_H2_FRAGMENT_HEADER",
            "AETHER_MASQUE_H2_FRAGMENT_SIZE",
            "AETHER_MASQUE_H2_FRAGMENT_DELAY",
            "AETHER_TLS_GROUPS",
            "AETHER_NOIZE",
            "AETHER_QUIC_OOO_INIT",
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
            noize_profile: "stealth".into(),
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
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].label, "h3-dedicated");
        assert_eq!(all[0].noize_profile, "stealth");
        assert_eq!(all[1].label, "h3-aggressive");
        assert_eq!(all[1].noize_profile, "gfw");
        assert_eq!(all[2].label, "h2-dedicated-clean");
        assert_eq!(all[2].ports, vec![4443, 8095]);
        assert_eq!(all[3].label, "h2-sni-fragment");
        assert_eq!(all[3].frag_mode, "sni");
        assert_eq!(all[4].label, "h2-chunk-fragment");
        assert_eq!(all[4].frag_mode, "chunk");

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
        assert_eq!(h3_only.len(), 2);
        assert_eq!(h3_only[0].label, "h3-dedicated");
        assert_eq!(h3_only[1].label, "h3-aggressive");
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
            noize_profile: String::new(),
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
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_HEADER").as_deref(),
            Ok("0")
        );
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").as_deref(),
            Ok("64-128")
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
        assert!(crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_HEADER").is_err());
        assert!(crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").is_err());
        assert!(crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_DELAY").is_err());

        assert!(cached_rtt_acceptable(120, None));
        assert!(!cached_rtt_acceptable(870, None));
        assert!(cached_rtt_acceptable(
            870,
            Some("162.159.199.2:4443".parse().unwrap())
        ));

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
            noize_profile: String::new(),
            rtt_ms: 55,
        };
        // Legacy strategy.toml without `noize_profile` must remain valid.
        let legacy_parsed = parse_profile(
            "ip_family = \"v4\"\ntransport = \"h3\"\npeer = \"162.159.199.1:4443\"\nsni = \"www.cloudflare.com\"\nfrag_mode = \"off\"\nrtt_ms = 95\n",
        )
        .expect("legacy profile without noize_profile must parse");
        assert!(legacy_parsed.noize_profile.is_empty());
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
        assert_eq!(transport_preference_from_env(), TransportPreference::Any);
        // Setting H2 pool size keeps H3 eligible first in --auto mode and uses pool on H2 fallback.
        crate::settings::set("AETHER_H2_POOL", "4");
        assert_eq!(transport_preference_from_env(), TransportPreference::Any);
        crate::settings::set("AETHER_MASQUE_HTTP2", "1");
        assert_eq!(transport_preference_from_env(), TransportPreference::H2Only);
        crate::settings::remove("AETHER_MASQUE_HTTP2");
        crate::settings::remove("AETHER_H2_POOL");
        crate::settings::set("AETHER_QUIC_OOB_H2", "1");
        assert_eq!(transport_preference_from_env(), TransportPreference::H3Only);
        clear_auto_env();
    }

    #[test]
    fn candidate_peers_leads_with_verified_anchors_and_appends_fallback_gateways() {
        let peers = candidate_peers("v4", &[4443, 8095], None);
        assert_eq!(peers[0], "162.159.199.2:4443".parse().unwrap());
        assert_eq!(peers[1], "162.159.199.1:4443".parse().unwrap());
        assert_eq!(peers[2], "162.159.198.2:4443".parse().unwrap());
        assert_eq!(peers[3], "162.159.198.1:4443".parse().unwrap());
        assert_eq!(peers[4], "162.159.199.2:8095".parse().unwrap());
        assert_eq!(peers.len(), 8 + AUTO_FALLBACK_V4_EXTRA);
        let unique: std::collections::HashSet<SocketAddr> = peers.iter().copied().collect();
        assert_eq!(unique.len(), peers.len());
    }

    #[test]
    fn quic_loss_demotion_jumps_directly_to_first_h2_wave() {
        assert!(is_quic_loss_degraded(
            "masque: quic degraded: sustained packet loss (47%)"
        ));
        assert!(!is_quic_loss_degraded("masque: idle timeout"));

        let waves = build_waves(TransportPreference::Any, None, None);
        let h2_idx = first_h2_wave_index(&waves).expect("Any mode must include H2 waves");
        assert_eq!(waves[h2_idx].transport, "h2");
        assert_eq!(waves[h2_idx].label, "h2-dedicated-clean");

        let h3_only = build_waves(TransportPreference::H3Only, None, None);
        assert_eq!(first_h2_wave_index(&h3_only), None);
    }
}
