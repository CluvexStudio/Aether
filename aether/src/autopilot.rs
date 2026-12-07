use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::error::{AetherError, Result};
use crate::modes::masque::{quick_verify_masque_peer, run_masque_tunnel};
use crate::modes::{Listeners, TunnelError};
use crate::{account, lastconn, noize, prober, tls};

pub const PQ_QUIC_GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";
pub const AUTOPILOT_PORTS_H3: &[u16] = &[4443, 8095, 8443];
pub const AUTOPILOT_PORTS_H2: &[u16] = &[4443, 8095, 443, 8443];

pub const AUTOPILOT_SNI_POOL: &[&str] = &[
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
const OOO_INTER_PACKET_GAP: Duration = Duration::from_millis(2);
const HEALTHY_TUNNEL_SECS: u64 = 60;
const WAVE_CONCURRENCY: usize = 4;

pub fn enabled() -> bool {
    crate::settings::flag("AETHER_AUTO")
}

pub fn quic_ooo_init_enabled() -> bool {
    crate::settings::flag("AETHER_QUIC_OOO_INIT")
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

pub async fn prepare_runtime() {
    if enabled() {
        let has_protocol = crate::settings::var("AETHER_PROTOCOL")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        if !has_protocol {
            crate::settings::set("AETHER_PROTOCOL", "masque");
        }
    }

    let ip_unset = crate::settings::var("AETHER_IP")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true);
    if ip_auto_requested() || (enabled() && ip_unset) {
        if detect_ipv6_reachable(IPV6_HAPPY_EYEBALLS_TIMEOUT).await {
            log::info!("[+] autopilot: IPv6 MASQUE reachable; preferring IPv6");
            crate::settings::set("AETHER_IP", "v6");
        } else {
            log::info!("[*] autopilot: IPv6 unreachable on this network; using IPv4");
            crate::settings::set("AETHER_IP", "v4");
        }
    }
}

pub fn collect_initial_packets(
    conn: &mut quiche::Connection,
    datagram: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut packets = Vec::new();
    let mut out = vec![0u8; datagram.max(1200)];
    for _ in 0..8 {
        match conn.send(&mut out) {
            Ok((written, _info)) => packets.push(out[..written].to_vec()),
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(packets)
}

pub fn reorder_initial_packets(mut packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if packets.len() >= 2 {
        packets.swap(0, 1);
    }
    packets
}

pub async fn flush_ooo_initial_to(
    conn: &mut quiche::Connection,
    sock: &UdpSocket,
    peer: SocketAddr,
    datagram: usize,
) -> Result<()> {
    if !quic_ooo_init_enabled() {
        return Ok(());
    }
    let local = sock.local_addr()?;
    let target = crate::upstream::relay_target(local, peer);
    let ordered = reorder_initial_packets(collect_initial_packets(conn, datagram)?);
    for (idx, pkt) in ordered.iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(OOO_INTER_PACKET_GAP).await;
        }
        sock.send_to(pkt, target).await?;
    }
    Ok(())
}

pub async fn flush_ooo_initial_connected(
    conn: &mut quiche::Connection,
    sock: &UdpSocket,
) -> Result<()> {
    if !quic_ooo_init_enabled() {
        return Ok(());
    }
    let ordered = reorder_initial_packets(collect_initial_packets(
        conn,
        crate::quic::MAX_DATAGRAM_SIZE,
    )?);
    for (idx, pkt) in ordered.iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(OOO_INTER_PACKET_GAP).await;
        }
        sock.send(pkt).await?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyGene {
    pub ip_family: String,
    pub transport: String,
    pub peer: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default = "default_frag_mode")]
    pub frag_mode: String,
    #[serde(default)]
    pub ooo_init: bool,
    #[serde(default)]
    pub rtt_ms: u64,
}

fn default_frag_mode() -> String {
    "off".to_string()
}

impl StrategyGene {
    pub fn is_valid(&self) -> bool {
        self.peer.parse::<SocketAddr>().is_ok()
            && matches!(self.ip_family.as_str(), "v4" | "v6")
            && matches!(self.transport.as_str(), "h2" | "h3")
            && matches!(self.frag_mode.as_str(), "off" | "tls" | "tcp")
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

pub fn load_gene(path: &str) -> Option<StrategyGene> {
    let text = std::fs::read_to_string(path).ok()?;
    parse_gene(&text)
}

pub fn parse_gene(text: &str) -> Option<StrategyGene> {
    let gene: StrategyGene = toml::from_str(text).ok()?;
    gene.is_valid().then_some(gene)
}

pub fn save_gene(path: &str, gene: &StrategyGene) {
    if !gene.is_valid() {
        return;
    }
    match toml::to_string_pretty(gene) {
        Ok(text) => {
            if let Err(e) = std::fs::write(path, text) {
                log::debug!("[autopilot] failed to save strategy gene {path}: {e}");
            }
        }
        Err(e) => log::debug!("[autopilot] failed to encode strategy gene: {e}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyWave {
    pub label: &'static str,
    pub transport: &'static str,
    pub ports: Vec<u16>,
    pub snis: Vec<String>,
    pub frag_mode: &'static str,
    pub ooo_init: bool,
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
    for entry in AUTOPILOT_SNI_POOL {
        if !snis.iter().any(|s| s == entry) {
            snis.push((*entry).to_string());
        }
    }

    let h3_ports = forced_peer
        .map(|p| vec![p.port()])
        .unwrap_or_else(|| AUTOPILOT_PORTS_H3.to_vec());
    let h2_dedicated = forced_peer
        .map(|p| vec![p.port()])
        .unwrap_or_else(|| vec![4443, 8095]);
    let h2_all = forced_peer
        .map(|p| vec![p.port()])
        .unwrap_or_else(|| AUTOPILOT_PORTS_H2.to_vec());

    let mut waves = Vec::new();
    if transport_pref != TransportPreference::H2Only {
        waves.push(StrategyWave {
            label: "h3-dedicated",
            transport: "h3",
            ports: h3_ports.clone(),
            snis: snis.iter().take(2).cloned().collect(),
            frag_mode: "off",
            ooo_init: false,
        });
        waves.push(StrategyWave {
            label: "h3-pq-ooo",
            transport: "h3",
            ports: h3_ports,
            snis: snis.iter().take(2).cloned().collect(),
            frag_mode: "off",
            ooo_init: true,
        });
    }
    if transport_pref != TransportPreference::H3Only {
        waves.push(StrategyWave {
            label: "h2-dedicated-clean",
            transport: "h2",
            ports: h2_dedicated,
            snis: snis.clone(),
            frag_mode: "off",
            ooo_init: false,
        });
        waves.push(StrategyWave {
            label: "h2-tls-fragment",
            transport: "h2",
            ports: h2_all.clone(),
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "tls",
            ooo_init: false,
        });
        waves.push(StrategyWave {
            label: "h2-tcp8-resurrect",
            transport: "h2",
            ports: h2_all,
            snis: snis.iter().take(4).cloned().collect(),
            frag_mode: "tcp",
            ooo_init: false,
        });
    }
    waves
}

pub fn apply_gene_settings(gene: &StrategyGene) {
    crate::settings::set(
        "AETHER_MASQUE_HTTP2",
        if gene.transport == "h2" { "1" } else { "0" },
    );
    crate::settings::set(
        "AETHER_QUIC_OOO_INIT",
        if gene.ooo_init { "1" } else { "0" },
    );
    if !gene.sni.is_empty() {
        crate::settings::set("AETHER_MASQUE_SNI", &gene.sni);
    }
    match gene.frag_mode.as_str() {
        "tls" => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_MODE", "tls");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_TCP", "0");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "8-16");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_DELAY", "2-6");
        }
        "tcp" => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_MODE", "tcp");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_TCP", "1");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_SIZE", "8");
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT_DELAY", "2");
        }
        _ => {
            crate::settings::set("AETHER_MASQUE_H2_FRAGMENT", "0");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_MODE");
            crate::settings::remove("AETHER_MASQUE_H2_FRAGMENT_TCP");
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

fn configured_ip_family() -> String {
    match crate::settings::var("AETHER_IP")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "v6" | "6" | "ipv6" => "v6".to_string(),
        _ => "v4".to_string(),
    }
}

fn configured_noize() -> (String, noize::NoizeConfig) {
    let profile = crate::settings::var("AETHER_NOIZE").unwrap_or_else(|_| "firewall".to_string());
    let cfg = noize::from_profile(&profile);
    (profile, cfg)
}

fn reconnect_delay() -> Duration {
    let secs = crate::settings::var("AETHER_MASQUE_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(2);
    Duration::from_secs(secs)
}

async fn probe_wave_step(
    identity: &account::Identity,
    peers: &[SocketAddr],
    ech: &Option<Vec<u8>>,
    noize_cfg: &noize::NoizeConfig,
) -> Option<(SocketAddr, u64)> {
    let limit = crate::sysprofile::cap_concurrency(WAVE_CONCURRENCY).max(1);
    for chunk in peers.chunks(limit) {
        let mut set = JoinSet::new();
        for &peer in chunk {
            let id = identity.clone();
            let ech_c = ech.clone();
            let nz = noize_cfg.clone();
            set.spawn(async move {
                let started = Instant::now();
                let ok = quick_verify_masque_peer(&id, peer, ech_c, nz).await;
                (peer, ok, started.elapsed().as_millis() as u64)
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok((peer, true, rtt_ms)) = res {
                set.abort_all();
                return Some((peer, rtt_ms));
            }
        }
    }
    None
}

async fn discover_gene(
    identity: &account::Identity,
    ip_family: &str,
    waves: &[StrategyWave],
    start_wave: usize,
    forced_peer: Option<SocketAddr>,
    ech: &Option<Vec<u8>>,
    noize_cfg: &noize::NoizeConfig,
) -> Option<(StrategyGene, usize)> {
    if waves.is_empty() {
        return None;
    }
    for offset in 0..waves.len() {
        let wave_idx = (start_wave + offset) % waves.len();
        let wave = &waves[wave_idx];
        let peers = candidate_peers(ip_family, &wave.ports, forced_peer);
        if peers.is_empty() {
            continue;
        }
        log::info!(
            "[*] autopilot wave {} ({}/{}, frag={}, ooo={}): probing {} candidate(s)",
            wave.label,
            ip_family,
            wave.transport,
            wave.frag_mode,
            wave.ooo_init,
            peers.len()
        );
        for sni in &wave.snis {
            let probe_gene = StrategyGene {
                ip_family: ip_family.to_string(),
                transport: wave.transport.to_string(),
                peer: peers[0].to_string(),
                sni: sni.clone(),
                frag_mode: wave.frag_mode.to_string(),
                ooo_init: wave.ooo_init,
                rtt_ms: 0,
            };
            apply_gene_settings(&probe_gene);
            if let Some((winner, rtt_ms)) = probe_wave_step(identity, &peers, ech, noize_cfg).await
            {
                let gene = StrategyGene {
                    peer: winner.to_string(),
                    rtt_ms,
                    ..probe_gene
                };
                return Some((gene, wave_idx));
            }
        }
    }
    None
}

pub(crate) async fn run(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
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
    let ip_family = configured_ip_family();
    let (noize_profile, noize_cfg) = configured_noize();
    let ech = tls::session_ech();
    let gene_file = strategy_path(&lastconn_path);
    let waves = build_waves(transport_pref, user_sni.as_deref(), forced_peer);

    let mut active_gene: Option<StrategyGene> = None;
    if let Some(saved) = load_gene(&gene_file) {
        let transport_ok = match transport_pref {
            TransportPreference::Any => true,
            TransportPreference::H2Only => saved.transport == "h2",
            TransportPreference::H3Only => saved.transport == "h3",
        };
        let peer_ok = forced_peer.is_none_or(|p| p.to_string() == saved.peer);
        if transport_ok && peer_ok && saved.ip_family == ip_family {
            if let Some(peer) = saved.peer_addr() {
                log::info!(
                    "[*] autopilot: verifying cached strategy ({}/{}, peer={}, sni={}, frag={}, ooo={})",
                    saved.ip_family,
                    saved.transport,
                    saved.peer,
                    saved.sni,
                    saved.frag_mode,
                    saved.ooo_init
                );
                apply_gene_settings(&saved);
                if quick_verify_masque_peer(&identity, peer, ech.clone(), noize_cfg.clone()).await {
                    log::info!("[+] autopilot: cached strategy verified; skipping scan");
                    active_gene = Some(saved);
                } else {
                    log::warn!("[-] autopilot: cached strategy failed; escalating through waves");
                }
            }
        }
    }

    let mut next_wave = 0usize;
    let mut rapid_drops = 0u32;

    loop {
        let gene = match active_gene.clone() {
            Some(g) => g,
            None => match discover_gene(
                &identity,
                &ip_family,
                &waves,
                next_wave,
                forced_peer,
                &ech,
                &noize_cfg,
            )
            .await
            {
                Some((found, idx)) => {
                    log::info!(
                        "[+] autopilot locked strategy: {}/{} peer={} sni={} frag={} ooo={} ({}ms)",
                        found.ip_family,
                        found.transport,
                        found.peer,
                        found.sni,
                        found.frag_mode,
                        found.ooo_init,
                        found.rtt_ms
                    );
                    save_gene(&gene_file, &found);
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
                    active_gene = Some(found.clone());
                    found
                }
                None => {
                    log::warn!("[-] autopilot: no strategy answered across all waves; retrying");
                    tokio::time::sleep(reconnect_delay()).await;
                    continue;
                }
            },
        };

        apply_gene_settings(&gene);
        let peer = match gene.peer_addr() {
            Some(p) => p,
            None => {
                active_gene = None;
                continue;
            }
        };

        let started = Instant::now();
        let ended =
            run_masque_tunnel(&identity, peer, ech.clone(), noize_cfg.clone(), &listeners).await;
        let lasted = started.elapsed();

        match ended {
            Ok(()) => log::warn!("[-] autopilot: MASQUE tunnel closed after {lasted:?}"),
            Err(e) => log::warn!("[-] autopilot: MASQUE tunnel ended after {lasted:?}: {e}"),
        }

        if lasted >= Duration::from_secs(HEALTHY_TUNNEL_SECS) {
            rapid_drops = 0;
        } else {
            rapid_drops = rapid_drops.saturating_add(1);
            if rapid_drops >= 2 {
                log::warn!(
                    "[-] autopilot: strategy failed {rapid_drops} times rapidly; rotating to next wave"
                );
                active_gene = None;
                rapid_drops = 0;
            }
        }

        tokio::time::sleep(reconnect_delay()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_autopilot_env() {
        for key in [
            "AETHER_AUTO",
            "AETHER_QUIC_OOO_INIT",
            "AETHER_IP",
            "AETHER_PROTOCOL",
            "AETHER_MASQUE_HTTP2",
            "AETHER_MASQUE_SNI",
            "AETHER_MASQUE_H2_FRAGMENT",
            "AETHER_MASQUE_H2_FRAGMENT_MODE",
            "AETHER_MASQUE_H2_FRAGMENT_TCP",
            "AETHER_MASQUE_H2_FRAGMENT_SIZE",
            "AETHER_MASQUE_H2_FRAGMENT_DELAY",
            "AETHER_TLS_GROUPS",
        ] {
            crate::settings::remove(key);
        }
    }

    #[test]
    fn strategy_gene_toml_roundtrip_and_fuzz_never_panics() {
        let gene = StrategyGene {
            ip_family: "v4".into(),
            transport: "h2".into(),
            peer: "162.159.199.2:4443".into(),
            sni: "chatgpt.com".into(),
            frag_mode: "tls".into(),
            ooo_init: false,
            rtt_ms: 88,
        };
        assert!(gene.is_valid());
        let encoded = toml::to_string_pretty(&gene).unwrap();
        assert_eq!(parse_gene(&encoded), Some(gene.clone()));

        let mut path = std::env::temp_dir();
        path.push(format!("aether-gene-test-{}.toml", std::process::id()));
        let path_str = path.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&path);
        save_gene(&path_str, &gene);
        assert_eq!(load_gene(&path_str), Some(gene));
        let _ = std::fs::remove_file(&path);

        assert_eq!(
            strategy_path("aether-masque-lastconn.toml"),
            "aether-masque-lastconn-strategy.toml"
        );
        assert_eq!(strategy_path("custom-state"), "custom-state-strategy.toml");

        assert!(
            parse_gene("peer = \"not-an-addr\"\nip_family = \"v4\"\ntransport = \"h2\"").is_none()
        );
        assert!(
            parse_gene("peer = \"1.1.1.1:4443\"\nip_family = \"v9\"\ntransport = \"h2\"").is_none()
        );
        assert!(
            parse_gene("peer = \"1.1.1.1:4443\"\nip_family = \"v4\"\ntransport = \"wg\"").is_none()
        );
        assert!(parse_gene(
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
            let _ = parse_gene(&s);
        }
    }

    #[test]
    fn build_waves_orders_escalation_and_honors_user_preferences() {
        let all = build_waves(TransportPreference::Any, None, None);
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].label, "h3-dedicated");
        assert!(!all[0].ooo_init);
        assert_eq!(all[1].label, "h3-pq-ooo");
        assert!(all[1].ooo_init);
        assert_eq!(all[2].label, "h2-dedicated-clean");
        assert_eq!(all[2].ports, vec![4443, 8095]);
        assert_eq!(all[3].label, "h2-tls-fragment");
        assert_eq!(all[3].frag_mode, "tls");
        assert_eq!(all[4].label, "h2-tcp8-resurrect");
        assert_eq!(all[4].frag_mode, "tcp");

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
        assert!(h3_only.iter().all(|w| w.transport == "h3"));
    }

    #[tokio::test]
    async fn pq_ooo_initial_splits_client_hello_and_reorders_pn1_before_pn0_loopback() {
        let _options = crate::tls::hold_options().await;
        clear_autopilot_env();
        crate::settings::set("AETHER_QUIC_OOO_INIT", "1");

        let fp = crate::tls::Fingerprint::configured();
        assert_eq!(fp.groups, PQ_QUIC_GROUPS);
        assert!(crate::tls::check_tls_options().is_ok());

        let identity = crate::account::handshake_identity();
        let mut client_cfg = crate::tls::build_config(&crate::tls::TlsParams {
            cert_pem: &identity.cert_pem,
            key_pem: &identity.key_pem,
            pin_endpoint: false,
            expected_pins: &[],
        })
        .unwrap();
        client_cfg.set_max_send_udp_payload_size(1200);
        client_cfg.set_max_recv_udp_payload_size(1200);

        let scid = quiche::ConnectionId::from_ref(&[0x42; 16]);
        let local: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        let mut client =
            quiche::connect(Some("chatgpt.com"), &scid, local, peer, &mut client_cfg).unwrap();
        crate::tls::prepare_quic(&mut client).unwrap();

        let original = collect_initial_packets(&mut client, 1200).unwrap();
        assert!(
            original.len() >= 2,
            "PQ X25519MLKEM768 ClientHello must split into >= 2 Initial packets, got {}",
            original.len()
        );

        let reordered = reorder_initial_packets(original.clone());
        assert_eq!(reordered[0], original[1]);
        assert_eq!(reordered[1], original[0]);

        let mut first_wire = reordered[0].clone();
        let hdr = quiche::Header::from_slice(&mut first_wire, 16).unwrap();
        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg.set_application_protos(&[b"h3"]).unwrap();
        let mut server = quiche::accept(&hdr.dcid, None, peer, local, &mut server_cfg).unwrap();

        for mut pkt in reordered {
            let _ = server.recv(
                &mut pkt,
                quiche::RecvInfo {
                    from: local,
                    to: peer,
                },
            );
        }
        assert_eq!(server.server_name(), Some("chatgpt.com"));

        clear_autopilot_env();
    }

    #[tokio::test]
    async fn cli_flags_and_apply_gene_settings_leave_defaults_untouched() {
        let _options = crate::tls::hold_options().await;
        clear_autopilot_env();
        assert!(!enabled());
        assert!(!quic_ooo_init_enabled());
        assert!(!ip_auto_requested());

        assert_eq!(
            crate::cli::parse_args(vec![
                "--auto".into(),
                "--quic-ooo-init".into(),
                "--ip".into(),
                "auto".into(),
            ])
            .unwrap(),
            crate::cli::Parsed::Run
        );
        assert!(enabled());
        assert!(quic_ooo_init_enabled());
        assert!(ip_auto_requested());

        let tcp_gene = StrategyGene {
            ip_family: "v4".into(),
            transport: "h2".into(),
            peer: "162.159.199.2:4443".into(),
            sni: "chatgpt.com".into(),
            frag_mode: "tcp".into(),
            ooo_init: false,
            rtt_ms: 55,
        };
        apply_gene_settings(&tcp_gene);
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_HTTP2").as_deref(),
            Ok("1")
        );
        assert_eq!(
            crate::settings::var("AETHER_QUIC_OOO_INIT").as_deref(),
            Ok("0")
        );
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_MODE").as_deref(),
            Ok("tcp")
        );
        assert_eq!(
            crate::settings::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").as_deref(),
            Ok("8")
        );

        clear_autopilot_env();
    }
}
