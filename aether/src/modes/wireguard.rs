use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{
    aethernoize_config, count_tunnel_end, exit_policy_guard, scan_settings_from_env, team_endpoint,
    wg_tunnel_mtu, Listeners, TunnelError, TunnelExit,
};
use crate::error::{AetherError, Result};
use crate::prompt::{select_ip_version, select_scan_mode_str, want_quick_reconnect};
use crate::{
    account, aethernoize, exitloc, lastconn, netstack, prober, sysprofile, wg_prober, wireguard,
};

pub(crate) async fn select_wg_peers(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    want: usize,
    avoid: &HashSet<IpAddr>,
) -> Result<Vec<SocketAddr>> {
    log::info!(
        "[*] hunting for {want} working WireGuard endpoint(s) (handshake + data-plane verification)"
    );
    let mode = wg_prober::WgScanMode::parse(mode_str);

    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let ports = wg_ports();
    let excluded: HashSet<SocketAddr> = avoid
        .iter()
        .flat_map(|address| {
            ports
                .iter()
                .map(move |port| SocketAddr::new(*address, *port))
        })
        .collect();

    if !avoid.is_empty() {
        log::info!(
            "[*] the scan leaves out {} address(es) already taken by the other hop",
            avoid.len()
        );
    }

    let probe = wg_prober::WgProbe {
        private_key: std::sync::Arc::new(private_key),
        peer_public_key: std::sync::Arc::new(peer_public),
        client_id: identity.client_id,
        local_ipv4: identity.local_ipv4()?,
        local_ipv6: identity.ipv6.split('/').next().and_then(|s| s.parse().ok()),
        aethernoize: aethernoize_config(),
        ports,
        ip,
        excluded,
    };

    let found = wg_prober::hunt_wg_endpoints(&probe, mode, want).await?;

    let picked: Vec<wg_prober::WgProbeResult> = found
        .into_iter()
        .filter(|pr| !avoid.contains(&pr.ip))
        .take(want)
        .collect();

    if picked.is_empty() {
        return Err(AetherError::NoCleanEndpoint);
    }

    for pr in &picked {
        log::info!(
            "[+] selected WireGuard endpoint {}:{} (rtt {:?})",
            pr.ip,
            pr.port,
            pr.rtt
        );
    }

    Ok(picked
        .into_iter()
        .map(|pr| SocketAddr::new(pr.ip, pr.port))
        .collect())
}

pub(crate) fn wg_keepalive_secs() -> u16 {
    crate::settings::var("AETHER_WG_KEEPALIVE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(wireguard::DEFAULT_WG_KEEPALIVE_SECS)
}

fn parse_wg_ports_csv(raw: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in raw.split(',') {
        if let Ok(port) = part.trim().parse::<u16>() {
            if port > 0 && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports
}

/// Diversified WARP ports promoted right after 2408 (interleaving empirically fast low/mid
/// ports 890/864/903/894 with high ports 8886/4198/8742) while demoting standard VPN ports
/// (500/1701/4500) that ISPs frequently block at L4.
const HIGH_DIVERSITY_WG_PORTS: &[u16] = &[
    890, 8886, 864, 4198, 903, 8742, 894, 7156, 854, 5956, 3581, 2506,
];
const DEMOTED_VPN_WG_PORTS: &[u16] = &[500, 1701, 4500];

fn default_diversified_wg_ports() -> Vec<u16> {
    let mut ports = Vec::with_capacity(wireguard::WG_PORTS.len());
    if let Some(&first) = wireguard::WG_PORTS.first() {
        ports.push(first);
    }
    for &p in HIGH_DIVERSITY_WG_PORTS {
        if wireguard::WG_PORTS.contains(&p) && !ports.contains(&p) {
            ports.push(p);
        }
    }
    for &p in wireguard::WG_PORTS {
        if !DEMOTED_VPN_WG_PORTS.contains(&p) && !ports.contains(&p) {
            ports.push(p);
        }
    }
    for &p in DEMOTED_VPN_WG_PORTS {
        if wireguard::WG_PORTS.contains(&p) && !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

fn wg_ports() -> Vec<u16> {
    if let Ok(raw) = crate::settings::var("AETHER_WG_PORTS") {
        let parsed = parse_wg_ports_csv(&raw);
        if !parsed.is_empty() {
            return parsed;
        }
        if !raw.trim().is_empty() {
            log::warn!(
                "[-] ignoring invalid AETHER_WG_PORTS={raw:?}; using default WireGuard port list"
            );
        }
    }
    default_diversified_wg_ports()
}

fn wg_profile_candidates() -> Vec<(String, aethernoize::AetherNoizeConfig)> {
    let primary = crate::settings::var("AETHER_NOIZE").unwrap_or_else(|_| "firewall".to_string());
    log::info!("[+] aethernoize primary profile: {primary}");

    let mut names = vec![primary.clone()];
    if crate::settings::var("AETHER_WG_NO_PROFILE_RETRY").is_err() {
        // Deliberately exclude "off" from auto-fallback: sending bare WG Type 1 packets can place
        // (IP, port) into ISP DPI penalty boxes. Put empirically resilient non-IKEv2 decoys
        // (dns, stun) directly behind firewall/ikev2 so IKEv2 disruption recovers immediately.
        for fallback in ["firewall", "dns", "stun", "dtls", "quic", "aggressive"] {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(fallback)) {
                names.push(fallback.to_string());
            }
        }
    }

    names
        .into_iter()
        .map(|n| {
            let cfg = aethernoize::from_profile(&n);
            (n, cfg)
        })
        .collect()
}

const WG_PROFILE_STRIKES: u32 = 2;

/// Rotates away from a decoy profile (such as IKEv2) when it suffers consecutive short-lived
/// tunnel drops mid-session, instead of endlessly retrying the degraded protocol on new IPs.
#[derive(Debug, Default)]
struct ProfileStrikes {
    current: Option<String>,
    in_a_row: u32,
    resting: HashMap<String, Instant>,
}

impl ProfileStrikes {
    fn using(&mut self, profile: &str) {
        let key = profile.to_ascii_lowercase();
        if self.current.as_deref() != Some(key.as_str()) {
            self.in_a_row = 0;
            self.current = Some(key);
        }
    }

    fn ended(
        &mut self,
        lasted: std::time::Duration,
        now: Instant,
        rest: std::time::Duration,
    ) -> Option<String> {
        self.in_a_row = count_tunnel_end(self.in_a_row, lasted);
        if self.in_a_row < WG_PROFILE_STRIKES {
            return None;
        }
        self.in_a_row = 0;
        let failed = self.current.take()?;
        self.resting.insert(failed.clone(), now + rest);
        Some(failed)
    }

    fn ordered(
        &mut self,
        candidates: &[(String, aethernoize::AetherNoizeConfig)],
        now: Instant,
    ) -> Vec<(String, aethernoize::AetherNoizeConfig)> {
        self.resting.retain(|_, until| *until > now);
        let mut active = Vec::with_capacity(candidates.len());
        let mut cooled = Vec::new();
        for item in candidates {
            if self.resting.contains_key(&item.0.to_ascii_lowercase()) {
                cooled.push(item.clone());
            } else {
                active.push(item.clone());
            }
        }
        active.extend(cooled);
        active
    }
}

type VerifiedSession = (std::time::Duration, wireguard::EstablishedSession);
type SelectedPeer = (
    SocketAddr,
    aethernoize::AetherNoizeConfig,
    String,
    Option<VerifiedSession>,
    Vec<SocketAddr>,
);

async fn hunt_wg_peer_with_profile(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    profile: aethernoize::AetherNoizeConfig,
    excluded: &HashSet<SocketAddr>,
) -> Result<(SocketAddr, Option<VerifiedSession>, Vec<SocketAddr>)> {
    let mode = wg_prober::WgScanMode::parse(mode_str);
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let probe = wg_prober::WgProbe {
        private_key: std::sync::Arc::new(private_key),
        peer_public_key: std::sync::Arc::new(peer_public),
        client_id: identity.client_id,
        local_ipv4: identity.local_ipv4()?,
        local_ipv6: identity.ipv6.split('/').next().and_then(|s| s.parse().ok()),
        aethernoize: profile,
        ports: wg_ports(),
        ip,
        excluded: excluded.clone(),
    };

    let mut picked = wg_prober::hunt_top_wg_endpoints_with_sessions(&probe, mode, 4).await?;
    let (best, session) = picked.remove(0);
    let extras: Vec<SocketAddr> = picked
        .into_iter()
        .map(|(pr, _)| SocketAddr::new(pr.ip, pr.port))
        .collect();
    Ok((
        SocketAddr::new(best.ip, best.port),
        session.map(|s| (best.rtt, s)),
        extras,
    ))
}

pub(crate) fn wg_reconnect_delay() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(2);
    std::time::Duration::from_secs(secs)
}

fn wg_endpoint_cooldown() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_ENDPOINT_COOLDOWN_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}

async fn hunt_wg_peer(
    identity: &account::Identity,
    candidates: &[(String, aethernoize::AetherNoizeConfig)],
    mode_str: &str,
    ip: prober::IpScan,
    excluded: &HashSet<SocketAddr>,
) -> Result<SelectedPeer> {
    let multi = candidates.len() > 1;
    for (name, profile) in candidates {
        log::info!(
            "[*] hunting for a working WireGuard endpoint (handshake + data-plane verification, aethernoize='{name}')"
        );
        match hunt_wg_peer_with_profile(identity, mode_str, ip, profile.clone(), excluded).await {
            Ok((peer, verified, extras)) => {
                log::info!(
                    "[+] selected WireGuard endpoint {peer} using aethernoize profile '{name}'"
                );
                return Ok((peer, profile.clone(), name.clone(), verified, extras));
            }
            Err(e) => {
                if multi {
                    log::warn!("[-] profile '{name}' found no data-plane endpoint: {e}; trying next profile");
                } else {
                    log::warn!("[-] profile '{name}' found no data-plane endpoint: {e}");
                }
            }
        }
    }
    Err(AetherError::NoCleanEndpoint)
}

fn pinned_peer() -> Option<String> {
    crate::settings::var("AETHER_WG_PEER")
        .ok()
        .or_else(|| crate::settings::var("AETHER_PEER").ok())
}

pub(crate) async fn run_wireguard(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
) -> Result<()> {
    let candidates = wg_profile_candidates();

    let forced = pinned_peer();

    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;
    let ipv4 = identity.local_ipv4()?;

    let keepalive = wg_keepalive_secs();
    let mut quick: Option<SelectedPeer> = None;

    if forced.is_none() {
        if let Some(assigned) = team_endpoint() {
            log::info!("[*] verifying the endpoint the organization assigned: {assigned}");
            for (name, profile) in &candidates {
                match wireguard::verify_endpoint_keep_session(
                    &wireguard::Probe {
                        peer: assigned,
                        private_key,
                        peer_public,
                        client_id: identity.client_id,
                        local_ipv4: ipv4,
                        aethernoize: profile,
                        keepalive: Some(keepalive),
                    },
                    std::time::Duration::from_secs(8),
                )
                .await
                {
                    Ok((rtt, session)) => {
                        log::info!(
                            "[+] the assigned endpoint {assigned} works with profile '{name}' (rtt {rtt:?}); skipping the scan"
                        );
                        quick = Some((
                            assigned,
                            profile.clone(),
                            name.clone(),
                            Some((rtt, session)),
                            Vec::new(),
                        ));
                        break;
                    }
                    Err(e) => {
                        log::debug!(
                            "[-] assigned endpoint {assigned} failed profile '{name}': {e}"
                        );
                    }
                }
            }
            if quick.is_none() {
                log::warn!(
                    "[-] the assigned endpoint {assigned} did not pass validation; falling back to scanning"
                );
            }
        }
    }

    if forced.is_none() && quick.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            let ring = lastconn::usable_peers(&cached, lastconn::CARRIER_WIREGUARD);
            if !ring.is_empty() && want_quick_reconnect(&cached).await {
                let profile = aethernoize::from_profile(&cached.profile);
                let primary_cached = ring.first().copied();
                for peer in ring {
                    log::info!("[*] verifying cached WireGuard endpoint {peer} before reuse");
                    match wireguard::verify_endpoint_keep_session(
                        &wireguard::Probe {
                            peer,
                            private_key,
                            peer_public,
                            client_id: identity.client_id,
                            local_ipv4: ipv4,
                            aethernoize: &profile,
                            keepalive: Some(keepalive),
                        },
                        std::time::Duration::from_secs(3),
                    )
                    .await
                    {
                        Ok((rtt, session)) => {
                            log::info!(
                                "[+] cached endpoint {peer} still works (rtt {:?}); skipping scan",
                                rtt
                            );
                            quick = Some((
                                peer,
                                profile.clone(),
                                cached.profile.clone(),
                                Some((rtt, session)),
                                Vec::new(),
                            ));
                            break;
                        }
                        Err(e) => {
                            log::warn!(
                                "[-] cached endpoint {peer} no longer answers ({e}); trying the next one"
                            );
                        }
                    }
                }
                // Non-sticky quick-reconnect fallback: if the cached profile (e.g. IKEv2) is
                // disrupted on the ISP, probe the primary remembered peer with the next fallback
                // decoy protocol before paying for a full endpoint scan.
                if quick.is_none() {
                    if let Some(peer) = primary_cached {
                        if let Some((alt_name, alt_profile)) = candidates
                            .iter()
                            .find(|(n, _)| !n.eq_ignore_ascii_case(&cached.profile))
                        {
                            log::info!(
                                "[*] cached profile '{}' failed; probing {peer} with fallback profile '{alt_name}'",
                                cached.profile
                            );
                            if let Ok((rtt, session)) = wireguard::verify_endpoint_keep_session(
                                &wireguard::Probe {
                                    peer,
                                    private_key,
                                    peer_public,
                                    client_id: identity.client_id,
                                    local_ipv4: ipv4,
                                    aethernoize: alt_profile,
                                    keepalive: Some(keepalive),
                                },
                                std::time::Duration::from_millis(2500),
                            )
                            .await
                            {
                                log::info!(
                                    "[+] cached endpoint {peer} recovered with fallback profile '{alt_name}' (rtt {:?}); skipping scan",
                                    rtt
                                );
                                quick = Some((
                                    peer,
                                    alt_profile.clone(),
                                    alt_name.clone(),
                                    Some((rtt, session)),
                                    Vec::new(),
                                ));
                            }
                        }
                    }
                }
                if quick.is_none() {
                    log::warn!("[-] no remembered endpoint answers; scanning fresh");
                }
            }
        }
    }

    let (mode_str, ip) = if forced.is_some() || quick.is_some() {
        scan_settings_from_env()
    } else {
        let mode_str = select_scan_mode_str("").await;
        let ip = select_ip_version().await;
        (mode_str, ip)
    };

    let mut last_good: Option<(SocketAddr, aethernoize::AetherNoizeConfig, String)> = None;
    let mut consecutive_fails_on_peer: u32 = 0;
    let mut profile_strikes = ProfileStrikes::default();
    let mut endpoint_cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
    const MAX_CONSECUTIVE_FAILS: u32 = 2;

    loop {
        let now = Instant::now();
        let ordered_candidates = profile_strikes.ordered(&candidates, now);
        endpoint_cooldowns.retain(|_, until| *until > now);
        if consecutive_fails_on_peer >= MAX_CONSECUTIVE_FAILS {
            if let Some((peer, _, _)) = last_good.take() {
                let cooldown = wg_endpoint_cooldown();
                endpoint_cooldowns.insert(peer, now + cooldown);
                log::warn!(
                    "[-] endpoint {peer} failed {consecutive_fails_on_peer} times in a row; excluding it for {:?}",
                    cooldown
                );
            }
            consecutive_fails_on_peer = 0;
        }

        let (peer, profile, profile_name, pre_verified, extra_peers) = if let Some(q) = quick.take()
        {
            q
        } else {
            let retried = match &last_good {
                Some((p, profile, name)) => {
                    log::info!(
                        "[*] retrying last known-good WireGuard endpoint {p} before rescanning"
                    );
                    match wireguard::verify_endpoint_keep_session(
                        &wireguard::Probe {
                            peer: *p,
                            private_key,
                            peer_public,
                            client_id: identity.client_id,
                            local_ipv4: ipv4,
                            aethernoize: profile,
                            keepalive: Some(keepalive),
                        },
                        std::time::Duration::from_secs(3),
                    )
                    .await
                    {
                        Ok((rtt, session)) => Some((
                            *p,
                            profile.clone(),
                            name.clone(),
                            Some((rtt, session)),
                            Vec::new(),
                        )),
                        Err(e) => {
                            log::warn!("[-] last known-good endpoint {p} no longer responds ({e}); rescanning");
                            None
                        }
                    }
                }
                None => None,
            };

            match retried {
                Some(v) => v,
                None => {
                    if let Some(ref p) = forced {
                        let peer: SocketAddr = p
                            .parse()
                            .map_err(|_| AetherError::from(TunnelError::BadPeer(p.to_string())))?;
                        log::info!("[+] using forced peer {peer} (probe skipped)");

                        let mut chosen = None;
                        for (name, profile) in &ordered_candidates {
                            log::info!(
                                "[*] testing forced peer {peer} with aethernoize profile '{name}'"
                            );
                            match wireguard::verify_endpoint_keep_session(
                                &wireguard::Probe {
                                    peer,
                                    private_key,
                                    peer_public,
                                    client_id: identity.client_id,
                                    local_ipv4: ipv4,
                                    aethernoize: profile,
                                    keepalive: Some(keepalive),
                                },
                                wg_tunnel_validate_timeout(),
                            )
                            .await
                            {
                                Ok((rtt, session)) => {
                                    log::info!(
                                        "[+] profile '{}' passed handshake + data-plane (rtt {:?})",
                                        name,
                                        rtt
                                    );
                                    chosen = Some((
                                        peer,
                                        profile.clone(),
                                        name.clone(),
                                        Some((rtt, session)),
                                        Vec::new(),
                                    ));
                                    break;
                                }
                                Err(e) => {
                                    log::warn!("[-] profile '{name}' failed on forced peer: {e}");
                                }
                            }
                        }
                        match chosen {
                            Some(v) => v,
                            None => {
                                log::warn!(
                                    "[-] forced peer {peer} failed with every aethernoize profile; retrying shortly"
                                );
                                tokio::time::sleep(wg_reconnect_delay()).await;
                                continue;
                            }
                        }
                    } else {
                        let excluded: HashSet<SocketAddr> =
                            endpoint_cooldowns.keys().copied().collect();
                        match hunt_wg_peer(&identity, &ordered_candidates, &mode_str, ip, &excluded)
                            .await
                        {
                            Ok(selected) => selected,
                            Err(e) => {
                                log::warn!("[-] no usable WireGuard endpoint found: {e}; rescanning shortly");
                                tokio::time::sleep(wg_reconnect_delay()).await;
                                continue;
                            }
                        }
                    }
                }
            }
        };

        log::info!("[+] using cloudflare edge {peer}");

        if forced.is_none() {
            for extra_peer in extra_peers.into_iter().rev() {
                lastconn::save(
                    &lastconn_path,
                    &extra_peer.to_string(),
                    &profile_name,
                    lastconn::CARRIER_WIREGUARD,
                );
            }
            lastconn::save(
                &lastconn_path,
                &peer.to_string(),
                &profile_name,
                lastconn::CARRIER_WIREGUARD,
            );
        }

        let is_same_peer_as_before = last_good.as_ref().map(|(p, _, _)| *p) == Some(peer);
        if !is_same_peer_as_before {
            consecutive_fails_on_peer = 0;
        }
        profile_strikes.using(&profile_name);
        last_good = Some((peer, profile.clone(), profile_name));

        let started = Instant::now();
        match run_wireguard_tunnel_with_session(
            identity.clone(),
            peer,
            profile,
            keepalive,
            &listeners,
            pre_verified,
        )
        .await
        {
            Ok(()) => log::warn!("[-] WireGuard tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] WireGuard tunnel ended: {e}; reconnecting"),
        }
        let lasted = started.elapsed();
        consecutive_fails_on_peer = count_tunnel_end(consecutive_fails_on_peer, lasted);
        if let Some(cooled_profile) =
            profile_strikes.ended(lasted, Instant::now(), wg_endpoint_cooldown())
        {
            log::warn!(
                "[-] aethernoize profile '{cooled_profile}' dropped {WG_PROFILE_STRIKES} short-lived tunnels in a row; rotating decoy protocol"
            );
            last_good = None;
        }

        tokio::time::sleep(wg_reconnect_delay()).await;
    }
}

fn wg_tunnel_validate_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_VALIDATE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

pub(crate) async fn run_wireguard_tunnel(
    identity: account::Identity,
    peer: SocketAddr,
    aethernoize: aethernoize::AetherNoizeConfig,
    keepalive: u16,
    listeners: &Listeners,
) -> Result<()> {
    run_wireguard_tunnel_with_session(identity, peer, aethernoize, keepalive, listeners, None).await
}

async fn run_wireguard_tunnel_with_session(
    identity: account::Identity,
    peer: SocketAddr,
    aethernoize: aethernoize::AetherNoizeConfig,
    keepalive: u16,
    listeners: &Listeners,
    pre_verified: Option<(std::time::Duration, wireguard::EstablishedSession)>,
) -> Result<()> {
    let ipv4 = identity.local_ipv4()?;

    let session = match pre_verified {
        Some((rtt, existing)) => {
            log::info!(
                "[+] reusing validated WireGuard session for {peer} (rtt {:?}); serving socks5",
                rtt
            );
            existing
        }
        None => {
            let private_key = identity.private_key_bytes()?;
            let peer_public = identity.peer_public_key_bytes()?;
            log::info!("[*] validating WireGuard tunnel with {peer} (handshake + data-plane) before serving socks5...");
            let (_, validated) = wireguard::verify_endpoint_keep_session(
                &wireguard::Probe {
                    peer,
                    private_key,
                    peer_public,
                    client_id: identity.client_id,
                    local_ipv4: ipv4,
                    aethernoize: &aethernoize,
                    keepalive: Some(keepalive),
                },
                wg_tunnel_validate_timeout(),
            )
            .await
            .map_err(|e| AetherError::from(TunnelError::Validation(e.to_string())))?;
            log::info!("[+] wireguard tunnel validated (end-to-end data confirmed); serving socks5");
            validated
        }
    };

    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

    let tunnel = wireguard::WgTunnel::from_established(
        session,
        std::sync::Arc::new(aethernoize),
        inbound_tx,
        ipv4,
    );

    let stack = netstack::spawn(
        &identity.ipv4,
        &identity.ipv6,
        wg_tunnel_mtu(),
        inbound_rx,
        outbound_tx,
    )?;

    let policy = exitloc::Policy::from_env();
    exitloc::settle(&stack, &policy, "wireguard").await?;

    let tunnel_result = tokio::select! {
        result = tunnel.run(outbound_rx) => result,
        reason = exit_policy_guard(&stack, &policy) => return Err(reason),
        never = listeners.serve(&stack) => match never {},
    };

    drop(stack);

    match tunnel_result {
        Ok(()) => Ok(()),
        Err(e) => Err(AetherError::from(TunnelError::WireGuardExited(
            e.to_string(),
        ))),
    }
}

pub(crate) async fn establish_wg(
    identity: &account::Identity,
    peer: SocketAddr,
    mtu: usize,
    obfuscate: bool,
    keepalive: u16,
    label: &'static str,
) -> Result<(netstack::StackHandle, TunnelExit)> {
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let ipv4 = identity.local_ipv4()?;

    let profile = if obfuscate {
        aethernoize_config()
    } else {
        aethernoize::from_profile("off")
    };

    log::info!("[*] [{label}] validating WireGuard tunnel with {peer} (handshake + data-plane)...");
    let (_, session) = wireguard::verify_endpoint_keep_session(
        &wireguard::Probe {
            peer,
            private_key,
            peer_public,
            client_id: identity.client_id,
            local_ipv4: ipv4,
            aethernoize: &profile,
            keepalive: Some(keepalive),
        },
        wg_tunnel_validate_timeout(),
    )
    .await
    .map_err(|e| {
        AetherError::from(TunnelError::LabelledValidation {
            label: label.to_string(),
            reason: e.to_string(),
        })
    })?;
    log::info!("[+] [{label}] wireguard tunnel validated (end-to-end data confirmed)");

    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

    let tunnel = wireguard::WgTunnel::from_established(
        session,
        std::sync::Arc::new(profile),
        inbound_tx,
        ipv4,
    );
    let stack = netstack::spawn(&identity.ipv4, &identity.ipv6, mtu, inbound_rx, outbound_tx)?;

    let exit = tokio::spawn(async move {
        match tunnel.run(outbound_rx).await {
            Ok(()) => {
                log::warn!("[-] [{label}] wireguard tunnel closed");
                Ok(())
            }
            Err(e) => {
                log::warn!("[-] [{label}] wireguard tunnel exited: {e}");
                Err(AetherError::from(TunnelError::Labelled {
                    label: label.to_string(),
                    reason: e.to_string(),
                }))
            }
        }
    });

    Ok((stack, exit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wg_ports_csv_parser_deduplicates_and_ignores_invalid() {
        assert_eq!(
            parse_wg_ports_csv("500, 4500, 1701, 500, 0, bad, 8886"),
            vec![500, 4500, 1701, 8886]
        );
        assert!(parse_wg_ports_csv(" , 0, nope").is_empty());
    }

    #[test]
    fn wg_profile_fallback_uses_distinct_rfc_protocols_without_bare_off() {
        crate::settings::remove("AETHER_NOIZE");
        crate::settings::remove("AETHER_WG_NO_PROFILE_RETRY");
        let names: Vec<String> = wg_profile_candidates()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            vec!["firewall", "dns", "stun", "dtls", "quic", "aggressive"]
        );
        assert!(!names.iter().any(|n| n == "off"));
    }

    #[test]
    fn profile_strikes_rotates_away_from_degraded_decoy_protocol() {
        let candidates = vec![
            ("firewall".to_string(), aethernoize::from_profile("firewall")),
            ("dns".to_string(), aethernoize::from_profile("dns")),
            ("stun".to_string(), aethernoize::from_profile("stun")),
        ];
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let short = std::time::Duration::from_secs(5);
        let mut strikes = ProfileStrikes::default();

        strikes.using("firewall");
        assert_eq!(strikes.ended(short, now, rest), None);
        strikes.using("firewall");
        assert_eq!(strikes.ended(short, now, rest).as_deref(), Some("firewall"));

        let rotated: Vec<String> = strikes
            .ordered(&candidates, now)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(rotated, vec!["dns", "stun", "firewall"]);

        // Once cooldown expires, original preference resumes.
        let restored: Vec<String> = strikes
            .ordered(&candidates, now + rest)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(restored, vec!["firewall", "dns", "stun"]);
    }

    #[test]
    fn default_diversified_wg_ports_promotes_high_ports_without_dropping_any() {
        let ports = default_diversified_wg_ports();
        assert_eq!(ports.len(), wireguard::WG_PORTS.len());
        assert_eq!(ports[0], 2408);
        assert!(ports[1..8].contains(&8886));
        assert!(ports[1..8].contains(&4198));
        assert!(ports[1..8].contains(&8742));
        assert!(ports[1..8].contains(&890));
        assert!(ports[1..8].contains(&864));
        assert!(ports[1..8].contains(&903));
    }
}
