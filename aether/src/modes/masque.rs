use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{
    count_tunnel_end, exit_policy_guard, masque_tunnel_mtu, noize_config, noize_profile,
    parse_local_v4, scan_settings_from_env, team_endpoint, Listeners, TunnelError, TunnelExit,
};
use crate::error::{AetherError, Result};
use crate::modes::gool::run_gool_tunnel;
use crate::opener::Opener;
use crate::prompt::{select_ip_version, select_scan_mode_str, want_quick_reconnect};
use crate::relay::TaskGuard;
use crate::{
    account, consts, dns, exitloc, lastconn, masque_h2, netstack, noize, prober, quic, tls,
};

pub(crate) async fn resolve_ech() -> Result<Option<Vec<u8>>> {
    let setting = crate::settings::var(tls::SESSION_ECH_OPTION.variable).ok();
    if setting.as_deref().is_some_and(|value| !value.is_empty()) {
        if let Some(key) = account::api_ech_in_use() {
            log::info!(
                "[+] offering the ECHConfigList the WARP API took ({} bytes)",
                key.len()
            );
            return Ok(Some(key));
        }
    }
    let key = tls::ech_key(&tls::SESSION_ECH_OPTION, setting.as_deref(), || {
        dns::fetch_ech_config(&dns::SESSION_ECH)
    })
    .await?;
    if key.is_none() {
        log::info!("[+] ECH off; the server name goes out in cleartext");
    }
    Ok(key)
}

pub(crate) fn masque_reconnect_delay() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_MASQUE_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(2);
    std::time::Duration::from_secs(secs)
}

pub(crate) fn masque_startup_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_MASQUE_STARTUP_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(30);
    std::time::Duration::from_secs(secs)
}

pub(crate) async fn hunt_masque_peers(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    avoid: &HashSet<IpAddr>,
    want: usize,
) -> Result<Vec<prober::ProbeResult>> {
    log::info!(
        "[*] hunting for a working MASQUE gateway (deep connect-ip + data-plane verification)"
    );
    let mode = prober::ScanMode::parse(mode_str);
    let probe = prober::MasqueProbe {
        guises: std::sync::Arc::from(prober::guises()?),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: std::sync::Arc::from(identity.cert_pem.clone()),
        key_pem: std::sync::Arc::from(identity.key_pem.clone()),
        ech_config_list: tls::session_ech().map(std::sync::Arc::from),
        noize: noize_config(),
        ports: prober::MASQUE_PORTS.to_vec(),
        ip,
        local_ipv4: parse_local_v4(&identity.ipv4),
    };

    let picked = prober::hunt_top_gateways_avoiding(&probe, mode, avoid, want).await?;
    if let Some(best) = picked.first() {
        let guise = &probe.guises[best.guise];
        if let Some(what) = guise.apart_from(&probe.guises[0]) {
            log::warn!("[-] the scan reached gateways only with {what}; switching to it");
        }
        guise.adopt();
        log::info!(
            "[+] selected MASQUE gateway {}:{} (rtt {:?})",
            best.ip,
            best.port,
            best.rtt
        );
    }
    Ok(picked)
}

pub(crate) async fn hunt_masque_peer(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    avoid: &HashSet<IpAddr>,
) -> Result<SocketAddr> {
    let best = hunt_masque_peers(identity, mode_str, ip, avoid, 1)
        .await?
        .into_iter()
        .next()
        .ok_or(AetherError::NoCleanEndpoint)?;
    Ok(SocketAddr::new(best.ip, best.port))
}

fn masque_carrier() -> &'static str {
    if masque_h2::enabled() {
        lastconn::CARRIER_MASQUE_H2
    } else {
        lastconn::CARRIER_MASQUE_H3
    }
}

pub(crate) async fn quick_verify_masque_peer_rtt(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
) -> Option<std::time::Duration> {
    let (sni, opener) = match (crate::sni::current(), crate::opener::current()) {
        (Ok(sni), Ok(opener)) => (sni, opener),
        (Err(e), _) | (_, Err(e)) => {
            log::warn!("[-] {e}");
            return None;
        }
    };
    let vp = quic::VerifyParams {
        peer,
        sni: sni.clone(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: identity.cert_pem.clone(),
        key_pem: identity.key_pem.clone(),
        ech_config_list: ech.clone(),
        noize,
        timeout: std::time::Duration::from_secs(5),
        local_ipv4: parse_local_v4(&identity.ipv4),
        opener,
    };

    if masque_h2::enabled() || crate::oob_quic::enabled() {
        let h2_target = if masque_h2::enabled() {
            masque_h2::h2_peer(peer)
        } else {
            if peer.is_ipv6() {
                return None;
            }
            let target = crate::oob_quic::oob_h2_peer(peer);
            // Distinct --oob-h2-peer cannot verify reachability of a different cached QUIC IP.
            if target.ip() != peer.ip() {
                return None;
            }
            target
        };
        let cfg = masque_h2::H2TunnelConfig {
            peer: h2_target,
            sni,
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: true,
            pin_endpoint: true,
            expected_pins: consts::MASQUE_PINS,
            ech_config_list: ech,
        };
        return masque_h2::verify_h2(&cfg, std::time::Duration::from_secs(5))
            .await
            .ok();
    }

    quic::verify_masque(&vp).await.ok()
}

pub(crate) async fn quick_verify_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
) -> bool {
    quick_verify_masque_peer_rtt(identity, peer, ech, noize)
        .await
        .is_some()
}

fn pinned_peer() -> Option<String> {
    crate::settings::var("AETHER_PEER").ok()
}

pub(crate) async fn run_masque(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
    gool_inner: Option<String>,
) -> Result<()> {
    let _handoff = crate::handoff::session();
    let forced = pinned_peer();

    let mut quick_peer: Option<SocketAddr> = None;

    if forced.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            crate::sni::adopt(&cached.sni);
            crate::opener::adopt_named(&cached.opener);
        }
        if let Some(assigned) = team_endpoint().filter(crate::handoff::takes) {
            log::info!("[*] verifying the endpoint the organization assigned: {assigned}");
            if quick_verify_masque_peer(&identity, assigned, tls::session_ech(), noize_config())
                .await
            {
                log::info!("[+] the assigned endpoint {assigned} works; skipping the scan");
                quick_peer = Some(assigned);
            } else {
                log::warn!(
                    "[-] the assigned endpoint {assigned} did not answer; falling back to scanning"
                );
            }
        }
    }

    if forced.is_none() && quick_peer.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            let mut ring = lastconn::usable_peers(&cached, masque_carrier());
            ring.retain(crate::handoff::takes);
            if !ring.is_empty() && want_quick_reconnect(&cached).await {
                use futures::stream::{FuturesUnordered, StreamExt};
                let candidates: Vec<SocketAddr> = ring.into_iter().take(4).collect();
                let ech_snap = tls::session_ech();
                let noize_snap = noize_config();
                log::info!(
                    "[*] verifying {} cached gateway(s) in parallel before reuse",
                    candidates.len()
                );
                let mut checks = FuturesUnordered::new();
                for peer in candidates {
                    let id = &identity;
                    let ech_i = ech_snap.clone();
                    let noize_i = noize_snap.clone();
                    checks.push(async move {
                        let rtt = quick_verify_masque_peer_rtt(id, peer, ech_i, noize_i).await;
                        (peer, rtt)
                    });
                }
                while let Some((peer, rtt)) = checks.next().await {
                    if let Some(rtt) = rtt {
                        log::info!(
                            "[+] cached gateway {peer} verified in {}ms; skipping scan",
                            rtt.as_millis()
                        );
                        quick_peer = Some(peer);
                        break;
                    }
                    log::debug!("[-] cached gateway {peer} did not answer");
                }
                if quick_peer.is_none() {
                    log::warn!("[-] no remembered gateway answers; scanning fresh");
                }
            }
        }
    }

    let (mode_str, ip) = if forced.is_some() || quick_peer.is_some() {
        scan_settings_from_env()
    } else {
        let mode_str = select_scan_mode_str("").await;
        let ip = select_ip_version().await;
        (mode_str, ip)
    };

    let mut last_good_peer: Option<SocketAddr> = None;
    let mut strikes = GatewayStrikes::default();

    loop {
        if forced.is_none() {
            if let Some(peer) = strikes.give_up(Instant::now(), MASQUE_GATEWAY_REST) {
                log::warn!(
                    "[-] gateway {peer} failed {MASQUE_GATEWAY_STRIKES} times in a row; leaving it out of the scans for {:?}",
                    MASQUE_GATEWAY_REST
                );
                last_good_peer = None;
                crate::sni::forget();
                crate::opener::forget();
            }
        }

        let peer = if let Some(p) = quick_peer.take() {
            p
        } else {
            let retried = match last_good_peer {
                Some(p) => {
                    log::info!("[*] retrying last known-good gateway {p} before rescanning");
                    if quick_verify_masque_peer(&identity, p, tls::session_ech(), noize_config())
                        .await
                    {
                        Some(p)
                    } else {
                        log::warn!(
                            "[-] last known-good gateway {p} no longer responds; rescanning"
                        );
                        None
                    }
                }
                None => None,
            };

            match retried {
                Some(p) => p,
                None => match &forced {
                    Some(p) => match p.parse::<SocketAddr>() {
                        Ok(peer) => {
                            log::info!("[+] using forced peer {peer} (probe skipped)");
                            peer
                        }
                        Err(_) => {
                            return Err(AetherError::from(TunnelError::BadPeer(p.to_string())))
                        }
                    },
                    None => match hunt_masque_peers(
                        &identity,
                        &mode_str,
                        ip,
                        &strikes.left_out(Instant::now()),
                        4,
                    )
                    .await
                    {
                        Ok(picked) => {
                            let profile = noize_profile();
                            let carrier = masque_carrier();
                            // Seed secondary verified edges first so primary stays at ring head.
                            for extra in picked.iter().skip(1).rev() {
                                lastconn::save(
                                    &lastconn_path,
                                    &SocketAddr::new(extra.ip, extra.port).to_string(),
                                    &profile,
                                    carrier,
                                );
                            }
                            let best = picked[0];
                            SocketAddr::new(best.ip, best.port)
                        }
                        Err(e) => {
                            log::warn!(
                                "[-] no usable MASQUE gateway found: {e}; rescanning shortly"
                            );
                            strikes.forgive();
                            tokio::time::sleep(masque_reconnect_delay()).await;
                            continue;
                        }
                    },
                },
            }
        };

        log::info!("[+] using cloudflare edge {peer}");

        if forced.is_none() {
            let profile = noize_profile();
            lastconn::save_masque(
                &lastconn_path,
                &peer.to_string(),
                &profile,
                masque_carrier(),
                &crate::sni::current()?,
                &crate::opener::current()?.to_string(),
            );
        }

        last_good_peer = Some(peer);
        strikes.using(peer);

        let started = Instant::now();
        let ended = match &gool_inner {
            Some(path) => {
                if crate::h2_pool::configured_pool_size() > 1 {
                    log::warn!(
                        "[-] --h2-pool applies to direct MASQUE mode; gool uses a single outer tunnel"
                    );
                }
                run_gool_tunnel(&identity, peer, tls::session_ech(), &listeners, path).await
            }
            None => {
                let extra_peers = h2_pool_extra_peers(&lastconn_path, peer, forced.is_some());
                run_masque_tunnel_with_peers(
                    &identity,
                    peer,
                    &extra_peers,
                    tls::session_ech(),
                    noize_config(),
                    &listeners,
                )
                .await
            }
        };
        strikes.ended(started.elapsed());
        if forced.is_some() {
            reconsider_opener(&ended, started.elapsed());
        }
        if matches!(ended, Err(AetherError::ExitLocation(_))) {
            crate::handoff::exit_refused().await;
        }
        match ended {
            Ok(()) => log::warn!("[-] MASQUE tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] MASQUE tunnel ended: {e}; reconnecting"),
        }

        tokio::time::sleep(masque_reconnect_delay()).await;
    }
}

pub(crate) fn reconsider_opener(ended: &Result<()>, lasted: std::time::Duration) {
    if masque_h2::enabled() {
        return;
    }
    if never_came_up(ended) {
        if let Some(opener) = crate::opener::turn() {
            log::info!("[*] the next try goes behind the {opener} opener");
        }
    } else if count_tunnel_end(0, lasted) > 0 {
        crate::opener::forget();
    }
}

fn never_came_up(ended: &Result<()>) -> bool {
    matches!(
        ended,
        Err(AetherError::Tunnel(
            TunnelError::ExitedBeforeValidation { .. }
                | TunnelError::FailedBeforeValidation { .. }
                | TunnelError::StartupTimeout { .. }
        ))
    )
}

const MASQUE_GATEWAY_STRIKES: u32 = 2;

const MASQUE_GATEWAY_REST: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Debug, Default)]
struct GatewayStrikes {
    current: Option<SocketAddr>,
    in_a_row: u32,
    resting: HashMap<IpAddr, Instant>,
}

impl GatewayStrikes {
    fn using(&mut self, peer: SocketAddr) {
        if self.current != Some(peer) {
            self.current = Some(peer);
            self.in_a_row = 0;
        }
    }

    fn ended(&mut self, lasted: std::time::Duration) {
        self.in_a_row = count_tunnel_end(self.in_a_row, lasted);
    }

    fn give_up(&mut self, now: Instant, rest: std::time::Duration) -> Option<SocketAddr> {
        if self.in_a_row < MASQUE_GATEWAY_STRIKES {
            return None;
        }
        self.in_a_row = 0;
        let peer = self.current.take()?;
        self.resting.insert(peer.ip(), now + rest);
        Some(peer)
    }

    fn forgive(&mut self) {
        self.resting.clear();
    }

    fn left_out(&mut self, now: Instant) -> HashSet<IpAddr> {
        self.resting.retain(|_, until| *until > now);
        self.resting.keys().copied().collect()
    }
}

pub(crate) struct MasqueHop {
    pub(crate) stack: netstack::StackHandle,
    pub(crate) exit: TunnelExit,
    _ctrl: tokio::sync::mpsc::Sender<quic::Control>,
    _guard: TaskGuard,
}

pub(crate) struct Hop<'a> {
    pub(crate) peer: SocketAddr,
    pub(crate) ech: Option<Vec<u8>>,
    pub(crate) noize: noize::NoizeConfig,
    pub(crate) h2: bool,
    pub(crate) mtu: usize,
    pub(crate) datagram: usize,
    pub(crate) outer: bool,
    pub(crate) startup: std::time::Duration,
    pub(crate) label: &'a str,
}

pub(crate) async fn establish_masque(
    identity: &account::Identity,
    hop: Hop<'_>,
) -> Result<MasqueHop> {
    let Hop {
        peer,
        ech,
        noize,
        h2,
        mtu,
        datagram,
        outer,
        startup,
        label,
    } = hop;
    let sni = crate::sni::current()?;
    let (chans, internals) = quic::channels();
    let quic::Channels {
        outbound_tx,
        inbound_rx,
        ctrl_tx,
    } = chans;

    let stack = netstack::spawn(&identity.ipv4, &identity.ipv6, mtu, inbound_rx, outbound_tx)?;

    let mut guard = TaskGuard::new();

    let (addr_tx, mut addr_rx) = tokio::sync::mpsc::channel::<quic::AssignedAddr>(8);
    let bridge_stack = stack.clone();
    let bridge_task = tokio::spawn(async move {
        while let Some(a) = addr_rx.recv().await {
            let res = match a.ip {
                IpAddr::V4(v4) => bridge_stack.set_addrs(Some((v4, a.prefix)), None).await,
                IpAddr::V6(v6) => bridge_stack.set_addrs(None, Some((v6, a.prefix))).await,
            };
            if let Err(e) = res {
                log::warn!("[-] failed to sync edge address into netstack: {e}");
            }
        }
    });
    guard.push(bridge_task.abort_handle());

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let tunnel_task = if h2 {
        let h2cfg = masque_h2::H2TunnelConfig {
            peer,
            sni,
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: false,
            pin_endpoint: true,
            expected_pins: consts::MASQUE_PINS,
            ech_config_list: ech,
        };
        if crate::oob_quic::enabled() {
            log::warn!("[-] --oob-h2 is ignored on HTTP/2; it only applies to HTTP/3 (QUIC)");
        }
        log::info!("[+] [{label}] MASQUE transport: HTTP/2 (TCP) to {peer} (inner mtu {mtu})");
        tokio::spawn(masque_h2::run(
            h2cfg,
            internals,
            Some(addr_tx),
            Some(ready_tx),
        ))
    } else {
        let cfg = quic::TunnelConfig {
            peer,
            sni,
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            ech_config_list: ech,
            noize,
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: false,
            max_datagram: datagram,
            opener: if outer {
                crate::opener::current()?
            } else {
                Opener::NONE
            },
        };
        match crate::handoff::via().filter(|_| crate::handoff::enabled_for_hop(outer)) {
            Some(via) => {
                log::info!(
                    "[+] [{label}] MASQUE transport: HTTP/3 (QUIC) to {peer}, the handshake through {via} and then this line (inner mtu {mtu}, datagram {})",
                    cfg.datagram_budget()
                );
                tokio::spawn(crate::handoff::run(
                    cfg,
                    internals,
                    Some(addr_tx),
                    Some(ready_tx),
                ))
            }
            None if crate::oob_quic::enabled_for_hop(outer) => {
                let mode_tag = match crate::oob_quic::oob_region() {
                    Some(r) => format!("OOB-Region={r} bootstrap -> direct UDP"),
                    None if crate::oob_quic::oob_proxy().is_some() => {
                        "OOB-Proxy bootstrap -> direct UDP".to_string()
                    }
                    None => "OOB-H2 bootstrap".to_string(),
                };
                log::info!(
                    "[+] [{label}] MASQUE transport: HTTP/3 (QUIC, {mode_tag}) to {peer} (inner mtu {mtu}, datagram {})",
                    cfg.datagram_budget()
                );
                tokio::spawn(crate::oob_quic::run(
                    cfg,
                    internals,
                    Some(addr_tx),
                    Some(ready_tx),
                ))
            }
            None => {
                log::info!(
                    "[+] [{label}] MASQUE transport: HTTP/3 (QUIC) to {peer} (inner mtu {mtu}, datagram {})",
                    cfg.datagram_budget()
                );
                tokio::spawn(quic::run(cfg, internals, Some(addr_tx), Some(ready_tx)))
            }
        }
    };
    guard.push(tunnel_task.abort_handle());

    let startup_timeout = if !h2 && crate::handoff::enabled_for_hop(outer) {
        crate::handoff::startup_budget(startup)
    } else if !h2
        && crate::oob_quic::enabled_for_hop(outer)
        && crate::oob_quic::oob_region().is_some()
    {
        startup.max(std::time::Duration::from_secs(45))
    } else {
        startup
    };
    match tokio::time::timeout(startup_timeout, ready_rx).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            let joined = tunnel_task.await;
            return Err(AetherError::from(match joined {
                Ok(Ok(())) => TunnelError::ExitedBeforeValidation {
                    label: label.to_string(),
                },
                Ok(Err(e)) => TunnelError::FailedBeforeValidation {
                    label: label.to_string(),
                    reason: e.to_string(),
                },
                Err(e) => TunnelError::LabelledJoin {
                    label: label.to_string(),
                    reason: e.to_string(),
                },
            }));
        }
        Err(_) => {
            tunnel_task.abort();
            let _ = tunnel_task.await;
            return Err(AetherError::from(TunnelError::StartupTimeout {
                label: label.to_string(),
                after: startup_timeout,
            }));
        }
    }

    Ok(MasqueHop {
        stack,
        exit: tunnel_task,
        _ctrl: ctrl_tx,
        _guard: guard,
    })
}

pub(crate) fn h2_pool_extra_peers(
    lastconn_path: &str,
    primary: SocketAddr,
    forced: bool,
) -> Vec<SocketAddr> {
    if forced
        || !masque_h2::enabled()
        || crate::h2_pool::configured_pool_size() <= 1
        || primary.ip().is_loopback()
        || crate::settings::var("AETHER_MASQUE_H2_PEER").is_ok()
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(cached) = lastconn::load(lastconn_path) {
        out.extend(lastconn::usable_peers(&cached, lastconn::CARRIER_MASQUE_H2));
    }
    out
}

fn h2_pool_slot_peers(primary: SocketAddr, extra_peers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut peers = vec![primary];
    let mut seen = HashSet::new();
    seen.insert(primary.ip());
    for &cand in extra_peers {
        if cand.is_ipv4() == primary.is_ipv4() && seen.insert(cand.ip()) {
            peers.push(cand);
        }
    }
    peers
}

fn h2_pool_slot_peer(peers: &[SocketAddr], slot_idx: usize, attempt: usize) -> SocketAddr {
    peers[(slot_idx + attempt) % peers.len()]
}

pub(crate) async fn run_masque_tunnel(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    listeners: &Listeners,
) -> Result<()> {
    run_masque_tunnel_with_peers(identity, peer, &[], ech, noize, listeners).await
}

pub(crate) async fn run_masque_tunnel_with_peers(
    identity: &account::Identity,
    peer: SocketAddr,
    extra_peers: &[SocketAddr],
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    listeners: &Listeners,
) -> Result<()> {
    let h2 = masque_h2::enabled();
    let dial = if h2 { masque_h2::h2_peer(peer) } else { peer };

    if !h2 && crate::h2_pool::configured_pool_size() > 1 {
        log::warn!(
            "[-] --h2-pool is ignored on HTTP/3 (QUIC); pass --h2 to enable parallel HTTP/2 tunnels"
        );
    }

    if h2 && crate::h2_pool::configured_pool_size() > 1 {
        return run_masque_h2_pool(identity, dial, extra_peers, ech, noize, listeners).await;
    }

    let mut hop = establish_masque(
        identity,
        Hop {
            peer: dial,
            ech,
            noize,
            h2,
            mtu: masque_tunnel_mtu(),
            datagram: quic::MAX_DATAGRAM_SIZE,
            outer: true,
            startup: masque_startup_timeout(),
            label: "masque",
        },
    )
    .await?;

    let policy = exitloc::Policy::from_env();
    exitloc::settle(&hop.stack, &policy, "masque").await?;

    let tunnel_result = tokio::select! {
        result = &mut hop.exit => result,
        reason = exit_policy_guard(&hop.stack, &policy) => return Err(reason),
        never = listeners.serve(&hop.stack) => match never {},
    };

    match tunnel_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(AetherError::from(TunnelError::Exited(e.to_string()))),
        Err(e) => Err(AetherError::from(TunnelError::Join(e.to_string()))),
    }
}

const H2_POOL_SLOT_RESPAWN_MAX_FAILS: u32 = 4;
const H2_POOL_SLOT_HEALTHY_AGE: std::time::Duration = std::time::Duration::from_secs(30);

fn h2_pool_respawn_backoff(consecutive_fails: u32) -> std::time::Duration {
    match consecutive_fails {
        0 | 1 => std::time::Duration::from_secs(1),
        2 => std::time::Duration::from_secs(2),
        3 => std::time::Duration::from_secs(5),
        _ => std::time::Duration::from_secs(10),
    }
}

async fn run_masque_h2_pool(
    identity: &account::Identity,
    primary: SocketAddr,
    extra_peers: &[SocketAddr],
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    listeners: &Listeners,
) -> Result<()> {
    use futures::stream::{FuturesUnordered, StreamExt};

    let want = crate::h2_pool::configured_pool_size();
    if crate::sysprofile::tuning().tier == crate::sysprofile::Tier::Low && want > 2 {
        log::warn!(
            "[-] --h2-pool {want} on a low-memory profile multiplies per-tunnel buffers; consider --h2-pool 2"
        );
    }
    let mtu = masque_tunnel_mtu();
    let startup = masque_startup_timeout();
    let candidate_peers = h2_pool_slot_peers(primary, extra_peers);
    let slot_startup = startup.min(std::time::Duration::from_secs(6));

    let make_slot_dial = |idx: usize, target: SocketAddr, delay: std::time::Duration| {
        let ech_i = ech.clone();
        let noize_i = noize.clone();
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let label = format!("masque-h2-{idx}");
            let started = Instant::now();
            let outcome = establish_masque(
                identity,
                Hop {
                    peer: target,
                    ech: ech_i,
                    noize: noize_i,
                    h2: true,
                    mtu,
                    datagram: quic::MAX_DATAGRAM_SIZE,
                    outer: false,
                    startup: if target != primary { slot_startup } else { startup },
                    label: &label,
                },
            )
            .await;
            (idx, target, started.elapsed(), outcome)
        }
    };

    let mut initial_futs: FuturesUnordered<_> = FuturesUnordered::new();
    let mut slot_attempts = vec![0usize; want];
    for idx in 0..want {
        let target = h2_pool_slot_peer(&candidate_peers, idx, 0);
        let stagger = std::time::Duration::from_millis((idx as u64) * 60);
        initial_futs.push(make_slot_dial(idx, target, stagger));
    }

    let mut first_ready: Option<(usize, SocketAddr, std::time::Duration, MasqueHop)> = None;
    let mut failed_initial: Vec<usize> = Vec::new();
    let mut first_err: Option<AetherError> = None;
    while let Some((idx, peer_used, elapsed, outcome)) = initial_futs.next().await {
        match outcome {
            Ok(hop) => {
                first_ready = Some((idx, peer_used, elapsed, hop));
                break;
            }
            Err(e) => {
                log::warn!("[-] masque h2 pool slot {idx} ({peer_used}) initial dial failed: {e}");
                failed_initial.push(idx);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    let Some((first_idx, first_peer, first_elapsed, first_hop)) = first_ready else {
        return Err(first_err.unwrap_or_else(|| AetherError::Masque("empty h2 pool".into())));
    };

    let pool = crate::h2_pool::StackPool::with_capacity(want);
    let primary_stack = first_hop.stack.clone();
    pool.replace_slot(first_idx, primary_stack.clone());
    pool.record_rtt(first_idx, first_elapsed.as_millis() as u64);

    let policy = exitloc::Policy::from_env();
    exitloc::settle(&primary_stack, &policy, "masque").await?;

    let make_exit = |idx: usize, exit: TunnelExit| async move { (idx, exit.await) };

    let mut exits: FuturesUnordered<_> = FuturesUnordered::new();
    let mut respawns: FuturesUnordered<_> = FuturesUnordered::new();
    let mut guards = (0..want).map(|_| None).collect::<Vec<_>>();
    let mut slot_peers = (0..want)
        .map(|i| h2_pool_slot_peer(&candidate_peers, i, 0))
        .collect::<Vec<_>>();
    let mut slot_started = vec![Instant::now(); want];
    let mut slot_fails = vec![0u32; want];

    {
        let MasqueHop {
            stack: _,
            exit,
            _ctrl,
            _guard,
        } = first_hop;
        guards[first_idx] = Some((_ctrl, _guard));
        slot_peers[first_idx] = first_peer;
        slot_started[first_idx] = Instant::now();
        exits.push(make_exit(first_idx, exit));
    }

    log::info!(
        "[+] masque h2 pool: 1/{want} ready on {first_peer} in {}ms (serving immediately; backfilling remaining slots)",
        first_elapsed.as_millis()
    );

    for idx in failed_initial {
        slot_fails[idx] = 1;
        slot_attempts[idx] += 1;
        let next_peer = h2_pool_slot_peer(&candidate_peers, idx, slot_attempts[idx]);
        slot_peers[idx] = next_peer;
        respawns.push(make_slot_dial(idx, next_peer, std::time::Duration::from_millis(100)));
    }

    let make_guard = |stack: netstack::StackHandle, pol: Option<exitloc::Policy>| {
        Box::pin(async move { exit_policy_guard(&stack, &pol).await })
    };

    let mut last_exit: Option<std::result::Result<Result<()>, tokio::task::JoinError>> = None;
    let serve = listeners.serve_pool(&pool);
    tokio::pin!(serve);
    let mut watched_slot: usize = first_idx;
    let mut policy_guard = make_guard(primary_stack, policy.clone());
    loop {
        tokio::select! {
            initial = initial_futs.next(), if !initial_futs.is_empty() => {
                if let Some((idx, peer_used, elapsed, outcome)) = initial {
                    match outcome {
                        Ok(new_hop) => {
                            let MasqueHop {
                                stack,
                                exit,
                                _ctrl,
                                _guard,
                            } = new_hop;
                            pool.replace_slot(idx, stack.clone());
                            pool.record_rtt(idx, elapsed.as_millis() as u64);
                            guards[idx] = Some((_ctrl, _guard));
                            slot_peers[idx] = peer_used;
                            slot_started[idx] = Instant::now();
                            slot_fails[idx] = 0;
                            exits.push(make_exit(idx, exit));
                            if pool.alive_count() == 1 {
                                watched_slot = idx;
                                policy_guard = make_guard(stack, policy.clone());
                            }
                            let distinct_edges: HashSet<IpAddr> = (0..want)
                                .filter(|&i| guards[i].is_some())
                                .map(|i| slot_peers[i].ip())
                                .collect();
                            log::info!(
                                "[+] masque h2 pool slot {idx} ready on {peer_used} ({}/{want} active across {} edge(s))",
                                pool.alive_count(),
                                distinct_edges.len()
                            );
                        }
                        Err(e) => {
                            slot_fails[idx] = slot_fails[idx].saturating_add(1);
                            log::warn!(
                                "[-] masque h2 pool slot {idx} ({peer_used}) backfill failed ({}/{H2_POOL_SLOT_RESPAWN_MAX_FAILS}): {e}",
                                slot_fails[idx]
                            );
                            if pool.alive_count() == 0 && initial_futs.is_empty() && respawns.is_empty() {
                                break;
                            }
                            if slot_fails[idx] <= H2_POOL_SLOT_RESPAWN_MAX_FAILS {
                                slot_attempts[idx] += 1;
                                let next_peer = h2_pool_slot_peer(&candidate_peers, idx, slot_attempts[idx]);
                                slot_peers[idx] = next_peer;
                                let delay = h2_pool_respawn_backoff(slot_fails[idx]);
                                respawns.push(make_slot_dial(idx, next_peer, delay));
                            }
                        }
                    }
                }
            }
            done = exits.next(), if !exits.is_empty() => {
                if let Some((idx, res)) = done {
                    pool.mark_dead(idx);
                    guards[idx] = None;
                    let detail = match &res {
                        Ok(Ok(())) => "closed".to_string(),
                        Ok(Err(e)) => e.to_string(),
                        Err(e) => e.to_string(),
                    };
                    let alive = pool.alive_count();
                    log::warn!(
                        "[-] masque h2 pool slot {idx} ended ({detail}; {alive}/{want} slots remaining)"
                    );
                    last_exit = Some(res);
                    if alive == 0 && initial_futs.is_empty() {
                        break;
                    }
                    if idx == watched_slot {
                        if let Some((next_idx, next_stack)) = pool.first_alive() {
                            watched_slot = next_idx;
                            policy_guard = make_guard(next_stack, policy.clone());
                        }
                    }
                    if slot_started[idx].elapsed() >= H2_POOL_SLOT_HEALTHY_AGE {
                        slot_fails[idx] = 0;
                    } else {
                        slot_fails[idx] = slot_fails[idx].saturating_add(1);
                    }
                    if slot_fails[idx] <= H2_POOL_SLOT_RESPAWN_MAX_FAILS {
                        slot_attempts[idx] += 1;
                        let next_peer = h2_pool_slot_peer(&candidate_peers, idx, slot_attempts[idx]);
                        slot_peers[idx] = next_peer;
                        let delay = h2_pool_respawn_backoff(slot_fails[idx]);
                        respawns.push(make_slot_dial(idx, next_peer, delay));
                    }
                }
            }
            respawned = respawns.next(), if !respawns.is_empty() => {
                if let Some((idx, peer_used, elapsed, outcome)) = respawned {
                    match outcome {
                        Ok(new_hop) => {
                            let MasqueHop {
                                stack,
                                exit,
                                _ctrl,
                                _guard,
                            } = new_hop;
                            pool.replace_slot(idx, stack.clone());
                            pool.record_rtt(idx, elapsed.as_millis() as u64);
                            guards[idx] = Some((_ctrl, _guard));
                            slot_peers[idx] = peer_used;
                            slot_started[idx] = Instant::now();
                            slot_fails[idx] = 0;
                            exits.push(make_exit(idx, exit));
                            if pool.alive_count() == 1 {
                                watched_slot = idx;
                                policy_guard = make_guard(stack, policy.clone());
                            }
                            log::info!(
                                "[+] masque h2 pool slot {idx} restored on {peer_used} ({}/{want} active)",
                                pool.alive_count()
                            );
                        }
                        Err(e) => {
                            slot_fails[idx] = slot_fails[idx].saturating_add(1);
                            log::warn!(
                                "[-] masque h2 pool slot {idx} ({peer_used}) respawn failed ({}/{H2_POOL_SLOT_RESPAWN_MAX_FAILS}): {e}",
                                slot_fails[idx]
                            );
                            if pool.alive_count() == 0 && initial_futs.is_empty() && respawns.is_empty() {
                                break;
                            }
                            if (pool.alive_count() > 0 || !initial_futs.is_empty())
                                && slot_fails[idx] <= H2_POOL_SLOT_RESPAWN_MAX_FAILS
                            {
                                slot_attempts[idx] += 1;
                                let next_peer = h2_pool_slot_peer(&candidate_peers, idx, slot_attempts[idx]);
                                slot_peers[idx] = next_peer;
                                let delay = h2_pool_respawn_backoff(slot_fails[idx]);
                                respawns.push(make_slot_dial(idx, next_peer, delay));
                            }
                        }
                    }
                }
            }
            reason = &mut policy_guard => return Err(reason),
            never = &mut serve => match never {},
        }
    }

    drop(guards);
    match last_exit {
        Some(Ok(Ok(()))) | None => Ok(()),
        Some(Ok(Err(e))) => Err(AetherError::from(TunnelError::Exited(e.to_string()))),
        Some(Err(e)) => Err(AetherError::from(TunnelError::Join(e.to_string()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modes::{H2_TUNNEL_MTU, TUNNEL_MTU, TUNNEL_STAYED_UP};
    use crate::upstream;

    const SOON: std::time::Duration = std::time::Duration::from_secs(10);

    #[test]
    fn h2_pool_respawn_backoff_grows_and_caps() {
        assert_eq!(h2_pool_respawn_backoff(0), std::time::Duration::from_secs(1));
        assert_eq!(h2_pool_respawn_backoff(1), std::time::Duration::from_secs(1));
        assert_eq!(h2_pool_respawn_backoff(2), std::time::Duration::from_secs(2));
        assert_eq!(h2_pool_respawn_backoff(3), std::time::Duration::from_secs(5));
        assert_eq!(h2_pool_respawn_backoff(4), std::time::Duration::from_secs(10));
        assert_eq!(h2_pool_respawn_backoff(99), std::time::Duration::from_secs(10));
    }

    #[test]
    fn h2_pool_slot_peers_deduplicates_ips_and_leads_with_primary() {
        let primary: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let extras: Vec<SocketAddr> = vec![
            "162.159.198.1:4443".parse().unwrap(),
            "162.159.198.2:443".parse().unwrap(),
            "[2606:4700:103::1]:443".parse().unwrap(),
            "162.159.199.1:443".parse().unwrap(),
            "162.159.198.2:8095".parse().unwrap(),
        ];
        let peers = h2_pool_slot_peers(primary, &extras);
        assert_eq!(
            peers,
            vec![
                "162.159.198.1:443".parse().unwrap(),
                "162.159.198.2:443".parse().unwrap(),
                "162.159.199.1:443".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn a_masque_gateway_is_left_once_its_tunnel_ended_twice_in_a_row() {
        let gateway: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let mut strikes = GatewayStrikes::default();

        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), Some(gateway));
        assert!(strikes.left_out(now).contains(&gateway.ip()));
        assert_eq!(strikes.give_up(now, rest), None);
        assert!(strikes.left_out(now + rest).is_empty());
    }

    #[test]
    fn another_masque_gateway_starts_with_no_strikes() {
        let first: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let second: SocketAddr = "162.159.198.2:443".parse().unwrap();
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let mut strikes = GatewayStrikes::default();

        strikes.using(first);
        strikes.ended(SOON);
        strikes.using(second);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), None);
        assert!(strikes.left_out(now).is_empty());
        strikes.using(second);
        assert_eq!(strikes.give_up(now, rest), None);
    }

    #[test]
    fn a_tunnel_that_stayed_up_clears_the_ends_before_it() {
        let gateway: SocketAddr = "162.159.198.1:443".parse().unwrap();
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(300);
        let mut strikes = GatewayStrikes::default();

        strikes.using(gateway);
        strikes.ended(TUNNEL_STAYED_UP * 36);
        strikes.using(gateway);
        strikes.ended(TUNNEL_STAYED_UP * 24);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        strikes.using(gateway);
        strikes.ended(TUNNEL_STAYED_UP);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), None);
        strikes.using(gateway);
        strikes.ended(SOON);
        assert_eq!(strikes.give_up(now, rest), Some(gateway));
    }

    type Reached = tokio::task::JoinHandle<(Option<String>, String)>;

    async fn h2_masque_server() -> (SocketAddr, Reached) {
        let (address, listener, acceptor) = crate::https::test_server(b"\x02h2").await;
        let reached = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("a connection");
            let tls = tokio_boring::accept(&acceptor, tcp)
                .await
                .expect("a handshake");
            let name = tls
                .ssl()
                .servername(boring::ssl::NameType::HOST_NAME)
                .map(str::to_string);
            let mut connection = h2::server::handshake(tls).await.expect("h2");
            let (request, _answer) = connection
                .accept()
                .await
                .expect("a request")
                .expect("a whole request");
            let authority = request.uri().authority().expect("an authority").to_string();
            (name, authority)
        });
        (address, reached)
    }

    async fn h3_masque_server() -> (SocketAddr, Reached) {
        use quiche::h3::NameValue;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = socket.local_addr().expect("its address");
        let reached = tokio::spawn(async move {
            let pair = account::generate_masque_keypair().expect("a key and a certificate");
            let mut tls =
                boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).expect("tls");
            tls.set_certificate(
                &boring::x509::X509::from_pem(&pair.cert_pem).expect("a certificate"),
            )
            .expect("the certificate");
            tls.set_private_key(
                &boring::pkey::PKey::private_key_from_pem(&pair.key_pem).expect("a key"),
            )
            .expect("the key");
            let mut config =
                quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
                    .expect("a configuration");
            config
                .set_application_protos(&[consts::ALPN_H3])
                .expect("h3");
            config.set_initial_max_data(1 << 20);
            config.set_initial_max_stream_data_bidi_remote(1 << 20);
            config.set_initial_max_stream_data_uni(1 << 20);
            config.set_initial_max_streams_bidi(8);
            config.set_initial_max_streams_uni(8);
            config.enable_dgram(true, 64, 64);
            let mut h3_config = quiche::h3::Config::new().expect("h3");
            h3_config.enable_extended_connect(true);

            let mut conn: Option<quiche::Connection> = None;
            let mut h3: Option<quiche::h3::Connection> = None;
            let mut packet = vec![0u8; 65535];
            let mut out = vec![0u8; 1500];
            loop {
                let (read, from) = socket.recv_from(&mut packet).await.expect("a packet");
                if conn.is_none() {
                    if read <= 5 || packet[0] & 0xf0 != 0xc0 || packet[1..5] != [0, 0, 0, 1] {
                        continue;
                    }
                    let scid = [7u8; 16];
                    let scid = quiche::ConnectionId::from_ref(&scid);
                    conn = Some(
                        quiche::accept(&scid, None, address, from, &mut config)
                            .expect("a connection"),
                    );
                }
                let conn = conn.as_mut().expect("the connection");
                let _ = conn.recv(&mut packet[..read], quiche::RecvInfo { from, to: address });
                if conn.is_established() && h3.is_none() {
                    h3 =
                        Some(quiche::h3::Connection::with_transport(conn, &h3_config).expect("h3"));
                }
                if let Some(h3) = h3.as_mut() {
                    while let Ok((_, event)) = h3.poll(conn) {
                        if let quiche::h3::Event::Headers { list, .. } = event {
                            let authority = list
                                .iter()
                                .find(|header| header.name() == b":authority")
                                .map(|header| String::from_utf8_lossy(header.value()).into_owned())
                                .expect("an authority");
                            return (conn.server_name().map(str::to_string), authority);
                        }
                    }
                }
                while let Ok((written, sent)) = conn.send(&mut out) {
                    socket
                        .send_to(&out[..written], sent.to)
                        .await
                        .expect("a packet sent");
                }
            }
        });
        (address, reached)
    }

    #[tokio::test]
    async fn the_masque_handshakes_send_the_masque_sni_and_keep_the_authority() {
        let _setting = upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        let identity = account::handshake_identity();
        let startup = std::time::Duration::from_secs(10);

        for (option, sni) in [
            (None, "www.cloudflare.com"),
            (Some(consts::CONNECT_SNI), consts::CONNECT_SNI),
        ] {
            match option {
                Some(name) => crate::settings::set("AETHER_MASQUE_SNI", name),
                None => crate::settings::remove("AETHER_MASQUE_SNI"),
            }
            for h2 in [false, true] {
                if h2 {
                    crate::settings::set("AETHER_MASQUE_HTTP2", "1");
                } else {
                    crate::settings::remove("AETHER_MASQUE_HTTP2");
                }
                for tunnel in [false, true] {
                    let case = format!("--masque-sni {option:?}, h2 {h2}, tunnel {tunnel}");
                    let (address, reached) = if h2 {
                        h2_masque_server().await
                    } else {
                        h3_masque_server().await
                    };
                    let client = async {
                        if tunnel {
                            let mtu = if h2 { H2_TUNNEL_MTU } else { TUNNEL_MTU };
                            let datagram = quic::MAX_DATAGRAM_SIZE;
                            let hop = establish_masque(
                                &identity,
                                Hop {
                                    peer: address,
                                    ech: None,
                                    noize: noize_config(),
                                    h2,
                                    mtu,
                                    datagram,
                                    outer: false,
                                    startup,
                                    label: "test",
                                },
                            );
                            let _ = hop.await;
                        } else {
                            quick_verify_masque_peer(&identity, address, None, noize_config())
                                .await;
                        }
                    };
                    let (name, authority) = tokio::select! {
                        biased;
                        reached = reached => reached.expect("the server"),
                        () = client => panic!("{case}: the request did not reach the server"),
                    };
                    assert_eq!(name.as_deref(), Some(sni), "{case}");
                    let host = if h2 {
                        "cloudflareaccess.com:443"
                    } else {
                        "cloudflareaccess.com"
                    };
                    assert_eq!(authority, host, "{case}");
                }
            }
        }
    }

    async fn h3_hello_server() -> (
        SocketAddr,
        tokio::task::JoinHandle<tls::client_hello::ClientHello>,
    ) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = socket.local_addr().expect("its address");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(
            None::<tls::client_hello::ClientHello>,
        ));
        let caught = seen.clone();
        let hello = tokio::spawn(async move {
            let pair = account::generate_masque_keypair().expect("a key and a certificate");
            let mut tls =
                boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).expect("tls");
            tls.set_certificate(
                &boring::x509::X509::from_pem(&pair.cert_pem).expect("a certificate"),
            )
            .expect("the certificate");
            tls.set_private_key(
                &boring::pkey::PKey::private_key_from_pem(&pair.key_pem).expect("a key"),
            )
            .expect("the key");
            tls.set_select_certificate_callback(move |hello| {
                *caught.lock().expect("the ClientHello") =
                    Some(tls::client_hello::parse_body(hello.as_bytes()));
                Ok(())
            });
            let mut config =
                quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
                    .expect("a configuration");
            config
                .set_application_protos(&[consts::ALPN_H3])
                .expect("h3");

            let mut conn: Option<quiche::Connection> = None;
            let mut packet = vec![0u8; 65535];
            let mut out = vec![0u8; 1500];
            loop {
                let (read, from) = socket.recv_from(&mut packet).await.expect("a packet");
                if conn.is_none() {
                    if read <= 5 || packet[0] & 0xf0 != 0xc0 || packet[1..5] != [0, 0, 0, 1] {
                        continue;
                    }
                    let scid = [7u8; 16];
                    let scid = quiche::ConnectionId::from_ref(&scid);
                    conn = Some(
                        quiche::accept(&scid, None, address, from, &mut config)
                            .expect("a connection"),
                    );
                }
                let conn = conn.as_mut().expect("the connection");
                let _ = conn.recv(&mut packet[..read], quiche::RecvInfo { from, to: address });
                if let Some(seen) = seen.lock().expect("the ClientHello").take() {
                    return seen;
                }
                while let Ok((written, sent)) = conn.send(&mut out) {
                    socket
                        .send_to(&out[..written], sent.to)
                        .await
                        .expect("a packet sent");
                }
            }
        });
        (address, hello)
    }

    async fn masque_client(
        identity: &account::Identity,
        address: SocketAddr,
        h2: bool,
        tunnel: bool,
    ) {
        if tunnel {
            let mtu = if h2 { H2_TUNNEL_MTU } else { TUNNEL_MTU };
            let datagram = quic::MAX_DATAGRAM_SIZE;
            let startup = std::time::Duration::from_secs(10);
            let hop = establish_masque(
                identity,
                Hop {
                    peer: address,
                    ech: None,
                    noize: noize_config(),
                    h2,
                    mtu,
                    datagram,
                    outer: false,
                    startup,
                    label: "test",
                },
            );
            let _ = hop.await;
        } else {
            quick_verify_masque_peer(identity, address, None, noize_config()).await;
        }
    }

    #[tokio::test]
    async fn the_masque_handshakes_take_the_tls13_order_and_the_key_shares_of_the_options() {
        let _setting = upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        crate::settings::set(
            "AETHER_TLS13_CIPHERS",
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
        );
        crate::settings::set(
            "AETHER_TLS_GROUPS",
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
        );
        crate::settings::set("AETHER_TLS_KEY_SHARES", "X25519MLKEM768:X25519:P-256");
        let identity = account::handshake_identity();
        for h2 in [false, true] {
            for tunnel in [false, true] {
                let case = format!("h2 {h2}, tunnel {tunnel}");
                let hello = masque_hello(&identity, h2, tunnel, &case).await;
                assert_eq!(hello.key_shares(), [0x11ec, 0x001d, 0x0017], "{case}");
                assert_eq!(hello.tls13_suites(), [0x1301, 0x1303, 0x1302], "{case}");
            }
        }
    }

    async fn masque_hello(
        identity: &account::Identity,
        h2: bool,
        tunnel: bool,
        case: &str,
    ) -> tls::client_hello::ClientHello {
        if h2 {
            crate::settings::set("AETHER_MASQUE_HTTP2", "1");
        } else {
            crate::settings::remove("AETHER_MASQUE_HTTP2");
        }
        let (address, hello) = if h2 {
            tls::client_hello::catch().await
        } else {
            h3_hello_server().await
        };
        tokio::select! {
            biased;
            hello = hello => hello.expect("the ClientHello"),
            () = masque_client(identity, address, h2, tunnel) => {
                panic!("{case}: no ClientHello reached the server")
            }
        }
    }

    #[tokio::test]
    async fn the_masque_handshakes_carry_the_extensions_of_the_options() {
        let _setting = upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        crate::settings::set("AETHER_ENABLE_GREASE_SIGALGS", "1");
        crate::settings::set(
            "AETHER_TLS_SIGALGS",
            "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256",
        );
        crate::settings::set("AETHER_TLS_CERT_COMPRESSION", "brotli");
        crate::settings::set("AETHER_TLS_ALPS", "new");
        crate::settings::set("AETHER_TLS_TRUST_ANCHORS", "11129.9.1");
        crate::settings::set("AETHER_TLS_SERVER_PADDING", "6000");
        crate::settings::set("AETHER_ENABLE_ECH_GREASE", "1");
        let identity = account::handshake_identity();
        for h2 in [false, true] {
            for tunnel in [false, true] {
                let case = format!("h2 {h2}, tunnel {tunnel}");
                let hello = masque_hello(&identity, h2, tunnel, &case).await;
                assert!(hello.has_grease_signature_algorithm(), "{case}");
                assert_eq!(
                    hello.signature_algorithms()[1..],
                    [0x0904, 0x0905, 0x0906, 0x0403, 0x0804],
                    "{case}"
                );
                assert_eq!(hello.cert_compression(), [2], "{case}");
                let protocol = if h2 { b"h2".to_vec() } else { b"h3".to_vec() };
                assert_eq!(hello.alps(0x44cd), Some(vec![protocol]), "{case}");
                assert!(hello.offers_ech(), "{case}");
                assert_eq!(
                    hello.extension(0xca34),
                    Some(&[0, 5, 4, 0xd6, 0x79, 0x09, 0x01][..]),
                    "{case}"
                );
                assert_eq!(hello.server_padding(), Some(6000), "{case}");
            }
        }

        for variable in [
            "AETHER_ENABLE_GREASE_SIGALGS",
            "AETHER_TLS_SIGALGS",
            "AETHER_TLS_CERT_COMPRESSION",
            "AETHER_TLS_ALPS",
            "AETHER_TLS_TRUST_ANCHORS",
            "AETHER_TLS_SERVER_PADDING",
            "AETHER_ENABLE_ECH_GREASE",
        ] {
            crate::settings::remove(variable);
        }
        crate::settings::set("AETHER_DISABLE_OCSP_STAPLING", "1");
        crate::settings::set("AETHER_DISABLE_SCT", "1");
        for h2 in [false, true] {
            let case = format!("h2 {h2}");
            let hello = masque_hello(&identity, h2, false, &case).await;
            assert!(
                !hello.has_extension(5) && !hello.has_extension(18),
                "{case}"
            );
            assert!(!hello.offers_ech(), "{case}");
            assert_eq!(hello.alps(0x44cd), None, "{case}");
        }
    }
}
