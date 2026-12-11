use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{
    count_tunnel_end, exit_policy_guard, masque_tunnel_mtu, noize_config, noize_profile,
    parse_local_v4, scan_settings_from_env, team_endpoint, Listeners, TunnelError, TunnelExit,
};
use crate::error::{AetherError, Result};
use crate::modes::gool::run_gool_tunnel;
use crate::modes::sni_probe::{ensure_sni_or_default, SniWatch};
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
        .unwrap_or(0);
    if secs == 0 {
        std::time::Duration::from_millis(500)
    } else {
        std::time::Duration::from_secs(secs)
    }
}

pub(crate) fn masque_startup_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_MASQUE_STARTUP_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(if crate::masque::patient() { 30 } else { 15 });
    std::time::Duration::from_secs(secs)
}

pub(crate) async fn hunt_masque_peer(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    avoid: &HashSet<IpAddr>,
) -> Result<SocketAddr> {
    hunt_masque_peer_with_sni(identity, mode_str, ip, avoid, &quic::masque_sni()?).await
}

/// `hunt_masque_peer` with the server name given, so that the SNI selection (`sni_probe::ensure_sni`)
/// can scan with its best guess before any name is resolved, without touching process-wide state.
pub(crate) async fn hunt_masque_peer_with_sni(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    avoid: &HashSet<IpAddr>,
    sni: &str,
) -> Result<SocketAddr> {
    log::info!(
        "[*] hunting for a working MASQUE gateway (deep connect-ip + data-plane verification)"
    );
    let mode = prober::ScanMode::parse(mode_str);
    let probe = prober::MasqueProbe {
        sni: sni.to_string(),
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

    let best = prober::hunt_best_gateway_avoiding(&probe, mode, avoid).await?;
    log::info!(
        "[+] selected MASQUE gateway {}:{} (rtt {:?})",
        best.ip,
        best.port,
        best.rtt
    );
    Ok(SocketAddr::new(best.ip, best.port))
}

pub(crate) fn masque_carrier() -> &'static str {
    if masque_h2::enabled() {
        lastconn::CARRIER_MASQUE_H2
    } else {
        lastconn::CARRIER_MASQUE_H3
    }
}

/// How long `quick_verify_masque_peer` waits for the gateway to answer.
const QUICK_VERIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A full connect-ip check of `peer` with the server name the active mode gives
/// (`quic::masque_sni()`). The check itself is `quick_verify_masque_peer_with`.
pub(crate) async fn quick_verify_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
) -> bool {
    let sni = match quic::masque_sni() {
        Ok(sni) => sni,
        Err(e) => {
            log::warn!("[-] {e}");
            return false;
        }
    };
    quick_verify_masque_peer_with(identity, peer, ech, noize, &sni, QUICK_VERIFY_TIMEOUT).await
}

/// The check of `quick_verify_masque_peer` with the server name and the time given. It reads no
/// process-wide state for the name, so several of these can run at once with different names
/// (the SNI probing of `sni_probe` does).
pub(crate) async fn quick_verify_masque_peer_with(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    sni: &str,
    timeout: std::time::Duration,
) -> bool {
    let vp = quic::VerifyParams {
        peer,
        sni: sni.to_string(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: identity.cert_pem.clone(),
        key_pem: identity.key_pem.clone(),
        ech_config_list: ech.clone(),
        noize,
        timeout,
        local_ipv4: parse_local_v4(&identity.ipv4),
    };

    if masque_h2::enabled() {
        let cfg = masque_h2::H2TunnelConfig {
            peer: masque_h2::h2_peer(peer),
            sni: sni.to_string(),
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
        return masque_h2::verify_h2(&cfg, timeout).await.is_ok();
    }

    quic::verify_masque(&vp).await.is_ok()
}

pub(crate) fn pinned_peer() -> Option<String> {
    crate::settings::var("AETHER_PEER").ok()
}

/// How many gateways one connect attempt races at most (`AETHER_MASQUE_RACE`, 1 to 6).
fn race_width() -> usize {
    crate::settings::var("AETHER_MASQUE_RACE")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, 6))
        .unwrap_or(3)
}

/// The gap between the starts of two raced attempts (`AETHER_MASQUE_HEDGE_MS`, 100 to 10000).
/// The first gateway starts at once; if it has not come up when the gap is over, the next one
/// starts too, and so on. Whichever tunnel validates its data plane first wins.
fn hedge_step() -> std::time::Duration {
    let ms = crate::settings::var("AETHER_MASQUE_HEDGE_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(100, 10_000))
        .unwrap_or(1_500);
    let step = std::time::Duration::from_millis(ms);
    if crate::masque::patient() {
        step * 2
    } else {
        step
    }
}

/// A gateway whose tunnel did not come up (or died at once) is left out of the cached ring and
/// of the scans for this long.
const EARLY_FAIL_REST: std::time::Duration = std::time::Duration::from_secs(120);

/// A tunnel that ended sooner than this after it was validated says the gateway is flaky: it is
/// not tried first on the next cycle.
const HEALTHY_SESSION: std::time::Duration = std::time::Duration::from_secs(20);

/// A tunnel that stayed up this long shows the network is good: the timeouts go back to fast.
const LONG_SESSION: std::time::Duration = std::time::Duration::from_secs(300);

/// Starts `attempt(peer)` for each of `peers`, the first now and the others `step` apart, and
/// gives back the first that succeeds. The attempts still running are dropped at that moment.
/// When all fail: the peers that failed and the last error.
async fn race_first<T, E, F, Fut>(
    peers: &[SocketAddr],
    step: std::time::Duration,
    attempt: F,
) -> std::result::Result<(SocketAddr, T), (Vec<SocketAddr>, Option<E>)>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
{
    use futures::stream::{FuturesUnordered, StreamExt};

    let attempt = &attempt;
    let mut pending = FuturesUnordered::new();
    for (i, &peer) in peers.iter().enumerate() {
        pending.push(async move {
            if i > 0 {
                tokio::time::sleep(step * (i as u32)).await;
            }
            (peer, attempt(peer).await)
        });
    }

    let mut failed = Vec::new();
    let mut last_error = None;
    while let Some((peer, result)) = pending.next().await {
        match result {
            Ok(up) => return Ok((peer, up)),
            Err(e) => {
                failed.push(peer);
                last_error = Some(e);
            }
        }
    }
    Err((failed, last_error))
}

/// `race_first` over real MASQUE tunnels: each attempt is a full `establish_masque` (handshake,
/// CONNECT-IP and the data-plane check), so the winner is already a working tunnel and no
/// separate "verify the gateway first" step is needed.
async fn race_establish(
    identity: &account::Identity,
    peers: &[SocketAddr],
) -> std::result::Result<(SocketAddr, MasqueHop), (Vec<SocketAddr>, AetherError)> {
    let h2 = masque_h2::enabled();
    let ech = tls::session_ech();
    let noize = noize_config();
    let startup = masque_startup_timeout();
    let mtu = masque_tunnel_mtu();
    log::info!(
        "[*] connecting to {} gateway(s), {:?} apart, first tunnel that carries data wins",
        peers.len(),
        hedge_step()
    );
    race_first(peers, hedge_step(), |peer| {
        let ech = ech.clone();
        let noize = noize.clone();
        async move {
            let dial = if h2 { masque_h2::h2_peer(peer) } else { peer };
            let attempt = establish_masque(
                identity,
                Hop {
                    peer: dial,
                    ech,
                    noize,
                    h2,
                    mtu,
                    datagram: quic::MAX_DATAGRAM_SIZE,
                    version_bait: true,
                    startup,
                    label: "masque",
                },
            )
            .await;
            if let Err(e) = &attempt {
                log::warn!("[-] gateway {peer} did not come up: {e}");
            }
            attempt
        }
    })
    .await
    .map_err(|(failed, last)| {
        let err = last.unwrap_or_else(|| AetherError::Other("no gateway to connect to".into()));
        (failed, err)
    })
}

/// What one pass of the connect loop came to.
struct Raced {
    /// The gateway whose tunnel came up, if any.
    winner: Option<SocketAddr>,
    /// The gateways that did not come up.
    failed: Vec<SocketAddr>,
    /// How the session ended (or why no tunnel came up).
    ended: Result<()>,
    /// When the winner's tunnel was validated.
    up_since: Option<Instant>,
}

/// Races `peers`, remembers the winner in `lastconn_path` (only now that its tunnel is proven,
/// not before), and serves the tunnel until it ends.
async fn run_masque_raced(
    identity: &account::Identity,
    peers: &[SocketAddr],
    listeners: &Listeners,
    lastconn_path: &str,
    remember: bool,
) -> Raced {
    let (peer, hop) = match race_establish(identity, peers).await {
        Ok(up) => up,
        Err((failed, err)) => {
            return Raced {
                winner: None,
                failed,
                ended: Err(err),
                up_since: None,
            }
        }
    };
    log::info!("[+] using cloudflare edge {peer}");
    if remember {
        lastconn::save(
            lastconn_path,
            &peer.to_string(),
            &noize_profile(),
            masque_carrier(),
        );
    }
    let up_since = Instant::now();
    let ended = serve_established(hop, listeners).await;
    Raced {
        winner: Some(peer),
        failed: Vec::new(),
        ended,
        up_since: Some(up_since),
    }
}

pub(crate) async fn run_masque(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
    gool_inner: Option<String>,
) -> Result<()> {
    let forced = pinned_peer();

    // Auto SNI: resolve the server name ONCE, before the first check that depends on it. With a
    // cached, healthy name this is instant (see `ensure_sni`).
    let mut scan_choice: Option<(String, prober::IpScan)> = None;
    match forced.as_deref().map(str::parse::<SocketAddr>) {
        None => ensure_sni_or_default(&identity, &lastconn_path, None, &mut scan_choice, "").await,
        Some(Ok(peer)) => {
            ensure_sni_or_default(&identity, &lastconn_path, Some(peer), &mut scan_choice, "").await
        }
        Some(Err(_)) => {} // the loop below reports the bad peer
    }

    let mut strikes = GatewayStrikes::default();

    // The endpoint an organization assigned is tried first, unverified: the race proves it.
    let mut assigned_first: Option<SocketAddr> = None;
    if forced.is_none() {
        if let Some(assigned) = team_endpoint() {
            log::info!("[*] the organization assigned the endpoint {assigned}; trying it first");
            assigned_first = Some(assigned);
        }
    }

    // Whether the remembered gateways are used for connecting. They are not verified first any
    // more: they go straight into the race.
    let mut use_ring = false;
    if forced.is_none() && assigned_first.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            let ring = lastconn::usable_peers(&cached, masque_carrier());
            if !ring.is_empty() && want_quick_reconnect(&cached).await {
                use_ring = true;
            }
        }
    }

    let (mode_str, ip) = if forced.is_some() || assigned_first.is_some() || use_ring {
        scan_settings_from_env()
    } else if let Some(choice) = scan_choice.take() {
        choice
    } else {
        let mode_str = select_scan_mode_str("").await;
        let ip = select_ip_version().await;
        (mode_str, ip)
    };

    let mut last_good_peer: Option<SocketAddr> = None;
    let mut sni_watch = SniWatch::default(); // server-name failures; NOT the gateway strikes
    let forced_addr = forced.as_deref().and_then(|p| p.parse::<SocketAddr>().ok());

    loop {
        // Between sessions: re-test the name after repeated handshake failures, or resolve it
        // if nothing is resolved yet. Never prompts: the scan settings are the ones chosen above.
        let mut scan_slot = Some((mode_str.clone(), ip));
        sni_watch
            .before_cycle(&identity, &lastconn_path, forced_addr, &mut scan_slot, "")
            .await;

        if forced.is_none() {
            if let Some(peer) = strikes.give_up(Instant::now(), MASQUE_GATEWAY_REST) {
                log::warn!(
                    "[-] gateway {peer} failed {MASQUE_GATEWAY_STRIKES} times in a row; leaving it out of the scans for {:?}",
                    MASQUE_GATEWAY_REST
                );
                last_good_peer = None;
            }
        }

        // ---- The gateways of this pass, best first.
        let resting = strikes.left_out(Instant::now());
        let mut candidates: Vec<SocketAddr> = Vec::new();
        if let Some(peer) = assigned_first.take() {
            candidates.push(peer);
        }
        match &forced {
            Some(p) => match p.parse::<SocketAddr>() {
                Ok(peer) => {
                    log::info!("[+] using forced peer {peer} (probe skipped)");
                    candidates.push(peer);
                }
                Err(_) => return Err(AetherError::from(TunnelError::BadPeer(p.to_string()))),
            },
            None if use_ring => {
                if let Some(cached) = lastconn::load(&lastconn_path) {
                    let mut ring = lastconn::usable_peers(&cached, masque_carrier());
                    ring.retain(|p| !resting.contains(&p.ip()));
                    if let Some(good) = last_good_peer.filter(|g| !resting.contains(&g.ip())) {
                        ring.retain(|p| *p != good);
                        ring.insert(0, good);
                    }
                    for peer in ring {
                        if candidates.len() < race_width() && !candidates.contains(&peer) {
                            candidates.push(peer);
                        }
                    }
                }
            }
            None => {}
        }

        if candidates.is_empty() {
            match hunt_masque_peer(&identity, &mode_str, ip, &resting).await {
                Ok(peer) => candidates.push(peer),
                Err(e) => {
                    log::warn!("[-] no usable MASQUE gateway found: {e}; rescanning shortly");
                    tokio::time::sleep(masque_reconnect_delay()).await;
                    continue;
                }
            }
        }

        // An untested IPv6 name is tested once on this IPv4 gateway (no-op otherwise; a forced
        // peer is tested on, never replaced).
        sni_watch
            .peer_chosen(&identity, &lastconn_path, candidates[0])
            .await;

        // ---- Connect: race the gateways, serve the winner.
        let started = Instant::now();
        let raced = match &gool_inner {
            Some(path) => {
                // The warp-in-warp hop dials one gateway.
                let peer = candidates[0];
                if forced.is_none() {
                    lastconn::save(
                        &lastconn_path,
                        &peer.to_string(),
                        &noize_profile(),
                        masque_carrier(),
                    );
                }
                let up_since = Instant::now();
                let ended =
                    run_gool_tunnel(&identity, peer, tls::session_ech(), &listeners, path).await;
                Raced {
                    winner: Some(peer),
                    failed: Vec::new(),
                    ended,
                    up_since: Some(up_since),
                }
            }
            None => {
                run_masque_raced(
                    &identity,
                    &candidates,
                    &listeners,
                    &lastconn_path,
                    forced.is_none(),
                )
                .await
            }
        };

        let Raced {
            winner,
            failed,
            ended,
            up_since,
        } = raced;
        match winner {
            Some(peer) => {
                use_ring = true;
                last_good_peer = Some(peer);
                strikes.using(peer);
                let lasted = up_since.map_or_else(|| started.elapsed(), |t| t.elapsed());
                strikes.ended(lasted);
                let health_failed =
                    matches!(&ended, Err(e) if e.to_string().contains(HEALTH_FAILED));
                if forced.is_none() && lasted < HEALTHY_SESSION {
                    // It came up and died almost at once: not the first choice next time, and
                    // the network may be weak, so the timeouts grow.
                    strikes.rest_now(&[peer], Instant::now(), EARLY_FAIL_REST);
                    last_good_peer = None;
                    crate::masque::set_patient(true);
                } else if lasted >= LONG_SESSION {
                    // A long healthy session: the network is fine, go back to the fast timeouts.
                    crate::masque::set_patient(false);
                }
                if forced.is_none() && health_failed {
                    // Connected but carrying nothing: leave this gateway out for a while.
                    strikes.rest_now(&[peer], Instant::now(), EARLY_FAIL_REST);
                    last_good_peer = None;
                }
                sni_watch.session_ended(&lastconn_path, peer, &ended, lasted);
            }
            None => {
                if forced.is_none() {
                    if !crate::masque::patient() {
                        // A weak network looks like this too: try the same gateways once more
                        // with longer timeouts before leaving them out.
                        crate::masque::set_patient(true);
                        if crate::masque::patient() {
                            log::warn!(
                                "[-] no gateway came up in time; trying again with longer timeouts"
                            );
                        } else {
                            strikes.rest_now(&failed, Instant::now(), EARLY_FAIL_REST);
                        }
                    } else {
                        strikes.rest_now(&failed, Instant::now(), EARLY_FAIL_REST);
                    }
                }
                last_good_peer = None;
                sni_watch.session_ended(&lastconn_path, candidates[0], &ended, started.elapsed());
            }
        }
        match ended {
            Ok(()) => log::warn!("[-] MASQUE tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] MASQUE tunnel ended: {e}; reconnecting"),
        }

        // After a tunnel that was up, a short pause; after a failed race the next pass starts
        // at once with the other gateways (the failed ones now rest).
        if winner.is_some() || forced.is_some() {
            tokio::time::sleep(masque_reconnect_delay()).await;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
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

    /// `peers` did not come up (or died at once): leave them out of the ring and of the scans
    /// for `rest`, without waiting for a second strike.
    fn rest_now(&mut self, peers: &[SocketAddr], now: Instant, rest: std::time::Duration) {
        for peer in peers {
            self.resting.insert(peer.ip(), now + rest);
            if self.current.map(|c| c.ip()) == Some(peer.ip()) {
                self.current = None;
                self.in_a_row = 0;
            }
        }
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
    pub(crate) version_bait: bool,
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
        version_bait,
        startup,
        label,
    } = hop;
    let sni = quic::masque_sni()?;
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
            version_bait,
        };
        log::info!(
            "[+] [{label}] MASQUE transport: HTTP/3 (QUIC) to {peer} (inner mtu {mtu}, datagram {})",
            cfg.datagram_budget()
        );
        tokio::spawn(quic::run(cfg, internals, Some(addr_tx), Some(ready_tx)))
    };
    guard.push(tunnel_task.abort_handle());

    let startup_timeout = startup;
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

pub(crate) async fn run_masque_tunnel(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
    listeners: &Listeners,
) -> Result<()> {
    let h2 = masque_h2::enabled();
    let dial = if h2 { masque_h2::h2_peer(peer) } else { peer };

    let hop = establish_masque(
        identity,
        Hop {
            peer: dial,
            ech,
            noize,
            h2,
            mtu: masque_tunnel_mtu(),
            datagram: quic::MAX_DATAGRAM_SIZE,
            version_bait: true,
            startup: masque_startup_timeout(),
            label: "masque",
        },
    )
    .await?;

    serve_established(hop, listeners).await
}

/// Text in the error of a tunnel that was closed because its data plane stopped carrying
/// traffic; the connect loop looks for it to rest the gateway at once.
const HEALTH_FAILED: &str = "data plane stopped carrying traffic";

/// `AETHER_HEALTH_CHECK`: watch a running tunnel with a small HTTP probe. On unless the variable
/// says `0`, `false`, `off` or `no`.
fn health_check_enabled() -> bool {
    !matches!(
        crate::settings::var("AETHER_HEALTH_CHECK")
            .ok()
            .as_deref()
            .map(|v| v.trim().to_lowercase())
            .as_deref(),
        Some("0") | Some("false") | Some("off") | Some("no")
    )
}

/// `AETHER_HEALTH_INTERVAL_SECS`: gap between two probes (1 to 300, default 8).
fn health_interval() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_HEALTH_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(1, 300))
        .unwrap_or(8);
    std::time::Duration::from_secs(secs)
}

/// `AETHER_HEALTH_FAILURES`: failed probes in a row that close the tunnel (1 to 20, default 3).
fn health_failures() -> u32 {
    crate::settings::var("AETHER_HEALTH_FAILURES")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|v| v.clamp(1, 20))
        .unwrap_or(3)
}

/// How long one probe may take before it counts as failed.
const HEALTH_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Watches the data plane of a running tunnel. Some gateways pass the first data check and the
/// HTTP/2 keepalive but then stop carrying traffic: the proxy looks connected and nothing loads.
/// After `health_failures()` failed probes in a row this returns the reason, so the tunnel is
/// closed and the connect loop moves on to another gateway. Never returns while the tunnel is
/// healthy (or when the check is off).
async fn tunnel_health_guard(stack: &netstack::StackHandle) -> AetherError {
    if !health_check_enabled() {
        return std::future::pending().await;
    }
    let every = health_interval();
    let limit = health_failures();
    let mut failed = 0u32;
    loop {
        tokio::time::sleep(every).await;
        let probe =
            tokio::time::timeout(HEALTH_PROBE_TIMEOUT, crate::tunnelping::stack_probe(stack));
        match probe.await {
            Ok(Ok(_)) => {
                if failed > 0 {
                    log::info!("[+] tunnel health check passed again");
                }
                failed = 0;
            }
            Ok(Err(e)) => {
                failed += 1;
                log::warn!("[-] tunnel health check failed ({failed}/{limit}): {e}");
            }
            Err(_) => {
                failed += 1;
                log::warn!("[-] tunnel health check timed out ({failed}/{limit})");
            }
        }
        if failed >= limit {
            return AetherError::from(TunnelError::Exited(format!(
                "{HEALTH_FAILED} ({failed} probes in a row)"
            )));
        }
    }
}

/// Serves a tunnel that `establish_masque` brought up until it ends.
async fn serve_established(mut hop: MasqueHop, listeners: &Listeners) -> Result<()> {
    let policy = exitloc::Policy::from_env();
    exitloc::settle(&hop.stack, &policy, "masque").await?;

    let tunnel_result = tokio::select! {
        result = &mut hop.exit => result,
        reason = exit_policy_guard(&hop.stack, &policy) => return Err(reason),
        reason = tunnel_health_guard(&hop.stack) => return Err(reason),
        never = listeners.serve(&hop.stack) => match never {},
    };

    match tunnel_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(AetherError::from(TunnelError::Exited(e.to_string()))),
        Err(e) => Err(AetherError::from(TunnelError::Join(e.to_string()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modes::{H2_TUNNEL_MTU, TUNNEL_MTU, TUNNEL_STAYED_UP};
    use crate::upstream;

    const SOON: std::time::Duration = std::time::Duration::from_secs(10);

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

    fn gateway(last: u8) -> SocketAddr {
        format!("162.159.198.{last}:443").parse().unwrap()
    }

    #[tokio::test]
    async fn the_race_takes_the_first_gateway_that_comes_up_and_drops_the_slow_one() {
        let (slow, fast) = (gateway(1), gateway(2));
        let began = std::time::Instant::now();
        let won = race_first(
            &[slow, fast],
            std::time::Duration::from_millis(50),
            |peer| async move {
                if peer == slow {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    Ok::<&str, String>("slow")
                } else {
                    Ok("fast")
                }
            },
        )
        .await;
        assert_eq!(won.ok(), Some((fast, "fast")));
        assert!(
            began.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            began.elapsed()
        );
    }

    #[tokio::test]
    async fn a_gateway_that_comes_up_at_once_starts_no_other_attempt() {
        let (first, second) = (gateway(1), gateway(2));
        let tried = std::sync::Mutex::new(Vec::new());
        let won = race_first(
            &[first, second],
            std::time::Duration::from_secs(10),
            |peer| {
                tried.lock().unwrap().push(peer);
                async move { Ok::<(), String>(()) }
            },
        )
        .await;
        assert_eq!(won.ok().map(|(peer, _)| peer), Some(first));
        // The second attempt is only created, never polled past its delay.
        assert!(tried.lock().unwrap().len() <= 2);
    }

    #[tokio::test]
    async fn a_gateway_that_fails_is_skipped_and_the_next_one_wins() {
        let (bad, good) = (gateway(1), gateway(2));
        let won = race_first(
            &[bad, good],
            std::time::Duration::from_millis(20),
            |peer| async move {
                if peer == bad {
                    Err("refused".to_string())
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    Ok(7u8)
                }
            },
        )
        .await;
        assert_eq!(won.ok(), Some((good, 7)));
    }

    #[tokio::test]
    async fn when_every_gateway_fails_all_are_named_with_the_last_error() {
        let (a, b) = (gateway(1), gateway(2));
        let lost = race_first(
            &[a, b],
            std::time::Duration::from_millis(10),
            |peer| async move { Err::<(), String>(format!("{peer} refused")) },
        )
        .await;
        let (mut failed, error) = lost.err().expect("nothing came up");
        failed.sort();
        assert_eq!(failed, vec![a, b]);
        assert!(error.expect("an error").ends_with("refused"));
    }

    #[test]
    fn a_gateway_that_did_not_come_up_rests_at_once_and_comes_back_later() {
        let bad = gateway(1);
        let now = Instant::now();
        let rest = std::time::Duration::from_secs(120);
        let mut strikes = GatewayStrikes::default();
        strikes.using(bad);
        strikes.rest_now(&[bad], now, rest);
        assert!(strikes.left_out(now).contains(&bad.ip()));
        assert_eq!(strikes.current, None);
        assert!(strikes.left_out(now + rest).is_empty());
    }

    #[test]
    fn the_fast_connect_defaults() {
        crate::masque::set_patient(false);
        assert_eq!(
            crate::masque::validation_timeout(),
            std::time::Duration::from_secs(10)
        );
        crate::masque::set_patient(true);
        assert_eq!(
            crate::masque::validation_timeout(),
            std::time::Duration::from_secs(20)
        );
        assert_eq!(masque_startup_timeout(), std::time::Duration::from_secs(30));
        assert_eq!(hedge_step(), std::time::Duration::from_millis(3_000));
        crate::masque::set_patient(false);
        assert!(health_check_enabled());
        assert_eq!(health_interval(), std::time::Duration::from_secs(8));
        assert_eq!(health_failures(), 3);
        assert_eq!(race_width(), 3);
        assert_eq!(hedge_step(), std::time::Duration::from_millis(1_500));
        assert!(masque_reconnect_delay() <= std::time::Duration::from_secs(1));
        assert!(masque_startup_timeout() <= std::time::Duration::from_secs(15));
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

        // (--masque-sni, the name auto mode resolved before the handshake, the name sent).
        // The resolved name is the one auto sends and the one base and a manual name ignore.
        for (option, resolved, sni) in [
            // None given is auto: before any testing, the top candidate.
            (None, None, "chatgpt.com"),
            (Some("auto"), None, "chatgpt.com"),
            (Some("auto"), Some("discord.com"), "discord.com"),
            (Some("base"), None, "www.cloudflare.com"),
            (Some("base"), Some("discord.com"), "www.cloudflare.com"),
            (Some("front.example.test"), None, "front.example.test"),
            (
                Some("front.example.test"),
                Some("discord.com"),
                "front.example.test",
            ),
            (Some(consts::CONNECT_SNI), None, consts::CONNECT_SNI),
        ] {
            match option {
                Some(name) => crate::settings::set("AETHER_MASQUE_SNI", name),
                None => crate::settings::remove("AETHER_MASQUE_SNI"),
            }
            match resolved {
                Some(name) => crate::sni::set_resolved(name.to_string()),
                None => crate::sni::clear_resolved(),
            }
            for h2 in [false, true] {
                if h2 {
                    crate::settings::set("AETHER_MASQUE_HTTP2", "1");
                } else {
                    crate::settings::remove("AETHER_MASQUE_HTTP2");
                }
                for tunnel in [false, true] {
                    let case = format!(
                        "--masque-sni {option:?}, resolved {resolved:?}, h2 {h2}, tunnel {tunnel}"
                    );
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
                                    version_bait: false,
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
                    version_bait: false,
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
