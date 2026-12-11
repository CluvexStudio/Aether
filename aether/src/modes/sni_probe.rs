//! The engine of `--masque-sni auto`: tests server names against ONE given MASQUE gateway.
//!
//! The engine itself decides nothing about which gateway to test on; `ensure_sni` (bottom of this
//! file) does, and is called at connect time by `run_masque` and `run_mim`, and again between sessions by the reconnect hook (`SniWatch`). Every probe is `quick_verify_masque_peer_with`: the real connect-ip
//! check over HTTP/2 or HTTP/3, with the name passed in, so no process-wide name is touched while
//! probes run side by side, and `--fragment` (which lives in the H2 stream) is respected.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use super::masque::{
    hunt_masque_peer_with_sni, masque_carrier, quick_verify_masque_peer_with,
};
use super::{noize_config, team_endpoint, TunnelError};
use crate::error::{AetherError, Result};
use crate::prompt::{select_ip_version, select_scan_mode_str};
use crate::{account, lastconn, noize, prober, sni, tls};

/// How long the cached name gets to prove itself before the full test starts.
const CACHED_TIMEOUT: Duration = Duration::from_secs(3);

// ---------------------------------------------------------------------------------------------
// Racer
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Limits {
    /// At most this many probes in flight.
    pub parallel: usize,
    /// The time one probe gets; a probe that takes longer counts as failed.
    pub per_probe: Duration,
    /// The time the whole race gets; the probes still running then are dropped.
    pub global_cap: Duration,
    /// After the first working probe, how long to wait for the ones already running.
    pub grace_after_first: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            parallel: 6,
            per_probe: Duration::from_millis(2500),
            global_cap: Duration::from_secs(4),
            grace_after_first: Duration::from_millis(250),
        }
    }
}

/// Probes `candidates` (best first) with `probe`, at most `limits.parallel` at a time, and gives
/// back the probes that finished, in candidate order (ok or not).
///
/// - A probe is cut off after `limits.per_probe` and counts as failed.
/// - Once one probe works, no new probe starts; the running ones get `grace_after_first` more.
/// - The whole call ends after `limits.global_cap` at the latest. A probe still running at the
///   end is aborted and has no entry in the result.
/// - A probe that panics is a failed probe, not a panic of the caller.
pub async fn race<F, Fut>(candidates: Vec<String>, limits: &Limits, probe: F) -> Vec<sni::Probe>
where
    F: Fn(String) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    let parallel = limits.parallel.max(1);
    let deadline = Instant::now() + limits.global_cap;
    let mut pending = candidates.into_iter().enumerate();
    let mut set: JoinSet<sni::Probe> = JoinSet::new();
    // What a running task is, by its id, so that a panic can still be put under its name.
    let mut running: HashMap<tokio::task::Id, (usize, String)> = HashMap::new();
    let mut finished: Vec<(usize, sni::Probe)> = Vec::new();
    let mut stop_at: Option<Instant> = None;

    loop {
        // Refill the slots; once a name has worked nothing new starts.
        if stop_at.is_none() {
            while set.len() < parallel {
                let Some((index, name)) = pending.next() else {
                    break;
                };
                let probe = probe.clone();
                let per_probe = limits.per_probe;
                let task_name = name.clone();
                let handle = set.spawn(async move {
                    let started = Instant::now();
                    let ok = tokio::time::timeout(per_probe, probe(task_name.clone()))
                        .await
                        .unwrap_or(false);
                    sni::Probe {
                        sni: task_name,
                        ok,
                        latency: started.elapsed(),
                    }
                });
                running.insert(handle.id(), (index, name));
            }
        }
        if set.is_empty() {
            break;
        }

        let until = stop_at.map_or(deadline, |at| at.min(deadline));
        match tokio::time::timeout_at(until, set.join_next_with_id()).await {
            // The time is up (the cap, or the grace after the first success).
            Err(_) => break,
            Ok(None) => break,
            Ok(Some(Ok((id, done)))) => {
                if let Some((index, _)) = running.remove(&id) {
                    if done.ok && stop_at.is_none() {
                        stop_at = Some(Instant::now() + limits.grace_after_first);
                    }
                    finished.push((index, done));
                }
            }
            Ok(Some(Err(error))) => {
                // A panicked (or cancelled) probe: a failed one.
                if let Some((index, name)) = running.remove(&error.id()) {
                    log::debug!("[sni] probe of {name} ended abnormally: {error}");
                    finished.push((
                        index,
                        sni::Probe {
                            sni: name,
                            ok: false,
                            latency: limits.per_probe,
                        },
                    ));
                }
            }
        }
    }

    // The probes still running are of no use any more.
    set.abort_all();
    drop(set);

    finished.sort_by_key(|(index, _)| *index);
    finished.into_iter().map(|(_, probe)| probe).collect()
}

// ---------------------------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------------------------

/// No name of the list passed the check on the gateway.
#[derive(Debug, Clone)]
pub struct NoSniWorks {
    pub tested: Vec<String>,
}

impl fmt::Display for NoSniWorks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "no server name passed the MASQUE check on this gateway (tested: {})",
            self.tested.join(", ")
        )
    }
}

impl std::error::Error for NoSniWorks {}

impl From<NoSniWorks> for AetherError {
    fn from(error: NoSniWorks) -> Self {
        AetherError::Other(error.to_string())
    }
}

/// The address family of `peer`, as the cache keys it.
pub fn family_of(peer: &SocketAddr) -> &'static str {
    if peer.is_ipv4() {
        sni::FAMILY_V4
    } else {
        sni::FAMILY_V6
    }
}

fn millis(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

/// Finds the server name that works on `peer` (auto mode) and puts it in the process-wide state
/// (`sni::set_resolved`).
///
/// 1. The cached name for (`carrier`, `family`), unless it has failed twice: one check, 3 s.
/// 2. Otherwise, or if that check fails, every candidate, 4 at a time (`Limits::default()`).
///
/// Worst case of both steps together: 3 s + 6 s.
///
/// Nothing is ever guessed: if no name works the result is `Err`, and the caller decides (the
/// old fixed name is not tried silently).
///
/// What is cloned for the `'static` probe tasks: the `Identity` (once, into an `Arc`), and per
/// probe the `ech` key and the `NoizeConfig`.
pub async fn resolve_auto(
    identity: &account::Identity,
    peer: SocketAddr,
    carrier: &str,
    family: &str,
    cache_path: &str,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
) -> std::result::Result<String, NoSniWorks> {
    // Step 1: the cached name.
    let mut cached_name: Option<String> = None;
    let mut failed_just_now: Option<String> = None;
    if let Some(entry) = sni::load(cache_path, carrier, family) {
        if !sni::needs_full_retest(&entry) {
            let started = Instant::now();
            let ok = quick_verify_masque_peer_with(
                identity,
                peer,
                ech.clone(),
                noize.clone(),
                &entry.sni,
                CACHED_TIMEOUT,
            )
            .await;
            if ok {
                sni::log_using_cached(&entry.sni);
                sni::save_success(
                    cache_path,
                    carrier,
                    family,
                    &entry.sni,
                    millis(started.elapsed()),
                );
                sni::set_resolved(entry.sni.clone());
                return Ok(entry.sni);
            }
            let fails = sni::record_failure(cache_path, carrier, family);
            log::debug!("[sni] cached {} failed ({fails} in a row)", entry.sni);
            // It was just tried: the full test leaves it out.
            failed_just_now = Some(entry.sni.clone());
        }
        // Either it failed just now, or it failed on two connects already: test everything.
        sni::log_cached_failed();
        cached_name = Some(entry.sni);
    }

    // Step 2: every candidate, best first (a cached name that was not tried just now goes first).
    let mut names = sni::order_candidates(cached_name.as_deref(), &sni::candidates());
    if let Some(failed) = failed_just_now {
        names.retain(|name| !name.eq_ignore_ascii_case(&failed));
    }
    let limits = Limits::default();
    let per_probe = limits.per_probe;
    let identity = Arc::new(identity.clone());
    let all_names = names.clone();
    let results = race(names, &limits, move |name: String| {
        let identity = Arc::clone(&identity);
        let ech = ech.clone();
        let noize = noize.clone();
        async move {
            quick_verify_masque_peer_with(&identity, peer, ech, noize, &name, per_probe).await
        }
    })
    .await;

    // Step 3: the best one that worked.
    if let Some(best) = sni::pick_best(&results) {
        let name = best.sni.clone();
        let latency = best.latency;
        sni::save_success(cache_path, carrier, family, &name, millis(latency));
        sni::set_resolved(name.clone());
        sni::log_selected(&name, latency);
        return Ok(name);
    }

    // Step 4: none. The names that finished, or if none did (the cap) the ones that were given.
    let tested: Vec<String> = if results.is_empty() {
        all_names
    } else {
        results.into_iter().map(|probe| probe.sni).collect()
    };
    log::warn!(
        "[sni] no server name passed the MASQUE check on {peer} ({carrier}/{family}); tested: {}",
        tested.join(", ")
    );
    Err(NoSniWorks { tested })
}

// ---------------------------------------------------------------------------------------------
// ensure_sni: which gateway to test on, and when (connect time only)
// ---------------------------------------------------------------------------------------------

/// `AETHER_SNI_TRUST_CACHE`: use a cached, healthy name without testing it first. On unless
/// the variable says `0`, `false`, `off` or `no`.
fn trust_cached_name() -> bool {
    !matches!(
        crate::settings::var("AETHER_SNI_TRUST_CACHE")
            .ok()
            .as_deref()
            .map(|v| v.trim().to_lowercase())
            .as_deref(),
        Some("0") | Some("false") | Some("off") | Some("no")
    )
}

/// `AETHER_SNI_SECOND_GATEWAY`: test the names on a second gateway when the first one failed.
/// Off unless the variable says `1`, `true`, `on` or `yes`.
fn second_gateway_enabled() -> bool {
    matches!(
        crate::settings::var("AETHER_SNI_SECOND_GATEWAY")
            .ok()
            .as_deref()
            .map(|v| v.trim().to_lowercase())
            .as_deref(),
        Some("1") | Some("true") | Some("on") | Some("yes")
    )
}

/// The gateway the names are first tested on: the pinned one, else the organization's endpoint,
/// else the newest remembered one. `None` means a scan is needed. Pure.
fn first_test_peer(
    forced: Option<SocketAddr>,
    team: Option<SocketAddr>,
    ring: &[SocketAddr],
) -> Option<SocketAddr> {
    forced.or(team).or_else(|| ring.first().copied())
}

/// The second (and last) gateway to try: the first remembered one that is not on the same
/// address as `first`. `None` means a new scan is needed. Pure.
fn second_test_peer(first: SocketAddr, ring: &[SocketAddr]) -> Option<SocketAddr> {
    ring.iter().copied().find(|peer| peer.ip() != first.ip())
}

/// The error when both gateways were tried and no name worked. Pure.
fn both_failed(failures: &[(SocketAddr, Vec<String>)]) -> AetherError {
    let parts: Vec<String> = failures
        .iter()
        .map(|(peer, tested)| format!("{peer} (tested: {})", tested.join(", ")))
        .collect();
    AetherError::Other(format!(
        "auto SNI: no server name passed the MASQUE check on {}; \
         give one by hand with --masque-sni <domain>, or use --masque-sni base",
        parts.join(" and ")
    ))
}

/// The scan settings, asked for only once per run (and only when a scan is really needed).
async fn scan_choice(
    slot: &mut Option<(String, prober::IpScan)>,
    tip: &str,
) -> (String, prober::IpScan) {
    if let Some(choice) = slot.as_ref() {
        return choice.clone();
    }
    let mode_str = select_scan_mode_str(tip).await;
    let ip = select_ip_version().await;
    slot.insert((mode_str, ip)).clone()
}

/// Gateways remembered for the carrier that is running, newest first.
fn remembered_peers(lastconn_path: &str) -> Vec<SocketAddr> {
    lastconn::load(lastconn_path)
        .map(|cached| lastconn::usable_peers(&cached, masque_carrier()))
        .unwrap_or_default()
}

/// Makes sure the server name the MASQUE handshakes send is settled for this run (auto mode).
///
/// - Manual / Base mode, or a name already resolved in this run: returns `Ok` at once (nothing
///   logged; `lib.rs` logged the mode). Calling it again is harmless.
/// - Test gateway: `forced` -> `AETHER_TEAM_ENDPOINT` -> newest remembered gateway
///   (`lastconn`) -> otherwise one normal scan with the best-guess name (the cached IPv4 name,
///   else `sni::first_candidate()`). The test peer is not verified first: `resolve_auto` itself
///   is the check.
/// - IPv6 test gateway: no probing (censorship hits IPv4 only); the cached name for IPv6, else
///   the first candidate, is set and `Ok` is returned.
/// - IPv4: `resolve_auto`. If no name works, ONE more gateway (next remembered one, else one new
///   scan leaving the first out; never when the first was pinned) and then an error naming both
///   gateways and every tested name. At most 2 gateways, no loop.
/// - If no gateway to test on can be found at all (the scan fails), a warning is logged and
///   `Ok` is returned with nothing resolved: the name stays `sni::first_candidate()` and the
///   normal connect flow (and its retries) go on; the reconnect hook of part 3B-2 tests again.
///
/// `scan` holds the scan settings chosen by hand (asked here only if a scan is needed, then
/// handed back to the caller's own flow so the user is asked once); `scan_tip` is the hint shown
/// with that question.
///
/// Cost: only at connect time; the hot path (netstack, QUIC loops, h2 pump) is untouched.
pub(crate) async fn ensure_sni(
    identity: &account::Identity,
    lastconn_path: &str,
    forced: Option<SocketAddr>,
    scan: &mut Option<(String, prober::IpScan)>,
    scan_tip: &str,
) -> Result<()> {
    if sni::mode()? != sni::SniMode::Auto || sni::resolved().is_some() {
        return Ok(());
    }

    let carrier = masque_carrier();
    let cache_path = sni::cache_path_for(lastconn_path);

    // Fast path: a name that worked last time is used at once, untested. The tunnel's own
    // data-plane check proves it a moment later, and `SniWatch` tests every name again after
    // two handshake failures in a row. Testing it first cost 3-6 s on every connect, and on a
    // flaky gateway the test failed even though the name was fine.
    if trust_cached_name() && forced.is_none() {
        if let Some(entry) = sni::load(&cache_path, carrier, sni::FAMILY_V4) {
            if !sni::needs_full_retest(&entry) {
                sni::log_using_cached(&entry.sni);
                sni::set_resolved(entry.sni);
                return Ok(());
            }
        }
    }

    let ech = tls::session_ech();
    let noize = noize_config();
    let ring = remembered_peers(lastconn_path);
    // What a scan before any name is resolved sends.
    let best_guess = sni::load(&cache_path, carrier, sni::FAMILY_V4)
        .map(|entry| entry.sni)
        .unwrap_or_else(sni::first_candidate);

    let first = match first_test_peer(forced, team_endpoint().filter(|_| forced.is_none()), &ring) {
        Some(peer) => peer,
        None => {
            let (mode_str, ip) = scan_choice(scan, scan_tip).await;
            match hunt_masque_peer_with_sni(identity, &mode_str, ip, &HashSet::new(), &best_guess)
                .await
            {
                Ok(peer) => peer,
                Err(e) => {
                    log::warn!("[sni] no gateway to test the server names on yet: {e}");
                    return Ok(());
                }
            }
        }
    };

    let mut failures: Vec<(SocketAddr, Vec<String>)> = Vec::new();
    match test_on(identity, first, carrier, &cache_path, &ech, &noize).await {
        Ok(()) => return Ok(()),
        Err(no_works) => failures.push((first, no_works.tested)),
    }

    // One more gateway, unless the first was pinned by hand. Off by default: when every name
    // fails on one gateway it is nearly always the gateway, and a second round costs another
    // 4-6 s. The run goes on with the default name and tests again at the next reconnect.
    if forced.is_none() && second_gateway_enabled() {
        let second = match second_test_peer(first, &ring) {
            Some(peer) => Some(peer),
            None => {
                let (mode_str, ip) = scan_choice(scan, scan_tip).await;
                let avoid: HashSet<_> = std::iter::once(first.ip()).collect();
                hunt_masque_peer_with_sni(identity, &mode_str, ip, &avoid, &best_guess)
                    .await
                    .ok()
            }
        };
        if let Some(second) = second {
            log::info!("[sni] no name worked on {first}; trying {second}");
            match test_on(identity, second, carrier, &cache_path, &ech, &noize).await {
                Ok(()) => return Ok(()),
                Err(no_works) => failures.push((second, no_works.tested)),
            }
        }
    }

    Err(both_failed(&failures))
}

/// `ensure_sni` for connect time that never stops the run. When no name passes on the gateways
/// tried (a slow or lossy network can fail every probe) or there is no gateway to test on, the
/// run goes on with the name auto mode sends untested, `sni::first_candidate()`, and says so; the
/// reconnect hook (`SniWatch::before_cycle`) tests again at the next cycle. A name that cannot
/// pass is still visible: the handshake fails and the log says why.
pub(crate) async fn ensure_sni_or_default(
    identity: &account::Identity,
    lastconn_path: &str,
    forced: Option<SocketAddr>,
    scan: &mut Option<(String, prober::IpScan)>,
    scan_tip: &str,
) {
    if let Err(e) = ensure_sni(identity, lastconn_path, forced, scan, scan_tip).await {
        log::warn!(
            "[sni] {e}; carrying on with {} and testing again at the next reconnect",
            sni::first_candidate()
        );
    }
}

/// One gateway: IPv6 is not probed, IPv4 goes through `resolve_auto`.
async fn test_on(
    identity: &account::Identity,
    peer: SocketAddr,
    carrier: &str,
    cache_path: &str,
    ech: &Option<Vec<u8>>,
    noize: &noize::NoizeConfig,
) -> std::result::Result<(), NoSniWorks> {
    let family = family_of(&peer);
    if family == sni::FAMILY_V6 {
        let name = sni::load(cache_path, carrier, family)
            .map(|entry| entry.sni)
            .unwrap_or_else(sni::first_candidate);
        log::info!("[sni] mode: auto | gateway {peer} is IPv6, no test needed: using {name}");
        // Untested: the reconnect hook tests it once on the first IPv4 gateway (`peer_chosen`).
        sni::set_resolved_untested_v6(name);
        return Ok(());
    }
    resolve_auto(
        identity,
        peer,
        carrier,
        family,
        cache_path,
        ech.clone(),
        noize.clone(),
    )
    .await
    .map(|_| ())
}

/// Settles the server name for one gateway the API/FFI path (`api::scan`, `api::verify_endpoint`,
/// `api::connect`) is about to use. The CLI has `ensure_sni` for this; a client that drives the
/// core by calls has no `run_masque` loop to do it, so each call makes sure of it here.
///
/// - Manual / Base mode: nothing to do.
/// - A tested name is already resolved (or the untested IPv6 one and `peer` is IPv6 too): nothing
///   to do, so calling this before every step is cheap.
/// - Otherwise `test_on` runs: IPv6 sets the untested name without probing, IPv4 goes through
///   `resolve_auto` (cached name first, then the candidates) and caches the winner beside
///   `lastconn_path`.
///
/// `Err` means no name passed on this IPv4 gateway; the caller decides what that means for it.
pub(crate) async fn settle_for_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    lastconn_path: &str,
    ech: Option<Vec<u8>>,
    noize: noize::NoizeConfig,
) -> Result<()> {
    if sni::mode()? != sni::SniMode::Auto {
        return Ok(());
    }
    if sni::resolved().is_some() && (!sni::resolved_is_untested_v6() || peer.is_ipv6()) {
        return Ok(());
    }
    let cache_path = sni::cache_path_for(lastconn_path);
    test_on(identity, peer, masque_carrier(), &cache_path, &ech, &noize)
        .await
        .map_err(AetherError::from)
}

// ---------------------------------------------------------------------------------------------
// Reconnect hook (Part 3B-2)
// ---------------------------------------------------------------------------------------------

/// Whether `reason`, the text of the error a hop died with before its tunnel was validated, says
/// that a TLS handshake did not complete: the h2 carrier's `tls: h2 tls handshake: ..` and quiche's
/// `quic: TlsFail`. Other `tls:` texts (local config, certificate parsing) are not the name's fault.
fn is_handshake_reason(reason: &str) -> bool {
    reason.starts_with("tls: h2 tls handshake") || reason == "quic: TlsFail"
}

/// True when a session ended in the TLS handshake, before its tunnel was up.
/// `ExitedBeforeValidation`, `BadPeer`, `Cancelled`, and every error of an established tunnel
/// are NOT counted: they do not tell the name apart from a graceful close or a later drop.
pub(crate) fn failed_in_handshake(ended: &Result<()>) -> bool {
    matches!(
        ended,
        Err(AetherError::Tunnel(TunnelError::FailedBeforeValidation { reason, .. }))
            if is_handshake_reason(reason)
    )
}

/// True when a session died the way a blocked server name makes it die before the tunnel was
/// up: in the TLS handshake (`failed_in_handshake`, a reset or an alert), or by never answering
/// (`StartupTimeout`, a block that drops the packets). A timeout can also be packet loss or a
/// dead gateway, so it only counts toward `RETEST_AFTER_FAILS`; two in a row cost one new test,
/// which keeps a name that still works and finds another gateway if the first is the problem.
pub(crate) fn failed_on_name(ended: &Result<()>) -> bool {
    failed_in_handshake(ended)
        || matches!(
            ended,
            Err(AetherError::Tunnel(TunnelError::StartupTimeout { .. }))
        )
}

/// The server-name counter of one `run_masque` / `run_mim` loop. Its count lives in the SNI cache
/// file; it is separate from `GatewayStrikes` and `consecutive_fails`, which count gateways.
#[derive(Debug, Default)]
pub(crate) struct SniWatch {
    started: bool,
    retest: bool,
}

impl SniWatch {
    /// A session just ended with `ended` on `peer`, after `lasted`. Auto mode and IPv4 only.
    ///
    /// - A TLS handshake failure or a startup timeout counts against the cached name; after
    ///   `sni::RETEST_AFTER_FAILS` of them the next reconnect tests again.
    /// - A session that stayed up as long as `TUNNEL_STAYED_UP` (the bar the gateway counters use
    ///   too) proves the name, so the count restarts: only failures with no good session between
    ///   them are "in a row".
    /// - Anything else (a short session that did not die in the handshake) changes nothing.
    pub(crate) fn session_ended(
        &mut self,
        lastconn_path: &str,
        peer: SocketAddr,
        ended: &Result<()>,
        lasted: Duration,
    ) {
        if peer.is_ipv6() || !matches!(sni::mode(), Ok(sni::SniMode::Auto)) {
            return;
        }
        let cache_path = sni::cache_path_for(lastconn_path);
        if failed_on_name(ended) {
            let fails = sni::record_failure(&cache_path, masque_carrier(), family_of(&peer));
            if fails >= sni::RETEST_AFTER_FAILS {
                self.retest = true;
            }
        } else if lasted >= super::TUNNEL_STAYED_UP {
            sni::clear_failures(&cache_path, masque_carrier(), family_of(&peer));
            self.retest = false;
        }
    }

    /// Top of a loop cycle, between sessions (no tunnel is running). The first call does nothing:
    /// `ensure_sni` ran just before the loop. After that: forget the name if it failed too often,
    /// then `ensure_sni` (a no-op while a name is resolved, so it also covers "no peer found").
    /// An error is logged, never returned: the loop keeps going with the default name.
    pub(crate) async fn before_cycle(
        &mut self,
        identity: &account::Identity,
        lastconn_path: &str,
        forced: Option<SocketAddr>,
        scan: &mut Option<(String, prober::IpScan)>,
        scan_tip: &str,
    ) {
        if !std::mem::replace(&mut self.started, true) {
            return;
        }
        if std::mem::take(&mut self.retest) {
            log::warn!(
                "[sni] the server name failed {} handshakes in a row; testing the candidates again",
                sni::RETEST_AFTER_FAILS
            );
            sni::clear_resolved();
        }
        if let Err(e) = ensure_sni(identity, lastconn_path, forced, scan, scan_tip).await {
            log::warn!("[sni] {e}; carrying on with the default name");
        }
    }

    /// The gateway of this cycle is known, its tunnel is not started yet (between sessions).
    /// Only when the resolved name came from the IPv6 shortcut (untested) and `peer` is IPv4: run
    /// the full test once on `peer` (`resolve_auto`; a success replaces the name and removes the
    /// mark). One test per cycle, no loop; on failure the mark stays, so the next IPv4 gateway is
    /// tried instead. Manual / Base mode: nothing is ever marked, so this is a no-op.
    pub(crate) async fn peer_chosen(
        &mut self,
        identity: &account::Identity,
        lastconn_path: &str,
        peer: SocketAddr,
    ) {
        if peer.is_ipv6() || !sni::resolved_is_untested_v6() {
            return;
        }
        if !matches!(sni::mode(), Ok(sni::SniMode::Auto)) {
            return;
        }
        log::info!("[sni] the name was not tested (IPv6 gateway); testing it on {peer}");
        let cache_path = sni::cache_path_for(lastconn_path);
        if let Err(e) = test_on(
            identity,
            peer,
            masque_carrier(),
            &cache_path,
            &tls::session_ech(),
            &noize_config(),
        )
        .await
        {
            log::warn!("[sni] {e}; carrying on with the current name");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn the_test_gateway_goes_pinned_then_team_then_remembered() {
        let ring = [addr("1.1.1.1:443"), addr("1.0.0.1:443")];
        let team = Some(addr("2.2.2.2:443"));
        let forced = Some(addr("3.3.3.3:443"));
        assert_eq!(first_test_peer(forced, team, &ring), forced);
        assert_eq!(first_test_peer(None, team, &ring), team);
        assert_eq!(first_test_peer(None, None, &ring), Some(ring[0]));
        assert_eq!(first_test_peer(None, None, &[]), None);
    }

    #[test]
    fn the_second_gateway_is_another_address_of_the_ring() {
        let ring = [
            addr("1.1.1.1:443"),
            addr("1.1.1.1:2408"),
            addr("1.0.0.1:443"),
        ];
        assert_eq!(second_test_peer(ring[0], &ring), Some(ring[2]));
        assert_eq!(second_test_peer(ring[0], &ring[..2]), None);
        assert_eq!(second_test_peer(addr("9.9.9.9:443"), &ring), Some(ring[0]));
    }

    #[test]
    fn the_error_names_both_gateways_and_every_tested_name() {
        let error = both_failed(&[
            (addr("1.1.1.1:443"), names(&["a.test", "b.test"])),
            (addr("1.0.0.1:443"), names(&["c.test"])),
        ]);
        let text = error.detail();
        for part in ["1.1.1.1:443", "1.0.0.1:443", "a.test, b.test", "c.test", "--masque-sni"] {
            assert!(text.contains(part), "{text} lacks {part}");
        }
        let one = both_failed(&[(addr("1.1.1.1:443"), names(&["a.test"]))]);
        assert!(!one.detail().contains(" and "));
    }

    // tokio's `test-util` is not enabled, so these run on real (short) times.
    fn quick_limits() -> Limits {
        Limits {
            parallel: 4,
            per_probe: Duration::from_millis(500),
            global_cap: Duration::from_secs(3),
            grace_after_first: Duration::from_millis(300),
        }
    }

    #[test]
    fn the_default_limits_are_the_agreed_ones() {
        let limits = Limits::default();
        assert_eq!(limits.parallel, 4);
        assert_eq!(limits.per_probe, Duration::from_millis(3000));
        assert_eq!(limits.global_cap, Duration::from_secs(6));
        assert_eq!(limits.grace_after_first, Duration::from_millis(250));
    }

    #[test]
    fn the_family_follows_the_address() {
        let v4: SocketAddr = "162.159.198.1:443".parse().expect("an address");
        let v6: SocketAddr = "[2606:4700:103::1]:443".parse().expect("an address");
        assert_eq!(family_of(&v4), sni::FAMILY_V4);
        assert_eq!(family_of(&v6), sni::FAMILY_V6);
    }

    #[test]
    fn no_sni_works_lists_the_tested_names_and_becomes_an_aether_error() {
        let error = NoSniWorks {
            tested: names(&["a.test", "b.test"]),
        };
        assert!(error.to_string().contains("a.test, b.test"));
        let converted: AetherError = error.into();
        assert!(converted.detail().contains("a.test, b.test"));
    }

    #[tokio::test]
    async fn the_fastest_working_name_is_picked() {
        let delays: HashMap<&'static str, u64> =
            HashMap::from([("slow.test", 120), ("fast.test", 20), ("mid.test", 60)]);
        let results = race(
            names(&["slow.test", "fast.test", "mid.test"]),
            &quick_limits(),
            move |name: String| {
                let delay = delays.get(name.as_str()).copied().unwrap_or(10);
                async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    true
                }
            },
        )
        .await;
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|p| p.ok));
        let best = sni::pick_best(&results).expect("one worked");
        assert_eq!(best.sni, "fast.test");
    }

    #[tokio::test]
    async fn the_results_come_in_candidate_order_so_a_tie_goes_to_the_better_name() {
        let results = race(
            names(&["first.test", "second.test", "third.test"]),
            &quick_limits(),
            |_name: String| async { true },
        )
        .await;
        let order: Vec<&str> = results.iter().map(|p| p.sni.as_str()).collect();
        assert_eq!(order, ["first.test", "second.test", "third.test"]);
        // With the same latency the first of the list wins.
        let tied: Vec<sni::Probe> = results
            .into_iter()
            .map(|mut p| {
                p.latency = Duration::from_millis(100);
                p
            })
            .collect();
        assert_eq!(
            sni::pick_best(&tied).map(|p| p.sni.as_str()),
            Some("first.test")
        );
    }

    #[tokio::test]
    async fn never_more_than_the_limit_runs_at_once() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let candidates: Vec<String> = (0..12).map(|i| format!("n{i}.test")).collect();
        let results = {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            race(candidates, &quick_limits(), move |_name: String| {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    // All fail, so the race has no early exit and runs through the list.
                    false
                }
            })
            .await
        };
        assert_eq!(results.len(), 12);
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak <= 4, "peak {peak}");
        assert!(peak > 1, "the probes ran one after the other: peak {peak}");
    }

    #[tokio::test]
    async fn the_race_ends_shortly_after_the_first_success() {
        let limits = Limits {
            parallel: 4,
            per_probe: Duration::from_secs(5),
            global_cap: Duration::from_secs(10),
            grace_after_first: Duration::from_millis(100),
        };
        let started = Instant::now();
        let results = race(
            names(&["quick.test", "slow1.test", "slow2.test", "slow3.test"]),
            &limits,
            |name: String| async move {
                if name != "quick.test" {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                true
            },
        )
        .await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(1), "took {took:?}");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sni, "quick.test");
    }

    #[tokio::test]
    async fn no_new_probe_starts_after_a_success() {
        let started = Arc::new(AtomicUsize::new(0));
        let limits = Limits {
            parallel: 1,
            per_probe: Duration::from_secs(1),
            global_cap: Duration::from_secs(3),
            grace_after_first: Duration::from_millis(50),
        };
        let counter = Arc::clone(&started);
        let results = race(
            names(&["a.test", "b.test", "c.test"]),
            &limits,
            move |_name: String| {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
        )
        .await;
        assert_eq!(results.len(), 1);
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_global_cap_holds_when_every_probe_hangs() {
        let limits = Limits {
            parallel: 4,
            per_probe: Duration::from_secs(30),
            global_cap: Duration::from_millis(300),
            grace_after_first: Duration::from_millis(50),
        };
        let started = Instant::now();
        let results = race(
            names(&["a.test", "b.test", "c.test", "d.test", "e.test"]),
            &limits,
            |_name: String| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                true
            },
        )
        .await;
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(250), "took {took:?}");
        assert!(took < Duration::from_secs(2), "took {took:?}");
        // What never finished is not in the result, and none of it counts as working.
        assert!(sni::pick_best(&results).is_none());
    }

    #[tokio::test]
    async fn a_probe_that_takes_too_long_counts_as_failed() {
        let limits = Limits {
            parallel: 2,
            per_probe: Duration::from_millis(100),
            global_cap: Duration::from_secs(3),
            // Longer than per_probe, so the hanging probe is still counted when ok.test wins.
            grace_after_first: Duration::from_millis(500),
        };
        let results = race(
            names(&["hang.test", "ok.test"]),
            &limits,
            |name: String| async move {
                if name == "hang.test" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                true
            },
        )
        .await;
        assert_eq!(results.len(), 2);
        assert!(!results[0].ok, "hang.test");
        assert!(results[0].latency >= Duration::from_millis(90));
        assert!(results[1].ok, "ok.test");
    }

    #[tokio::test]
    async fn a_probe_that_panics_does_not_stop_the_race() {
        let results = race(
            names(&["boom.test", "fine.test"]),
            &quick_limits(),
            |name: String| async move {
                if name == "boom.test" {
                    panic!("a probe that panics (expected in this test)");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                true
            },
        )
        .await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].sni, "boom.test");
        assert!(!results[0].ok);
        assert_eq!(results[1].sni, "fine.test");
        assert!(results[1].ok);
        assert_eq!(
            sni::pick_best(&results).map(|p| p.sni.as_str()),
            Some("fine.test")
        );
    }

    #[tokio::test]
    async fn when_every_probe_fails_nothing_is_picked() {
        let results = race(
            names(&["a.test", "b.test", "c.test", "d.test", "e.test", "f.test"]),
            &quick_limits(),
            |_name: String| async { false },
        )
        .await;
        assert_eq!(results.len(), 6);
        assert!(results.iter().all(|p| !p.ok));
        assert!(sni::pick_best(&results).is_none());
    }

    #[tokio::test]
    async fn an_empty_list_gives_an_empty_result() {
        let results = race(Vec::new(), &quick_limits(), |_name: String| async { true }).await;
        assert!(results.is_empty());
    }

    #[test]
    fn only_a_tls_handshake_that_failed_before_the_tunnel_was_up_counts() {
        let failed = |reason: &str| -> Result<()> {
            Err(AetherError::from(TunnelError::FailedBeforeValidation {
                label: "masque".into(),
                reason: reason.into(),
            }))
        };
        assert!(failed_in_handshake(&failed("tls: h2 tls handshake: [WRONG_VERSION_NUMBER]")));
        assert!(failed_in_handshake(&failed("quic: TlsFail")));
        assert!(!failed_in_handshake(&failed("tls: h2 ech config: bad")));
        assert!(!failed_in_handshake(&failed("masque: h2 handshake: reset")));
        assert!(!failed_in_handshake(&failed("quic: Done")));
        let timeout = Err(AetherError::from(TunnelError::StartupTimeout {
            label: "masque".into(),
            after: Duration::from_secs(1),
        }));
        assert!(!failed_in_handshake(&timeout));
        // ...but a startup timeout is a block that drops packets, so it counts as the name's.
        assert!(failed_on_name(&timeout));
        assert!(failed_on_name(&failed("tls: h2 tls handshake: eof")));
        assert!(!failed_on_name(&failed("quic: Done")));
        assert!(!failed_on_name(&Err(AetherError::Cancelled)));
        assert!(!failed_on_name(&Ok(())));
        assert!(!failed_in_handshake(&Err(AetherError::Cancelled)));
        assert!(!failed_in_handshake(&Err(AetherError::from(TunnelError::Exited("x".into())))));
        assert!(!failed_in_handshake(&Ok(())));
    }

    // -----------------------------------------------------------------------------------------
    // Part 4B: the engine against a gateway on this machine (no tunnel, no real network)
    // -----------------------------------------------------------------------------------------

    /// The server names a test gateway has seen, in the order its handshakes finished.
    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    fn seen_names(seen: &Seen) -> Vec<String> {
        seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn forget_names(seen: &Seen) {
        seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    /// A file under the temp dir that does not exist yet; `tag` keeps tests apart.
    fn scratch(tag: &str) -> String {
        let mut path = std::env::temp_dir();
        path.push(format!("aether-sni-probe-{tag}-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().to_string()
    }

    /// A MASQUE-over-HTTP/2 gateway on this machine that answers the connect-ip request only
    /// when the ClientHello carried one of the server names in `accepted`: a handshake with any
    /// other name is dropped as soon as it is done, which is a failed check for the client.
    /// Every handshake's name goes in `Seen`. The task ends with the returned handle.
    async fn gateway_accepting(
        accepted: &'static [&'static str],
    ) -> (SocketAddr, Seen, tokio::task::JoinHandle<()>) {
        let (address, listener, acceptor) = crate::https::test_server(b"\x02h2").await;
        let seen: Seen = Arc::default();
        let log = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = Arc::clone(&acceptor);
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let name = tls
                        .ssl()
                        .servername(boring::ssl::NameType::HOST_NAME)
                        .unwrap_or_default()
                        .to_string();
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(name.clone());
                    if !accepted.iter().any(|ok| ok.eq_ignore_ascii_case(&name)) {
                        return;
                    }
                    let Ok(mut connection) = h2::server::handshake(tls).await else {
                        return;
                    };
                    let mut held = Vec::new();
                    while let Some(Ok((_request, mut answer))) = connection.accept().await {
                        let response = http::Response::builder()
                            .status(200)
                            .body(())
                            .expect("a response");
                        if let Ok(stream) = answer.send_response(response, false) {
                            held.push(stream);
                        }
                    }
                });
            }
        });
        (address, seen, server)
    }

    /// The options of a probe against `gateway_accepting`: the HTTP/2 carrier, no data check
    /// (the test gateway only answers the CONNECT), no pinning (its certificate is its own), and
    /// a candidate list of test names. Needs `tls::hold_options` held by the caller, which
    /// clears all of this again.
    fn gateway_options(list: &str) {
        crate::settings::set("AETHER_MASQUE_HTTP2", "1");
        crate::settings::set("AETHER_MASQUE_NO_DATA_CHECK", "1");
        crate::settings::set("AETHER_TLS_VERIFY", "0");
        crate::settings::set(sni::SNI_LIST_VAR, list);
    }

    async fn settle() {
        // Probes that lost the race are aborted; let a handshake that was already under way
        // reach the gateway's log before a test reads or clears it.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    #[tokio::test]
    async fn auto_picks_the_one_name_the_gateway_accepts_saves_it_and_uses_it_next_run() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        gateway_options("a.test,b.test,c.test");
        let identity = account::handshake_identity();
        let cache = scratch("loopback");
        let carrier = masque_carrier();
        let (peer, seen, _server) = gateway_accepting(&["b.test"]).await;

        // First run: a full test, the only name that works wins.
        let first = resolve_auto(
            &identity,
            peer,
            carrier,
            sni::FAMILY_V4,
            &cache,
            None,
            noize_config(),
        )
        .await;
        assert_eq!(first.ok().as_deref(), Some("b.test"));
        assert_eq!(sni::resolved().as_deref(), Some("b.test"));
        let entry = sni::load(&cache, carrier, sni::FAMILY_V4).expect("the name was saved");
        assert_eq!(entry.sni, "b.test");
        assert_eq!(entry.fails, 0);
        settle().await;
        let tested = seen_names(&seen);
        assert!(tested.iter().any(|n| n == "b.test"), "{tested:?}");
        assert!(tested.len() > 1, "a first run tests more than one name: {tested:?}");

        // Second run: the saved name is checked, and only that one.
        sni::clear_resolved();
        forget_names(&seen);
        let second = resolve_auto(
            &identity,
            peer,
            carrier,
            sni::FAMILY_V4,
            &cache,
            None,
            noize_config(),
        )
        .await;
        assert_eq!(second.ok().as_deref(), Some("b.test"));
        assert_eq!(sni::resolved().as_deref(), Some("b.test"));
        settle().await;
        assert_eq!(seen_names(&seen), vec!["b.test".to_string()]);

        // The other carrier and the other family have their own entries: nothing is cached
        // for them.
        assert!(sni::load(&cache, lastconn::CARRIER_MASQUE_H3, sni::FAMILY_V4).is_none());
        assert!(sni::load(&cache, carrier, sni::FAMILY_V6).is_none());
        let _ = std::fs::remove_file(&cache);
    }

    #[tokio::test]
    async fn no_name_working_is_an_error_that_names_them_and_caches_nothing() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        gateway_options("a.test,b.test");
        let identity = account::handshake_identity();
        let cache = scratch("none");
        let (peer, _seen, _server) = gateway_accepting(&["nothing-here.test"]).await;

        let outcome = resolve_auto(
            &identity,
            peer,
            masque_carrier(),
            sni::FAMILY_V4,
            &cache,
            None,
            noize_config(),
        )
        .await;
        let error = outcome.expect_err("no name works on this gateway");
        assert!(error.to_string().contains("a.test"), "{error}");
        assert!(error.to_string().contains("b.test"), "{error}");
        assert!(sni::resolved().is_none(), "nothing is guessed");
        assert!(sni::load(&cache, masque_carrier(), sni::FAMILY_V4).is_none());
        let _ = std::fs::remove_file(&cache);
    }

    #[tokio::test]
    async fn a_cached_name_that_failed_twice_is_not_trusted_and_everything_is_tested_again() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        gateway_options("a.test,b.test");
        let identity = account::handshake_identity();
        let carrier = masque_carrier();

        // Control: a healthy cached name is the only one checked.
        let cache = scratch("twice-control");
        let (peer, seen, _server) = gateway_accepting(&["old.test"]).await;
        sni::save_success(&cache, carrier, sni::FAMILY_V4, "old.test", 10);
        let picked = resolve_auto(
            &identity,
            peer,
            carrier,
            sni::FAMILY_V4,
            &cache,
            None,
            noize_config(),
        )
        .await;
        assert_eq!(picked.ok().as_deref(), Some("old.test"));
        settle().await;
        assert_eq!(seen_names(&seen), vec!["old.test".to_string()]);
        let _ = std::fs::remove_file(&cache);

        // Two failures in a row: the same name, still accepted by the gateway, is no longer
        // taken on trust: the whole list is tested (cached name first), and a success clears
        // the count.
        sni::clear_resolved();
        let cache = scratch("twice");
        let (peer, seen, _server) = gateway_accepting(&["old.test"]).await;
        sni::save_success(&cache, carrier, sni::FAMILY_V4, "old.test", 10);
        assert_eq!(sni::record_failure(&cache, carrier, sni::FAMILY_V4), 1);
        assert_eq!(sni::record_failure(&cache, carrier, sni::FAMILY_V4), 2);
        let entry = sni::load(&cache, carrier, sni::FAMILY_V4).expect("the entry");
        assert!(sni::needs_full_retest(&entry));
        let picked = resolve_auto(
            &identity,
            peer,
            carrier,
            sni::FAMILY_V4,
            &cache,
            None,
            noize_config(),
        )
        .await;
        assert_eq!(picked.ok().as_deref(), Some("old.test"));
        settle().await;
        let tested = seen_names(&seen);
        for name in ["old.test", "a.test", "b.test"] {
            assert!(tested.iter().any(|n| n == name), "{name} was not tested: {tested:?}");
        }
        let entry = sni::load(&cache, carrier, sni::FAMILY_V4).expect("the entry");
        assert_eq!(entry.fails, 0);
        let _ = std::fs::remove_file(&cache);
    }

    #[tokio::test]
    async fn the_loop_tests_again_after_two_handshake_failures_in_a_row_and_not_after_one() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        gateway_options("a.test,b.test,c.test");
        let identity = account::handshake_identity();
        let carrier = masque_carrier();
        let lastconn = scratch("watch");
        let cache = sni::cache_path_for(&lastconn);
        let _ = std::fs::remove_file(&cache);
        let (peer, seen, _server) = gateway_accepting(&["b.test"]).await;

        // The run so far: a.test was resolved and cached, and the gateway has since stopped
        // accepting it.
        sni::save_success(&cache, carrier, sni::FAMILY_V4, "a.test", 10);
        sni::set_resolved("a.test".to_string());
        let handshake_failed: Result<()> = Err(AetherError::from(TunnelError::FailedBeforeValidation {
            label: "masque".into(),
            reason: "tls: h2 tls handshake: eof".into(),
        }));
        let timed_out: Result<()> = Err(AetherError::from(TunnelError::StartupTimeout {
            label: "masque".into(),
            after: Duration::from_secs(1),
        }));
        let fails = || {
            sni::load(&cache, carrier, sni::FAMILY_V4)
                .expect("the entry")
                .fails
        };

        let mut watch = SniWatch::default();
        watch.session_ended(&lastconn, peer, &handshake_failed, Duration::ZERO);
        assert_eq!(fails(), 1);
        assert!(!watch.retest, "one failure is not enough");
        // A startup timeout is what a block that drops the packets looks like: it counts.
        watch.session_ended(&lastconn, peer, &timed_out, Duration::ZERO);
        assert_eq!(fails(), 2);
        assert!(watch.retest, "the second failure in a row asks for a new test");

        // The first cycle of a loop does nothing (ensure_sni just ran), the next one tests.
        let mut scan = None;
        watch
            .before_cycle(&identity, &lastconn, Some(peer), &mut scan, "")
            .await;
        assert_eq!(sni::resolved().as_deref(), Some("a.test"));
        assert!(seen_names(&seen).is_empty());
        watch
            .before_cycle(&identity, &lastconn, Some(peer), &mut scan, "")
            .await;
        assert_eq!(sni::resolved().as_deref(), Some("b.test"));
        assert!(!watch.retest);
        assert_eq!(fails(), 0, "the name that works now starts with a clean count");
        settle().await;
        let tested = seen_names(&seen);
        assert!(tested.len() > 1, "every candidate was tested again: {tested:?}");
        let _ = std::fs::remove_file(&cache);
    }

    #[tokio::test]
    async fn ipv6_gateways_are_not_probed() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        gateway_options("a.test,b.test");
        let identity = account::handshake_identity();
        let carrier = masque_carrier();
        let lastconn = scratch("v6");
        let cache = sni::cache_path_for(&lastconn);
        let _ = std::fs::remove_file(&cache);
        // Nothing listens there: a probe would have to fail, so an `Ok` means none was made.
        let v6: SocketAddr = "[::1]:9".parse().expect("an address");

        let started = Instant::now();
        let outcome = test_on(&identity, v6, carrier, &cache, &None, &noize_config()).await;
        assert!(outcome.is_ok());
        assert!(started.elapsed() < CACHED_TIMEOUT, "an IPv6 gateway costs no test time");
        assert_eq!(sni::resolved().as_deref(), Some("a.test"));
        assert!(sni::resolved_is_untested_v6());
        assert!(!std::path::Path::new(&cache).exists(), "nothing is written for an untested name");

        // A name remembered for IPv6 is the one used, still untested.
        sni::clear_resolved();
        sni::save_success(&cache, carrier, sni::FAMILY_V6, "kept6.test", 5);
        let outcome = test_on(&identity, v6, carrier, &cache, &None, &noize_config()).await;
        assert!(outcome.is_ok());
        assert_eq!(sni::resolved().as_deref(), Some("kept6.test"));
        assert!(sni::resolved_is_untested_v6());
        let _ = std::fs::remove_file(&cache);

        // The same through the connect-time entry point, pinned to an IPv6 gateway.
        sni::clear_resolved();
        let mut scan = None;
        ensure_sni(&identity, &lastconn, Some(v6), &mut scan, "")
            .await
            .expect("an IPv6 gateway needs no test");
        assert_eq!(sni::resolved().as_deref(), Some("a.test"));
        assert!(sni::resolved_is_untested_v6());

        // The first IPv4 gateway afterwards tests the name once and clears the mark.
        let (peer, seen, _server) = gateway_accepting(&["b.test"]).await;
        let mut watch = SniWatch::default();
        watch.peer_chosen(&identity, &lastconn, peer).await;
        assert_eq!(sni::resolved().as_deref(), Some("b.test"));
        assert!(!sni::resolved_is_untested_v6());
        settle().await;
        assert!(seen_names(&seen).iter().any(|n| n == "b.test"));
        // An IPv6 gateway never starts that test.
        sni::set_resolved_untested_v6("a.test".to_string());
        forget_names(&seen);
        watch.peer_chosen(&identity, &lastconn, v6).await;
        assert_eq!(sni::resolved().as_deref(), Some("a.test"));
        assert!(sni::resolved_is_untested_v6());
        assert!(seen_names(&seen).is_empty());
        let _ = std::fs::remove_file(&cache);
    }

    #[tokio::test]
    async fn manual_and_base_modes_never_probe() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        gateway_options("a.test,b.test");
        let identity = account::handshake_identity();
        let lastconn = scratch("fixed");
        let cache = sni::cache_path_for(&lastconn);
        let _ = std::fs::remove_file(&cache);
        let (peer, seen, _server) = gateway_accepting(&["a.test"]).await;

        for mode in ["base", "front.example.test"] {
            crate::settings::set(sni::SNI_VAR, mode);
            let mut scan = None;
            ensure_sni(&identity, &lastconn, Some(peer), &mut scan, "")
                .await
                .expect(mode);
            assert!(sni::resolved().is_none(), "{mode}: nothing is resolved");
            let mut watch = SniWatch::default();
            watch.peer_chosen(&identity, &lastconn, peer).await;
            let failed: Result<()> = Err(AetherError::from(TunnelError::FailedBeforeValidation {
                label: "masque".into(),
                reason: "tls: h2 tls handshake: eof".into(),
            }));
            watch.session_ended(&lastconn, peer, &failed, Duration::ZERO);
            assert!(!watch.retest, "{mode}: failures are not counted");
        }
        settle().await;
        assert!(seen_names(&seen).is_empty(), "no handshake was made");
        assert!(!std::path::Path::new(&cache).exists());
    }

    #[tokio::test]
    async fn a_good_session_between_two_failures_means_they_were_not_in_a_row() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = tls::hold_options().await;
        let carrier = masque_carrier();
        let lastconn = scratch("inarow");
        let cache = sni::cache_path_for(&lastconn);
        let _ = std::fs::remove_file(&cache);
        let peer = addr("127.0.0.1:443");
        sni::save_success(&cache, carrier, sni::FAMILY_V4, "a.test", 10);
        let handshake_failed: Result<()> =
            Err(AetherError::from(TunnelError::FailedBeforeValidation {
                label: "masque".into(),
                reason: "tls: h2 tls handshake: eof".into(),
            }));
        let fails = || sni::load(&cache, carrier, sni::FAMILY_V4).map(|e| e.fails);
        let mut watch = SniWatch::default();

        watch.session_ended(&lastconn, peer, &handshake_failed, Duration::ZERO);
        assert_eq!(fails(), Some(1));
        // A short session that did not die in the handshake changes nothing.
        watch.session_ended(&lastconn, peer, &Ok(()), Duration::from_secs(5));
        assert_eq!(fails(), Some(1));
        // One that stayed up proves the name: the count restarts.
        watch.session_ended(&lastconn, peer, &Ok(()), super::super::TUNNEL_STAYED_UP);
        assert_eq!(fails(), Some(0));
        watch.session_ended(&lastconn, peer, &handshake_failed, Duration::ZERO);
        assert_eq!(fails(), Some(1));
        assert!(!watch.retest, "two failures with a good session between are not a row");
        watch.session_ended(&lastconn, peer, &handshake_failed, Duration::ZERO);
        assert!(watch.retest);
        let _ = std::fs::remove_file(&cache);
    }
}
