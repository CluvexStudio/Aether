//! The MASQUE SNI: which server name the handshakes put in their ClientHello.
//!
//! Three modes (`AETHER_MASQUE_SNI`): `auto` (probe a candidate list, cache the winner),
//! `base` (always `consts::DEFAULT_MASQUE_SNI`) and a manual domain name. This module is pure
//! logic: parsing, the candidate list, the on-disk cache, the choice among probe results and the
//! process-wide resolved name. It opens no sockets; the probing itself lives in the caller.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::consts;
use crate::error::Result;
use crate::quic;

/// The variable that picks the mode: empty/`auto`, `base`, or a domain name.
pub const SNI_VAR: &str = "AETHER_MASQUE_SNI";
/// Optional comma-separated replacement for `CANDIDATES`.
pub const SNI_LIST_VAR: &str = "AETHER_MASQUE_SNI_LIST";

/// The names auto mode tries, best first.
pub const CANDIDATES: [&str; 8] = [
    "chatgpt.com",
    "discord.com",
    "spotify.com",
    "cloudflare.com",
    "www.cloudflare.com",
    "cloudflareaccess.com",
    "consumer-masque.cloudflareclient.com",
    "one.one.one.one",
];

pub const FAMILY_V4: &str = "v4";
pub const FAMILY_V6: &str = "v6";

/// Entries older than this are ignored.
pub const MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;
/// Failures in a row after which the cached name is no longer trusted.
pub const RETEST_AFTER_FAILS: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniMode {
    Auto,
    Manual(String),
    Base,
}

impl SniMode {
    /// Empty or `auto` (any case) is Auto, `base` is Base, anything else must be a domain name
    /// by the rules of `quic::masque_sni_of` and is Manual.
    pub fn parse(value: &str) -> Result<SniMode> {
        let value = value.trim();
        if value.is_empty() || value.eq_ignore_ascii_case("auto") {
            return Ok(SniMode::Auto);
        }
        if value.eq_ignore_ascii_case("base") {
            return Ok(SniMode::Base);
        }
        Ok(SniMode::Manual(quic::masque_sni_of(value)?))
    }

    /// The name a mode that does no testing resolves to; None for Auto.
    pub fn fixed(&self) -> Option<String> {
        match self {
            SniMode::Auto => None,
            SniMode::Base => Some(consts::DEFAULT_MASQUE_SNI.to_string()),
            SniMode::Manual(name) => Some(name.clone()),
        }
    }
}

/// The mode `AETHER_MASQUE_SNI` asks for.
pub fn mode() -> Result<SniMode> {
    SniMode::parse(&crate::settings::var(SNI_VAR).unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// Candidates
// ---------------------------------------------------------------------------------------------

/// The valid, distinct names of a comma-separated list; invalid ones are dropped with a warning.
fn parse_list(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match quic::masque_sni_of(part) {
            Ok(name) => {
                if !out.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                    out.push(name);
                }
            }
            Err(e) => log::warn!("[sni] {SNI_LIST_VAR}: dropping {part}: {e}"),
        }
    }
    out
}

fn default_candidates() -> Vec<String> {
    CANDIDATES.iter().map(|s| s.to_string()).collect()
}

/// The candidate names, best first: `AETHER_MASQUE_SNI_LIST` if it holds any valid name, else
/// the built-in list.
pub fn candidates() -> Vec<String> {
    let raw = crate::settings::var(SNI_LIST_VAR).unwrap_or_default();
    if raw.trim().is_empty() {
        return default_candidates();
    }
    let list = parse_list(&raw);
    if list.is_empty() {
        log::warn!("[sni] {SNI_LIST_VAR} holds no valid name, using the built-in list");
        return default_candidates();
    }
    list
}

/// The highest-priority candidate, without any warning: the first valid name of
/// `AETHER_MASQUE_SNI_LIST`, else the first built-in one. This is what `quic::masque_sni()` sends
/// in auto mode before any probing has resolved a name.
pub fn first_candidate() -> String {
    let raw = crate::settings::var(SNI_LIST_VAR).unwrap_or_default();
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .find_map(|part| quic::masque_sni_of(part).ok())
        .unwrap_or_else(|| CANDIDATES[0].to_string())
}

// ---------------------------------------------------------------------------------------------
// Selection (pure)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Probe {
    pub sni: String,
    pub ok: bool,
    pub latency: Duration,
}

/// The working probe with the lowest latency; on a tie the earlier one (the candidate order the
/// results are given in). None if none worked.
pub fn pick_best(results: &[Probe]) -> Option<&Probe> {
    // `min_by_key` returns the first of several equal minima, which is the tie-break wanted.
    results.iter().filter(|p| p.ok).min_by_key(|p| p.latency)
}

/// `list` with `cached` (if any) first and every name once (case-insensitively), order kept.
pub fn order_candidates(cached: Option<&str>, list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(list.len() + 1);
    for name in cached.into_iter().chain(list.iter().map(String::as_str)) {
        let name = name.trim();
        if name.is_empty() || out.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            continue;
        }
        out.push(name.to_string());
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub sni: String,
    #[serde(default)]
    pub fails: u8,
    #[serde(default)]
    pub latency_ms: u32,
    /// Unix seconds of the last success.
    #[serde(default)]
    pub saved_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    #[serde(default)]
    entries: BTreeMap<String, CacheEntry>,
}

/// The cache file that sits next to the last-connection file `lastconn_path`.
pub fn cache_path_for(lastconn_path: &str) -> String {
    crate::provision::derive_sibling_path(lastconn_path, "sni")
}

fn cache_key(carrier: &str, family: &str) -> String {
    format!("{carrier}/{family}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_fresh(entry: &CacheEntry, now: u64) -> bool {
    now.saturating_sub(entry.saved_at) <= MAX_AGE_SECS
}

fn read_file(path: &str) -> CacheFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| toml::from_str(&text).ok())
        .unwrap_or_default()
}

/// Write to a temp file beside `path`, then rename it over: a reader never sees half a file.
fn write_file(path: &str, file: &CacheFile) {
    let text = match toml::to_string_pretty(file) {
        Ok(text) => text,
        Err(e) => {
            log::debug!("[sni] failed to encode the cache: {e}");
            return;
        }
    };
    let tmp = format!("{path}.tmp{}", std::process::id());
    if let Err(e) = std::fs::write(&tmp, text) {
        log::debug!("[sni] failed to write {tmp}: {e}");
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        log::debug!("[sni] failed to move {tmp} to {path}: {e}");
        let _ = std::fs::remove_file(&tmp);
    }
}

fn load_at(path: &str, carrier: &str, family: &str, now: u64) -> Option<CacheEntry> {
    read_file(path)
        .entries
        .remove(&cache_key(carrier, family))
        .filter(|e| is_fresh(e, now))
}

/// The saved entry for `(carrier, family)`, unless it is older than 7 days.
pub fn load(path: &str, carrier: &str, family: &str) -> Option<CacheEntry> {
    load_at(path, carrier, family, now_secs())
}

fn save_success_at(
    path: &str,
    carrier: &str,
    family: &str,
    sni: &str,
    latency_ms: u32,
    now: u64,
) {
    let mut file = read_file(path);
    file.entries.retain(|_, e| is_fresh(e, now));
    file.entries.insert(
        cache_key(carrier, family),
        CacheEntry {
            sni: sni.to_string(),
            fails: 0,
            latency_ms,
            saved_at: now,
        },
    );
    write_file(path, &file);
}

/// Remember `sni` as the working name for `(carrier, family)`; the failure count restarts.
pub fn save_success(path: &str, carrier: &str, family: &str, sni: &str, latency_ms: u32) {
    save_success_at(path, carrier, family, sni, latency_ms, now_secs());
}

fn record_failure_at(path: &str, carrier: &str, family: &str, now: u64) -> u8 {
    let mut file = read_file(path);
    let key = cache_key(carrier, family);
    let fails = match file.entries.get_mut(&key).filter(|e| is_fresh(e, now)) {
        Some(entry) => {
            entry.fails = entry.fails.saturating_add(1);
            entry.fails
        }
        None => return 0,
    };
    write_file(path, &file);
    fails
}

/// Count one more failure of the cached name for `(carrier, family)` and return the new count
/// (0 when nothing is cached). `saved_at` is left alone: only a success renews an entry.
pub fn record_failure(path: &str, carrier: &str, family: &str) -> u8 {
    record_failure_at(path, carrier, family, now_secs())
}

fn clear_failures_at(path: &str, carrier: &str, family: &str, now: u64) {
    let mut file = read_file(path);
    let key = cache_key(carrier, family);
    match file.entries.get_mut(&key).filter(|e| is_fresh(e, now)) {
        Some(entry) if entry.fails > 0 => entry.fails = 0,
        _ => return,
    }
    write_file(path, &file);
}

/// A session of the cached name stayed up: the failures counted so far were not "in a row", so
/// the count restarts. Does nothing (and writes nothing) when there is no entry or no failure.
pub fn clear_failures(path: &str, carrier: &str, family: &str) {
    clear_failures_at(path, carrier, family, now_secs());
}

/// True when the cached name failed often enough that all candidates should be tested again.
pub fn needs_full_retest(entry: &CacheEntry) -> bool {
    entry.fails >= RETEST_AFTER_FAILS
}

// ---------------------------------------------------------------------------------------------
// Resolved name (process-wide)
// ---------------------------------------------------------------------------------------------

static RESOLVED: RwLock<Option<String>> = RwLock::new(None);

/// True while the resolved name came from the IPv6 shortcut (no test was run). Part 3B-2: the
/// reconnect hook tests it once on the first IPv4 gateway that is used afterwards.
static UNTESTED_V6: AtomicBool = AtomicBool::new(false);

/// Make `sni` the name the MASQUE handshakes send from now on (a tested name).
pub fn set_resolved(sni: String) {
    *RESOLVED.write().unwrap_or_else(PoisonError::into_inner) = Some(sni);
    UNTESTED_V6.store(false, Ordering::Relaxed);
}

/// Like `set_resolved`, but the name was NOT tested (IPv6 gateway: no probing).
pub fn set_resolved_untested_v6(sni: String) {
    *RESOLVED.write().unwrap_or_else(PoisonError::into_inner) = Some(sni);
    UNTESTED_V6.store(true, Ordering::Relaxed);
}

/// Whether the resolved name is the untested IPv6 one (see `set_resolved_untested_v6`).
pub fn resolved_is_untested_v6() -> bool {
    UNTESTED_V6.load(Ordering::Relaxed)
}

/// The name `set_resolved` last set, if any. Sync and cheap (a read lock and a clone).
pub fn resolved() -> Option<String> {
    RESOLVED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Forget the resolved name (the handshakes fall back to the variable). Only between sessions.
pub fn clear_resolved() {
    *RESOLVED.write().unwrap_or_else(PoisonError::into_inner) = None;
    UNTESTED_V6.store(false, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------------------------

fn line_using_cached(sni: &str) -> String {
    format!("[sni] mode: auto | using cached: {sni}")
}

fn line_cached_failed() -> String {
    "[sni] mode: auto | cached failed → testing candidates...".to_string()
}

fn line_selected(sni: &str, latency: Duration) -> String {
    format!(
        "[sni] mode: auto | selected: {sni} ({}ms)",
        latency.as_millis()
    )
}

fn line_manual(sni: &str) -> String {
    format!("[sni] mode: manual | using: {sni}")
}

fn line_base(sni: &str) -> String {
    format!("[sni] mode: base | using: {sni}")
}

pub fn log_using_cached(sni: &str) {
    log::info!("{}", line_using_cached(sni));
}

pub fn log_cached_failed() {
    log::info!("{}", line_cached_failed());
}

pub fn log_selected(sni: &str, latency: Duration) {
    log::info!("{}", line_selected(sni, latency));
}

pub fn log_manual(sni: &str) {
    log::info!("{}", line_manual(sni));
}

pub fn log_base(sni: &str) {
    log::info!("{}", line_base(sni));
}

/// The log line of a mode that does no testing (Manual, Base); nothing for Auto, whose lines
/// come from the probing.
pub fn log_fixed(mode: &SniMode) {
    match mode {
        SniMode::Auto => {}
        SniMode::Manual(name) => log_manual(name),
        SniMode::Base => log_base(consts::DEFAULT_MASQUE_SNI),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lastconn::{CARRIER_MASQUE_H2, CARRIER_MASQUE_H3};

    fn scratch(tag: &str) -> String {
        let mut path = std::env::temp_dir();
        path.push(format!("aether-sni-{tag}-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().to_string()
    }

    fn probe(sni: &str, ok: bool, ms: u64) -> Probe {
        Probe {
            sni: sni.to_string(),
            ok,
            latency: Duration::from_millis(ms),
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_reads_every_form() {
        for given in ["", "   ", "auto", "AUTO", " Auto "] {
            assert_eq!(SniMode::parse(given).expect(given), SniMode::Auto);
        }
        for given in ["base", "BASE", " Base "] {
            assert_eq!(SniMode::parse(given).expect(given), SniMode::Base);
        }
        assert_eq!(
            SniMode::parse("spotify.com").expect("a domain"),
            SniMode::Manual("spotify.com".to_string())
        );
        assert_eq!(
            SniMode::parse("chatgpt.com.").expect("a trailing dot is dropped"),
            SniMode::Manual("chatgpt.com".to_string())
        );
    }

    #[test]
    fn parse_refuses_what_is_no_domain_name() {
        for refused in ["1.1.1.1", "::1", "bad name", "a..b", "example.com..", "a/b"] {
            assert!(SniMode::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn fixed_modes_resolve_without_testing() {
        assert_eq!(SniMode::Auto.fixed(), None);
        assert_eq!(
            SniMode::Base.fixed().as_deref(),
            Some(consts::DEFAULT_MASQUE_SNI)
        );
        assert_eq!(
            SniMode::Manual("spotify.com".into()).fixed().as_deref(),
            Some("spotify.com")
        );
    }

    #[test]
    fn the_built_in_candidates_are_valid_and_distinct() {
        let list = parse_list(&CANDIDATES.join(","));
        assert_eq!(list, default_candidates());
    }

    #[test]
    fn the_override_list_drops_invalid_and_repeated_names() {
        let list = parse_list(" a.com, ,1.1.1.1,b.com,A.com,bad name ");
        assert_eq!(list, strings(&["a.com", "b.com"]));
    }

    #[test]
    fn pick_best_takes_the_lowest_latency_of_the_working() {
        let results = [
            probe("a.com", false, 5),
            probe("b.com", true, 200),
            probe("c.com", true, 90),
            probe("d.com", true, 150),
        ];
        assert_eq!(pick_best(&results).map(|p| p.sni.as_str()), Some("c.com"));
    }

    #[test]
    fn pick_best_breaks_ties_by_candidate_order() {
        let results = [
            probe("a.com", true, 100),
            probe("b.com", true, 100),
            probe("c.com", true, 100),
        ];
        assert_eq!(pick_best(&results).map(|p| p.sni.as_str()), Some("a.com"));
    }

    #[test]
    fn pick_best_is_none_without_a_working_probe() {
        assert!(pick_best(&[]).is_none());
        assert!(pick_best(&[probe("a.com", false, 1), probe("b.com", false, 2)]).is_none());
    }

    #[test]
    fn order_candidates_puts_the_cached_name_first_once() {
        let list = strings(&["a.com", "b.com", "c.com", "b.com"]);
        assert_eq!(
            order_candidates(Some("c.com"), &list),
            strings(&["c.com", "a.com", "b.com"])
        );
        assert_eq!(
            order_candidates(Some("X.com"), &list),
            strings(&["X.com", "a.com", "b.com", "c.com"])
        );
        assert_eq!(
            order_candidates(None, &list),
            strings(&["a.com", "b.com", "c.com"])
        );
        assert_eq!(order_candidates(Some("A.COM"), &list)[0], "A.COM");
        assert_eq!(order_candidates(Some("A.COM"), &list).len(), 3);
    }

    #[test]
    fn the_cache_round_trips_per_carrier_and_family() {
        let path = scratch("roundtrip");
        assert!(load(&path, CARRIER_MASQUE_H2, FAMILY_V4).is_none());
        save_success(&path, CARRIER_MASQUE_H2, FAMILY_V4, "discord.com", 118);
        save_success(&path, CARRIER_MASQUE_H3, FAMILY_V6, "chatgpt.com", 42);
        let h2 = load(&path, CARRIER_MASQUE_H2, FAMILY_V4).expect("just saved");
        assert_eq!(h2.sni, "discord.com");
        assert_eq!(h2.latency_ms, 118);
        assert_eq!(h2.fails, 0);
        assert!(h2.saved_at > 0);
        let h3 = load(&path, CARRIER_MASQUE_H3, FAMILY_V6).expect("just saved");
        assert_eq!(h3.sni, "chatgpt.com");
        assert!(load(&path, CARRIER_MASQUE_H2, FAMILY_V6).is_none());
        assert!(load(&path, CARRIER_MASQUE_H3, FAMILY_V4).is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_failure_counter_reaches_the_retest_threshold_and_a_success_resets_it() {
        let path = scratch("fails");
        assert_eq!(record_failure(&path, CARRIER_MASQUE_H2, FAMILY_V4), 0);
        save_success(&path, CARRIER_MASQUE_H2, FAMILY_V4, "discord.com", 100);
        let entry = load(&path, CARRIER_MASQUE_H2, FAMILY_V4).expect("saved");
        assert!(!needs_full_retest(&entry));

        assert_eq!(record_failure(&path, CARRIER_MASQUE_H2, FAMILY_V4), 1);
        let entry = load(&path, CARRIER_MASQUE_H2, FAMILY_V4).expect("saved");
        assert_eq!(entry.fails, 1);
        assert!(!needs_full_retest(&entry));

        assert_eq!(record_failure(&path, CARRIER_MASQUE_H2, FAMILY_V4), 2);
        let entry = load(&path, CARRIER_MASQUE_H2, FAMILY_V4).expect("saved");
        assert!(needs_full_retest(&entry));

        save_success(&path, CARRIER_MASQUE_H2, FAMILY_V4, "chatgpt.com", 90);
        let entry = load(&path, CARRIER_MASQUE_H2, FAMILY_V4).expect("saved");
        assert_eq!(entry.fails, 0);
        assert_eq!(entry.sni, "chatgpt.com");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_stale_entry_is_ignored() {
        let path = scratch("stale");
        save_success_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, "discord.com", 100, 1_000);
        assert!(load_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000 + MAX_AGE_SECS).is_some());
        assert!(load_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000 + MAX_AGE_SECS + 1).is_none());
        // A failure on a stale entry counts nothing.
        assert_eq!(
            record_failure_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000 + MAX_AGE_SECS + 1),
            0
        );
        // Saving a fresh entry drops the stale ones beside it.
        save_success_at(
            &path,
            CARRIER_MASQUE_H3,
            FAMILY_V4,
            "chatgpt.com",
            50,
            1_000 + MAX_AGE_SECS + 1,
        );
        assert_eq!(read_file(&path).entries.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_corrupt_cache_is_treated_as_empty_and_overwritten() {
        let path = scratch("corrupt");
        std::fs::write(&path, "this is = not [valid toml").expect("write");
        assert!(load(&path, CARRIER_MASQUE_H2, FAMILY_V4).is_none());
        save_success(&path, CARRIER_MASQUE_H2, FAMILY_V4, "discord.com", 100);
        assert!(load(&path, CARRIER_MASQUE_H2, FAMILY_V4).is_some());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_cache_file_sits_beside_the_lastconn_file() {
        assert_eq!(
            cache_path_for("/etc/aether/aether-lastconn.toml"),
            "/etc/aether/aether-lastconn-sni.toml"
        );
    }

    #[tokio::test]
    async fn the_first_candidate_is_the_top_of_the_list() {
        let _options = crate::tls::hold_options().await;
        assert_eq!(first_candidate(), "chatgpt.com");
        crate::settings::set(SNI_LIST_VAR, "bad name,x.example.test,y.example.test");
        assert_eq!(first_candidate(), "x.example.test");
        crate::settings::set(SNI_LIST_VAR, "1.1.1.1");
        assert_eq!(first_candidate(), "chatgpt.com");
    }

    #[tokio::test]
    async fn the_resolved_name_is_set_and_cleared() {
        // Holds the options of the handshakes: the process-wide state is shared with the tests
        // of quic::masque_sni, which hold them too.
        let _options = crate::tls::hold_options().await;
        clear_resolved();
        assert_eq!(resolved(), None);
        set_resolved("chatgpt.com".to_string());
        assert_eq!(resolved().as_deref(), Some("chatgpt.com"));
        set_resolved("discord.com".to_string());
        assert_eq!(resolved().as_deref(), Some("discord.com"));
        assert!(!resolved_is_untested_v6());
        // The IPv6 shortcut marks the name untested; a real test or a clear removes the mark.
        set_resolved_untested_v6("chatgpt.com".to_string());
        assert_eq!(resolved().as_deref(), Some("chatgpt.com"));
        assert!(resolved_is_untested_v6());
        set_resolved("discord.com".to_string());
        assert!(!resolved_is_untested_v6());
        set_resolved_untested_v6("chatgpt.com".to_string());
        clear_resolved();
        assert_eq!(resolved(), None);
        assert!(!resolved_is_untested_v6());
    }

    #[test]
    fn the_log_lines_read_exactly_as_specified() {
        assert_eq!(
            line_using_cached("discord.com"),
            "[sni] mode: auto | using cached: discord.com"
        );
        assert_eq!(
            line_cached_failed(),
            "[sni] mode: auto | cached failed → testing candidates..."
        );
        assert_eq!(
            line_selected("chatgpt.com", Duration::from_millis(118)),
            "[sni] mode: auto | selected: chatgpt.com (118ms)"
        );
        assert_eq!(
            line_manual("spotify.com"),
            "[sni] mode: manual | using: spotify.com"
        );
        assert_eq!(
            line_base(consts::DEFAULT_MASQUE_SNI),
            "[sni] mode: base | using: www.cloudflare.com"
        );
    }

    #[test]
    fn a_good_session_clears_the_failure_count_and_nothing_else() {
        let path = scratch("clear");
        save_success_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, "a.test", 12, 1_000);
        assert_eq!(record_failure_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000), 1);
        clear_failures_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000);
        let entry = load_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000).expect("the entry");
        assert_eq!(entry.fails, 0);
        assert_eq!(entry.sni, "a.test");
        assert_eq!(entry.latency_ms, 12);
        assert_eq!(entry.saved_at, 1_000, "only a test renews an entry");
        // Another family, or nothing cached: nothing happens and no file appears.
        let none = scratch("clear-none");
        clear_failures_at(&none, CARRIER_MASQUE_H2, FAMILY_V4, 1_000);
        assert!(!std::path::Path::new(&none).exists());
        clear_failures_at(&path, CARRIER_MASQUE_H2, FAMILY_V6, 1_000);
        assert_eq!(
            load_at(&path, CARRIER_MASQUE_H2, FAMILY_V4, 1_000).map(|e| e.fails),
            Some(0)
        );
        let _ = std::fs::remove_file(&path);
    }
}
