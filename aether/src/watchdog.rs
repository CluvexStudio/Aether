use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::error::AetherError;
use crate::netstack::StackHandle;

const DEFAULT_PROBE_INTERVAL_SECS: u64 = 20;
const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 4;
const DEFAULT_PROBE_MAX_FAILS: u32 = 2;
const DEFAULT_BACKOFF_MAX_SECS: u64 = 15;
const DEFAULT_COOLDOWN_SECS: u64 = 300;

#[derive(Clone)]
pub struct OutboundSlot {
    current: Arc<RwLock<Option<StackHandle>>>,
    generation: Arc<watch::Sender<u64>>,
}

impl Default for OutboundSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundSlot {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(0u64);
        Self {
            current: Arc::new(RwLock::new(None)),
            generation: Arc::new(tx),
        }
    }

    pub fn swap(&self, next: Option<StackHandle>) -> Option<StackHandle> {
        let prev = {
            let mut guard = self.current.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *guard, next)
        };
        let next_gen = self.generation.borrow().saturating_add(1);
        let _ = self.generation.send(next_gen);
        prev
    }

    pub fn get(&self) -> Option<StackHandle> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }
}

#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    base: Duration,
    max: Duration,
    attempts: u32,
}

impl ReconnectBackoff {
    pub fn new(base: Duration) -> Self {
        let max = Duration::from_secs(DEFAULT_BACKOFF_MAX_SECS).max(base);
        Self {
            base,
            max,
            attempts: 0,
        }
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempts.min(4);
        self.attempts = self.attempts.saturating_add(1);
        let raw = self.base.saturating_mul(1u32 << shift).min(self.max);
        let jitter_range = (raw.as_millis() as u64 / 5).max(1);
        let jitter = rand::random::<u64>() % jitter_range;
        raw.saturating_add(Duration::from_millis(jitter))
            .min(self.max)
    }
}

#[derive(Debug, Default)]
pub struct PeerCooldown {
    entries: HashMap<IpAddr, Instant>,
    ttl: Duration,
}

impl PeerCooldown {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
        }
    }

    pub fn from_env() -> Self {
        let secs = crate::settings::var("AETHER_WG_ENDPOINT_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.min(86_400))
            .unwrap_or(DEFAULT_COOLDOWN_SECS);
        Self::new(Duration::from_secs(secs))
    }

    pub fn ban(&mut self, ip: IpAddr) {
        self.entries.insert(ip, Instant::now() + self.ttl);
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, until| *until > now);
    }

    pub fn active_set(&mut self) -> HashSet<IpAddr> {
        self.prune();
        self.entries.keys().copied().collect()
    }

    pub fn is_banned(&mut self, ip: IpAddr) -> bool {
        self.prune();
        self.entries.contains_key(&ip)
    }
}

fn probe_interval() -> Option<Duration> {
    let raw = crate::settings::var("AETHER_HEALTH_PROBE_SECS").ok();
    match raw {
        Some(v) => {
            let secs = v.trim().parse::<u64>().ok()?;
            if secs == 0 {
                None
            } else {
                Some(Duration::from_secs(secs.clamp(3, 600)))
            }
        }
        None => Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS)),
    }
}

fn probe_max_fails() -> u32 {
    crate::settings::var("AETHER_HEALTH_PROBE_FAILS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(10))
        .unwrap_or(DEFAULT_PROBE_MAX_FAILS)
}

fn probe_server() -> SocketAddr {
    if let Ok(raw) = crate::settings::var("AETHER_HEALTH_PROBE_DNS") {
        let trimmed = raw.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return addr;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return SocketAddr::new(ip, 53);
        }
    }
    if let Ok(raw) = crate::settings::var("AETHER_DNS") {
        for tok in raw.split([',', ';', ' ']) {
            let s = tok.trim().strip_prefix("udp://").unwrap_or(tok.trim());
            if let Ok(addr) = s.parse::<SocketAddr>() {
                return addr;
            }
            if let Ok(ip) = s.parse::<IpAddr>() {
                return SocketAddr::new(ip, 53);
            }
        }
    }
    "1.1.1.1:53".parse().expect("valid static probe address")
}

async fn probe_dataplane_once(stack: &StackHandle, server: SocketAddr, timeout: Duration) -> bool {
    let Ok(udp) = stack.open_udp().await else {
        return false;
    };
    let (sender, mut rx) = udp.into_split();
    let (query, txid) = crate::dns::build_query("cloudflare.com", 1);
    let ok = tokio::time::timeout(timeout, async {
        if sender.send_to(server, query).await.is_err() {
            return false;
        }
        while let Some((from, data)) = rx.recv().await {
            if from == server
                && data.len() >= 12
                && u16::from_be_bytes([data[0], data[1]]) == txid
                && (data[2] & 0x80) != 0
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    sender.close().await;
    ok
}

pub async fn watch_dataplane(stack: &StackHandle) -> AetherError {
    let Some(interval) = probe_interval() else {
        return std::future::pending().await;
    };
    let max_fails = probe_max_fails();
    let timeout = Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS);
    let server = probe_server();
    let mut consecutive_fails: u32 = 0;
    let mut last_down = crate::stats::snapshot().down;

    loop {
        let wait = if consecutive_fails > 0 {
            Duration::from_secs(3).min(interval)
        } else {
            interval
        };
        tokio::time::sleep(wait).await;

        if crate::stats::enabled() {
            let now_down = crate::stats::snapshot().down;
            if now_down > last_down {
                last_down = now_down;
                consecutive_fails = 0;
                continue;
            }
        }

        if probe_dataplane_once(stack, server, timeout).await {
            consecutive_fails = 0;
        } else {
            consecutive_fails = consecutive_fails.saturating_add(1);
            log::debug!(
                "[watchdog] data-plane probe to {server} missed ({consecutive_fails}/{max_fails})"
            );
            if consecutive_fails >= max_fails {
                log::warn!(
                    "[-] data-plane blackhole detected ({consecutive_fails} consecutive probe misses to {server}); reconnecting"
                );
                return AetherError::Other(format!(
                    "data-plane blackhole detected after {consecutive_fails} missed probes"
                ));
            }
        }
    }
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outbound_slot_tracks_generations_and_swaps_atomically() {
        let slot = OutboundSlot::new();
        assert!(slot.get().is_none());
        assert_eq!(slot.generation(), 0);
        let sub = slot.subscribe();
        assert_eq!(*sub.borrow(), 0);

        let (_tx1, rx1) = tokio::sync::mpsc::channel(4);
        let (out1, _from1) = tokio::sync::mpsc::channel(4);
        let h1 = crate::netstack::spawn("172.16.0.2", "", 1280, rx1, out1).unwrap();
        assert!(slot.swap(Some(h1)).is_none());
        assert!(slot.get().is_some());
        assert_eq!(slot.generation(), 1);
        assert!(slot.swap(None).is_some());
        assert_eq!(slot.generation(), 2);
    }

    #[test]
    fn reconnect_backoff_grows_bounded_and_resets() {
        let mut bo = ReconnectBackoff::new(Duration::from_secs(1));
        let d1 = bo.next_delay();
        let d2 = bo.next_delay();
        let d3 = bo.next_delay();
        assert!(d1 >= Duration::from_secs(1) && d1 <= Duration::from_secs(15));
        assert!(d2 >= Duration::from_secs(2) && d2 <= Duration::from_secs(15));
        assert!(d3 >= Duration::from_secs(4) && d3 <= Duration::from_secs(15));
        for _ in 0..10 {
            assert!(bo.next_delay() <= Duration::from_secs(15));
        }
        bo.reset();
        let reset = bo.next_delay();
        assert!(reset < Duration::from_secs(2));
    }

    #[test]
    fn peer_cooldown_bans_and_expires() {
        let mut cd = PeerCooldown::new(Duration::from_millis(40));
        let ip: IpAddr = "162.159.199.2".parse().unwrap();
        assert!(!cd.is_banned(ip));
        cd.ban(ip);
        assert!(cd.is_banned(ip));
        assert!(cd.active_set().contains(&ip));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!cd.is_banned(ip));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_detects_silent_blackhole_quickly() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "3");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "1");

        let (_to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        let started = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(12), watch_dataplane(&stack))
            .await
            .expect("watchdog must fire within timeout");
        assert!(err.to_string().contains("blackhole"));
        assert!(started.elapsed() < Duration::from_secs(10));

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }
}
