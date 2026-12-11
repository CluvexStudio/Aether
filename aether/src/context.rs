use std::ffi::{c_char, c_void, CString};
use std::future::Future;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::watch;

pub(crate) const ALLOWED_EXTRA_KEYS: &[&str] = &[
    "AETHER_AUTO",
    "AETHER_DNS_FAKEIP",
    "AETHER_DNS_STRATEGY",
    "AETHER_ECH_DNS",
    "AETHER_ECH_DOMAIN",
    "AETHER_ENABLE_ECH_GREASE",
    "AETHER_EXIT_LOC",
    "AETHER_EXIT_LOC_SECS",
    "AETHER_H2_POOL",
    "AETHER_HEALTH_PROBE_DNS",
    "AETHER_HEALTH_PROBE_FAILS",
    "AETHER_HEALTH_PROBE_SECS",
    "AETHER_MASQUE_H2_FRAGMENT",
    "AETHER_MASQUE_H2_FRAGMENT_DELAY",
    "AETHER_MASQUE_H2_FRAGMENT_MODE",
    "AETHER_MASQUE_H2_FRAGMENT_SIZE",
    "AETHER_MASQUE_H2_FRAGMENT_SNI",
    "AETHER_MASQUE_H2_KEEPALIVE_SECS",
    "AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS",
    "AETHER_MASQUE_MTU",
    "AETHER_MASQUE_NO_DATA_CHECK",
    "AETHER_MASQUE_H2_FRAGMENT_HEADER",
    "AETHER_MASQUE_PORTS",
    "AETHER_MASQUE_VALIDATE_SECS",
    "AETHER_MIM_INNER_H3",
    "AETHER_NATIVE_LIB_DIR",
    "AETHER_NOIZE",
    "AETHER_NOIZE_PROFILE",
    "AETHER_OFFLINE_GUARD",
    "AETHER_OOB_H2_PEER",
    "AETHER_OOB_PROXY",
    "AETHER_OOB_REGION",
    "AETHER_PERF_PROFILE",
    "AETHER_QUIC_CC",
    "AETHER_QUIC_MIGRATE_SECS",
    "AETHER_QUIC_OOB_H2",
    "AETHER_QUIC_OOO_INIT",
    "AETHER_QUIC_PRIMER",
    "AETHER_QUIC_V2",
    "AETHER_ROUTE_PROXY",
    "AETHER_SNIFF",
    "AETHER_TCP_CONNECT_SECS",
    "AETHER_TCP_KEEPALIVE_SECS",
    "AETHER_TLS_CHROME_PQ",
    "AETHER_TLS_PROFILE",
    "AETHER_UDP_IDLE_SECS",
    "AETHER_WG_ENDPOINT_COOLDOWN_SECS",
    "AETHER_WG_MTU",
    "AETHER_WG_STALE_SECS",
];

pub(crate) const RELOAD_PROTECTED_KEYS: &[&str] = &[
    "AETHER_ALLOW_FROM",
    "AETHER_API_LISTEN",
    "AETHER_API_TOKEN",
    "AETHER_HTTP_PROXY",
    "AETHER_INSECURE",
    "AETHER_PROXY_AUTH",
    "AETHER_SOCKS",
    "AETHER_TUN",
    "AETHER_TUN_FD",
    "AETHER_TUN_NAME",
];

pub(crate) fn is_allowed_extra_key(key: &str) -> bool {
    ALLOWED_EXTRA_KEYS.contains(&key)
}

pub(crate) struct ControlState {
    ready: AtomicBool,
    active_conns: AtomicU64,
    total_conns: AtomicU64,
    reconnects: AtomicU64,
    udp_packets_up: AtomicU64,
    udp_packets_down: AtomicU64,
    reloads: AtomicU64,
    started_at: Instant,
}

impl ControlState {
    pub(crate) fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            reconnects: AtomicU64::new(0),
            udp_packets_up: AtomicU64::new(0),
            udp_packets_down: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            started_at: Instant::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn active_conns(&self) -> u64 {
        self.active_conns.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reconnects(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }
}

static PROCESS_START: OnceLock<Instant> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
static ACTIVE_CONNS: AtomicU64 = AtomicU64::new(0);
static TOTAL_CONNS: AtomicU64 = AtomicU64::new(0);
static RECONNECTS: AtomicU64 = AtomicU64::new(0);
static UDP_PACKETS_UP: AtomicU64 = AtomicU64::new(0);
static UDP_PACKETS_DOWN: AtomicU64 = AtomicU64::new(0);
static RELOADS: AtomicU64 = AtomicU64::new(0);

#[allow(dead_code)]
pub(crate) fn set_ready(ready: bool) {
    if let Some(ctx) = current() {
        ctx.control.ready.store(ready, Ordering::Release);
        ctx.set_state(if ready { "connected" } else { "reconnecting" });
        return;
    }
    READY.store(ready, Ordering::Release);
}

#[allow(dead_code)]
pub(crate) fn inc_active_conns() {
    if let Some(ctx) = current() {
        ctx.control.active_conns.fetch_add(1, Ordering::Relaxed);
        ctx.control.total_conns.fetch_add(1, Ordering::Relaxed);
        return;
    }
    ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
    TOTAL_CONNS.fetch_add(1, Ordering::Relaxed);
}

#[allow(dead_code)]
pub(crate) fn inc_reconnects() {
    if let Some(ctx) = current() {
        ctx.control.reconnects.fetch_add(1, Ordering::Relaxed);
        return;
    }
    RECONNECTS.fetch_add(1, Ordering::Relaxed);
}

pub struct StatusSnapshot {
    pub version: &'static str,
    pub ready: bool,
    pub state: String,
    pub uptime_secs: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub active_connections: u64,
    pub total_connections: u64,
    pub reconnects: u64,
    pub udp_packets_up: u64,
    pub udp_packets_down: u64,
    pub reloads: u64,
    pub protocol: String,
    pub bind: String,
    pub peer: Option<String>,
    pub exit_colo: Option<String>,
    pub rtt_ms: Option<u32>,
    pub network_state: String,
}

impl StatusSnapshot {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "version": self.version,
            "ready": self.ready,
            "state": self.state,
            "uptime_secs": self.uptime_secs,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "tx_bps": self.tx_bps,
            "rx_bps": self.rx_bps,
            "active_connections": self.active_connections,
            "total_connections": self.total_connections,
            "reconnects": self.reconnects,
            "udp_packets_up": self.udp_packets_up,
            "udp_packets_down": self.udp_packets_down,
            "reloads": self.reloads,
            "protocol": self.protocol,
            "bind": self.bind,
            "peer": self.peer,
            "exit_colo": self.exit_colo,
            "rtt_ms": self.rtt_ms,
            "network_state": self.network_state,
        })
    }
}

pub fn snapshot_for(ctx: &InstanceContext) -> StatusSnapshot {
    let counters = ctx.stats.snapshot();
    let rt = ctx.runtime_telemetry();
    let ready = ctx.control.ready.load(Ordering::Acquire);
    let snap = ctx.settings.snapshot();
    let protocol = snap
        .get("AETHER_PROTOCOL")
        .cloned()
        .unwrap_or_else(|| "masque".to_string());
    let bind = snap
        .get("AETHER_SOCKS")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:1819".to_string());
    StatusSnapshot {
        version: env!("CARGO_PKG_VERSION"),
        ready,
        state: rt.state,
        uptime_secs: ctx.control.started_at.elapsed().as_secs(),
        bytes_up: counters.up,
        bytes_down: counters.down,
        tx_bps: counters.tx_bps,
        rx_bps: counters.rx_bps,
        active_connections: ctx.control.active_conns.load(Ordering::Relaxed),
        total_connections: ctx.control.total_conns.load(Ordering::Relaxed),
        reconnects: ctx.control.reconnects.load(Ordering::Relaxed),
        udp_packets_up: ctx.control.udp_packets_up.load(Ordering::Relaxed),
        udp_packets_down: ctx.control.udp_packets_down.load(Ordering::Relaxed),
        reloads: ctx.control.reloads.load(Ordering::Relaxed),
        protocol,
        bind,
        peer: rt.peer,
        exit_colo: rt.exit_colo,
        rtt_ms: rt.rtt_ms,
        network_state: rt.network_state,
    }
}

pub fn snapshot() -> StatusSnapshot {
    if let Some(ctx) = current() {
        return snapshot_for(&ctx);
    }
    let counters = crate::stats::snapshot();
    let rt = process_runtime_telemetry();
    let ready = READY.load(Ordering::Acquire);
    let protocol = crate::settings::var("AETHER_PROTOCOL").unwrap_or_else(|_| "masque".to_string());
    let bind =
        crate::settings::var("AETHER_SOCKS").unwrap_or_else(|_| "127.0.0.1:1819".to_string());
    StatusSnapshot {
        version: env!("CARGO_PKG_VERSION"),
        ready,
        state: if ready {
            "connected".to_string()
        } else {
            rt.state
        },
        uptime_secs: PROCESS_START.get_or_init(Instant::now).elapsed().as_secs(),
        bytes_up: counters.up,
        bytes_down: counters.down,
        tx_bps: counters.tx_bps,
        rx_bps: counters.rx_bps,
        active_connections: ACTIVE_CONNS.load(Ordering::Relaxed),
        total_connections: TOTAL_CONNS.load(Ordering::Relaxed),
        reconnects: RECONNECTS.load(Ordering::Relaxed),
        udp_packets_up: UDP_PACKETS_UP.load(Ordering::Relaxed),
        udp_packets_down: UDP_PACKETS_DOWN.load(Ordering::Relaxed),
        reloads: RELOADS.load(Ordering::Relaxed),
        protocol,
        bind,
        peer: rt.peer,
        exit_colo: rt.exit_colo,
        rtt_ms: rt.rtt_ms,
        network_state: rt.network_state,
    }
}

pub fn apply_profile_str(raw: &str, overwrite: bool) -> crate::error::Result<usize> {
    let cfg = crate::schema::AetherConfig::parse_json(raw)?;
    for key in cfg.extra.keys() {
        if !is_allowed_extra_key(key) {
            return Err(crate::error::AetherError::Other(format!(
                "disallowed extra key {key:?}: only allowlisted safe tuning keys are permitted"
            )));
        }
    }
    let issues = cfg.validate();
    if !issues.is_empty() {
        let msg = issues
            .iter()
            .map(|i| format!("{}: {}", i.field, i.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(crate::error::AetherError::Other(format!(
            "invalid config: {msg}"
        )));
    }
    let mut applied = 0usize;
    for (k, v) in cfg.to_env_pairs() {
        if overwrite && RELOAD_PROTECTED_KEYS.contains(&k.as_str()) {
            continue;
        }
        if !overwrite && crate::settings::var(&k).is_ok() {
            continue;
        }
        crate::settings::set(&k, &v);
        applied += 1;
    }
    Ok(applied)
}

pub fn reload() -> crate::error::Result<u64> {
    crate::routing::reload();
    let count = if let Some(ctx) = current() {
        ctx.control.reloads.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        RELOADS.fetch_add(1, Ordering::Relaxed) + 1
    };
    Ok(count)
}

/// C callback delivering structured JSON events for a specific Aether instance.
/// The `json` string is valid only for the duration of the callback invocation.
pub type EventCallback = extern "C" fn(user_data: *mut c_void, json: *const c_char);

#[derive(Clone, Copy)]
struct EventSink {
    cb: EventCallback,
    user_data: usize,
}

#[derive(Debug, Clone)]
pub struct RuntimeTelemetry {
    pub state: String,
    pub transport: String,
    pub peer: Option<String>,
    pub exit_colo: Option<String>,
    pub rtt_ms: Option<u32>,
    pub network_state: String,
}

impl Default for RuntimeTelemetry {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            transport: "masque".to_string(),
            peer: None,
            exit_colo: None,
            rtt_ms: None,
            network_state: "online".to_string(),
        }
    }
}

/// Per-instance isolated state allowing multiple independent Aether tunnels or scans
/// to run concurrently inside one process without mutating shared globals.
pub struct InstanceContext {
    pub settings: crate::settings::RuntimeContext,
    pub(crate) egress: crate::egress::EgressState,
    pub(crate) stats: crate::stats::StatsState,
    pub(crate) control: ControlState,
    pub(crate) routes: RwLock<Option<Arc<crate::routing::RuleSet>>>,
    pub(crate) system_dns: RwLock<Vec<IpAddr>>,
    pub(crate) power_idle: AtomicBool,
    power_tx: watch::Sender<bool>,
    pub(crate) net_gen: AtomicU64,
    net_tx: watch::Sender<u64>,
    event_sink: RwLock<Option<EventSink>>,
    runtime_info: RwLock<RuntimeTelemetry>,
}

impl Default for InstanceContext {
    fn default() -> Self {
        Self::new()
    }
}

impl InstanceContext {
    pub fn new() -> Self {
        let (power_tx, _) = watch::channel(false);
        let (net_tx, _) = watch::channel(0u64);
        Self {
            settings: crate::settings::RuntimeContext::new(),
            egress: crate::egress::EgressState::new(),
            stats: crate::stats::StatsState::new(true),
            control: ControlState::new(),
            routes: RwLock::new(None),
            system_dns: RwLock::new(Vec::new()),
            power_idle: AtomicBool::new(false),
            power_tx,
            net_gen: AtomicU64::new(0),
            net_tx,
            event_sink: RwLock::new(None),
            runtime_info: RwLock::new(RuntimeTelemetry::default()),
        }
    }

    pub fn set_event_callback(&self, cb: Option<EventCallback>, user_data: *mut c_void) {
        let entry = cb.map(|cb| EventSink {
            cb,
            user_data: user_data as usize,
        });
        *self
            .event_sink
            .write()
            .unwrap_or_else(PoisonError::into_inner) = entry;
    }

    pub fn emit(&self, kind: &str, data: serde_json::Value) {
        let sink = *self
            .event_sink
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(sink) = sink else {
            return;
        };
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let payload = serde_json::json!({
            "type": kind,
            "ts_ms": ts_ms,
            "data": data,
        });
        let Ok(cstr) = CString::new(payload.to_string()) else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            (sink.cb)(sink.user_data as *mut c_void, cstr.as_ptr());
        }));
    }

    pub fn notify_network_changed(&self, dns: Option<Vec<IpAddr>>) -> u64 {
        if let Some(servers) = dns {
            *self
                .system_dns
                .write()
                .unwrap_or_else(PoisonError::into_inner) = servers;
        }
        let gen = self.net_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.net_tx.send(gen);
        self.emit(
            "network_changed",
            serde_json::json!({ "generation": gen }),
        );
        gen
    }

    pub fn notify_power_state(&self, idle: bool) {
        let prev = self.power_idle.swap(idle, Ordering::AcqRel);
        let _ = self.power_tx.send(idle);
        if prev != idle {
            self.emit("power_state", serde_json::json!({ "idle": idle }));
        }
    }

    pub fn is_idle(&self) -> bool {
        self.power_idle.load(Ordering::Acquire)
    }

    pub fn subscribe_power(&self) -> watch::Receiver<bool> {
        self.power_tx.subscribe()
    }

    pub fn subscribe_network(&self) -> watch::Receiver<u64> {
        self.net_tx.subscribe()
    }

    pub fn system_dns(&self) -> Vec<IpAddr> {
        self.system_dns
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn runtime_telemetry(&self) -> RuntimeTelemetry {
        self.runtime_info
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set_state(&self, state: &str) {
        let changed = {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if info.state == state {
                false
            } else {
                info.state = state.to_string();
                true
            }
        };
        if changed {
            self.emit("state_changed", serde_json::json!({ "state": state }));
        }
    }

    pub fn set_active_endpoint(&self, transport: &str, peer: Option<String>, rtt_ms: Option<u32>) {
        {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            info.transport = transport.to_string();
            info.peer = peer.clone();
            if rtt_ms.is_some() {
                info.rtt_ms = rtt_ms;
            }
        }
        self.emit(
            "endpoint",
            serde_json::json!({
                "transport": transport,
                "peer": peer,
                "rtt_ms": rtt_ms,
            }),
        );
    }

    pub fn set_exit_colo(&self, colo: Option<String>) {
        {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            info.exit_colo = colo.clone();
        }
        if let Some(colo) = colo {
            self.emit("exit_colo", serde_json::json!({ "colo": colo }));
        }
    }

    pub fn set_network_state(&self, state: &str) {
        let changed = {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if info.network_state == state {
                false
            } else {
                info.network_state = state.to_string();
                true
            }
        };
        if changed {
            self.emit("network_state", serde_json::json!({ "state": state }));
        }
    }
}

tokio::task_local! {
    static INSTANCE_CTX: Arc<InstanceContext>;
}

/// Returns the active per-instance context if running inside [`scope`], or `None` for CLI mode.
pub fn current() -> Option<Arc<InstanceContext>> {
    INSTANCE_CTX.try_with(Arc::clone).ok()
}

/// Runs `future` with both `InstanceContext` and its isolated `RuntimeContext` settings active.
pub async fn scope<F: Future>(ctx: Arc<InstanceContext>, future: F) -> F::Output {
    let settings = ctx.settings.clone();
    INSTANCE_CTX.scope(ctx, settings.scope(future)).await
}

/// Wraps a future so it inherits the caller's `InstanceContext` when polled inside a `JoinSet`.
/// Boxes `future` so the two `if let Some(ctx)` branches never duplicate large async state
/// machines on Windows' 1 MiB main thread stack.
pub fn inherit<F>(future: F) -> impl Future<Output = F::Output>
where
    F: Future,
{
    let ctx = current();
    let future = Box::pin(future);
    async move {
        if let Some(ctx) = ctx {
            scope(ctx, future).await
        } else {
            future.await
        }
    }
}

/// Spawns a tokio task that automatically inherits the current `InstanceContext` (if any).
pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(inherit(future))
}

pub fn emit_event(kind: &str, data: serde_json::Value) {
    if let Some(ctx) = current() {
        ctx.emit(kind, data);
    }
}

static CLI_RUNTIME_INFO: OnceLock<RwLock<RuntimeTelemetry>> = OnceLock::new();

fn cli_runtime_lock() -> &'static RwLock<RuntimeTelemetry> {
    CLI_RUNTIME_INFO.get_or_init(|| RwLock::new(RuntimeTelemetry::default()))
}

pub fn process_runtime_telemetry() -> RuntimeTelemetry {
    cli_runtime_lock()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

pub fn set_runtime_state(state: &str) {
    if let Some(ctx) = current() {
        ctx.set_state(state);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.state = state.to_string();
    }
}

pub fn set_active_endpoint(transport: &str, peer: Option<String>, rtt_ms: Option<u32>) {
    if let Some(ctx) = current() {
        ctx.set_active_endpoint(transport, peer, rtt_ms);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.transport = transport.to_string();
        info.peer = peer;
        if rtt_ms.is_some() {
            info.rtt_ms = rtt_ms;
        }
    }
}

pub fn set_exit_colo(colo: Option<String>) {
    if let Some(ctx) = current() {
        ctx.set_exit_colo(colo);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.exit_colo = colo;
    }
}

pub fn set_network_state(state: &str) {
    if let Some(ctx) = current() {
        ctx.set_network_state(state);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.network_state = state.to_string();
    }
}

pub fn is_power_idle() -> bool {
    current().is_some_and(|ctx| ctx.is_idle())
}

pub fn subscribe_power() -> Option<watch::Receiver<bool>> {
    current().map(|ctx| ctx.subscribe_power())
}

pub fn subscribe_network_change() -> Option<watch::Receiver<u64>> {
    current().map(|ctx| ctx.subscribe_network())
}

pub fn injected_system_dns() -> Vec<IpAddr> {
    current().map(|ctx| ctx.system_dns()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::sync::Mutex;

    extern "C" fn capture_event(user_data: *mut c_void, json: *const c_char) {
        let bucket = unsafe { &*(user_data as *const Mutex<Vec<String>>) };
        let text = unsafe { CStr::from_ptr(json) }.to_string_lossy().into_owned();
        bucket.lock().unwrap().push(text);
    }

    #[tokio::test]
    async fn two_instances_stay_fully_isolated_across_spawns() {
        let ctx_a = Arc::new(InstanceContext::new());
        let ctx_b = Arc::new(InstanceContext::new());

        let events_a = Box::new(Mutex::new(Vec::<String>::new()));
        let events_b = Box::new(Mutex::new(Vec::<String>::new()));
        ctx_a.set_event_callback(Some(capture_event), (&*events_a as *const _) as *mut c_void);
        ctx_b.set_event_callback(Some(capture_event), (&*events_b as *const _) as *mut c_void);

        ctx_a.settings.set("AETHER_PROTOCOL", "masque");
        ctx_b.settings.set("AETHER_PROTOCOL", "wireguard");
        ctx_a.settings.set("AETHER_ROUTE_BLOCK", "alpha.example");
        ctx_b.settings.set("AETHER_ROUTE_BLOCK", "beta.example");
        ctx_a.notify_network_changed(Some(vec!["1.1.1.1".parse().unwrap()]));
        ctx_b.notify_network_changed(Some(vec!["9.9.9.9".parse().unwrap()]));
        ctx_a.notify_power_state(true);

        let a_handle = tokio::spawn(scope(ctx_a.clone(), async {
            crate::stats::add_up(1234);
            inc_active_conns();
            crate::routing::reload();
            let child = spawn(async {
                (
                    crate::settings::var("AETHER_PROTOCOL").unwrap(),
                    is_power_idle(),
                    injected_system_dns(),
                    crate::routing::global().decide(
                        crate::routing::Host::Domain("alpha.example"),
                        443,
                    ),
                )
            });
            child.await.unwrap()
        }));

        let b_handle = tokio::spawn(scope(ctx_b.clone(), async {
            crate::stats::add_up(5678);
            inc_reconnects();
            crate::routing::reload();
            let child = spawn(async {
                (
                    crate::settings::var("AETHER_PROTOCOL").unwrap(),
                    is_power_idle(),
                    injected_system_dns(),
                    crate::routing::global().decide(
                        crate::routing::Host::Domain("alpha.example"),
                        443,
                    ),
                )
            });
            child.await.unwrap()
        }));

        let (proto_a, idle_a, dns_a, route_a) = a_handle.await.unwrap();
        let (proto_b, idle_b, dns_b, route_b) = b_handle.await.unwrap();

        assert_eq!(proto_a, "masque");
        assert_eq!(proto_b, "wireguard");
        assert!(idle_a);
        assert!(!idle_b);
        assert_eq!(dns_a, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(dns_b, vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(route_a, crate::routing::Action::Block);
        assert_eq!(route_b, crate::routing::Action::Proxy);

        assert_eq!(ctx_a.stats.snapshot().up, 1234);
        assert_eq!(ctx_b.stats.snapshot().up, 5678);
        assert_eq!(ctx_a.control.active_conns(), 1);
        assert_eq!(ctx_b.control.active_conns(), 0);
        assert_eq!(ctx_a.control.reconnects(), 0);
        assert_eq!(ctx_b.control.reconnects(), 1);

        assert!(!events_a.lock().unwrap().is_empty());
        assert!(!events_b.lock().unwrap().is_empty());
        ctx_a.set_event_callback(None, std::ptr::null_mut());
        ctx_b.set_event_callback(None, std::ptr::null_mut());
    }

    #[test]
    fn cli_mode_runtime_telemetry_updates_process_snapshot() {
        set_active_endpoint("masque-h3", Some("162.159.199.1:8095".to_string()), Some(95));
        set_exit_colo(Some("FRA".to_string()));
        set_network_state("online");
        let rt = process_runtime_telemetry();
        assert_eq!(rt.peer.as_deref(), Some("162.159.199.1:8095"));
        assert_eq!(rt.exit_colo.as_deref(), Some("FRA"));
        assert_eq!(rt.rtt_ms, Some(95));
        assert_eq!(rt.network_state, "online");
    }

    #[test]
    fn inherit_boxes_large_futures_to_prevent_stack_bloat() {
        let wrapped = inherit(async {
            let big = [0u8; 8192];
            tokio::task::yield_now().await;
            big[0]
        });
        assert!(
            std::mem::size_of_val(&wrapped) < 512,
            "context::inherit must stay small on the stack (got {} bytes)",
            std::mem::size_of_val(&wrapped)
        );
    }
}
