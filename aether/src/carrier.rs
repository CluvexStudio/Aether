use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use tokio::sync::mpsc;

use crate::error::{AetherError, Result};
use crate::quic::Control;
use crate::relay::TaskGuard;
use crate::upstream;

#[derive(Debug, thiserror::Error)]
pub enum CarrierError {
    #[error("{name} {place} stopped")]
    Stopped { name: String, place: &'static str },
    #[error("{name} {place} failed: {reason}")]
    Failed {
        name: String,
        place: &'static str,
        reason: String,
    },
    #[error(
        "{name} listens on {socks}, which the tunnel cannot be dialled through ({reason}); \
         aether ends rather than dial around {name}"
    )]
    Undialable {
        name: String,
        socks: SocketAddr,
        reason: String,
    },
}

pub(crate) const INSIDE_THE_TUNNEL: &str = "inside the tunnel";
pub(crate) const CARRYING_THE_TUNNEL: &str = "carrying the tunnel";

pub(crate) type Carrier = tokio::task::JoinHandle<Result<()>>;

pub(crate) fn watch_chain(
    name: &'static str,
    place: &'static str,
    chain: Carrier,
    core_end: tokio::sync::mpsc::UnboundedSender<AetherError>,
    guard: &mut TaskGuard,
) {
    let chain_task = chain.abort_handle();
    let watch = tokio::spawn(async move {
        let e = match chain.await {
            Ok(Err(e)) => e,
            Ok(Ok(())) => AetherError::from(CarrierError::Stopped {
                name: name.to_string(),
                place,
            }),
            Err(failed) if failed.is_cancelled() => return,
            Err(failed) => AetherError::from(CarrierError::Failed {
                name: name.to_string(),
                place,
                reason: failed.to_string(),
            }),
        };
        log::error!(target: "aether", "[-] {name}: {e}");
        let _ = core_end.send(e);
    });
    guard.push(watch.abort_handle());
    guard.push(chain_task);
}

pub(crate) async fn until_core_end(
    session: impl std::future::Future<Output = Result<()>>,
    mut core_ended: tokio::sync::mpsc::UnboundedReceiver<AetherError>,
) -> Result<()> {
    tokio::select! {
        result = session => result,
        Some(e) = core_ended.recv() => Err(e),
    }
}

pub(crate) fn carrier_upstream(name: &str, socks: SocketAddr) -> Result<String> {
    let setting = format!("socks5://{socks}");
    upstream::Upstream::parse(&setting).map_err(|e| {
        AetherError::from(CarrierError::Undialable {
            name: name.to_string(),
            socks,
            reason: e.detail(),
        })
    })?;
    Ok(setting)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SupervisorPolicy {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_restarts: usize,
    pub reset_after: Duration,
}

impl Default for SupervisorPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(30),
            max_restarts: 5,
            reset_after: Duration::from_secs(60),
        }
    }
}

fn is_fatal_carrier_error(err: &AetherError) -> bool {
    matches!(
        err,
        AetherError::Cancelled
            | AetherError::Tor(
                crate::tor::TorError::NotBuiltIn
                    | crate::tor::TorError::TransportMissing(_)
                    | crate::tor::TorError::BlockedWithoutTransport(_)
                    | crate::tor::TorError::NoReadableBridges
                    | crate::tor::TorError::Configuration(_)
                    | crate::tor::TorError::UpstreamProxy(_)
            )
            | AetherError::Psiphon(
                crate::psiphon::PsiphonError::NotInstalled(_)
                    | crate::psiphon::PsiphonError::Config { .. }
                    | crate::psiphon::PsiphonError::ConfigNotAnObject(_)
            )
            | AetherError::Socks(_)
    ) || matches!(err, AetherError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse)
}

pub(crate) fn supervise_chain<F, Fut>(
    name: &'static str,
    place: &'static str,
    policy: SupervisorPolicy,
    mut spawn_chain: F,
    core_end: tokio::sync::mpsc::UnboundedSender<AetherError>,
    guard: &mut TaskGuard,
) where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let supervisor = tokio::spawn(async move {
        let mut restarts = 0usize;
        let initial = policy.initial_backoff.min(policy.max_backoff);
        let mut backoff = initial;

        loop {
            let started = Instant::now();
            // Keep the child abort handle in a local TaskGuard so aborting the supervisor
            // immediately cancels the inner carrier task instead of detaching it.
            let child = tokio::spawn(spawn_chain());
            let mut child_guard = TaskGuard::new();
            child_guard.push(child.abort_handle());
            let outcome = child.await;
            drop(child_guard);

            let err = match outcome {
                Ok(Err(e)) => e,
                Ok(Ok(())) => AetherError::from(CarrierError::Stopped {
                    name: name.to_string(),
                    place,
                }),
                Err(failed) if failed.is_cancelled() => return,
                Err(failed) => AetherError::from(CarrierError::Failed {
                    name: name.to_string(),
                    place,
                    reason: failed.to_string(),
                }),
            };

            if is_fatal_carrier_error(&err) {
                log::error!(target: "aether", "[-] {name}: {err}");
                let _ = core_end.send(err);
                return;
            }

            if started.elapsed() >= policy.reset_after {
                restarts = 0;
                backoff = initial;
            }

            restarts += 1;
            if restarts > policy.max_restarts {
                log::error!(
                    target: "aether",
                    "[-] {name}: {err} (restart budget exhausted after {} retries)",
                    policy.max_restarts
                );
                let _ = core_end.send(err);
                return;
            }

            log::warn!(
                target: "aether",
                "[-] {name} {place} exited ({err}); restarting in {:?} (attempt {restarts}/{})",
                backoff,
                policy.max_restarts
            );
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(policy.max_backoff);
        }
    });
    guard.push(supervisor.abort_handle());
}

/// One outer tunnel carrier attached to a [`CarrierMux`].
pub struct CarrierSlot {
    pub outbound_tx: mpsc::Sender<Vec<u8>>,
    pub inbound_rx: mpsc::Receiver<Vec<u8>>,
    pub ctrl_tx: mpsc::Sender<Control>,
}

struct ActiveCarrier {
    gen: u64,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Control>,
    inbound_abort: tokio::task::AbortHandle,
}

/// Make-Before-Break carrier multiplexer that decouples the persistent inner `netstack` from
/// replaceable outer tunnels. Swapping to a warm standby carrier redirects new outbound packets
/// atomically while draining in-flight inbound packets from the retiring carrier for `drain_grace`,
/// preventing unnecessary TCP resets on active user streams.
pub struct CarrierMux {
    active: Arc<RwLock<ActiveCarrier>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    next_gen: AtomicU64,
    outbound_task: tokio::task::AbortHandle,
    draining: parking_lot::Mutex<Vec<tokio::task::AbortHandle>>,
}

impl CarrierMux {
    pub fn new(
        initial: CarrierSlot,
        channel_cap: usize,
    ) -> (Self, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let cap = channel_cap.max(64);
        let (ns_out_tx, mut ns_out_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (ns_in_tx, ns_in_rx) = mpsc::channel::<Vec<u8>>(cap);

        let inbound_abort = spawn_inbound_forwarder(initial.inbound_rx, ns_in_tx.clone());
        let active = Arc::new(RwLock::new(ActiveCarrier {
            gen: 1,
            outbound_tx: initial.outbound_tx,
            ctrl_tx: initial.ctrl_tx,
            inbound_abort,
        }));

        let out_active = Arc::clone(&active);
        let outbound_task = tokio::spawn(async move {
            while let Some(pkt) = ns_out_rx.recv().await {
                let tx = out_active.read().outbound_tx.clone();
                if tx.send(pkt).await.is_err() {
                    // Brief yield in case a Make-Before-Break swap is replacing the active slot.
                    tokio::task::yield_now().await;
                }
            }
        })
        .abort_handle();

        (
            Self {
                active,
                inbound_tx: ns_in_tx,
                next_gen: AtomicU64::new(1),
                outbound_task,
                draining: parking_lot::Mutex::new(Vec::new()),
            },
            ns_out_tx,
            ns_in_rx,
        )
    }

    pub fn active_generation(&self) -> u64 {
        self.active.read().gen
    }

    pub fn send_control(&self, ctrl: Control) -> bool {
        self.active.read().ctrl_tx.try_send(ctrl).is_ok()
    }

    /// Atomically promotes `next` to the active carrier and drains the retiring carrier's inbound
    /// channel for `drain_grace` before closing it.
    pub fn swap(&self, next: CarrierSlot, drain_grace: Duration) -> u64 {
        let gen = self.next_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let new_inbound = spawn_inbound_forwarder(next.inbound_rx, self.inbound_tx.clone());
        let old = {
            let mut slot = self.active.write();
            std::mem::replace(
                &mut *slot,
                ActiveCarrier {
                    gen,
                    outbound_tx: next.outbound_tx,
                    ctrl_tx: next.ctrl_tx,
                    inbound_abort: new_inbound,
                },
            )
        };
        let drain_task = tokio::spawn(async move {
            if !drain_grace.is_zero() {
                tokio::time::sleep(drain_grace).await;
            }
            let _ = old.ctrl_tx.try_send(Control::Close);
            old.inbound_abort.abort();
        })
        .abort_handle();
        let mut draining = self.draining.lock();
        draining.retain(|h| !h.is_finished());
        draining.push(drain_task);
        gen
    }
}

impl Drop for CarrierMux {
    fn drop(&mut self) {
        self.outbound_task.abort();
        {
            let active = self.active.read();
            let _ = active.ctrl_tx.try_send(Control::Close);
            active.inbound_abort.abort();
        }
        let mut draining = self.draining.lock();
        for handle in draining.drain(..) {
            handle.abort();
        }
    }
}

fn spawn_inbound_forwarder(
    mut carrier_rx: mpsc::Receiver<Vec<u8>>,
    netstack_tx: mpsc::Sender<Vec<u8>>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        while let Some(pkt) = carrier_rx.recv().await {
            if netstack_tx.send(pkt).await.is_err() {
                break;
            }
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tunnel_is_dialled_through_a_carrier_it_can_be_dialled_through() {
        let tor: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        assert_eq!(
            carrier_upstream("tor", tor).unwrap(),
            "socks5://127.0.0.1:9050"
        );
        let psiphon: SocketAddr = "[::1]:1080".parse().unwrap();
        assert_eq!(
            carrier_upstream("psiphon", psiphon).unwrap(),
            "socks5://[::1]:1080"
        );
    }

    #[test]
    fn a_carrier_the_tunnel_cannot_be_dialled_through_ends_aether() {
        let unbound: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let error = carrier_upstream("tor", unbound).unwrap_err().to_string();
        assert!(
            error.contains("aether ends rather than dial around tor")
                && !error.contains("(other: "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_session_ends_when_tor_or_psiphon_inside_the_tunnel_ends() {
        let (end, ended) = tokio::sync::mpsc::unbounded_channel::<AetherError>();
        drop(end);
        assert!(until_core_end(async { Ok(()) }, ended).await.is_ok());
        let (_end, ended) = tokio::sync::mpsc::unbounded_channel::<AetherError>();
        let failed = until_core_end(async { Err(AetherError::Cancelled) }, ended).await;
        assert!(matches!(failed, Err(AetherError::Cancelled)));

        let (end, ended) = tokio::sync::mpsc::unbounded_channel::<AetherError>();
        let report = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = end.send(AetherError::Other(
                "psiphon stopped before it was ready".into(),
            ));
        });
        let session = std::future::pending::<Result<()>>();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            until_core_end(session, ended),
        )
        .await
        .expect("the end of Tor or Psiphon inside ends the session");
        match result {
            Err(AetherError::Other(why)) => assert_eq!(why, "psiphon stopped before it was ready"),
            other => panic!("expected the chain's error, got {other:?}"),
        }
        report.await.unwrap();
    }

    static LOGGED_ERRORS: std::sync::Mutex<Vec<(String, String)>> =
        std::sync::Mutex::new(Vec::new());

    struct ErrorCapture;

    impl log::Log for ErrorCapture {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() == log::Level::Error
        }

        fn log(&self, record: &log::Record) {
            if self.enabled(record.metadata()) {
                LOGGED_ERRORS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((record.target().to_string(), record.args().to_string()));
            }
        }

        fn flush(&self) {}
    }

    fn capture_errors() {
        static CAPTURE: ErrorCapture = ErrorCapture;
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            log::set_logger(&CAPTURE).expect("no other logger is set in the tests");
            log::set_max_level(log::LevelFilter::Error);
        });
    }

    fn logged_errors() -> Vec<(String, String)> {
        LOGGED_ERRORS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[tokio::test]
    async fn the_end_of_tor_or_psiphon_inside_is_reported_however_it_ends() {
        capture_errors();
        let next = |name: &'static str, chain: tokio::task::JoinHandle<Result<()>>| async move {
            let (end, mut ended) = tokio::sync::mpsc::unbounded_channel::<AetherError>();
            let mut chains = TaskGuard::new();
            watch_chain(name, INSIDE_THE_TUNNEL, chain, end, &mut chains);
            let reported = tokio::time::timeout(std::time::Duration::from_secs(2), ended.recv())
                .await
                .expect("the end is reported")
                .expect("with its reason");
            drop(chains);
            reported
        };

        let failed = tokio::spawn(async {
            Err(AetherError::Other(
                "the tor socks5 listener cannot use 127.0.0.1:1".into(),
            ))
        });
        let reported = next("tor", failed).await;
        assert!(
            matches!(&reported, AetherError::Other(why) if why.starts_with("the tor socks5 listener")),
            "{reported:?}"
        );
        let line = format!("[-] tor: {reported}");
        assert!(
            logged_errors()
                .iter()
                .any(|(target, message)| target == "aether" && *message == line),
            "{line} is not among {:?}",
            logged_errors()
        );

        let returned = tokio::spawn(async { Ok(()) });
        let reported = next("psiphon", returned).await;
        assert!(
            reported.detail() == "psiphon inside the tunnel stopped",
            "{reported:?}"
        );

        let panicked = tokio::spawn(async {
            if std::hint::black_box(true) {
                panic!("a bug in the chain");
            }
            Ok(())
        });
        let reported = next("tor", panicked).await;
        assert!(
            reported
                .detail()
                .starts_with("tor inside the tunnel failed"),
            "{reported:?}"
        );
    }

    #[tokio::test]
    async fn a_chain_ends_with_the_core_and_is_not_reported_as_ended_by_itself() {
        capture_errors();
        let (alive, gone) = tokio::sync::oneshot::channel::<()>();
        let chain = tokio::spawn(async move {
            let _alive = alive;
            std::future::pending::<Result<()>>().await
        });
        let (end, mut ended) = tokio::sync::mpsc::unbounded_channel::<AetherError>();
        let mut chains = TaskGuard::new();
        watch_chain(
            "ended-with-the-core",
            INSIDE_THE_TUNNEL,
            chain,
            end,
            &mut chains,
        );

        drop(chains);
        tokio::time::timeout(std::time::Duration::from_secs(2), gone)
            .await
            .expect("the chain is ended, letting go of what it held")
            .expect_err("dropped, not finished");
        let report = tokio::time::timeout(std::time::Duration::from_secs(2), ended.recv())
            .await
            .expect("the watch is ended as well");
        assert!(report.is_none(), "{report:?}");
        assert!(
            !logged_errors()
                .iter()
                .any(|(_, message)| message.contains("ended-with-the-core")),
            "{:?}",
            logged_errors()
        );
    }

    #[tokio::test]
    async fn supervisor_restarts_transient_failures_and_escalates_on_exhaustion() {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = attempts.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let policy = SupervisorPolicy {
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
            max_restarts: 2,
            reset_after: Duration::from_secs(60),
        };
        let mut guard = TaskGuard::new();
        supervise_chain(
            "supervised-test",
            INSIDE_THE_TUNNEL,
            policy,
            move || {
                let c = counter.clone();
                async move {
                    let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Err(AetherError::Other(format!("transient failure #{n}")))
                }
            },
            tx,
            &mut guard,
        );

        let err = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("circuit breaker must escalate")
            .expect("error payload");
        assert!(err.detail().contains("transient failure #2"), "{err:?}");
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
        drop(guard);
    }

    #[tokio::test]
    async fn supervisor_escalates_fatal_error_immediately_without_retry() {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = attempts.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut guard = TaskGuard::new();
        supervise_chain(
            "fatal-test",
            INSIDE_THE_TUNNEL,
            SupervisorPolicy::default(),
            move || {
                let c = counter.clone();
                async move {
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Err(AetherError::Tor(crate::tor::TorError::NotBuiltIn))
                }
            },
            tx,
            &mut guard,
        );
        let err = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("fatal error must escalate immediately")
            .expect("error payload");
        assert!(matches!(
            err,
            AetherError::Tor(crate::tor::TorError::NotBuiltIn)
        ));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(guard);
    }

    #[tokio::test]
    async fn supervisor_resets_budget_after_healthy_window_and_aborts_inner_child_on_drop() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct DropFlag(std::sync::Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let inner_dropped = std::sync::Arc::new(AtomicBool::new(false));
        let drop_ref = inner_dropped.clone();
        let steady_ready = std::sync::Arc::new(tokio::sync::Notify::new());
        let steady_tx = steady_ready.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let policy = SupervisorPolicy {
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
            max_restarts: 1,
            reset_after: Duration::from_millis(15),
        };
        let mut guard = TaskGuard::new();
        supervise_chain(
            "reset-test",
            INSIDE_THE_TUNNEL,
            policy,
            move || {
                let c = counter.clone();
                let d = drop_ref.clone();
                let ready = steady_tx.clone();
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        Err(AetherError::Other("recoverable".into()))
                    } else {
                        let _flag = DropFlag(d);
                        ready.notify_one();
                        std::future::pending::<Result<()>>().await
                    }
                }
            },
            tx,
            &mut guard,
        );

        tokio::time::timeout(Duration::from_secs(2), steady_ready.notified())
            .await
            .expect("supervised child must reach steady state after budget reset");
        assert!(attempts.load(Ordering::SeqCst) >= 3);
        assert!(rx.try_recv().is_err());
        assert!(!inner_dropped.load(Ordering::SeqCst));
        drop(guard);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !inner_dropped.load(Ordering::SeqCst) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            inner_dropped.load(Ordering::SeqCst),
            "dropping TaskGuard must abort the inner supervised child task"
        );
    }

    #[tokio::test]
    async fn carrier_mux_swaps_make_before_break_and_drains_old_inbound() {
        let (a_out_tx, mut a_out_rx) = mpsc::channel(16);
        let (a_in_tx, a_in_rx) = mpsc::channel(16);
        let (a_ctrl_tx, mut a_ctrl_rx) = mpsc::channel(4);

        let (mux, ns_out_tx, mut ns_in_rx) = CarrierMux::new(
            CarrierSlot {
                outbound_tx: a_out_tx,
                inbound_rx: a_in_rx,
                ctrl_tx: a_ctrl_tx,
            },
            32,
        );
        assert_eq!(mux.active_generation(), 1);

        ns_out_tx.send(b"pkt-a1".to_vec()).await.unwrap();
        assert_eq!(a_out_rx.recv().await.unwrap(), b"pkt-a1");
        a_in_tx.send(b"reply-a1".to_vec()).await.unwrap();
        assert_eq!(ns_in_rx.recv().await.unwrap(), b"reply-a1");

        // Promote standby Carrier B while Carrier A still has in-flight inbound data.
        let (b_out_tx, mut b_out_rx) = mpsc::channel(16);
        let (b_in_tx, b_in_rx) = mpsc::channel(16);
        let (b_ctrl_tx, mut b_ctrl_rx) = mpsc::channel(4);

        let gen = mux.swap(
            CarrierSlot {
                outbound_tx: b_out_tx,
                inbound_rx: b_in_rx,
                ctrl_tx: b_ctrl_tx,
            },
            Duration::from_millis(80),
        );
        assert_eq!(gen, 2);
        assert_eq!(mux.active_generation(), 2);

        // New outbound packets immediately route to Carrier B.
        ns_out_tx.send(b"pkt-b1".to_vec()).await.unwrap();
        assert_eq!(b_out_rx.recv().await.unwrap(), b"pkt-b1");

        // Both old Carrier A (draining) and new Carrier B deliver inbound packets seamlessly.
        a_in_tx.send(b"tail-from-a".to_vec()).await.unwrap();
        b_in_tx.send(b"fresh-from-b".to_vec()).await.unwrap();
        let mut received = vec![
            ns_in_rx.recv().await.unwrap(),
            ns_in_rx.recv().await.unwrap(),
        ];
        received.sort();
        assert_eq!(received, vec![b"fresh-from-b".to_vec(), b"tail-from-a".to_vec()]);

        // After drain grace expires, Carrier A receives Control::Close cleanly.
        let closed_a = tokio::time::timeout(Duration::from_millis(500), a_ctrl_rx.recv())
            .await
            .expect("carrier A close timeout");
        assert!(matches!(closed_a, Some(Control::Close)));

        drop(mux);
        let closed_b = tokio::time::timeout(Duration::from_millis(500), b_ctrl_rx.recv())
            .await
            .expect("carrier B close timeout");
        assert!(matches!(closed_b, Some(Control::Close)));
    }

    #[tokio::test]
    async fn chaos_carrier_mux_packet_loss_reordering_and_50_swap_soak() {
        let make_slot = || {
            let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(128);
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
            let (ctrl_tx, ctrl_rx) = mpsc::channel::<Control>(4);
            (
                CarrierSlot {
                    outbound_tx: out_tx,
                    inbound_rx: in_rx,
                    ctrl_tx,
                },
                out_rx,
                in_tx,
                ctrl_rx,
            )
        };

        let spawn_chaos_echo =
            |mut out_rx: mpsc::Receiver<Vec<u8>>, in_tx: mpsc::Sender<Vec<u8>>| {
                tokio::spawn(async move {
                    let mut seq = 0u64;
                    let mut held: Option<Vec<u8>> = None;
                    while let Some(pkt) = out_rx.recv().await {
                        seq += 1;
                        if seq.is_multiple_of(10) {
                            continue;
                        }
                        if seq.is_multiple_of(3) {
                            if let Some(prev) = held.replace(pkt) {
                                let _ = in_tx.send(prev).await;
                            }
                        } else {
                            let _ = in_tx.send(pkt).await;
                            if let Some(prev) = held.take() {
                                let _ = in_tx.send(prev).await;
                            }
                        }
                    }
                    if let Some(prev) = held.take() {
                        let _ = in_tx.send(prev).await;
                    }
                })
            };

        let (slot0, out_rx0, in_tx0, ctrl_rx0) = make_slot();
        let mut responders = vec![spawn_chaos_echo(out_rx0, in_tx0)];
        let mut close_rxs = vec![ctrl_rx0];

        let (mux, ns_out_tx, mut ns_in_rx) = CarrierMux::new(slot0, 256);
        let rx_counter = tokio::spawn(async move {
            let mut received = 0usize;
            while ns_in_rx.recv().await.is_some() {
                received += 1;
            }
            received
        });

        for swap_idx in 0..50u32 {
            for p in 0..20u32 {
                let id = swap_idx * 20 + p;
                ns_out_tx
                    .send(id.to_be_bytes().to_vec())
                    .await
                    .expect("mux outbound open");
            }
            let (next_slot, next_out_rx, next_in_tx, next_ctrl_rx) = make_slot();
            responders.push(spawn_chaos_echo(next_out_rx, next_in_tx));
            close_rxs.push(next_ctrl_rx);
            let gen = mux.swap(next_slot, Duration::from_millis(20));
            assert_eq!(gen, u64::from(swap_idx) + 2);
        }

        assert_eq!(mux.active_generation(), 51);
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(ns_out_tx);
        drop(mux);

        for r in responders {
            let _ = tokio::time::timeout(Duration::from_secs(2), r).await;
        }
        let total_rx = tokio::time::timeout(Duration::from_secs(2), rx_counter)
            .await
            .expect("rx drain completed")
            .expect("rx task ok");
        assert!(
            total_rx >= 750,
            "expected >=750 packets delivered across 50 chaos swaps, got {total_rx}"
        );
        for (idx, mut crx) in close_rxs.into_iter().enumerate() {
            let msg = tokio::time::timeout(Duration::from_millis(500), crx.recv())
                .await
                .unwrap_or_else(|_| panic!("carrier {idx} did not receive Control::Close"));
            assert!(matches!(msg, Some(Control::Close)));
        }
    }
}
