use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;

use crate::netstack::StackHandle;

pub const MAX_H2_POOL: usize = 8;

pub fn configured_pool_size() -> usize {
    crate::settings::var("AETHER_H2_POOL")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_H2_POOL))
        .unwrap_or(1)
}

const RTT_WEIGHT_PER_ACTIVE_FLOW_MS: u64 = 100;

struct PoolSlot {
    stack: RwLock<Option<StackHandle>>,
    active: AtomicUsize,
    alive: AtomicBool,
    ewma_rtt_ms: AtomicU64,
}

#[derive(Clone)]
pub struct StackPool {
    slots: Arc<Vec<PoolSlot>>,
    cursor: Arc<AtomicUsize>,
}

pub struct SlotGuard {
    slots: Arc<Vec<PoolSlot>>,
    index: usize,
}

#[cfg(test)]
impl SlotGuard {
    pub fn slot_index(&self) -> usize {
        self.index
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.slots[self.index]
            .active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl StackPool {
    pub fn new(stacks: Vec<StackHandle>) -> Self {
        let slots = stacks
            .into_iter()
            .map(|stack| PoolSlot {
                stack: RwLock::new(Some(stack)),
                active: AtomicUsize::new(0),
                alive: AtomicBool::new(true),
                ewma_rtt_ms: AtomicU64::new(0),
            })
            .collect();
        Self {
            slots: Arc::new(slots),
            cursor: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Pre-allocates `cap` empty slots (`alive = false`) so traffic can start on the first
    /// ready tunnel while remaining slots backfill asynchronously via `replace_slot`.
    pub fn with_capacity(cap: usize) -> Self {
        let slots = (0..cap)
            .map(|_| PoolSlot {
                stack: RwLock::new(None),
                active: AtomicUsize::new(0),
                alive: AtomicBool::new(false),
                ewma_rtt_ms: AtomicU64::new(0),
            })
            .collect();
        Self {
            slots: Arc::new(slots),
            cursor: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn mark_dead(&self, index: usize) {
        if let Some(slot) = self.slots.get(index) {
            slot.alive.store(false, Ordering::Release);
            *slot.stack.write() = None;
            slot.ewma_rtt_ms.store(0, Ordering::Relaxed);
        }
    }

    pub fn replace_slot(&self, index: usize, stack: StackHandle) {
        if let Some(slot) = self.slots.get(index) {
            *slot.stack.write() = Some(stack);
            slot.ewma_rtt_ms.store(0, Ordering::Relaxed);
            slot.alive.store(true, Ordering::Release);
        }
    }

    pub fn record_rtt(&self, index: usize, sample_ms: u64) {
        let sample = sample_ms.max(1);
        if let Some(slot) = self.slots.get(index) {
            let prev = slot.ewma_rtt_ms.load(Ordering::Relaxed);
            let next = if prev == 0 {
                sample
            } else {
                (prev * 7 + sample * 3) / 10
            };
            slot.ewma_rtt_ms.store(next.max(1), Ordering::Relaxed);
        }
    }

    pub fn slot_stack(&self, index: usize) -> Option<StackHandle> {
        let slot = self.slots.get(index)?;
        if !slot.alive.load(Ordering::Acquire) {
            return None;
        }
        slot.stack.read().clone()
    }

    pub fn alive_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.alive.load(Ordering::Acquire))
            .count()
    }

    pub fn first_alive(&self) -> Option<(usize, StackHandle)> {
        self.slots.iter().enumerate().find_map(|(i, s)| {
            if !s.alive.load(Ordering::Acquire) {
                return None;
            }
            s.stack.read().clone().map(|stack| (i, stack))
        })
    }

    #[cfg(test)]
    pub fn active_on(&self, index: usize) -> usize {
        self.slots
            .get(index)
            .map(|s| s.active.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn pick(&self) -> Option<(StackHandle, SlotGuard)> {
        let n = self.slots.len();
        if n == 0 {
            return None;
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % n;
        let mut chosen: Option<(usize, u64, StackHandle)> = None;
        for offset in 0..n {
            let idx = (start + offset) % n;
            let slot = &self.slots[idx];
            if !slot.alive.load(Ordering::Acquire) {
                continue;
            }
            let Some(stack) = slot.stack.read().clone() else {
                continue;
            };
            let active = slot.active.load(Ordering::Relaxed) as u64;
            let rtt = slot.ewma_rtt_ms.load(Ordering::Relaxed);
            let score = active
                .saturating_mul(RTT_WEIGHT_PER_ACTIVE_FLOW_MS)
                .saturating_add(rtt);
            match &chosen {
                None => chosen = Some((idx, score, stack)),
                Some((_, best_score, _)) if score < *best_score => {
                    chosen = Some((idx, score, stack))
                }
                _ => {}
            }
        }
        let (idx, _, stack) = chosen?;
        self.slots[idx].active.fetch_add(1, Ordering::Relaxed);
        Some((
            stack,
            SlotGuard {
                slots: Arc::clone(&self.slots),
                index: idx,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn dummy_stack() -> StackHandle {
        let (_in_tx, in_rx) = tokio::sync::mpsc::channel(16);
        let (out_tx, _out_rx) = tokio::sync::mpsc::channel(16);
        crate::netstack::spawn(
            "172.16.0.2/32",
            "2606:4700:110:8a00::2/128",
            1500,
            in_rx,
            out_tx,
        )
        .expect("spawn stack")
    }

    #[tokio::test]
    async fn configured_pool_size_clamps_and_defaults_to_one() {
        let _options = crate::tls::hold_options().await;
        crate::settings::remove("AETHER_H2_POOL");
        assert_eq!(configured_pool_size(), 1);
        crate::settings::set("AETHER_H2_POOL", "0");
        assert_eq!(configured_pool_size(), 1);
        crate::settings::set("AETHER_H2_POOL", "4");
        assert_eq!(configured_pool_size(), 4);
        crate::settings::set("AETHER_H2_POOL", "99");
        assert_eq!(configured_pool_size(), MAX_H2_POOL);
        crate::settings::set("AETHER_H2_POOL", "invalid");
        assert_eq!(configured_pool_size(), 1);
        crate::settings::remove("AETHER_H2_POOL");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_serve_pool_shards_concurrent_clients_across_multiple_stacks() {
        let pool = StackPool::new(vec![dummy_stack(), dummy_stack()]);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_pool = pool.clone();
        let srv = tokio::spawn(async move {
            let _ = crate::socks::serve_http_pool(listener, srv_pool).await;
        });

        let c1 = TcpStream::connect(addr).await.expect("c1");
        let c2 = TcpStream::connect(addr).await.expect("c2");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if pool.active_on(0) == 1 && pool.active_on(1) == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert_eq!(pool.active_on(0), 1);
        assert_eq!(pool.active_on(1), 1);
        drop(c1);
        drop(c2);
        srv.abort();
    }

    #[tokio::test]
    async fn stack_pool_balances_least_loaded_and_skips_dead_slots() {
        let pool = StackPool::new(vec![dummy_stack(), dummy_stack(), dummy_stack()]);
        assert_eq!(pool.len(), 3);
        assert_eq!(pool.alive_count(), 3);

        let (_, g0) = pool.pick().expect("slot 0");
        let (_, g1) = pool.pick().expect("slot 1");
        let (_, g2) = pool.pick().expect("slot 2");
        assert_eq!(g0.slot_index(), 0);
        assert_eq!(g1.slot_index(), 1);
        assert_eq!(g2.slot_index(), 2);
        assert_eq!(pool.active_on(0), 1);
        assert_eq!(pool.active_on(1), 1);
        assert_eq!(pool.active_on(2), 1);

        drop(g1);
        assert_eq!(pool.active_on(1), 0);

        let (_, g_reused) = pool.pick().expect("least loaded slot 1");
        assert_eq!(g_reused.slot_index(), 1);

        pool.mark_dead(0);
        pool.mark_dead(2);
        assert_eq!(pool.alive_count(), 1);
        for _ in 0..4 {
            let (_, g) = pool.pick().expect("only alive slot 1");
            assert_eq!(g.slot_index(), 1);
        }

        pool.mark_dead(1);
        assert_eq!(pool.alive_count(), 0);
        assert!(pool.pick().is_none());

        drop(g0);
        drop(g2);
        drop(g_reused);
        assert_eq!(pool.active_on(0), 0);
        assert_eq!(pool.active_on(1), 0);
        assert_eq!(pool.active_on(2), 0);
    }

    #[tokio::test]
    async fn stack_pool_backfills_from_single_slot_and_prefers_lower_rtt() {
        let pool = StackPool::with_capacity(4);
        assert_eq!(pool.len(), 4);
        assert_eq!(pool.alive_count(), 0);
        assert!(pool.pick().is_none());

        pool.replace_slot(2, dummy_stack());
        assert_eq!(pool.alive_count(), 1);
        let (_, g_only) = pool.pick().expect("slot 2 active");
        assert_eq!(g_only.slot_index(), 2);
        drop(g_only);

        pool.replace_slot(0, dummy_stack());
        pool.record_rtt(0, 95);
        pool.record_rtt(2, 600);
        for _ in 0..4 {
            let (_, g) = pool.pick().expect("fast slot 0 wins");
            assert_eq!(g.slot_index(), 0);
            drop(g);
        }

        // With 1 active flow on slot 0 (score 195), slot 0 still beats degraded slot 2 (score 600).
        let (_, hold0) = pool.pick().expect("hold slot 0");
        assert_eq!(hold0.slot_index(), 0);
        let (_, second) = pool.pick().expect("still prefer healthy slot 0 over 600ms slot 2");
        assert_eq!(second.slot_index(), 0);
        drop(hold0);
        drop(second);

        pool.replace_slot(1, dummy_stack());
        pool.replace_slot(3, dummy_stack());
        assert_eq!(pool.alive_count(), 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_serve_pool_shards_concurrent_tcp_clients_across_multiple_stacks() {
        let pool = StackPool::new(vec![dummy_stack(), dummy_stack()]);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_pool = pool.clone();
        let srv = tokio::spawn(async move {
            let _ = crate::socks::serve_pool(listener, server_pool).await;
        });

        let mut c1 = TcpStream::connect(addr).await.expect("c1");
        let mut c2 = TcpStream::connect(addr).await.expect("c2");
        c1.write_all(&[0x05, 0x01, 0x00]).await.expect("g1");
        c2.write_all(&[0x05, 0x01, 0x00]).await.expect("g2");
        let mut r1 = [0u8; 2];
        let mut r2 = [0u8; 2];
        c1.read_exact(&mut r1).await.expect("r1");
        c2.read_exact(&mut r2).await.expect("r2");
        assert_eq!(r1, [0x05, 0x00]);
        assert_eq!(r2, [0x05, 0x00]);

        assert_eq!(pool.active_on(0), 1);
        assert_eq!(pool.active_on(1), 1);

        drop(c1);
        drop(c2);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if pool.active_on(0) == 0 && pool.active_on(1) == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(pool.active_on(0), 0);
        assert_eq!(pool.active_on(1), 0);
        srv.abort();
    }

    #[tokio::test]
    async fn stack_pool_first_alive_fails_over_when_primary_slot_dies() {
        let pool = StackPool::new(vec![dummy_stack(), dummy_stack(), dummy_stack()]);
        assert_eq!(pool.first_alive().map(|(i, _)| i), Some(0));
        pool.mark_dead(0);
        assert_eq!(pool.first_alive().map(|(i, _)| i), Some(1));
        pool.mark_dead(1);
        assert_eq!(pool.first_alive().map(|(i, _)| i), Some(2));
        pool.mark_dead(2);
        assert!(pool.first_alive().is_none());
    }

    #[tokio::test]
    async fn stack_pool_replace_slot_revives_dead_slot_and_serves_new_stack() {
        let pool = StackPool::new(vec![dummy_stack(), dummy_stack()]);
        pool.mark_dead(0);
        assert_eq!(pool.alive_count(), 1);
        assert_eq!(pool.first_alive().map(|(i, _)| i), Some(1));

        pool.replace_slot(0, dummy_stack());
        assert_eq!(pool.alive_count(), 2);
        assert_eq!(pool.first_alive().map(|(i, _)| i), Some(0));

        let (_, g0) = pool.pick().expect("slot 0 alive again");
        let (_, g1) = pool.pick().expect("slot 1 alive");
        assert_ne!(g0.slot_index(), g1.slot_index());
        drop(g0);
        drop(g1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stack_pool_high_contention_16_threads_atomic_stress() {
        let pool = StackPool::new(vec![
            dummy_stack(),
            dummy_stack(),
            dummy_stack(),
            dummy_stack(),
        ]);
        let mut handles = Vec::new();
        for tid in 0..16usize {
            let p = pool.clone();
            handles.push(std::thread::spawn(move || {
                for iter in 0..5_000usize {
                    if tid == 0 && iter == 2_500 {
                        p.mark_dead(0);
                    }
                    if tid == 1 && iter == 3_500 {
                        p.mark_dead(2);
                    }
                    if let Some((_stack, guard)) = p.pick() {
                        let idx = guard.slot_index();
                        assert!(idx < 4);
                        if iter % 17 == 0 {
                            std::thread::yield_now();
                        }
                        drop(guard);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker join");
        }
        assert_eq!(pool.alive_count(), 2);
        for i in 0..4 {
            assert_eq!(
                pool.active_on(i),
                0,
                "slot {i} active counter must drain to 0"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn socks_serve_pool_survives_100_concurrent_clients_and_mid_flight_slot_death() {
        let pool = StackPool::new(vec![
            dummy_stack(),
            dummy_stack(),
            dummy_stack(),
            dummy_stack(),
        ]);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_pool = pool.clone();
        let srv = tokio::spawn(async move {
            let _ = crate::socks::serve_pool(listener, srv_pool).await;
        });

        let mut clients = Vec::with_capacity(100);
        for i in 0..100usize {
            let p = pool.clone();
            clients.push(tokio::spawn(async move {
                if i == 25 {
                    p.mark_dead(0);
                }
                if i == 60 {
                    p.mark_dead(2);
                }
                let mut c = TcpStream::connect(addr).await.expect("connect");
                c.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
                let mut rep = [0u8; 2];
                c.read_exact(&mut rep).await.expect("reply");
                assert_eq!(rep, [0x05, 0x00]);
                if i % 3 == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }));
        }
        for c in clients {
            c.await.expect("client task");
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if (0..4).all(|i| pool.active_on(i) == 0) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        for i in 0..4 {
            assert_eq!(pool.active_on(i), 0, "slot {i} leaked active count");
        }
        assert_eq!(pool.alive_count(), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn h2_pool_cli_flags_auto_enable_h2_respect_explicit_h3_and_reject_missing_value() {
        let _options = crate::tls::hold_options().await;
        let clear = || {
            for k in ["AETHER_H2_POOL", "AETHER_MASQUE_HTTP2"] {
                crate::settings::remove(k);
            }
        };

        clear();
        assert_eq!(
            crate::cli::parse_args(vec!["--h2-pool".into(), "4".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_pool_size(), 4);
        assert!(crate::masque_h2::enabled());

        clear();
        assert_eq!(
            crate::cli::parse_args(vec!["--h2-pool".into(), "1".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_pool_size(), 1);
        assert!(!crate::masque_h2::enabled());

        clear();
        assert_eq!(
            crate::cli::parse_args(vec!["--h3".into(), "--h2-pool".into(), "4".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_pool_size(), 4);
        assert!(!crate::masque_h2::enabled());

        clear();
        assert_eq!(
            crate::cli::parse_args(vec!["--h2-pool".into(), "4".into(), "--h3".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(configured_pool_size(), 4);
        assert!(!crate::masque_h2::enabled());

        clear();
        crate::settings::set("AETHER_H2_POOL", "4");
        assert_eq!(configured_pool_size(), 4);
        assert!(crate::masque_h2::enabled());

        clear();
        assert!(crate::cli::parse_args(vec!["--h2-pool".into()]).is_err());
        clear();
    }
}
