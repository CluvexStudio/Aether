use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    UltraLow,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy)]
pub struct Tuning {
    pub tier: Tier,
    pub cpus: usize,
    pub mem_mb: Option<u64>,
    pub scan_concurrency_cap: usize,
    pub udp_socket_buf: usize,
    pub netstack_tcp_rx_buf: usize,
    pub netstack_tcp_tx_buf: usize,
    pub netstack_udp_buf: usize,
    pub tunnel_tcp_rx_buf: usize,
    pub tunnel_tcp_tx_buf: usize,
    pub tunnel_udp_buf: usize,
    pub tunnel_udp_meta: usize,
    pub channel_capacity: usize,
    pub h2_stream_window: u32,
    pub h2_connection_window: u32,
    pub h2_max_send_buffer: usize,
}

static TUNING: OnceLock<Tuning> = OnceLock::new();

#[cfg(any(target_os = "linux", test))]
fn parse_cgroup_cpu_quota(text: &str) -> Option<usize> {
    let mut parts = text.split_whitespace();
    let quota_str = parts.next()?;
    if quota_str == "max" {
        return None;
    }
    let quota: u64 = quota_str.parse().ok()?;
    let period: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(100_000);
    if quota == 0 || period == 0 {
        return None;
    }
    Some(quota.div_ceil(period).max(1) as usize)
}

#[cfg(any(target_os = "linux", test))]
fn parse_cgroup_mem_limit_mb(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let bytes: u64 = trimmed.parse().ok()?;
    // Ignore sentinel "unlimited" values (>= 1 TiB) commonly written by cgroup v1.
    if bytes == 0 || bytes >= (1u64 << 40) {
        return None;
    }
    Some((bytes / (1024 * 1024)).max(1))
}

#[cfg(target_os = "linux")]
fn cgroup_cpu_limit() -> Option<usize> {
    if let Ok(text) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        if let Some(cpus) = parse_cgroup_cpu_quota(&text) {
            return Some(cpus);
        }
    }
    let quota = std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&q| q > 0)?;
    let period = std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(100_000);
    Some(((quota as u64).div_ceil(period as u64)).max(1) as usize)
}

#[cfg(target_os = "linux")]
fn cgroup_mem_limit_mb() -> Option<u64> {
    for path in [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ] {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Some(mb) = parse_cgroup_mem_limit_mb(&text) {
                return Some(mb);
            }
        }
    }
    None
}

fn detected_cpus() -> usize {
    let host = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    #[cfg(target_os = "linux")]
    if let Some(cg) = cgroup_cpu_limit() {
        return host.min(cg).max(1);
    }
    host
}

#[cfg(target_os = "linux")]
fn total_mem_mb() -> Option<u64> {
    let host = std::fs::read_to_string("/proc/meminfo").ok().and_then(|data| {
        for line in data.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
                return Some(kb / 1024);
            }
        }
        None
    });
    match (host, cgroup_mem_limit_mb()) {
        (Some(h), Some(c)) => Some(h.min(c)),
        (Some(h), None) => Some(h),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

#[cfg(target_os = "android")]
fn total_mem_mb() -> Option<u64> {
    let data = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn total_mem_mb() -> Option<u64> {
    let mut size: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let name = b"hw.memsize\0";
    // SAFETY: `name` is NUL-terminated; `mem` and `len` are valid writable local stack variables.
    let ret = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            &mut size as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret == 0 {
        Some(size / 1024 / 1024)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn total_mem_mb() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    }

    const _: () = assert!(std::mem::size_of::<MemoryStatusEx>() == 64);

    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };

    // SAFETY: `status` has `dw_length == size_of::<MemoryStatusEx>()` (const-asserted == 64) and is exclusively borrowed.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok != 0 {
        Some(status.total_phys / 1024 / 1024)
    } else {
        None
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
fn total_mem_mb() -> Option<u64> {
    None
}

fn profile_override() -> Option<Tier> {
    let v = crate::settings::var("AETHER_PERF_PROFILE").ok()?;
    match v.trim().to_lowercase().as_str() {
        "ultralow" | "ultra-low" | "tiny" => Some(Tier::UltraLow),
        "low" => Some(Tier::Low),
        "medium" | "mid" => Some(Tier::Medium),
        "high" => Some(Tier::High),
        _ => None,
    }
}

fn cpu_tier(cpus: usize) -> Tier {
    if cpus <= 2 {
        Tier::Low
    } else if cpus <= 4 {
        Tier::Medium
    } else {
        Tier::High
    }
}

fn memory_tier(cpus: usize, mem_mb: Option<u64>) -> Tier {
    match mem_mb {
        Some(m) if m <= 128 => Tier::UltraLow,
        Some(m) if m <= 384 => Tier::Low,
        Some(m) if m <= 1536 => Tier::Medium,
        Some(_) => Tier::High,
        None => cpu_tier(cpus),
    }
}

#[cfg(any(target_os = "android", test))]
fn cap_mobile_tier(tier: Tier) -> Tier {
    match tier {
        Tier::High => Tier::Medium,
        other => other,
    }
}

fn detect_tiers(cpus: usize, mem_mb: Option<u64>) -> (Tier, Tier) {
    if let Some(forced) = profile_override() {
        return (forced, forced);
    }
    let (mem, cpu) = (memory_tier(cpus, mem_mb), cpu_tier(cpus));
    // iOS NetworkExtension enforces a hard 15 MiB Jetsam RAM ceiling; default to UltraLow.
    #[cfg(target_os = "ios")]
    {
        return (Tier::UltraLow, Tier::UltraLow);
    }
    // Android phones report 4-12 GB RAM and 8 big.LITTLE cores, but background VpnService
    // processes face strict lmkd memory caps and cellular concurrency limits; cap auto-tier to Medium.
    #[cfg(target_os = "android")]
    {
        return (cap_mobile_tier(mem), cap_mobile_tier(cpu));
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    (mem, cpu)
}

/// Reads a buffer size in bytes from the environment, ignoring anything
/// outside what a TCP socket can sensibly be given.
fn buffer_override(key: &str, fallback: usize) -> usize {
    crate::settings::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|bytes| (16 * 1024..=64 * 1024 * 1024).contains(bytes))
        .unwrap_or(fallback)
}

fn build_tuning() -> Tuning {
    let cpus = detected_cpus();
    let mem_mb = total_mem_mb();
    let (tier, concurrency_tier) = detect_tiers(cpus, mem_mb);

    let scan_concurrency_cap = match concurrency_tier {
        Tier::UltraLow => 2usize,
        Tier::Low => 4usize,
        Tier::Medium => 10usize,
        Tier::High => usize::MAX,
    };

    let (udp_socket_buf, netstack_udp_buf, channel_capacity) = match tier {
        Tier::UltraLow => (128 * 1024, 32 * 1024, 64usize),
        Tier::Low => (256 * 1024, 64 * 1024, 128usize),
        Tier::Medium => (2 * 1024 * 1024, 256 * 1024, 512usize),
        Tier::High => (16 * 1024 * 1024, 512 * 1024, 4096usize),
    };

    // High tier balances single-stream BDP (2 MiB RX / 1 MiB TX supports ~160 Mbps / 80 Mbps
    // at 100ms RTT) against per-socket smoltcp allocation under high-concurrency apps (100+ sockets).
    let (netstack_tcp_rx_buf, netstack_tcp_tx_buf) = match tier {
        Tier::UltraLow => (64 * 1024, 32 * 1024),
        Tier::Low => (256 * 1024, 128 * 1024),
        Tier::Medium => (1024 * 1024, 512 * 1024),
        Tier::High => (2 * 1024 * 1024, 1024 * 1024),
    };

    let (tunnel_tcp_rx_buf, tunnel_tcp_tx_buf, tunnel_udp_buf, tunnel_udp_meta) = match tier {
        Tier::UltraLow => (128 * 1024, 64 * 1024, 64 * 1024, 64usize),
        Tier::Low => (512 * 1024, 256 * 1024, 256 * 1024, 128usize),
        Tier::Medium => (2 * 1024 * 1024, 1024 * 1024, 1024 * 1024, 512usize),
        Tier::High => (4 * 1024 * 1024, 2 * 1024 * 1024, 2 * 1024 * 1024, 1024usize),
    };

    let netstack_tcp_rx_buf = buffer_override("AETHER_NETSTACK_TCP_RX", netstack_tcp_rx_buf);
    let netstack_tcp_tx_buf = buffer_override("AETHER_NETSTACK_TCP_TX", netstack_tcp_tx_buf);

    // How much unacknowledged data the HTTP/2 edge may have on its way to us.
    // It is a promise rather than a reservation, but it does bound how much
    // arrives before we have drained it, so it follows the tier like the rest.
    // The ceiling it sets on a download is window / round-trip-time, which is
    // why the 64 KiB the h2 crate defaults to caps a 130 ms link at ~500 KB/s.
    let (h2_stream_window, h2_connection_window, h2_max_send_buffer) = match tier {
        Tier::UltraLow => (512 * 1024, 1024 * 1024, 256 * 1024),
        Tier::Low => (2 * 1024 * 1024, 4 * 1024 * 1024, 1024 * 1024),
        Tier::Medium => (8 * 1024 * 1024, 16 * 1024 * 1024, 4 * 1024 * 1024),
        Tier::High => (16 * 1024 * 1024, 32 * 1024 * 1024, 8 * 1024 * 1024),
    };

    Tuning {
        tier,
        cpus,
        mem_mb,
        scan_concurrency_cap,
        udp_socket_buf,
        netstack_tcp_rx_buf,
        netstack_tcp_tx_buf,
        netstack_udp_buf,
        tunnel_tcp_rx_buf,
        tunnel_tcp_tx_buf,
        tunnel_udp_buf,
        tunnel_udp_meta,
        channel_capacity,
        h2_stream_window,
        h2_connection_window,
        h2_max_send_buffer,
    }
}

pub fn tuning() -> &'static Tuning {
    TUNING.get_or_init(build_tuning)
}

pub fn log_summary() {
    let t = tuning();
    let mem = t
        .mem_mb
        .map(|m| format!("{m}MB"))
        .unwrap_or_else(|| "unknown".to_string());
    let cap = if t.scan_concurrency_cap == usize::MAX {
        "unlimited".to_string()
    } else {
        t.scan_concurrency_cap.to_string()
    };
    log::info!(
        "[*] performance profile: {:?} (cpus={} mem={}); scan concurrency cap={}, udp socket buffer={}KB, netstack tcp buffers={}KB rx/{}KB tx, netstack udp buffer={}KB, channel capacity={}, h2 windows={}KB/{}KB",
        t.tier,
        t.cpus,
        mem,
        cap,
        t.udp_socket_buf / 1024,
        t.netstack_tcp_rx_buf / 1024,
        t.netstack_tcp_tx_buf / 1024,
        t.netstack_udp_buf / 1024,
        t.channel_capacity,
        t.h2_stream_window / 1024,
        t.h2_connection_window / 1024,
    );
}

#[cfg(unix)]
pub fn raise_fd_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid initialized `libc::rlimit` struct exclusively borrowed for `getrlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }

    #[cfg_attr(
        not(target_os = "macos"),
        allow(unused_mut, reason = "mutated only on macOS sysctl path")
    )]
    let mut wanted = limit.rlim_max;
    #[cfg(target_os = "macos")]
    {
        wanted = wanted.min(macos_max_files_per_proc());
    }

    if wanted <= limit.rlim_cur {
        return;
    }

    let raised = libc::rlimit {
        rlim_cur: wanted,
        rlim_max: limit.rlim_max,
    };
    // SAFETY: `raised` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
        log::debug!(
            "[*] open file limit raised from {} to {}",
            limit.rlim_cur,
            wanted
        );
    }
}

#[cfg(not(unix))]
pub fn raise_fd_limit() {}

#[cfg(target_os = "macos")]
fn macos_max_files_per_proc() -> libc::rlim_t {
    const OPEN_MAX: libc::rlim_t = 10240;

    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    let name = b"kern.maxfilesperproc\0";
    // SAFETY: `name` is NUL-terminated; `max_files` and `len` are valid writable local stack variables.
    let ret = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            &mut value as *mut libc::c_int as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret == 0 && value > 0 {
        value as libc::rlim_t
    } else {
        OPEN_MAX
    }
}

#[cfg(unix)]
pub fn open_file_limit() -> Option<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid initialized `libc::rlimit` struct exclusively borrowed for `getrlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0
        || limit.rlim_cur == libc::RLIM_INFINITY
    {
        return None;
    }
    usize::try_from(limit.rlim_cur).ok()
}

#[cfg(not(unix))]
pub fn open_file_limit() -> Option<usize> {
    None
}

pub fn cap_concurrency(requested: usize) -> usize {
    requested.min(tuning().scan_concurrency_cap)
}

pub fn udp_socket_buf_bytes() -> usize {
    tuning().udp_socket_buf
}

/// The receive buffer of a netstack TCP socket, which is also the window that
/// connection advertises, and so the ceiling on what it can pull down.
pub fn netstack_tcp_rx_buf_bytes() -> usize {
    tuning().netstack_tcp_rx_buf
}

pub fn netstack_tcp_tx_buf_bytes() -> usize {
    tuning().netstack_tcp_tx_buf
}

pub fn netstack_udp_buf_bytes() -> usize {
    tuning().netstack_udp_buf
}

pub fn channel_capacity() -> usize {
    tuning().channel_capacity
}

pub fn h2_stream_window_bytes() -> u32 {
    tuning().h2_stream_window
}

pub fn h2_connection_window_bytes() -> u32 {
    tuning().h2_connection_window
}

pub fn h2_max_send_buffer_bytes() -> usize {
    tuning().h2_max_send_buffer
}

pub fn tunnel_tcp_rx_buf_bytes() -> usize {
    tuning().tunnel_tcp_rx_buf
}

pub fn tunnel_tcp_tx_buf_bytes() -> usize {
    tuning().tunnel_tcp_tx_buf
}

pub fn tunnel_udp_buf_bytes() -> usize {
    tuning().tunnel_udp_buf
}

pub fn tunnel_udp_meta_count() -> usize {
    tuning().tunnel_udp_meta
}

/// Bounds Tokio worker threads so 16-24 core desktops do not spin up unnecessary idle workers
/// for Aether's compact network datapath. Override with `AETHER_WORKER_THREADS`.
pub fn tokio_worker_threads() -> usize {
    if let Ok(raw) = std::env::var("AETHER_WORKER_THREADS") {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if n >= 1 {
                return n.min(32);
            }
        }
    }
    let t = tuning();
    match t.tier {
        Tier::UltraLow => 1,
        Tier::Low => t.cpus.clamp(1, 2),
        Tier::Medium | Tier::High => t.cpus.clamp(2, 4),
    }
}

/// Scales per-socket smoltcp TCP buffer sizes down as concurrent active TCP sockets grow so
/// single-stream downloads keep full BDP while 100+ parallel browser/torrent flows stay compact.
pub fn tcp_buf_for_concurrency(
    active_tcp: usize,
    base_rx: usize,
    base_tx: usize,
) -> (usize, usize) {
    // UltraLow (<= 64 KiB base RX, e.g. iOS 15 MiB Jetsam / OpenWrt) scales down further
    // so 64+ sockets cannot exhaust the tight RAM ceiling.
    if base_rx <= 64 * 1024 {
        let (cap_rx, cap_tx) = match active_tcp {
            0..=16 => (base_rx, base_tx),
            17..=64 => (32 * 1024, 16 * 1024),
            _ => (16 * 1024, 8 * 1024),
        };
        return (base_rx.min(cap_rx), base_tx.min(cap_tx));
    }
    let min_rx = 32 * 1024;
    let min_tx = 16 * 1024;
    let (cap_rx, cap_tx) = match active_tcp {
        0..=4 => (base_rx, base_tx),
        5..=24 => (512 * 1024, 256 * 1024),
        25..=96 => (128 * 1024, 64 * 1024),
        _ => (64 * 1024, 32 * 1024),
    };
    (base_rx.min(cap_rx).max(min_rx.min(base_rx)), base_tx.min(cap_tx).max(min_tx.min(base_tx)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_and_cpu_tiers_are_decoupled() {
        assert_eq!(cap_mobile_tier(Tier::High), Tier::Medium);
        assert_eq!(cap_mobile_tier(Tier::Medium), Tier::Medium);
        assert_eq!(cap_mobile_tier(Tier::Low), Tier::Low);
        assert_eq!(cap_mobile_tier(Tier::UltraLow), Tier::UltraLow);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            assert_eq!(detect_tiers(2, Some(4096)), (Tier::High, Tier::Low));
            assert_eq!(detect_tiers(2, Some(1024)), (Tier::Medium, Tier::Low));
            assert_eq!(detect_tiers(8, Some(256)), (Tier::Low, Tier::High));
            assert_eq!(detect_tiers(8, Some(96)), (Tier::UltraLow, Tier::High));
            assert_eq!(detect_tiers(2, None), (Tier::Low, Tier::Low));
            assert_eq!(detect_tiers(8, None), (Tier::High, Tier::High));
        }
        #[cfg(target_os = "android")]
        {
            assert_eq!(detect_tiers(8, Some(8192)), (Tier::Medium, Tier::Medium));
            assert_eq!(detect_tiers(2, Some(256)), (Tier::Low, Tier::Low));
        }
    }

    #[test]
    fn cgroup_parsers_extract_container_limits_and_ignore_unbounded() {
        assert_eq!(parse_cgroup_mem_limit_mb("268435456\n"), Some(256));
        assert_eq!(parse_cgroup_mem_limit_mb("max\n"), None);
        assert_eq!(parse_cgroup_mem_limit_mb("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_cpu_quota("200000 100000\n"), Some(2));
        assert_eq!(parse_cgroup_cpu_quota("50000 100000\n"), Some(1));
        assert_eq!(parse_cgroup_cpu_quota("max 100000\n"), None);
    }

    #[test]
    fn tcp_buf_for_concurrency_keeps_single_stream_bdp_and_bounds_high_fanout() {
        let base_rx = 2 * 1024 * 1024;
        let base_tx = 1024 * 1024;
        assert_eq!(tcp_buf_for_concurrency(1, base_rx, base_tx), (base_rx, base_tx));
        assert_eq!(tcp_buf_for_concurrency(4, base_rx, base_tx), (base_rx, base_tx));
        assert_eq!(tcp_buf_for_concurrency(16, base_rx, base_tx), (512 * 1024, 256 * 1024));
        assert_eq!(tcp_buf_for_concurrency(64, base_rx, base_tx), (128 * 1024, 64 * 1024));
        assert_eq!(tcp_buf_for_concurrency(200, base_rx, base_tx), (64 * 1024, 32 * 1024));
        // Total memory for 100 concurrent sockets drops from 300 MiB down to ~43.8 MiB (>85% saved).
        let mut total = 0usize;
        for i in 0..100 {
            let (r, t) = tcp_buf_for_concurrency(i, base_rx, base_tx);
            total += r + t;
        }
        assert!(total < 48 * 1024 * 1024, "expected < 48 MiB, got {total}");

        // UltraLow tier (64 KiB/32 KiB base) must scale down to stay safely inside iOS 15 MiB Jetsam.
        assert_eq!(tcp_buf_for_concurrency(8, 64 * 1024, 32 * 1024), (64 * 1024, 32 * 1024));
        assert_eq!(tcp_buf_for_concurrency(32, 64 * 1024, 32 * 1024), (32 * 1024, 16 * 1024));
        assert_eq!(tcp_buf_for_concurrency(100, 64 * 1024, 32 * 1024), (16 * 1024, 8 * 1024));
        let ultra_total: usize = (0..128)
            .map(|i| {
                let (r, t) = tcp_buf_for_concurrency(i, 64 * 1024, 32 * 1024);
                r + t
            })
            .sum();
        assert!(
            ultra_total < 6 * 1024 * 1024,
            "UltraLow 128 sockets must stay < 6 MiB, got {ultra_total}"
        );
    }
}
