use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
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

fn detected_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

#[cfg(target_os = "linux")]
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
        Some(m) if m <= 384 => Tier::Low,
        Some(m) if m <= 1536 => Tier::Medium,
        Some(_) => Tier::High,
        None => cpu_tier(cpus),
    }
}

fn detect_tiers(cpus: usize, mem_mb: Option<u64>) -> (Tier, Tier) {
    if let Some(forced) = profile_override() {
        return (forced, forced);
    }
    (memory_tier(cpus, mem_mb), cpu_tier(cpus))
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
        Tier::Low => 4usize,
        Tier::Medium => 10usize,
        Tier::High => usize::MAX,
    };

    let (udp_socket_buf, netstack_udp_buf, channel_capacity) = match tier {
        Tier::Low => (256 * 1024, 64 * 1024, 128usize),
        Tier::Medium => (2 * 1024 * 1024, 256 * 1024, 512usize),
        Tier::High => (16 * 1024 * 1024, 512 * 1024, 4096usize),
    };

    // High tier balances single-stream BDP (2 MiB RX / 1 MiB TX supports ~160 Mbps / 80 Mbps
    // at 100ms RTT) against per-socket smoltcp allocation under high-concurrency apps (100+ sockets).
    let (netstack_tcp_rx_buf, netstack_tcp_tx_buf) = match tier {
        Tier::Low => (256 * 1024, 128 * 1024),
        Tier::Medium => (1024 * 1024, 512 * 1024),
        Tier::High => (2 * 1024 * 1024, 1024 * 1024),
    };

    let (tunnel_tcp_rx_buf, tunnel_tcp_tx_buf, tunnel_udp_buf, tunnel_udp_meta) = match tier {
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
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }

    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_and_cpu_tiers_are_decoupled() {
        assert_eq!(detect_tiers(2, Some(4096)), (Tier::High, Tier::Low));
        assert_eq!(detect_tiers(2, Some(1024)), (Tier::Medium, Tier::Low));
        assert_eq!(detect_tiers(8, Some(256)), (Tier::Low, Tier::High));
        assert_eq!(detect_tiers(2, None), (Tier::Low, Tier::Low));
        assert_eq!(detect_tiers(8, None), (Tier::High, Tier::High));
    }
}
