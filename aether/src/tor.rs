use std::net::SocketAddr;
use std::path::PathBuf;

use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum TorError {
    #[error("this build has no tor support; rebuild with `cargo build --release --features tor`")]
    NotBuiltIn,
    #[error("tor cannot dial through {tunnel}: {reason}")]
    Tunnel { tunnel: SocketAddr, reason: String },
    #[error("tor cannot dial through the upstream proxy at {0}: it takes a socks5 address, with a password only on this machine")]
    UpstreamProxy(String),
    #[error("none of the bridges could be read by tor")]
    NoReadableBridges,
    #[error("transport '{protocol}': {reason}")]
    Transport { protocol: String, reason: String },
    #[error("tor configuration: {0}")]
    Configuration(String),
    #[error("tor client: {0}")]
    Client(String),
    #[error("{0}")]
    Bootstrap(String),
    #[error("no headway for {0}s")]
    NoHeadway(u64),
    #[error("tor came up but could not reach {host}:{port}: {reason}")]
    Unreachable {
        host: String,
        port: u16,
        reason: String,
    },
    #[error("tor came up but {host}:{port} stayed silent for {seconds}s")]
    Silent {
        host: String,
        port: u16,
        seconds: u64,
    },
    #[error("no answer in {0}s")]
    NoAnswer(u64),
    #[error("the bridges you gave need a pluggable transport that is not installed; {0}")]
    TransportMissing(&'static str),
    #[error("tor is blocked on this network and no pluggable transport is installed, so no bridge can be used; {0}")]
    BlockedWithoutTransport(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Chain,
    Reverse,
    Only,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Chain => "tor through the tunnel",
            Mode::Reverse => "the tunnel through tor",
            Mode::Only => "tor alone",
        }
    }
}

pub fn mode() -> Mode {
    let raw = match crate::settings::var("AETHER_TOR") {
        Ok(value) => value.trim().to_lowercase(),
        Err(_) => return Mode::Off,
    };

    match raw.as_str() {
        "" | "0" | "off" | "false" | "no" => Mode::Off,
        "reverse" | "rev" | "warp-over-tor" => Mode::Reverse,
        "only" | "alone" | "tor-only" | "direct" => Mode::Only,
        _ => Mode::Chain,
    }
}

pub fn listen_address() -> SocketAddr {
    crate::settings::var("AETHER_TOR_BIND")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| "127.0.0.1:1820".parse().expect("a literal address"))
}

pub fn http_listen_address() -> Option<SocketAddr> {
    crate::settings::var("AETHER_TOR_HTTP")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && value != "off")
        .and_then(|value| value.parse().ok())
}

pub fn state_dir(base_config: &str) -> PathBuf {
    if let Some(dir) = crate::settings::var("AETHER_TOR_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())
    {
        return PathBuf::from(dir.trim());
    }

    let config = PathBuf::from(base_config);
    let stem = config
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "aether".to_string());

    match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(format!("{stem}-tor")),
        _ => PathBuf::from(format!("{stem}-tor")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bridges {
    Disabled,
    Manual(Vec<String>),
    Auto { forced: bool },
}

pub fn bridges_from_file() -> Vec<String> {
    let path = match crate::settings::var("AETHER_TOR_BRIDGE_FILE") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => return Vec::new(),
    };

    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => {
            log::warn!("[-] cannot read the bridge file {path}: {e}");
            return Vec::new();
        }
    };

    let lines = read_bridge_lines(&text);
    if lines.is_empty() {
        log::warn!("[-] the bridge file {path} held no bridge line");
    } else {
        log::info!("[+] {} bridge(s) read from {path}", lines.len());
    }
    lines
}

pub fn read_bridge_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let bytes = line.as_bytes();
            if bytes.len() > 6 && bytes[..6].eq_ignore_ascii_case(b"bridge") {
                let rest = &line[6..];
                if rest.starts_with(char::is_whitespace) {
                    return rest.trim().to_string();
                }
            }
            line.to_string()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

#[cfg(any(feature = "tor", test))]
fn parse_proof_target(raw: &str) -> (String, u16) {
    let raw = raw.trim();
    if raw.is_empty() {
        return ("check.torproject.org".to_string(), 443);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(443);
            if !host.is_empty() {
                return (host.to_string(), port);
            }
        }
    }
    // Unbracketed IPv6 literal has no port suffix.
    if raw.matches(':').count() > 1 {
        return (raw.to_string(), 443);
    }
    match raw.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => (host.to_string(), port.parse().unwrap_or(443)),
        _ => (raw.to_string(), 443),
    }
}

pub fn bridges() -> Bridges {
    let from_file = bridges_from_file();
    let raw = crate::settings::var("AETHER_TOR_BRIDGES").unwrap_or_default();
    let trimmed = raw.trim();

    if !from_file.is_empty() {
        let mut lines = from_file;
        if !matches!(
            trimmed.to_lowercase().as_str(),
            "" | "off"
                | "no"
                | "0"
                | "false"
                | "none"
                | "auto"
                | "on"
                | "1"
                | "yes"
                | "true"
                | "force"
        ) {
            lines.extend(read_bridge_lines(&trimmed.replace(';', "\n")));
        }
        return Bridges::Manual(lines);
    }

    match trimmed.to_lowercase().as_str() {
        "" => Bridges::Auto { forced: false },
        "off" | "no" | "0" | "false" | "none" => Bridges::Disabled,
        "auto" | "on" | "1" | "yes" | "true" | "force" => Bridges::Auto { forced: true },
        _ => {
            let lines: Vec<String> = trimmed
                .split(['\n', ';'])
                .map(|line| line.trim().to_string())
                .filter(|line| !line.is_empty())
                .collect();

            if lines.is_empty() {
                Bridges::Auto { forced: false }
            } else {
                Bridges::Manual(lines)
            }
        }
    }
}

pub fn bridge_lines() -> Vec<String> {
    match bridges() {
        Bridges::Manual(lines) => lines,
        _ => Vec::new(),
    }
}

pub fn transports() -> Vec<(String, String)> {
    crate::settings::var("AETHER_TOR_PT")
        .unwrap_or_default()
        .split(['\n', ';'])
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            match entry.split_once('=') {
                Some((protocol, path)) => {
                    Some((protocol.trim().to_string(), path.trim().to_string()))
                }
                None => Some(("obfs4".to_string(), entry.to_string())),
            }
        })
        .collect()
}

#[cfg(not(feature = "tor"))]
fn unsupported() -> AetherError {
    TorError::NotBuiltIn.into()
}

#[cfg(not(feature = "tor"))]
pub async fn run_chain(_through: SocketAddr, _state: PathBuf) -> Result<()> {
    Err(unsupported())
}

#[cfg(not(feature = "tor"))]
pub async fn run_only(
    _listener: tokio::net::TcpListener,
    _listen: SocketAddr,
    _state: PathBuf,
) -> Result<()> {
    Err(unsupported())
}

#[cfg(not(feature = "tor"))]
pub async fn start_reverse(_state: PathBuf) -> Result<(SocketAddr, crate::carrier::Carrier)> {
    Err(unsupported())
}

#[cfg(feature = "tor")]
pub use with_tor::{run_chain, run_only, start_reverse};

#[cfg(feature = "tor")]
mod with_tor {
    use super::*;

    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::Duration;

    use arti_client::config::{BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
    use arti_client::{TorClient, TorClientConfig};
    use tokio::net::TcpListener;
    use tor_chanmgr::ProxyProtocol;
    use tor_rtcompat::PreferredRuntime;

    use crate::bridges::{Plan, Transport};

    pub type Client = std::sync::Arc<TorClient<PreferredRuntime>>;

    const BOOTSTRAP_RETRY: Duration = Duration::from_secs(10);
    const DIRECT_PROBE: Duration = Duration::from_secs(75);
    const BRIDGE_PROBE: Duration = Duration::from_secs(360);
    const STALL_LIMIT: Duration = Duration::from_secs(75);
    const STALL_CHECK: Duration = Duration::from_secs(5);
    const PROOF_LIMIT: Duration = Duration::from_secs(45);
    const WAVE_TRIES: usize = 2;
    const FOREVER: usize = usize::MAX;

    fn init_tracing() {
        use tracing_subscriber::filter::EnvFilter;

        let wanted = crate::settings::var("AETHER_TOR_LOG")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(
                || match crate::settings::var("AETHER_LOG_LEVEL").as_deref() {
                    Ok("debug") | Ok("trace") => "debug".to_string(),
                    _ => "info".to_string(),
                },
            );

        let filter = EnvFilter::try_new(&wanted).unwrap_or_else(|_| EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(true)
            .try_init();
    }
    const REVERSE_ATTEMPTS: usize = 3;

    fn direct_probe() -> Duration {
        crate::settings::var("AETHER_TOR_DIRECT_SECS")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .map(Duration::from_secs)
            .unwrap_or(DIRECT_PROBE)
    }

    fn manual_transports() -> Vec<Transport> {
        let mut grouped: Vec<Transport> = Vec::new();

        for (protocol, path) in transports() {
            let path = PathBuf::from(path);
            match grouped.iter_mut().find(|held| held.path == path) {
                Some(held) if !held.protocols.contains(&protocol) => held.protocols.push(protocol),
                Some(_) => {}
                None => grouped.push(Transport {
                    protocols: vec![protocol],
                    path,
                }),
            }
        }

        grouped
    }

    fn announce(plan: &Plan) {
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        for line in &plan.lines {
            let kind = crate::bridges::transport_of(line).unwrap_or_else(|| "vanilla".to_string());
            *kinds.entry(kind).or_default() += 1;
        }

        if !plan.lines.is_empty() {
            let summary: Vec<String> = kinds
                .iter()
                .map(|(kind, count)| format!("{count} {kind}"))
                .collect();
            log::info!(
                "[+] tor has {} bridge(s) {}: {}",
                plan.lines.len(),
                plan.source,
                summary.join(", ")
            );
        }

        for transport in &plan.transports {
            log::info!(
                "[+] {} speaks {}",
                transport.path.display(),
                transport.protocols.join(", ")
            );
        }

        if !plan.missing.is_empty() {
            log::warn!(
                "[-] nothing here can speak {}; {}",
                plan.missing.join(", "),
                crate::bridges::install_hint()
            );
        }
    }

    async fn auto_plan(state: &Path, through: Option<SocketAddr>) -> Plan {
        let (lines, source) = crate::bridges::fetch(state, through).await;
        let lines = crate::bridges::keep_reachable(lines, through).await;
        let plan = crate::bridges::plan_async(lines, source, manual_transports()).await;
        announce(&plan);
        plan
    }

    fn build_config(
        state: &Path,
        through: Option<SocketAddr>,
        plan: Option<&Plan>,
        slot: Option<&str>,
    ) -> Result<TorClientConfig> {
        prepare_dir(state)?;
        let home = match slot {
            Some(name) => state.join("attempts").join(name),
            None => state.to_path_buf(),
        };
        let cache = home.join("cache");
        let data = home.join("state");
        prepare_dir(&home)?;
        prepare_dir(&cache)?;
        prepare_dir(&data)?;

        let mut builder = TorClientConfigBuilder::default();
        builder
            .storage()
            .cache_dir(CfgPath::new(cache.to_string_lossy().to_string()));
        builder
            .storage()
            .state_dir(CfgPath::new(data.to_string_lossy().to_string()));

        // Without a tunnel to dial through, tor leaves through the upstream proxy, if there is one.
        let proxy = match through {
            Some(tunnel) => {
                Some(
                    format!("socks5://{tunnel}")
                        .parse()
                        .map_err(|e| TorError::Tunnel {
                            tunnel,
                            reason: format!("{e}"),
                        })?,
                )
            }
            None => upstream_proxy(),
        };
        if let Some(proxy) = proxy {
            builder.channel().outbound_proxy(proxy);
        } else if let Some(proxy) = crate::upstream::configured() {
            // Connecting directly would leave outside the proxy aether was told to dial through.
            return Err(TorError::UpstreamProxy(proxy.endpoint()).into());
        }

        if let Some(plan) = plan {
            let mut taken = 0usize;
            for line in &plan.lines {
                match line.parse::<BridgeConfigBuilder>() {
                    Ok(bridge) => {
                        builder.bridges().bridges().push(bridge);
                        taken += 1;
                    }
                    Err(e) => log::warn!("[-] skipping a bridge tor cannot read: {e}"),
                }
            }

            if taken == 0 {
                return Err(TorError::NoReadableBridges.into());
            }

            for transport in &plan.transports {
                let mut named = Vec::new();
                for protocol in &transport.protocols {
                    named.push(protocol.parse().map_err(|e| TorError::Transport {
                        protocol: protocol.to_string(),
                        reason: format!("{e}"),
                    })?);
                }

                let mut entry = arti_client::config::pt::TransportConfigBuilder::default();
                entry
                    .protocols(named)
                    .path(CfgPath::new(transport.path.to_string_lossy().to_string()))
                    .run_on_startup(true);
                builder.bridges().transports().push(entry);
            }
        }

        builder
            .build()
            .map_err(|e| TorError::Configuration(format!("{e}")).into())
    }

    struct AbortOnDrop(tokio::task::AbortHandle);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    struct Sleeper {
        client: Client,
        keep: bool,
    }

    impl Drop for Sleeper {
        fn drop(&mut self) {
            if !self.keep {
                self.client.set_dormant(arti_client::DormantMode::Soft);
            }
        }
    }

    fn watch_progress(
        client: Client,
        label: &'static str,
        seen: std::sync::Arc<std::sync::atomic::AtomicU64>,
        started: std::time::Instant,
    ) -> AbortOnDrop {
        let task = tokio::spawn(async move {
            use futures::StreamExt;
            use std::sync::atomic::Ordering;

            let mut events = client.bootstrap_events();
            let mut shown = String::new();
            let mut best = 0u64;

            while let Some(status) = events.next().await {
                let reached = (status.as_frac().max(0.0) * 1000.0).round() as u64;
                if reached > best {
                    best = reached;
                    seen.store(started.elapsed().as_secs(), Ordering::Relaxed);
                }

                let line = status.to_string();
                if line == shown {
                    continue;
                }
                shown = line.clone();

                if status.blocked().is_some() {
                    log::warn!("[-] tor {label}: {line}");
                } else {
                    log::info!("[*] tor {label}: {line}");
                }
            }
        });

        AbortOnDrop(task.abort_handle())
    }

    async fn boot(
        config: TorClientConfig,
        label: &'static str,
        stall: Option<Duration>,
    ) -> Result<Client> {
        use std::sync::atomic::{AtomicU64, Ordering};

        let client = TorClient::builder()
            .config(config)
            .create_unbootstrapped()
            .map_err(|e| TorError::Client(format!("{e}")))?;

        let started = std::time::Instant::now();
        let seen = std::sync::Arc::new(AtomicU64::new(0));
        let _watcher = watch_progress(client.clone(), label, seen.clone(), started);
        let mut sleeper = Sleeper {
            client: client.clone(),
            keep: false,
        };

        let booted: Result<()> = match stall {
            None => client
                .bootstrap()
                .await
                .map_err(|e| AetherError::from(TorError::Bootstrap(format!("{e}")))),
            Some(limit) => {
                let handle = client.clone();
                let running = async move { handle.bootstrap().await };
                tokio::pin!(running);

                loop {
                    tokio::select! {
                        outcome = &mut running => {
                            break outcome
                                .map_err(|e| AetherError::from(TorError::Bootstrap(format!("{e}"))));
                        }
                        _ = tokio::time::sleep(STALL_CHECK) => {
                            let quiet = started
                                .elapsed()
                                .as_secs()
                                .saturating_sub(seen.load(Ordering::Relaxed));

                            if quiet >= limit.as_secs() {
                                break Err(TorError::NoHeadway(quiet).into());
                            }
                        }
                    }
                }
            }
        };

        booted?;
        prove(&client, label).await?;

        sleeper.keep = true;
        Ok(client)
    }

    fn proof_target() -> (String, u16) {
        let raw = crate::settings::var("AETHER_TOR_CHECK").unwrap_or_default();
        super::parse_proof_target(&raw)
    }

    async fn prove(client: &Client, label: &'static str) -> Result<()> {
        let (host, port) = proof_target();
        log::info!("[*] tor {label}: trying a way out through {host}:{port}");

        match tokio::time::timeout(PROOF_LIMIT, client.connect((host.as_str(), port))).await {
            Ok(Ok(_stream)) => {
                log::info!("[+] tor {label}: the way out is open");
                Ok(())
            }
            Ok(Err(e)) => Err(TorError::Unreachable {
                host,
                port,
                reason: format!("{e}"),
            }
            .into()),
            Err(_) => Err(TorError::Silent {
                host,
                port,
                seconds: PROOF_LIMIT.as_secs(),
            }
            .into()),
        }
    }

    struct Limits {
        attempts: usize,
        deadline: Option<Duration>,
        stall: Option<Duration>,
    }

    async fn stage(
        state: &Path,
        through: Option<SocketAddr>,
        plan: Option<&Plan>,
        label: &'static str,
        limits: Limits,
        slot: Option<&str>,
    ) -> Result<Client> {
        let Limits {
            attempts,
            deadline,
            stall,
        } = limits;
        let mut tried = 0usize;
        loop {
            tried += 1;
            let config = build_config(state, through, plan, slot)?;
            let run = boot(config, label, stall);

            let outcome = match deadline {
                Some(limit) => match tokio::time::timeout(limit, run).await {
                    Ok(result) => result,
                    Err(_) => Err(TorError::NoAnswer(limit.as_secs()).into()),
                },
                None => run.await,
            };

            match outcome {
                Ok(client) => return Ok(client),
                Err(e) if tried >= attempts => return Err(e),
                Err(e) => {
                    log::warn!("[-] tor {label} failed: {e}; trying again in {BOOTSTRAP_RETRY:?}");
                    tokio::time::sleep(BOOTSTRAP_RETRY).await;
                }
            }
        }
    }

    async fn establish(state: &Path, through: Option<SocketAddr>, rounds: usize) -> Result<Client> {
        let policy = bridges();

        if let Bridges::Manual(lines) = &policy {
            let plan =
                crate::bridges::plan_async(lines.clone(), "given by hand", manual_transports())
                    .await;
            announce(&plan);
            if plan.is_empty() {
                return Err(TorError::TransportMissing(crate::bridges::install_hint()).into());
            }
            return stage(
                state,
                through,
                Some(&plan),
                "over your bridges",
                Limits {
                    attempts: rounds,
                    deadline: None,
                    stall: None,
                },
                None,
            )
            .await;
        }

        let forced = matches!(policy, Bridges::Auto { forced: true });
        let may_fall_back = match (&policy, through) {
            (Bridges::Disabled, _) => false,
            (_, Some(_)) => forced,
            _ => true,
        };

        if !forced {
            let attempts = if may_fall_back { 1 } else { rounds };
            let deadline = may_fall_back.then(direct_probe);
            let tries = stage(
                state,
                through,
                None,
                "reaching the network",
                Limits {
                    attempts,
                    deadline,
                    stall: None,
                },
                Some("direct"),
            );
            match tries.await {
                Ok(client) => return Ok(client),
                Err(e) if !may_fall_back => return Err(e),
                Err(e) => log::warn!("[-] tor could not get through on its own: {e}"),
            }
        }

        if through.is_some() {
            log::warn!(
                "[-] a pluggable transport dials for itself, outside the tunnel; plain bridges go \
                 through it, so they are the ones that work on a network which blocks tor outright"
            );
        }

        let plan = auto_plan(state, through).await;
        if plan.is_empty() {
            return Err(TorError::BlockedWithoutTransport(crate::bridges::install_hint()).into());
        }

        if let Some(client) = try_each_transport(state, through, &plan).await? {
            return Ok(client);
        }

        stage(
            state,
            through,
            Some(&plan),
            "over bridges",
            Limits {
                attempts: rounds,
                deadline: None,
                stall: None,
            },
            Some("all"),
        )
        .await
    }

    fn bridge_probe() -> Duration {
        crate::settings::var("AETHER_TOR_BRIDGE_SECS")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .map(Duration::from_secs)
            .unwrap_or(BRIDGE_PROBE)
    }

    fn stall_limit() -> Duration {
        crate::settings::var("AETHER_TOR_STALL_SECS")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .map(Duration::from_secs)
            .unwrap_or(STALL_LIMIT)
    }

    async fn try_each_transport(
        state: &Path,
        through: Option<SocketAddr>,
        plan: &Plan,
    ) -> Result<Option<Client>> {
        let worked = crate::bridges::recall(state);
        let waves = crate::bridges::waves(plan, worked.as_deref());
        if waves.is_empty() {
            return Ok(None);
        }

        let deadline = bridge_probe();
        let names: Vec<&str> = waves.iter().map(|(name, _)| name.as_str()).collect();
        log::info!("[*] tor will try {} in turn", names.join(", then "));

        for (name, wave) in &waves {
            for round in 1..=WAVE_TRIES {
                let mut only = wave.clone();
                crate::bridges::shuffle(&mut only.lines);

                let where_to: Vec<String> = only
                    .lines
                    .iter()
                    .filter_map(|line| crate::bridges::address_of(line))
                    .map(|address| address.to_string())
                    .collect();

                log::info!(
                    "[*] {name}: go {round} of {WAVE_TRIES}, dropped after {}s without headway, \
                     over {}",
                    stall_limit().as_secs(),
                    if where_to.is_empty() {
                        format!("{} bridge(s)", only.lines.len())
                    } else {
                        where_to.join(", ")
                    }
                );

                let outcome = stage(
                    state,
                    through,
                    Some(&only),
                    "over bridges",
                    Limits {
                        attempts: 1,
                        deadline: Some(deadline),
                        stall: Some(stall_limit()),
                    },
                    Some(name.as_str()),
                )
                .await;

                match outcome {
                    Ok(client) => {
                        crate::bridges::remember(state, name);
                        log::info!("[+] {name} got through");
                        return Ok(Some(client));
                    }
                    Err(e) => log::warn!("[-] {name} did not get through: {e}"),
                }
            }
        }

        log::warn!("[-] no transport got through on its own; trying every bridge together");
        Ok(None)
    }

    fn announce_exit(proxy: SocketAddr, what: &'static str) {
        let proxy = crate::socks::dialable(proxy);
        tokio::spawn(async move {
            crate::exitloc::report_through_socks(proxy, what).await;
        });
    }

    /// Binds Tor's http proxy when one is asked for, with --tor-http.
    async fn bind_http() -> Result<Option<TcpListener>> {
        match http_listen_address() {
            Some(address) => Ok(Some(
                crate::socks::bind_listener("tor http proxy", address, "--tor-http").await?,
            )),
            None => Ok(None),
        }
    }

    async fn serve(
        listener: TcpListener,
        http: Option<TcpListener>,
        client: Client,
        kind: &'static str,
        rules: bool,
    ) -> Result<()> {
        let connector = move |host: String, port: u16| {
            let client = client.clone();
            async move {
                client
                    .connect((host.as_str(), port))
                    .await
                    .map(|stream| {
                        use tokio_util::compat::FuturesAsyncReadCompatExt;
                        stream.compat()
                    })
                    .map_err(std::io::Error::other)
            }
        };

        // Served inside this future, so that it ends with it, letting go of its port, also when
        // the future is dropped as the core ends. Its failing leaves the socks5 one serving.
        let http_connector = connector.clone();
        let http_proxy = async move {
            if let Some(http_listener) = http {
                if let Err(e) = crate::socks::serve_http_connector(
                    http_listener,
                    "tor http proxy",
                    crate::socks::Count::Here,
                    http_connector,
                )
                .await
                {
                    log::error!("[-] the tor http proxy stopped: {e}");
                }
            }
            std::future::pending::<std::convert::Infallible>().await
        };

        tokio::select! {
            outcome = crate::socks::serve_connector(
                listener,
                kind,
                rules,
                crate::socks::Count::Here,
                connector,
            ) => outcome,
            never = http_proxy => match never {},
        }
    }

    /// The upstream proxy tor dials through when no tunnel carries it, see
    /// [crate::upstream::Upstream::tor_proxy]. One tor cannot read is one it cannot dial through,
    /// and is not printed, as it may carry a password.
    fn upstream_proxy() -> Option<ProxyProtocol> {
        crate::upstream::configured()?.tor_proxy()?.parse().ok()
    }

    /// Says how tor reaches the network when no tunnel carries it: through the upstream proxy, or
    /// directly when there is none; with one tor cannot dial through, tor does not start.
    fn announce_upstream() {
        let Some(proxy) = crate::upstream::configured() else {
            return;
        };
        match proxy.tor_proxy() {
            Some(_) => log::info!(
                "[*] tor dials out through the upstream proxy at {}",
                proxy.endpoint()
            ),
            None => log::warn!(
                "[-] tor cannot dial through the upstream proxy at {}, which is no socks5 address, \
                 or has a password and is not on this machine; it does not connect directly instead",
                proxy.endpoint()
            ),
        }
    }

    /// Waits for the core's socks5 server on `through`: the core holds its listener from its start
    /// and answers once a tunnel serves it.
    async fn wait_for_proxy(through: SocketAddr) {
        crate::socks::until_answered(through, Duration::from_secs(2), || {
            log::info!("[*] tor is waiting for the tunnel proxy at {through}")
        })
        .await
    }

    pub async fn run_chain(through: SocketAddr, state: PathBuf) -> Result<()> {
        init_tracing();
        let listen = listen_address();
        // Both held from the start, as the core holds its own: the user dials them while the
        // tunnel and Tor come up, and no other program may take them meanwhile.
        let listener = crate::socks::bind_listener("tor socks5", listen, "--tor-bind").await?;
        let listen = listener.local_addr().unwrap_or(listen);
        let http = bind_http().await?;

        wait_for_proxy(through).await;
        log::info!("[*] bootstrapping tor through the tunnel at {through}");

        let client = establish(&state, Some(through), FOREVER).await?;
        log::info!("[+] tor is ready; {listen} leaves through tor, carried by the tunnel");
        announce_exit(listen, "tor through the tunnel");

        serve(listener, http, client, "tor socks5", true).await
    }

    /// Tor with no tunnel underneath it, serving `listener`, which the core holds on `listen` from
    /// its start; its http proxy is held from the start as well.
    pub async fn run_only(listener: TcpListener, listen: SocketAddr, state: PathBuf) -> Result<()> {
        init_tracing();
        // The port the system gave, where --bind names port 0.
        let listen = listener.local_addr().unwrap_or(listen);
        let http = bind_http().await?;

        log::info!("[*] bootstrapping tor with no tunnel underneath it");
        announce_upstream();

        let client = establish(&state, None, FOREVER).await?;
        log::info!("[+] tor is ready; {listen} leaves through tor");
        announce_exit(listen, "tor");

        serve(listener, http, client, "tor socks5", true).await
    }

    /// Starts Tor for the tunnel to be dialled through: its socks5 address, and the handle that
    /// ends it with the core.
    pub async fn start_reverse(state: PathBuf) -> Result<(SocketAddr, crate::carrier::Carrier)> {
        init_tracing();
        let listen = listen_address();
        let listener = crate::socks::bind_listener("tor socks5", listen, "--tor-bind").await?;
        let http = bind_http().await?;
        // Where the tunnel dials Tor: where its listener is bound, a port 0 asked for being the port
        // the system picked.
        let dialled = crate::socks::dialable(listener.local_addr().unwrap_or(listen));

        log::info!("[*] bootstrapping tor; the tunnel will be dialled through it");
        // The upstream is still the proxy aether was given: the caller points it at tor once tor is up.
        announce_upstream();

        let client = establish(&state, None, REVERSE_ATTEMPTS).await?;
        log::info!("[+] tor is ready; the tunnel goes out through {dialled}");
        announce_exit(dialled, "tor");

        let serving =
            tokio::spawn(async move { serve(listener, http, client, "tor socks5", false).await });

        Ok((dialled, serving))
    }

    fn prepare_dir(path: &Path) -> Result<()> {
        std::fs::create_dir_all(path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(path, perms)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_errors_read_as_they_did_before_they_had_a_type() {
        let detail = |error: TorError| AetherError::from(error).detail();
        assert_eq!(detail(TorError::NoHeadway(30)), "no headway for 30s");
        assert_eq!(
            detail(TorError::Silent {
                host: "example.com".into(),
                port: 443,
                seconds: 45,
            }),
            "tor came up but example.com:443 stayed silent for 45s"
        );
        assert_eq!(
            detail(TorError::Tunnel {
                tunnel: "127.0.0.1:1819".parse().expect("an address"),
                reason: "refused".into(),
            }),
            "tor cannot dial through 127.0.0.1:1819: refused"
        );
        assert!(detail(TorError::NotBuiltIn).starts_with("this build has no tor support"));
    }

    /// The hold on the tor settings of a test: the variables are the whole process's, and the
    /// tests run side by side, so each test holds them first, or one clearing them would wipe a
    /// value another had just set. They start out clear, and are cleared again as the hold is
    /// let go, also by a test that failed half way.
    struct SettingsHeld {
        _held: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for SettingsHeld {
        fn drop(&mut self) {
            clear();
        }
    }

    /// Waits for the hold on the tor settings, see `SettingsHeld`. A test that failed while it
    /// held them poisoned the lock, but cleared them all the same, so the lock is taken anyway.
    fn hold_settings() -> SettingsHeld {
        static SETTINGS: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        let held = SETTINGS
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear();
        SettingsHeld { _held: held }
    }

    fn clear() {
        crate::settings::remove("AETHER_TOR");
        crate::settings::remove("AETHER_TOR_DIR");
        crate::settings::remove("AETHER_TOR_BIND");
        crate::settings::remove("AETHER_TOR_BRIDGES");
        crate::settings::remove("AETHER_TOR_PT");
    }

    #[test]
    fn every_mode_has_a_spelling() {
        let _settings = hold_settings();
        assert_eq!(mode(), Mode::Off);
        for written in ["1", "on", "chain", "yes"] {
            crate::settings::set("AETHER_TOR", written);
            assert_eq!(mode(), Mode::Chain, "{written}");
        }
        for written in ["reverse", "rev", "warp-over-tor"] {
            crate::settings::set("AETHER_TOR", written);
            assert_eq!(mode(), Mode::Reverse, "{written}");
        }
        for written in ["only", "alone", "tor-only", "direct"] {
            crate::settings::set("AETHER_TOR", written);
            assert_eq!(mode(), Mode::Only, "{written}");
        }
        for written in ["0", "off", "false", "no"] {
            crate::settings::set("AETHER_TOR", written);
            assert_eq!(mode(), Mode::Off, "{written}");
        }
    }

    #[test]
    fn the_state_dir_sits_beside_the_identity_file() {
        let _settings = hold_settings();
        assert_eq!(state_dir("aether.toml"), PathBuf::from("aether-tor"));
        assert_eq!(
            state_dir("/etc/aether/aether.toml"),
            PathBuf::from("/etc/aether/aether-tor")
        );
        crate::settings::set("AETHER_TOR_DIR", "/var/lib/aether-tor");
        assert_eq!(
            state_dir("aether.toml"),
            PathBuf::from("/var/lib/aether-tor")
        );
    }

    #[test]
    fn the_tor_listener_has_a_default_of_its_own() {
        let _settings = hold_settings();
        assert_eq!(listen_address(), "127.0.0.1:1820".parse().unwrap());
        crate::settings::set("AETHER_TOR_BIND", "127.0.0.1:9150");
        assert_eq!(listen_address(), "127.0.0.1:9150".parse().unwrap());
    }

    #[test]
    fn bridges_are_read_one_per_entry() {
        let _settings = hold_settings();
        assert!(bridge_lines().is_empty());
        crate::settings::set(
            "AETHER_TOR_BRIDGES",
            "obfs4 192.0.2.55:38114 316E64 cert=abc iat-mode=0 ; obfs4 198.51.100.25:443 7DD627 cert=def",
        );
        let lines = bridge_lines();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("obfs4 192.0.2.55"));
        assert!(lines[1].starts_with("obfs4 198.51.100.25"));
    }

    #[test]
    fn a_transport_may_be_named_or_assumed_to_be_obfs4() {
        let _settings = hold_settings();
        assert!(transports().is_empty());
        crate::settings::set("AETHER_TOR_PT", "/usr/bin/lyrebird");
        assert_eq!(
            transports(),
            vec![("obfs4".to_string(), "/usr/bin/lyrebird".to_string())]
        );
        crate::settings::set(
            "AETHER_TOR_PT",
            "obfs4=/usr/bin/lyrebird;snowflake=/usr/bin/snowflake-client",
        );
        assert_eq!(
            transports(),
            vec![
                ("obfs4".to_string(), "/usr/bin/lyrebird".to_string()),
                (
                    "snowflake".to_string(),
                    "/usr/bin/snowflake-client".to_string()
                ),
            ]
        );
    }
}

#[cfg(test)]
mod bridge_file_tests {
    use super::*;

    #[test]
    fn a_torrc_shaped_file_reads_line_by_line() {
        let text = "\
# my bridges
Bridge obfs4 1.2.3.4:443 ABCD cert=xx iat-mode=0

bridge obfs4 5.6.7.8:80 EF01 cert=yy iat-mode=0
9.9.9.9:443 0123456789012345678901234567890123456789
";
        let lines = read_bridge_lines(text);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("obfs4 1.2.3.4:443"));
        assert!(lines[1].starts_with("obfs4 5.6.7.8:80"));
        assert!(lines[2].starts_with("9.9.9.9:443"));
    }

    #[test]
    fn comments_and_blank_lines_carry_nothing() {
        assert!(read_bridge_lines("\n  \n# only a comment\n").is_empty());
    }

    #[test]
    fn bridge_prefix_is_case_insensitive_and_utf8_safe() {
        let lines = read_bridge_lines("BRIDGE\tobfs4 1.2.3.4:443 ABCD\n€€€€ 1.2.3.4:443\n");
        assert_eq!(lines, vec!["obfs4 1.2.3.4:443 ABCD", "€€€€ 1.2.3.4:443"]);
    }

    #[test]
    fn proof_target_handles_ipv6_and_ports() {
        assert_eq!(
            parse_proof_target(""),
            ("check.torproject.org".to_string(), 443)
        );
        assert_eq!(
            parse_proof_target("example.com:8443"),
            ("example.com".to_string(), 8443)
        );
        assert_eq!(
            parse_proof_target("[2606:4700::1]:8443"),
            ("2606:4700::1".to_string(), 8443)
        );
        assert_eq!(
            parse_proof_target("[2606:4700::1]"),
            ("2606:4700::1".to_string(), 443)
        );
        assert_eq!(
            parse_proof_target("2606:4700::1"),
            ("2606:4700::1".to_string(), 443)
        );
    }
}
