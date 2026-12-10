use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rand::RngExt;

use crate::consts;
use crate::error::{AetherError, Result};

pub const AUTO_SNI_DEFAULTS: &[&str] = &[
    "none",
    "chatgpt.com",
    "cdn.oaistatic.com",
    "gitlab.com",
    "cdnjs.cloudflare.com",
    "www.canva.com",
    "www.udemy.com",
    "www.google.com",
    "connectivitycheck.gstatic.com",
    "update.googleapis.com",
    "ocsp.digicert.com",
    "time.apple.com",
    "cdn.jsdelivr.net",
];

const SUBDOMAIN_PREFIXES: &[&str] = &["cdn", "edge", "api", "static", "img", "assets"];
const SNI_STRIKE_LIMIT: u32 = 2;
const SNI_COOLDOWN: Duration = Duration::from_secs(600);
const SNI_HEALTHY_DURATION: Duration = Duration::from_secs(300);

tokio::task_local! {
    static TASK_SNI: String;
}

// shortcut: process-global SESSION_SNI assumes one MASQUE session per process; pass wire_sni via Hop/VerifyParams if concurrent FFI sessions need distinct SNIs.
static SESSION_SNI: LazyLock<RwLock<Option<String>>> = LazyLock::new(Default::default);

pub struct SessionSniGuard {
    previous: Option<String>,
}

impl SessionSniGuard {
    pub fn set(wire_sni: String) -> Self {
        let mut slot = SESSION_SNI.write().unwrap_or_else(PoisonError::into_inner);
        let previous = slot.replace(wire_sni);
        Self { previous }
    }
}

impl Drop for SessionSniGuard {
    fn drop(&mut self) {
        let mut slot = SESSION_SNI.write().unwrap_or_else(PoisonError::into_inner);
        *slot = self.previous.take();
    }
}

pub async fn with_sni<F: Future>(wire_sni: String, future: F) -> F::Output {
    TASK_SNI.scope(wire_sni, future).await
}

pub fn task_sni_override() -> Option<String> {
    TASK_SNI.try_with(Clone::clone).ok()
}

fn session_sni_override() -> Option<String> {
    SESSION_SNI
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SniSpec {
    None,
    Exact(String),
    Wildcard(String),
}

impl SniSpec {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
            return Ok(Self::None);
        }
        if let Some(base) = trimmed.strip_prefix("*.") {
            let clean = validate_domain(base, raw)?;
            if clean.len() > 241 {
                return Err(AetherError::Tls(format!(
                    "--masque-sni: wildcard base {raw} exceeds 241 bytes"
                )));
            }
            return Ok(Self::Wildcard(clean));
        }
        let clean = validate_domain(trimmed, raw)?;
        Ok(Self::Exact(clean))
    }

    pub fn key(&self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Exact(d) => d.clone(),
            Self::Wildcard(base) => format!("*.{base}"),
        }
    }

    pub fn render(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::Exact(d) => d.clone(),
            Self::Wildcard(base) => {
                let mut rng = rand::rng();
                let prefix = SUBDOMAIN_PREFIXES[rng.random_range(0..SUBDOMAIN_PREFIXES.len())];
                let tag: u32 = rng.random_range(0x1000..=0xffff);
                format!("{prefix}-{tag:04x}.{base}")
            }
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::None => "<none>".to_string(),
            Self::Exact(d) => d.clone(),
            Self::Wildcard(base) => format!("*.{base}"),
        }
    }
}

fn validate_domain(candidate: &str, original: &str) -> Result<String> {
    let name = candidate.strip_suffix('.').unwrap_or(candidate);
    if name.is_empty()
        || name.ends_with('.')
        || name.parse::<IpAddr>().is_ok()
        || !crate::dns::valid_domain(name)
    {
        return Err(AetherError::Tls(format!(
            "--masque-sni: {original} is no domain name"
        )));
    }
    Ok(name.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniPool {
    specs: Vec<SniSpec>,
}

impl SniPool {
    pub fn default_single() -> Self {
        Self {
            specs: vec![SniSpec::Exact(consts::DEFAULT_MASQUE_SNI.to_string())],
        }
    }

    pub fn auto_pool() -> Self {
        let specs = AUTO_SNI_DEFAULTS
            .iter()
            .filter_map(|s| SniSpec::parse(s).ok())
            .collect();
        Self { specs }
    }

    pub fn from_specs(specs: Vec<SniSpec>) -> Self {
        let mut seen = HashSet::new();
        let mut deduped = Vec::with_capacity(specs.len());
        for spec in specs {
            if seen.insert(spec.key()) {
                deduped.push(spec);
            }
        }
        if deduped.is_empty() {
            return Self::default_single();
        }
        Self { specs: deduped }
    }

    pub fn parse_inline(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default_single());
        }
        let mut specs = Vec::new();
        for token in trimmed
            .split([',', ';'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            if token.eq_ignore_ascii_case("auto") {
                specs.extend(Self::auto_pool().specs);
            } else {
                specs.push(SniSpec::parse(token)?);
            }
        }
        if specs.is_empty() {
            return Ok(Self::default_single());
        }
        Ok(Self::from_specs(specs))
    }

    pub fn parse_file_contents(contents: &str, source: &str) -> Result<Self> {
        let mut specs = Vec::new();
        for line in contents.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            for token in line
                .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                .filter(|t| !t.is_empty())
            {
                if token.eq_ignore_ascii_case("auto") {
                    specs.extend(Self::auto_pool().specs);
                } else {
                    specs.push(SniSpec::parse(token)?);
                }
            }
        }
        if specs.is_empty() {
            return Err(AetherError::Tls(format!(
                "--masque-sni-file: {source} contains no usable SNI entries"
            )));
        }
        Ok(Self::from_specs(specs))
    }

    pub fn from_env() -> Result<Self> {
        let mut combined: Vec<SniSpec> = Vec::new();
        let has_file = match crate::settings::var("AETHER_MASQUE_SNI_FILE") {
            Ok(path) if !path.trim().is_empty() => {
                let trimmed = path.trim();
                let data = std::fs::read_to_string(Path::new(trimmed))
                    .map_err(|e| AetherError::Tls(format!("--masque-sni-file {trimmed}: {e}")))?;
                combined.extend(Self::parse_file_contents(&data, trimmed)?.specs);
                true
            }
            _ => false,
        };

        let inline = crate::settings::var("AETHER_MASQUE_SNI").unwrap_or_default();
        if !inline.trim().is_empty() {
            combined.extend(Self::parse_inline(&inline)?.specs);
        } else if !has_file {
            return Ok(Self::default_single());
        }

        Ok(Self::from_specs(combined))
    }

    pub fn candidates(&self) -> &[SniSpec] {
        &self.specs
    }

    pub fn len(&self) -> usize {
        self.specs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn is_multi(&self) -> bool {
        self.specs.len() > 1
    }

    pub fn render_at(&self, index: usize) -> String {
        if self.specs.is_empty() {
            return consts::DEFAULT_MASQUE_SNI.to_string();
        }
        self.specs[index % self.specs.len()].render()
    }
}

pub fn check_sni_options() -> Result<()> {
    let _ = SniPool::from_env()?;
    Ok(())
}

pub fn primary_wire_sni() -> Result<String> {
    if let Some(active) = task_sni_override() {
        return Ok(active);
    }
    if let Some(active) = session_sni_override() {
        return Ok(active);
    }
    let pool = SniPool::from_env()?;
    Ok(pool.render_at(0))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    CdnEcmpMiss,
    DpiInject,
    DpiBlackhole,
    DpiReset,
    UdpBlocked,
    TransientNetwork,
    Other,
}

pub fn classify_error(message: &str, peer_port: u16) -> FailureKind {
    let lower = message.to_ascii_lowercase();
    if lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("no route to host")
        || lower.contains("network is down")
        || lower.contains("enobufs")
        || lower.contains("no buffer space")
        || lower.contains("local network offline")
    {
        return FailureKind::TransientNetwork;
    }
    if lower.contains("wrong_version_number") || lower.contains("wrong version number") {
        return FailureKind::DpiInject;
    }
    if matches!(peer_port, 443 | 8443 | 4443)
        && (lower.contains("status 400")
            || lower.contains("status 403")
            || lower.contains("http:400")
            || lower.contains("tls pin")
            || lower.contains("certificate_unknown")
            || lower.contains("certificate_verify_failed")
            || lower.contains("handshake_failure"))
    {
        return FailureKind::CdnEcmpMiss;
    }
    if lower.contains("forcibly closed")
        || lower.contains("10054")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
    {
        return FailureKind::DpiReset;
    }
    if lower.contains("quic") && (lower.contains("timed out") || lower.contains("timeout")) {
        return FailureKind::UdpBlocked;
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return FailureKind::DpiBlackhole;
    }
    FailureKind::Other
}

pub fn alternate_h2_port(peer: SocketAddr) -> SocketAddr {
    let next_port = match peer.port() {
        443 | 8443 => 4443,
        4443 => 8095,
        8095 => 4443,
        _ => 4443,
    };
    SocketAddr::new(peer.ip(), next_port)
}

#[derive(Debug, Default)]
pub struct SniStrikes {
    current: Option<String>,
    in_a_row: u32,
    resting: HashMap<String, Instant>,
    cursor: usize,
}

impl SniStrikes {
    pub fn using(&mut self, spec: &SniSpec) {
        let key = spec.key();
        if self.current.as_deref() != Some(key.as_str()) {
            self.current = Some(key);
            self.in_a_row = 0;
        }
    }

    pub fn ended(&mut self, lasted: Duration, kind: FailureKind, now: Instant) -> bool {
        if lasted >= SNI_HEALTHY_DURATION {
            self.in_a_row = 0;
            return false;
        }
        if matches!(
            kind,
            FailureKind::CdnEcmpMiss | FailureKind::TransientNetwork
        ) {
            return false;
        }
        // Only definitive active DPI injection triggers a 1-strike ban; timeouts (DpiBlackhole)
        // require consecutive strikes so a single 2s local glitch never poisons a healthy SNI.
        let immediate = matches!(kind, FailureKind::DpiInject);
        self.in_a_row = self.in_a_row.saturating_add(1);
        if immediate || self.in_a_row >= SNI_STRIKE_LIMIT {
            self.in_a_row = 0;
            if let Some(key) = self.current.take() {
                self.resting.insert(key, now + SNI_COOLDOWN);
                return true;
            }
        }
        false
    }

    #[cfg(test)]
    pub fn is_resting(&mut self, key: &str, now: Instant) -> bool {
        self.resting.retain(|_, until| *until > now);
        self.resting.contains_key(key)
    }

    pub fn pick_next(&mut self, pool: &SniPool, now: Instant) -> SniSpec {
        self.resting.retain(|_, until| *until > now);
        let list = pool.candidates();
        if list.is_empty() {
            return SniSpec::Exact(consts::DEFAULT_MASQUE_SNI.to_string());
        }
        let n = list.len();
        for offset in 0..n {
            let idx = (self.cursor + offset) % n;
            let spec = &list[idx];
            if !self.resting.contains_key(&spec.key()) {
                self.cursor = (idx + 1) % n;
                return spec.clone();
            }
        }
        let oldest = list
            .iter()
            .min_by_key(|s| self.resting.get(&s.key()).copied().unwrap_or(now))
            .cloned()
            .unwrap_or_else(|| list[0].clone());
        oldest
    }
}

pub const POOL: &[&str] = &[
    consts::DEFAULT_MASQUE_SNI,
    "cdnjs.cloudflare.com",
    "imagedelivery.net",
    "static.cloudflareinsights.com",
    "developers.cloudflare.com",
    "blog.cloudflare.com",
    "speed.cloudflare.com",
    "dash.cloudflare.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Auto,
    Names(Vec<String>),
}

pub fn parse(value: &str) -> Result<Setting> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("auto") {
        return Ok(Setting::Auto);
    }
    let mut names: Vec<String> = Vec::new();
    for piece in value.split(',') {
        let piece = piece.trim();
        if piece.is_empty() {
            return Err(AetherError::Tls(format!(
                "--masque-sni: {value} lists an empty name"
            )));
        }
        if piece.eq_ignore_ascii_case("auto") {
            return Err(AetherError::Tls(format!(
                "--masque-sni: {value} lists auto among names; auto stands alone"
            )));
        }
        let name = if piece.eq_ignore_ascii_case("none") || piece.eq_ignore_ascii_case("off") {
            String::new()
        } else if let Some(base) = piece.strip_prefix("*.") {
            let spec = SniSpec::parse(&format!("*.{base}"))?;
            spec.render()
        } else {
            crate::quic::masque_sni_of(piece)?
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(Setting::Names(names))
}

pub fn setting() -> Result<Setting> {
    parse(&crate::settings::var("AETHER_MASQUE_SNI").unwrap_or_default())
}

pub fn order(setting: &Setting, adopted: Option<&str>, offset: usize) -> Vec<String> {
    let mut names: Vec<String> = match setting {
        Setting::Auto => {
            let mut others: Vec<&str> = POOL[1..].to_vec();
            if !others.is_empty() {
                let turn = offset % others.len();
                others.rotate_left(turn);
            }
            std::iter::once(POOL[0])
                .chain(others)
                .map(str::to_string)
                .collect()
        }
        Setting::Names(names) => names.clone(),
    };
    if let Some(at) = adopted.and_then(|name| names.iter().position(|known| known == name)) {
        let name = names.remove(at);
        names.insert(0, name);
    }
    names
}

static ADOPTED: Mutex<Option<String>> = Mutex::new(None);

fn offset() -> usize {
    static OFFSET: OnceLock<usize> = OnceLock::new();
    *OFFSET.get_or_init(|| rand::random::<u32>() as usize)
}

pub fn candidates() -> Result<Vec<String>> {
    if let Some(task) = task_sni_override() {
        return Ok(vec![task]);
    }
    if let Some(session) = session_sni_override() {
        return Ok(vec![session]);
    }
    if let Ok(path) = crate::settings::var("AETHER_MASQUE_SNI_FILE") {
        if !path.trim().is_empty() {
            let pool = SniPool::from_env()?;
            let list: Vec<String> = pool.candidates().iter().map(SniSpec::render).collect();
            if !list.is_empty() {
                return Ok(list);
            }
        }
    }
    let setting = setting()?;
    let adopted = ADOPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    Ok(order(&setting, adopted.as_deref(), offset()))
}

pub fn current() -> Result<String> {
    let mut names = candidates()?;
    Ok(names.swap_remove(0))
}

pub fn adopt(name: &str) {
    if name.is_empty() {
        return;
    }
    *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(name.to_string());
}

pub(crate) fn forget() {
    *ADOPTED.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_sni_env() {
        crate::settings::remove("AETHER_MASQUE_SNI");
        crate::settings::remove("AETHER_MASQUE_SNI_FILE");
    }

    #[test]
    fn sni_spec_parses_none_exact_wildcard_and_rejects_bad_inputs() {
        assert_eq!(SniSpec::parse("none").unwrap(), SniSpec::None);
        assert_eq!(SniSpec::parse("OFF").unwrap(), SniSpec::None);
        assert_eq!(SniSpec::None.render(), "");

        assert_eq!(
            SniSpec::parse(" chatgpt.com. ").unwrap(),
            SniSpec::Exact("chatgpt.com".into())
        );

        let wc = SniSpec::parse("*.example.com").unwrap();
        assert_eq!(wc, SniSpec::Wildcard("example.com".into()));
        let rendered = wc.render();
        assert!(rendered.ends_with(".example.com"), "{rendered}");
        assert!(crate::dns::valid_domain(&rendered), "{rendered}");

        for bad in [
            "",
            "1.1.1.1",
            "2606:4700:103::1",
            "https://chatgpt.com",
            "bad host!",
            "*.1.1.1.1",
            "*.",
            "a..b.com",
        ] {
            assert!(SniSpec::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn sni_pool_parses_inline_auto_lists_and_file_contents() {
        let auto = SniPool::parse_inline("auto").unwrap();
        assert!(auto.is_multi());
        assert!(auto.candidates().contains(&SniSpec::None));
        assert!(auto
            .candidates()
            .contains(&SniSpec::Exact("chatgpt.com".into())));

        let list = SniPool::parse_inline("chatgpt.com, none, *.example.com, chatgpt.com").unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list.candidates()[0], SniSpec::Exact("chatgpt.com".into()));
        assert_eq!(list.candidates()[1], SniSpec::None);
        assert_eq!(
            list.candidates()[2],
            SniSpec::Wildcard("example.com".into())
        );

        let file = SniPool::parse_file_contents(
            "# comment\n\nchatgpt.com # inline comment\nnone\n*.example.com\n",
            "test.txt",
        )
        .unwrap();
        assert_eq!(file.len(), 3);

        assert!(SniPool::parse_file_contents("# only comments\n  \n", "empty.txt").is_err());
    }

    #[test]
    fn failure_classifier_distinguishes_ecmp_dpi_and_udp_causes() {
        assert_eq!(
            classify_error("h2 connect-ip status 400", 443),
            FailureKind::CdnEcmpMiss
        );
        assert_eq!(
            classify_error("tls handshake: HANDSHAKE_FAILURE_ON_CLIENT_HELLO", 8443),
            FailureKind::CdnEcmpMiss
        );
        assert_eq!(
            classify_error("tls: WRONG_VERSION_NUMBER", 443),
            FailureKind::DpiInject
        );
        assert_eq!(
            classify_error("tls: connection reset by peer (os error 10054)", 4443),
            FailureKind::DpiReset
        );
        assert_eq!(
            classify_error("h2 tls handshake timed out", 443),
            FailureKind::DpiBlackhole
        );
        assert_eq!(
            classify_error("quic handshake timed out", 4443),
            FailureKind::UdpBlocked
        );
        assert_eq!(
            alternate_h2_port("162.159.199.2:443".parse().unwrap()),
            "162.159.199.2:4443".parse().unwrap()
        );
        assert_eq!(
            alternate_h2_port("162.159.199.2:4443".parse().unwrap()),
            "162.159.199.2:8095".parse().unwrap()
        );
    }

    #[test]
    fn sni_strikes_rotates_on_dpi_block_and_ignores_ecmp_miss() {
        let pool = SniPool::parse_inline("a.example.com,b.example.com,none").unwrap();
        let now = Instant::now();
        let mut strikes = SniStrikes::default();

        let first = strikes.pick_next(&pool, now);
        assert_eq!(first, SniSpec::Exact("a.example.com".into()));
        strikes.using(&first);
        assert!(!strikes.ended(Duration::from_secs(2), FailureKind::CdnEcmpMiss, now));
        assert!(!strikes.is_resting("a.example.com", now));

        assert!(strikes.ended(Duration::from_secs(1), FailureKind::DpiInject, now));
        assert!(strikes.is_resting("a.example.com", now));

        let second = strikes.pick_next(&pool, now);
        assert_eq!(second, SniSpec::Exact("b.example.com".into()));
        strikes.using(&second);
        assert!(!strikes.ended(Duration::from_secs(5), FailureKind::DpiReset, now));
        assert!(strikes.ended(Duration::from_secs(5), FailureKind::DpiReset, now));
        assert!(strikes.is_resting("b.example.com", now));

        let third = strikes.pick_next(&pool, now);
        assert_eq!(third, SniSpec::None);

        // Transient local network glitches and single timeouts must never poison a working SNI.
        strikes.using(&third);
        assert_eq!(
            classify_error("io error: network is unreachable", 443),
            FailureKind::TransientNetwork
        );
        assert!(!strikes.ended(Duration::from_secs(1), FailureKind::TransientNetwork, now));
        assert!(!strikes.is_resting("none", now));
        assert!(!strikes.ended(Duration::from_secs(1), FailureKind::DpiBlackhole, now));
        assert!(!strikes.is_resting("none", now));

        assert!(!strikes.is_resting("a.example.com", now + SNI_COOLDOWN + Duration::from_secs(1)));
    }

    #[tokio::test]
    async fn task_sni_scope_isolates_concurrent_tasks_and_cli_flags_work() {
        let _options = crate::tls::hold_options().await;
        clear_sni_env();

        assert_eq!(primary_wire_sni().unwrap(), consts::DEFAULT_MASQUE_SNI);

        let t1 = tokio::spawn(with_sni("a.example.com".into(), async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            primary_wire_sni().unwrap()
        }));
        let t2 = tokio::spawn(with_sni(String::new(), async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            primary_wire_sni().unwrap()
        }));
        assert_eq!(t1.await.unwrap(), "a.example.com");
        assert_eq!(t2.await.unwrap(), "");

        assert_eq!(
            crate::cli::parse_args(vec!["--masque-sni".into(), "none".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert_eq!(primary_wire_sni().unwrap(), "");

        assert_eq!(
            crate::cli::parse_args(vec!["--masque-sni".into(), "auto".into()]).unwrap(),
            crate::cli::Parsed::Run
        );
        assert!(SniPool::from_env().unwrap().is_multi());

        assert!(crate::cli::parse_args(vec!["--masque-sni-file".into()]).is_err());

        clear_sni_env();
        crate::settings::set("AETHER_MASQUE_SNI", "1.1.1.1");
        assert!(check_sni_options().is_err());
        clear_sni_env();
    }

    #[tokio::test]
    async fn sni_less_handshake_omits_server_name_extension_on_wire_h2_and_h3() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = crate::tls::hold_options().await;
        clear_sni_env();
        crate::settings::set("AETHER_MASQUE_HTTP2", "1");
        crate::settings::remove("AETHER_MASQUE_H2_PEER");
        crate::settings::set("AETHER_MASQUE_SNI", "none");
        let identity = crate::account::handshake_identity();

        let (addr, hello_task) = crate::tls::client_hello::catch().await;
        let verify = crate::modes::masque::quick_verify_masque_peer(
            &identity,
            addr,
            None,
            crate::noize::NoizeConfig::off(),
        );
        let hello = tokio::select! {
            biased;
            h = hello_task => h.expect("client hello"),
            _ = verify => panic!("no ClientHello arrived"),
        };
        assert!(
            !hello.has_extension(0x0000) && hello.server_name().is_none(),
            "SNI-less H2 ClientHello must omit extension 0x0000"
        );

        crate::settings::set("AETHER_MASQUE_SNI", "chatgpt.com");
        let (addr2, hello_task2) = crate::tls::client_hello::catch().await;
        let verify2 = crate::modes::masque::quick_verify_masque_peer(
            &identity,
            addr2,
            None,
            crate::noize::NoizeConfig::off(),
        );
        let hello2 = tokio::select! {
            biased;
            h = hello_task2 => h.expect("client hello"),
            _ = verify2 => panic!("no ClientHello arrived"),
        };
        assert_eq!(hello2.server_name().as_deref(), Some("chatgpt.com"));

        {
            let _guard = SessionSniGuard::set(String::new());
            assert_eq!(primary_wire_sni().unwrap(), "");
        }
        assert_eq!(primary_wire_sni().unwrap(), "chatgpt.com");

        crate::settings::remove("AETHER_MASQUE_HTTP2");
        clear_sni_env();

        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg.set_application_protos(&[b"h3"]).unwrap();
        let scid = quiche::ConnectionId::from_ref(&[0x11; 16]);
        let local: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        let mut client = quiche::connect(None, &scid, local, peer, &mut client_cfg).unwrap();
        let mut pkt = vec![0u8; 1350];
        let (written, _) = client.send(&mut pkt).unwrap();
        assert!(written >= 1200);
        assert_ne!(pkt[0] & 0x80, 0);

        let hdr = quiche::Header::from_slice(&mut pkt[..written], 16).unwrap();
        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg.set_application_protos(&[b"h3"]).unwrap();
        let mut server = quiche::accept(&hdr.dcid, None, peer, local, &mut server_cfg).unwrap();
        let _ = server.recv(
            &mut pkt[..written],
            quiche::RecvInfo {
                from: local,
                to: peer,
            },
        );
        assert!(server.server_name().is_none());
    }

    #[test]
    fn wildcard_rejects_base_exceeding_241_bytes_and_classify_catches_pin_verify_failure() {
        let long_base = format!("{}.{}.{}.{}.com", "a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(60));
        assert!(long_base.len() > 241 && long_base.len() <= 253);
        assert!(SniSpec::parse(&format!("*.{long_base}")).is_err());
        assert_eq!(
            classify_error("tls: CERTIFICATE_VERIFY_FAILED", 443),
            FailureKind::CdnEcmpMiss
        );
        assert_eq!(
            classify_error("status 400", 4443),
            FailureKind::CdnEcmpMiss
        );
    }

    #[test]
    fn sni_parser_fuzz_corpus_never_panics() {
        let mut state: u64 = 0x51a7_c0de_1234_5678;
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789.-*,;# \t\r\n/:[]_!";
        for _ in 0..5_000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = ((state >> 32) as usize) % 64;
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let idx = ((state >> 32) as usize) % alphabet.len();
                s.push(alphabet[idx] as char);
            }
            let _ = SniSpec::parse(&s);
            let _ = SniPool::parse_inline(&s);
            let _ = SniPool::parse_file_contents(&s, "fuzz");
            let _ = classify_error(&s, 443);
        }
    }
}
