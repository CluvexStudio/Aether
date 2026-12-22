use std::net::SocketAddr;
use std::time::Duration;

use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum ExitLocationError {
    #[error("looking up the exit location timed out")]
    Timeout,
    #[error("the trace answer carried no location")]
    NoLocation,
    #[error("the exit location could not be read, so the policy cannot be honoured")]
    Unreadable,
    #[error("exit location {0} does not satisfy the requested policy")]
    Unsatisfied(String),
    #[error("exit location changed to {0}")]
    Changed(String),
}
use crate::netstack::StackHandle;

const TRACE_HOST: &str = "www.cloudflare.com";
const TRACE_PATH: &str = "/cdn-cgi/trace";
const TRACE_PORT: u16 = 443;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct Policy {
    allow: Vec<String>,
    deny: Vec<String>,
    interval: Duration,
}

impl Policy {
    pub fn from_env() -> Option<Self> {
        Self::parse(&crate::settings::var("AETHER_EXIT_LOC").unwrap_or_default())
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let spec = raw.trim();
        if spec.is_empty() || spec.eq_ignore_ascii_case("any") || spec.eq_ignore_ascii_case("off") {
            return None;
        }

        let negated = spec.trim_start_matches('=').starts_with('!');
        let body = spec
            .trim_start_matches('!')
            .trim_start_matches('=')
            .trim_start_matches('!');

        let codes: Vec<String> = body
            .split(',')
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
            .collect();

        if codes.is_empty() {
            return None;
        }

        let (allow, deny) = if negated {
            (Vec::new(), codes)
        } else {
            (codes, Vec::new())
        };

        Some(Self {
            allow,
            deny,
            interval: interval_from_env(),
        })
    }

    pub fn accepts(&self, loc: &str) -> bool {
        let code = loc.trim().to_ascii_uppercase();
        if self.deny.contains(&code) {
            return false;
        }
        self.allow.is_empty() || self.allow.contains(&code)
    }

    pub fn describe(&self) -> String {
        if self.deny.is_empty() {
            format!("exit must be in {}", self.allow.join(", "))
        } else {
            format!("exit must not be in {}", self.deny.join(", "))
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }
}

fn interval_from_env() -> Duration {
    let secs = crate::settings::var("AETHER_EXIT_LOC_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(DEFAULT_INTERVAL_SECS);
    Duration::from_secs(secs)
}

pub fn parse_trace(body: &str) -> Option<String> {
    field(body, "loc")
        .map(|code| code.to_ascii_uppercase())
        .filter(|code| code.len() == 2)
}

fn field(body: &str, name: &str) -> Option<String> {
    let head = format!("{name}=");
    body.lines()
        .find_map(|line| line.strip_prefix(head.as_str()))
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[derive(Debug, Clone)]
pub struct Exit {
    pub address: Option<String>,
    pub country: Option<String>,
    pub colo: Option<String>,
    pub warp: bool,
    pub rtt: Duration,
}

impl Exit {
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();

        if let Some(address) = &self.address {
            parts.push(address.clone());
        }
        match (&self.country, &self.colo) {
            (Some(country), Some(colo)) => parts.push(format!("{country} via {colo}")),
            (Some(country), None) => parts.push(country.clone()),
            (None, Some(colo)) => parts.push(colo.clone()),
            (None, None) => {}
        }
        parts.push(format!("{}ms to cloudflare", self.rtt.as_millis()));
        if self.warp {
            parts.push("warp on".to_string());
        }

        parts.join(", ")
    }
}

pub fn parse_exit(body: &str, rtt: Duration) -> Exit {
    Exit {
        address: field(body, "ip"),
        country: parse_trace(body),
        colo: field(body, "colo"),
        warp: field(body, "warp").as_deref() == Some("on"),
        rtt,
    }
}

pub async fn trace_through(stack: &StackHandle) -> Result<(String, Duration)> {
    let started = std::time::Instant::now();
    let body = read_trace(stack).await?;
    Ok((body, started.elapsed()))
}

pub async fn report(stack: &StackHandle, what: &str) -> Option<Exit> {
    match trace_through(stack).await {
        Ok((body, rtt)) => {
            let exit = parse_exit(&body, rtt);
            log::info!("[+] {what} exit: {}", exit.describe());
            Some(exit)
        }
        Err(e) => {
            log::debug!("could not read the exit of {what}: {e}");
            None
        }
    }
}

pub async fn report_through_socks(proxy: SocketAddr, what: &str) -> Option<Exit> {
    let client = reqwest::Client::builder()
        .timeout(LOOKUP_TIMEOUT)
        .proxy(reqwest::Proxy::all(format!("socks5h://{proxy}")).ok()?)
        .build()
        .ok()?;

    let started = std::time::Instant::now();
    let resp = client
        .get(format!("https://{TRACE_HOST}{TRACE_PATH}"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;

    let exit = parse_exit(&body, started.elapsed());
    log::info!("[+] {what} exit: {}", exit.describe());
    Some(exit)
}

#[cfg(windows)]
fn load_windows_roots(builder: &mut boring::ssl::SslContextBuilder) -> usize {
    crate::tls::load_os_roots(builder)
}

fn load_os_roots(builder: &mut boring::ssl::SslContextBuilder) -> Result<()> {
    #[cfg(windows)]
    {
        if load_windows_roots(builder) == 0 {
            return Err(AetherError::Tls(
                "failed to load root CA certificates from Windows ROOT store".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() && builder.set_ca_file(trimmed).is_ok() {
                return Ok(());
            }
        }
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-bundle.crt",
        ] {
            if std::path::Path::new(path).is_file() && builder.set_ca_file(path).is_ok() {
                return Ok(());
            }
        }
        for dir in [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ] {
            let p = std::path::Path::new(dir);
            if p.is_dir() && builder.load_verify_locations(None, Some(p)).is_ok() {
                return Ok(());
            }
        }
        builder
            .set_default_verify_paths()
            .map_err(|e| AetherError::Tls(format!("load OS root CAs: {e}")))
    }
}

fn extract_trace_body(raw: &[u8]) -> Option<String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let status_line = head.split("\r\n").next()?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    let code = parts.next()?;
    if !(version == "HTTP/1.0" || version == "HTTP/1.1") || code != "200" {
        return None;
    }
    Some(String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

fn trace_complete(buf: &[u8]) -> bool {
    if buf.len() > 8192 {
        return true;
    }
    let Some(body) = extract_trace_body(buf) else {
        return false;
    };
    // Only inspect newline-terminated lines so a TCP split mid-field cannot break early.
    let done = body.rsplit_once('\n').map_or("", |(head, _)| head);
    parse_trace(done).is_some() && field(done, "warp").is_some()
}

async fn fetch_trace_over_tls<S>(io: S) -> Result<String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;
    let verify = !crate::settings::flag("AETHER_INSECURE");
    if verify {
        load_os_roots(&mut builder)?;
        builder.set_verify(SslVerifyMode::PEER);
    } else {
        builder.set_verify(SslVerifyMode::NONE);
    }
    let mut cfg = builder
        .build()
        .configure()
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    if verify {
        cfg.set_verify_hostname(true);
    }

    let mut tls = tokio_boring::connect(cfg, TRACE_HOST, io)
        .await
        .map_err(|e| AetherError::Tls(format!("exit trace tls: {e}")))?;

    // HTTP/1.0 avoids Transfer-Encoding: chunked framing on plain key=value trace output.
    let request = format!(
        "GET {TRACE_PATH} HTTP/1.0\r\nHost: {TRACE_HOST}\r\nConnection: close\r\nUser-Agent: aether\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await?;
    tls.flush().await?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if trace_complete(&buf) {
            break;
        }
    }

    extract_trace_body(&buf).ok_or_else(|| AetherError::from(ExitLocationError::Unreadable))
}

async fn read_trace(stack: &StackHandle) -> Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let attempt = async {
        let ip = crate::socks::dns_resolve(stack, TRACE_HOST).await?;
        let conn = stack.open_tcp(SocketAddr::new(ip, TRACE_PORT)).await?;
        let (sender, mut from_stack) = conn.into_split();
        let (client_io, bridge_io) = tokio::io::duplex(16 * 1024);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);

        let up = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = bridge_rd.read(&mut buf).await {
                if n == 0 || sender.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            sender.close().await;
        });
        let down = tokio::spawn(async move {
            while let Some(chunk) = from_stack.recv().await {
                if bridge_wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = bridge_wr.shutdown().await;
        });
        let _guard = crate::relay::TaskGuard(vec![up.abort_handle(), down.abort_handle()]);

        fetch_trace_over_tls(client_io).await
    };

    match tokio::time::timeout(LOOKUP_TIMEOUT, attempt).await {
        Ok(result) => result,
        Err(_) => Err(AetherError::from(ExitLocationError::Timeout)),
    }
}

pub async fn lookup(stack: &StackHandle) -> Result<String> {
    let body = read_trace(stack).await?;
    parse_trace(&body).ok_or_else(|| AetherError::from(ExitLocationError::NoLocation))
}

pub async fn settle(stack: &StackHandle, policy: &Option<Policy>, what: &str) -> Result<()> {
    let Some(policy) = policy else {
        let stack = stack.clone();
        let what = what.to_string();
        tokio::spawn(async move {
            report(&stack, &what).await;
        });
        return Ok(());
    };

    let Some(exit) = report(stack, what).await else {
        return Err(AetherError::from(ExitLocationError::Unreadable));
    };
    verdict(policy, exit.country)
}

fn verdict(policy: &Policy, country: Option<String>) -> Result<()> {
    let Some(loc) = country else {
        return Err(AetherError::from(ExitLocationError::Unreadable));
    };
    if policy.accepts(&loc) {
        log::info!("[+] exit location {loc} accepted ({})", policy.describe());
        return Ok(());
    }

    log::warn!("[-] exit location {loc} rejected ({})", policy.describe());
    Err(AetherError::from(ExitLocationError::Unsatisfied(loc)))
}

const MAX_CONSECUTIVE_WATCH_FAILS: u32 = 3;

fn watch_step(
    policy: &Policy,
    outcome: Result<String>,
    consecutive_fails: &mut u32,
) -> Option<AetherError> {
    match outcome {
        Ok(loc) if policy.accepts(&loc) => {
            *consecutive_fails = 0;
            log::debug!("exit location is still {loc}");
            None
        }
        Ok(loc) => {
            log::warn!("[-] exit location changed to {loc}; reconnecting");
            Some(AetherError::from(ExitLocationError::Changed(loc)))
        }
        Err(e) => {
            *consecutive_fails = consecutive_fails.saturating_add(1);
            log::debug!(
                "exit location check did not answer ({consecutive_fails}/{MAX_CONSECUTIVE_WATCH_FAILS}): {e}"
            );
            if *consecutive_fails >= MAX_CONSECUTIVE_WATCH_FAILS {
                log::warn!(
                    "[-] exit location unreadable {consecutive_fails} times in a row; reconnecting"
                );
                Some(AetherError::from(ExitLocationError::Unreadable))
            } else {
                None
            }
        }
    }
}

pub async fn watch(stack: &StackHandle, policy: &Policy) -> AetherError {
    let mut consecutive_fails: u32 = 0;
    loop {
        tokio::time::sleep(policy.interval()).await;

        if let Some(err) = watch_step(policy, lookup(stack).await, &mut consecutive_fails) {
            return err;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_whose_country_could_not_be_read_satisfies_no_policy() {
        for spec in ["!IR", "DE,SE"] {
            let policy = Policy::parse(spec).expect(spec);
            assert!(
                matches!(
                    verdict(&policy, None),
                    Err(AetherError::ExitLocation(ExitLocationError::Unreadable))
                ),
                "{spec}"
            );
        }
        let deny = Policy::parse("!IR").expect("a policy");
        assert!(verdict(&deny, Some("DE".into())).is_ok());
        assert!(verdict(&deny, Some("IR".into())).is_err());
    }

    #[test]
    fn a_deny_list_may_follow_an_equals_sign() {
        for spec in ["!IR", "=!IR", "!=IR"] {
            let policy = Policy::parse(spec).expect(spec);
            assert!(!policy.accepts("IR"), "{spec}");
            assert!(policy.accepts("DE"), "{spec}");
        }
        let allow = Policy::parse("=DE").expect("a policy");
        assert!(allow.accepts("DE") && !allow.accepts("IR"));
    }

    #[test]
    fn a_deny_list_keeps_everything_else() {
        let policy = Policy::parse("!IR,AZ,RU").expect("a policy");
        assert!(!policy.accepts("IR"));
        assert!(!policy.accepts("az"));
        assert!(!policy.accepts("RU"));
        assert!(policy.accepts("DE"));
        assert!(policy.accepts("SE"));
    }

    #[test]
    fn an_allow_list_admits_only_what_it_names() {
        let policy = Policy::parse("DE,SE").expect("a policy");
        assert!(policy.accepts("DE"));
        assert!(policy.accepts("se"));
        assert!(!policy.accepts("IR"));
        assert!(!policy.accepts("US"));
    }

    #[test]
    fn the_shapes_the_issue_asked_for_all_parse() {
        assert!(Policy::parse("!=IR").expect("a policy").accepts("DE"));
        assert!(!Policy::parse("!=IR").expect("a policy").accepts("IR"));
        assert!(Policy::parse("=DE").expect("a policy").accepts("DE"));
    }

    #[test]
    fn an_unset_variable_reads_the_same_as_no_policy_at_all() {
        assert!(Policy::parse("").is_none());
    }

    #[test]
    fn nothing_worth_enforcing_turns_the_policy_off() {
        assert!(Policy::parse("").is_none());
        assert!(Policy::parse("   ").is_none());
        assert!(Policy::parse("any").is_none());
        assert!(Policy::parse("off").is_none());
        assert!(Policy::parse("!").is_none());
        assert!(Policy::parse("germany").is_none());
    }

    #[test]
    fn the_location_is_read_out_of_a_trace_body() {
        let body = "fl=117f35\nh=www.cloudflare.com\nip=1.2.3.4\ncolo=FRA\nloc=DE\nwarp=off\n";
        assert_eq!(parse_trace(body).as_deref(), Some("DE"));
        assert!(parse_trace("colo=FRA\nwarp=off\n").is_none());
    }

    #[test]
    fn trace_complete_requires_http_200_and_body_newline_terminated_fields() {
        assert!(!trace_complete(b"loc=DE\nwarp=on\n"));
        assert!(!trace_complete(
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com\r\n\r\nloc=US\nwarp=on\n"
        ));
        assert!(!trace_complete(
            b"HTTP/1.1 200 OK\r\nX-Injected: \nloc=US\nwarp=on\r\n\r\n"
        ));
        assert!(!trace_complete(b"HTTP/1.1 200 OK\r\n\r\nloc=DE\nwarp=o"));
        assert!(!trace_complete(b"HTTP/1.1 200 OK\r\n\r\nloc=DE\nwarp=on"));
        assert!(trace_complete(b"HTTP/1.1 200 OK\r\n\r\nloc=DE\nwarp=on\n"));
        assert!(trace_complete(b"HTTP/1.0 200 OK\r\n\r\nloc=DE\r\nwarp=on\r\n"));
        assert!(trace_complete(&vec![b'x'; 8193]));

        assert!(extract_trace_body(
            b"HTTP/1.1 403 Forbidden\r\n\r\nloc=US\nwarp=on\n"
        )
        .is_none());
        let body = extract_trace_body(
            b"HTTP/1.1 200 OK\r\nX-Spoof: \nloc=US\r\n\r\nloc=IR\nwarp=on\n",
        )
        .expect("200 body");
        assert_eq!(parse_trace(&body).as_deref(), Some("IR"));
    }

    #[tokio::test]
    async fn fetch_trace_over_tls_rejects_untrusted_mitm_certificate() {
        use tokio::io::AsyncWriteExt;

        let _guard = crate::tls::hold_options().await;
        crate::settings::remove("AETHER_INSECURE");

        let id = crate::account::handshake_identity();
        let cert = boring::x509::X509::from_pem(&id.cert_pem).unwrap();
        let key = boring::pkey::PKey::private_key_from_pem(&id.key_pem).unwrap();
        let mut ab =
            boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                .unwrap();
        ab.set_certificate(&cert).unwrap();
        ab.set_private_key(&key).unwrap();
        let acceptor = ab.build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            if let Ok(mut tls) = tokio_boring::accept(&acceptor, server_io).await {
                let _ = tls
                    .write_all(b"HTTP/1.0 200 OK\r\n\r\nloc=US\nwarp=on\n")
                    .await;
            }
        });

        let err = fetch_trace_over_tls(client_io)
            .await
            .expect_err("self-signed MITM cert must be rejected by exitloc TLS check");
        assert!(err.to_string().contains("tls"), "{err}");
        let _ = server.await;
    }

    #[test]
    fn watch_reconnects_after_three_consecutive_failures_and_resets_on_success() {
        let policy = Policy::parse("!IR").expect("a policy");
        let mut fails = 0;

        assert!(watch_step(
            &policy,
            Err(AetherError::from(ExitLocationError::Timeout)),
            &mut fails
        )
        .is_none());
        assert_eq!(fails, 1);

        assert!(watch_step(
            &policy,
            Err(AetherError::from(ExitLocationError::Timeout)),
            &mut fails
        )
        .is_none());
        assert_eq!(fails, 2);

        assert!(watch_step(&policy, Ok("DE".into()), &mut fails).is_none());
        assert_eq!(fails, 0);

        for expected in 1..MAX_CONSECUTIVE_WATCH_FAILS {
            assert!(watch_step(
                &policy,
                Err(AetherError::from(ExitLocationError::Timeout)),
                &mut fails
            )
            .is_none());
            assert_eq!(fails, expected);
        }

        let err = watch_step(
            &policy,
            Err(AetherError::from(ExitLocationError::Timeout)),
            &mut fails
        );
        assert!(matches!(
            err,
            Some(AetherError::ExitLocation(ExitLocationError::Unreadable))
        ));

        let changed = watch_step(&policy, Ok("IR".into()), &mut fails);
        assert!(matches!(
            changed,
            Some(AetherError::ExitLocation(ExitLocationError::Changed(loc))) if loc == "IR"
        ));
    }
}

#[cfg(test)]
mod exit_tests {
    use super::*;

    const BODY: &str = "fl=117f35\nh=www.cloudflare.com\nip=104.28.246.167\nts=1\nvisit_scheme=http\ncolo=FRA\nloc=DE\nwarp=on\ngateway=off\n";

    #[test]
    fn every_field_worth_showing_is_read() {
        let exit = parse_exit(BODY, Duration::from_millis(42));
        assert_eq!(exit.address.as_deref(), Some("104.28.246.167"));
        assert_eq!(exit.country.as_deref(), Some("DE"));
        assert_eq!(exit.colo.as_deref(), Some("FRA"));
        assert!(exit.warp);
        assert_eq!(exit.rtt, Duration::from_millis(42));
    }

    #[test]
    fn the_line_reads_the_way_it_will_be_logged() {
        let exit = parse_exit(BODY, Duration::from_millis(42));
        assert_eq!(
            exit.describe(),
            "104.28.246.167, DE via FRA, 42ms to cloudflare, warp on"
        );
    }

    #[test]
    fn a_plain_exit_says_so_without_the_warp_note() {
        let body = "ip=1.2.3.4\ncolo=AMS\nloc=NL\nwarp=off\n";
        let exit = parse_exit(body, Duration::from_millis(7));
        assert!(!exit.warp);
        assert_eq!(exit.describe(), "1.2.3.4, NL via AMS, 7ms to cloudflare");
    }

    #[test]
    fn a_half_answer_still_makes_a_line() {
        let exit = parse_exit("loc=SE\n", Duration::from_millis(5));
        assert_eq!(exit.describe(), "SE, 5ms to cloudflare");
        let empty = parse_exit("", Duration::from_millis(1));
        assert_eq!(empty.describe(), "1ms to cloudflare");
    }
}
