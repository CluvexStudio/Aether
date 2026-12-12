use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::error::Result;

#[derive(Debug, thiserror::Error)]
pub enum PsiphonError {
    #[error("{0}")]
    NotInstalled(String),
    #[error("psiphon config {path}: {reason}")]
    Config { path: String, reason: String },
    #[error("psiphon config {0} is not a json object")]
    ConfigNotAnObject(String),
    #[error("psiphon config could not be written: {0}")]
    ConfigNotWritten(serde_json::Error),
    #[error("psiphon state dir {path}: {error}")]
    StateDir { path: String, error: std::io::Error },
    #[error("psiphon config could not be saved: {0}")]
    ConfigNotSaved(std::io::Error),
    #[error("psiphon would not start: {0}")]
    NotStarted(std::io::Error),
    #[error("psiphon gave no notice stream")]
    NoNotices,
    #[error("psiphon did not come up in time; it may be blocked on this network")]
    NotReadyInTime,
    #[error("psiphon stopped before it was ready{detail}")]
    StoppedBeforeReady { detail: String },
    #[error("psiphon: {0}")]
    Io(std::io::Error),
    #[error("psiphon stopped: {0}")]
    Stopped(std::process::ExitStatus),
    #[error("psiphon's listener {listen} stopped{reason}")]
    ListenerStopped { listen: SocketAddr, reason: String },
}

const DEFAULT_BIND: &str = "127.0.0.1:1821";
const READY_TIMEOUT_SECS: u64 = 180;
const BINARY_NAMES: &[&str] = &["psiphon-tunnel-core", "psiphon"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Chain,
    Reverse,
    Only,
}

pub fn mode() -> Mode {
    let raw = crate::settings::var("AETHER_PSIPHON")
        .unwrap_or_default()
        .trim()
        .to_lowercase();

    match raw.as_str() {
        "" | "0" | "off" | "false" | "no" => Mode::Off,
        "reverse" | "rev" | "warp-over-psiphon" => Mode::Reverse,
        "only" | "alone" | "psiphon-only" | "direct" => Mode::Only,
        _ => Mode::Chain,
    }
}

pub fn listen_address() -> SocketAddr {
    crate::settings::var("AETHER_PSIPHON_BIND")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| DEFAULT_BIND.parse().expect("a literal address"))
}

pub fn http_listen_address() -> Option<SocketAddr> {
    crate::settings::var("AETHER_PSIPHON_HTTP")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && value != "off")
        .and_then(|value| value.parse().ok())
}

pub fn state_dir(base_config: &str) -> PathBuf {
    if let Some(dir) = crate::settings::var("AETHER_PSIPHON_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())
    {
        return PathBuf::from(dir.trim());
    }

    let stem = base_config.trim_end_matches(['/', '\\']);
    PathBuf::from(format!("{stem}-psiphon"))
}

fn region() -> Option<String> {
    crate::settings::var("AETHER_PSIPHON_REGION")
        .ok()
        .map(|value| value.trim().to_uppercase())
        .filter(|value| value.len() == 2 && value.chars().all(|c| c.is_ascii_alphabetic()))
}

pub(crate) fn ready_timeout() -> Duration {
    let secs = crate::settings::var("AETHER_PSIPHON_READY_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(READY_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

fn exe_suffix() -> &'static str {
    if cfg!(windows) {
        ".exe"
    } else {
        ""
    }
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(here) = exe.parent() {
            dirs.push(here.to_path_buf());
            dirs.push(here.join("pt"));
        }
    }

    // Never search untrusted relative CWD directories before PATH.
    if let Ok(path) = crate::settings::var("PATH") {
        dirs.extend(
            std::env::split_paths(&path).filter(|p| !p.as_os_str().is_empty() && p.is_absolute()),
        );
    }

    dirs
}

pub fn binary() -> Option<PathBuf> {
    if let Some(given) = crate::settings::var("AETHER_PSIPHON_BIN")
        .ok()
        .map(|v| PathBuf::from(v.trim()))
        .filter(|p| p.is_file())
    {
        return Some(given);
    }

    // Android 10+ W^X SELinux forbids execve() from writable app data directories;
    // clients ship transports inside nativeLibraryDir as libpsiphon*.so.
    if let Ok(native_dir) = crate::settings::var("AETHER_NATIVE_LIB_DIR") {
        let dir = PathBuf::from(native_dir.trim());
        if !native_dir.trim().is_empty() {
            for name in [
                "libpsiphon.so",
                "libpsiphon-tunnel-core.so",
                "psiphon-tunnel-core",
            ] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let suffix = exe_suffix();
    for dir in search_dirs() {
        for name in BINARY_NAMES {
            let candidate = dir.join(format!("{name}{suffix}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// The file of server entries the client starts with, named by AETHER_PSIPHON_SERVER_ENTRIES:
/// a list carried along, in the form the remote list unpacks to, so the first connection does not
/// depend on downloading that list. A fetched list is merged on top of it, as the client does.
pub fn server_entries() -> Option<PathBuf> {
    crate::settings::var("AETHER_PSIPHON_SERVER_ENTRIES")
        .ok()
        .map(|v| PathBuf::from(v.trim()))
        .filter(|p| !p.as_os_str().is_empty() && p.is_file())
}

/// The arguments the client is started with: its config, its data root, and the entries file when there is one.
fn client_arguments(
    config_path: &Path,
    state: &Path,
    entries: Option<&Path>,
) -> Vec<std::ffi::OsString> {
    let mut arguments: Vec<std::ffi::OsString> = vec![
        "-config".into(),
        config_path.as_os_str().to_owned(),
        "-dataRootDirectory".into(),
        state.as_os_str().to_owned(),
    ];
    if let Some(path) = entries {
        arguments.push("-serverList".into());
        arguments.push(path.as_os_str().to_owned());
    }
    arguments
}

fn ca_store_env() -> Option<(&'static str, String)> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return None;
    }

    let mut files = Vec::new();
    if let Some(prefix) = std::env::var_os("PREFIX") {
        files.push(PathBuf::from(prefix).join("etc/tls/cert.pem"));
    }
    for path in [
        "/data/data/com.termux/files/usr/etc/tls/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        files.push(PathBuf::from(path));
    }
    if let Some(found) = files.into_iter().find(|p| p.is_file()) {
        return Some(("SSL_CERT_FILE", found.to_string_lossy().into_owned()));
    }

    let dirs: Vec<&str> = [
        "/system/etc/security/cacerts",
        "/apex/com.android.conscrypt/cacerts",
    ]
    .into_iter()
    .filter(|dir| Path::new(dir).is_dir())
    .collect();
    if dirs.is_empty() {
        None
    } else {
        Some(("SSL_CERT_DIR", dirs.join(":")))
    }
}

pub fn install_hint() -> String {
    let goos = match std::env::consts::OS {
        "android" => "linux",
        other => other,
    };
    let goarch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => other,
    };

    let looked = search_dirs()
        .iter()
        .take(2)
        .map(|dir| dir.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "psiphon needs the psiphon-tunnel-core console client, and it was not in {looked} or on \
         PATH. every release archive ships it in the pt folder beside the binary, so keep that \
         folder next to aether instead of moving the binary out on its own. from source build it \
         into that folder with 'bash psiphon-build.sh {goos} {goarch} <folder>'. point \
         AETHER_PSIPHON_BIN at one you already have"
    )
}

const PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";
const SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";
const SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";
const SERVER_LIST_SIGNATURE_KEY: &str = concat!(
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH",
    "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5",
    "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot",
    "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6",
    "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G",
    "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O",
    "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8",
    "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz",
    "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal",
    "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
);

const CDN_PROTOCOLS: &[&str] = &[
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
];

const NON_INPROXY_PROTOCOLS: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "QUIC-OSSH",
    "SHADOWSOCKS-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
];

const CHAINED_PROTOCOLS: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "SHADOWSOCKS-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Auto,
    Cdn,
    Direct,
}

pub fn shape() -> Shape {
    match crate::settings::var("AETHER_PSIPHON_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "cdn" | "fronted" => Shape::Cdn,
        "direct" | "plain" => Shape::Direct,
        _ => Shape::Auto,
    }
}

pub fn chained_protocols(shape: Shape) -> Vec<&'static str> {
    let carries_udp = |name: &&str| name.contains("QUIC") || name.starts_with("INPROXY");

    match shape {
        Shape::Cdn => CDN_PROTOCOLS
            .iter()
            .copied()
            .filter(|name| !carries_udp(name))
            .collect(),
        Shape::Direct => CHAINED_PROTOCOLS
            .iter()
            .copied()
            .filter(|name| !name.starts_with("FRONTED"))
            .collect(),
        Shape::Auto => CHAINED_PROTOCOLS.to_vec(),
    }
}

fn client_platform() -> String {
    let system = if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "android") {
        "Android"
    } else {
        "Linux"
    };
    format!("{system}_aether")
}

fn env_or(name: &str, fallback: &str) -> String {
    crate::settings::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn cdn_candidates(raw: &str) -> Vec<String> {
    raw.split([' ', '\t', '\n', '\r', ',', ';'])
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

fn put_cdn_fronting(map: &mut serde_json::Map<String, serde_json::Value>) {
    let addresses =
        cdn_candidates(&crate::settings::var("AETHER_PSIPHON_CDN_IPS").unwrap_or_default());
    let names = cdn_candidates(&crate::settings::var("AETHER_PSIPHON_CDN_SNI").unwrap_or_default());
    let sets = cdn_candidates(&crate::settings::var("AETHER_PSIPHON_CDN_SETS").unwrap_or_default());

    if !addresses.is_empty() {
        let mut spec = serde_json::Map::new();
        spec.insert("IPCandidates".into(), serde_json::json!(addresses));
        if !names.is_empty() {
            spec.insert("SNIServerNames".into(), serde_json::json!(names));
        }
        map.insert(
            "FrontedMeekCDNScanSpec".into(),
            serde_json::Value::Object(spec),
        );
    }

    // The edge lists built into psiphon are scanned when there are no addresses of one's own,
    // and whenever some of them are named, then after those addresses; psiphon tries one's own
    // first. Named, only the named lists are scanned.
    if addresses.is_empty() || !sets.is_empty() {
        map.insert(
            "FrontedMeekCDNScanUseBuiltInSpec".into(),
            serde_json::Value::from(true),
        );
    }
    if !sets.is_empty() {
        map.insert(
            "FrontedMeekCDNScanBuiltInSets".into(),
            serde_json::json!(sets),
        );
    }
}

fn read_base_config() -> Result<Option<serde_json::Value>> {
    let path = match crate::settings::var("AETHER_PSIPHON_CONFIG")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        Some(path) => path,
        None => return Ok(None),
    };

    let text = std::fs::read_to_string(&path).map_err(|e| PsiphonError::Config {
        path: path.clone(),
        reason: e.to_string(),
    })?;

    let parsed: serde_json::Value = json5_ish(&text).map_err(|e| PsiphonError::Config {
        path: path.clone(),
        reason: e.to_string(),
    })?;

    if !parsed.is_object() {
        return Err(PsiphonError::ConfigNotAnObject(path).into());
    }

    log::info!("[*] psiphon settings read from {path}");
    Ok(Some(parsed))
}

fn json5_ish(text: &str) -> std::result::Result<serde_json::Value, serde_json::Error> {
    let mut cleaned = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;

    while let Some(c) = chars.next() {
        if in_string {
            cleaned.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }

        match c {
            '"' => {
                in_string = true;
                cleaned.push(c);
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = '\0';
                for n in chars.by_ref() {
                    if last == '*' && n == '/' {
                        break;
                    }
                    last = n;
                }
                cleaned.push(' ');
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                }
                cleaned.push('\n');
            }
            _ => cleaned.push(c),
        }
    }

    serde_json::from_str(&cleaned)
}

fn listen_interface(socks: SocketAddr) -> Option<String> {
    if let Some(name) = crate::settings::var("AETHER_PSIPHON_INTERFACE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return Some(name);
    }

    let ip = socks.ip();
    if ip.is_loopback() {
        return None;
    }
    if ip.is_unspecified() {
        return Some("any".to_string());
    }

    log::warn!(
        "[-] psiphon names an interface, not an address, so it cannot be told to listen on {ip} \
         alone; it will listen on loopback. set AETHER_PSIPHON_INTERFACE to the interface name, \
         or bind to 0.0.0.0 to have it listen everywhere"
    );
    None
}

/// Where Psiphon itself listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// On the addresses the user dials, which Psiphon binds itself, on the interface that those
    /// addresses, or AETHER_PSIPHON_INTERFACE, name.
    Dialled,
    /// Behind listeners the core holds on the addresses the user dials: on the loopback address
    /// alone, whatever interface is asked for, so that nothing but the core reaches it there.
    BehindHeld,
}

fn effective_ip(socks: SocketAddr, placement: Placement) -> std::net::IpAddr {
    if placement == Placement::BehindHeld {
        return std::net::Ipv4Addr::LOCALHOST.into();
    }
    match listen_interface(socks) {
        Some(name) if name == "any" => std::net::Ipv4Addr::UNSPECIFIED.into(),
        Some(_) => socks.ip(),
        None => std::net::Ipv4Addr::LOCALHOST.into(),
    }
}

#[cfg(test)]
fn build_config(
    state: &Path,
    socks: SocketAddr,
    http: Option<SocketAddr>,
    upstream: Option<String>,
    placement: Placement,
) -> Result<String> {
    build_config_in(state, socks, http, upstream, placement, None)
}

fn build_config_in(
    state: &Path,
    socks: SocketAddr,
    http: Option<SocketAddr>,
    upstream: Option<String>,
    placement: Placement,
    egress: Option<&str>,
) -> Result<String> {
    let mut map = serde_json::Map::new();

    map.insert(
        "PropagationChannelId".into(),
        serde_json::Value::from(env_or(
            "AETHER_PSIPHON_PROPAGATION_CHANNEL_ID",
            PROPAGATION_CHANNEL_ID,
        )),
    );
    map.insert(
        "SponsorId".into(),
        serde_json::Value::from(env_or("AETHER_PSIPHON_SPONSOR_ID", SPONSOR_ID)),
    );
    map.insert(
        "ClientPlatform".into(),
        serde_json::Value::from(client_platform()),
    );
    map.insert("ClientVersion".into(), serde_json::Value::from("1"));

    let list_url = env_or("AETHER_PSIPHON_SERVER_LIST", SERVER_LIST_URL);
    map.insert(
        "RemoteServerListURLs".into(),
        serde_json::json!([{ "URL": BASE64.encode(list_url.as_bytes()) }]),
    );
    map.insert(
        "RemoteServerListSignaturePublicKey".into(),
        serde_json::Value::from(SERVER_LIST_SIGNATURE_KEY),
    );

    map.insert(
        "InproxyTunnelProtocolPreferProbability".into(),
        serde_json::json!(0.0),
    );
    map.insert(
        "InproxyTunnelProtocolSelectionProbability".into(),
        serde_json::json!(0.0),
    );

    let chosen = shape();
    put_cdn_fronting(&mut map);

    match (upstream.is_some(), chosen) {
        (true, _) => {
            map.insert(
                "LimitTunnelProtocols".into(),
                serde_json::json!(chained_protocols(chosen)),
            );
            map.insert("DisableTactics".into(), serde_json::Value::from(true));
        }
        (false, Shape::Auto) => {
            map.insert(
                "LimitTunnelProtocols".into(),
                serde_json::json!(NON_INPROXY_PROTOCOLS),
            );
        }
        (false, Shape::Cdn) => {
            map.insert(
                "LimitTunnelProtocols".into(),
                serde_json::json!(CDN_PROTOCOLS),
            );
            map.insert("DisableTactics".into(), serde_json::Value::from(true));
        }
        (false, Shape::Direct) => {
            let unfronted: Vec<&str> = NON_INPROXY_PROTOCOLS
                .iter()
                .copied()
                .filter(|name| !name.starts_with("FRONTED"))
                .collect();
            map.insert("LimitTunnelProtocols".into(), serde_json::json!(unfronted));
            map.insert("DisableTactics".into(), serde_json::Value::from(true));
        }
    }

    if let Some(given) = read_base_config()? {
        for (key, value) in given.as_object().expect("checked to be an object") {
            map.insert(key.clone(), value.clone());
        }
    }

    // Strip case-insensitive duplicates before writing Aether-managed keys because Go's
    // encoding/json unmarshals struct fields case-insensitively in key order.
    let set_managed = |map: &mut serde_json::Map<String, serde_json::Value>,
                       key: &str,
                       val: serde_json::Value| {
        map.retain(|existing, _| !existing.eq_ignore_ascii_case(key));
        map.insert(key.into(), val);
    };

    set_managed(
        &mut map,
        "DataRootDirectory",
        serde_json::Value::from(state.to_string_lossy().to_string()),
    );
    set_managed(
        &mut map,
        "LocalSocksProxyPort",
        serde_json::Value::from(socks.port()),
    );
    set_managed(
        &mut map,
        "EmitDiagnosticNotices",
        serde_json::Value::from(true),
    );
    set_managed(
        &mut map,
        "EmitDiagnosticNetworkParameters",
        serde_json::Value::from(true),
    );
    set_managed(&mut map, "EmitServerAlerts", serde_json::Value::from(true));
    set_managed(
        &mut map,
        "EmitBytesTransferred",
        serde_json::Value::from(false),
    );

    match placement {
        Placement::Dialled => {
            if let Some(name) = listen_interface(socks) {
                set_managed(&mut map, "ListenInterface", serde_json::Value::from(name));
            }
        }
        // Not even one that a config of the user's own names, written in any case: Psiphon reads
        // the keys of its config regardless of case.
        Placement::BehindHeld => {
            let named = crate::settings::var("AETHER_PSIPHON_INTERFACE")
                .is_ok_and(|name| !name.trim().is_empty())
                || map
                    .keys()
                    .any(|key| key.eq_ignore_ascii_case("ListenInterface"));
            if named {
                log::warn!(
                    "[-] psiphon listens on loopback behind aether's own listener here, so the \
                     interface AETHER_PSIPHON_INTERFACE or --psiphon-config names is not used; give \
                     the address to listen on with --bind (--psiphon-only) or --psiphon-bind"
                );
            }
            map.retain(|key, _| !key.eq_ignore_ascii_case("ListenInterface"));
        }
    }

    match http {
        Some(address) => {
            set_managed(
                &mut map,
                "LocalHttpProxyPort",
                serde_json::Value::from(address.port()),
            );
            set_managed(
                &mut map,
                "DisableLocalHTTPProxy",
                serde_json::Value::from(false),
            );
        }
        None => {
            set_managed(
                &mut map,
                "DisableLocalHTTPProxy",
                serde_json::Value::from(true),
            );
        }
    }

    if let Some(code) = egress.map(str::to_string).or_else(region) {
        log::info!("[*] psiphon is asked to leave from {code}");
        set_managed(&mut map, "EgressRegion", serde_json::Value::from(code));
    }

    let through_proxy = upstream.is_some();
    if let Some(url) = upstream {
        set_managed(&mut map, "UpstreamProxyURL", serde_json::Value::from(url));
    }

    log::info!(
        "[*] psiphon shape: {chosen:?}{}",
        proxy_note(through_proxy, &map)
    );

    serde_json::to_string(&serde_json::Value::Object(map))
        .map_err(|e| PsiphonError::ConfigNotWritten(e).into())
}

fn proxy_note(
    through_proxy: bool,
    map: &serde_json::Map<String, serde_json::Value>,
) -> &'static str {
    let tactics_off = map.get("DisableTactics") == Some(&serde_json::Value::Bool(true));
    match (through_proxy, tactics_off) {
        (false, _) => "",
        (true, true) => {
            ", dialled through a proxy so only tcp protocols are offered and its tactics are off"
        }
        (true, false) => {
            ", dialled through a proxy so only tcp protocols are offered; its tactics are on, as the psiphon config asks"
        }
    }
}

#[derive(Deserialize)]
struct Notice {
    #[serde(rename = "noticeType", default)]
    kind: String,
    #[serde(default)]
    data: serde_json::Value,
}

#[cfg(windows)]
mod job_object {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFO: u32 = 9;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attrs: *const c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    pub(super) struct JobGuard(*mut c_void);

    unsafe impl Send for JobGuard {}
    unsafe impl Sync for JobGuard {}

    impl JobGuard {
        pub(super) fn create() -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(null(), null());
                if job.is_null() {
                    return None;
                }
                let mut info: JobObjectExtendedLimitInformation = std::mem::zeroed();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFO,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub(super) fn assign(&self, process_handle: *mut c_void) -> bool {
            if process_handle.is_null() || self.0.is_null() {
                return false;
            }
            unsafe { AssignProcessToJobObject(self.0, process_handle) != 0 }
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = null_mut();
            }
        }
    }
}

pub struct Running {
    child: Child,
    pub socks: SocketAddr,
    pub http: Option<SocketAddr>,
    _tasks: crate::relay::TaskGuard,
    #[cfg(windows)]
    _job: Option<job_object::JobGuard>,
}

impl Running {
    pub(crate) fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub async fn wait(&mut self) -> Result<()> {
        let status = self.child.wait().await.map_err(PsiphonError::Io)?;
        Err(PsiphonError::Stopped(status).into())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn note(kind: &str, data: &serde_json::Value) {
    let message = data
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or_default();

    match kind {
        "ConnectedServer" => {
            if let Some(address) = data.get("ipAddress").and_then(|v| v.as_str()) {
                log::info!("[+] psiphon reached a server at {address}");
            }
        }
        "AvailableEgressRegions" => {
            if let Some(regions) = data.get("regions").and_then(|v| v.as_array()) {
                let named: Vec<&str> = regions.iter().filter_map(|r| r.as_str()).collect();
                if !named.is_empty() {
                    log::info!("[*] psiphon can leave from: {}", named.join(" "));
                }
            }
        }
        "Tunnels" => {
            let count = data.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
            if count == 0 {
                log::warn!("[-] psiphon lost its tunnel; it is reconnecting");
            } else {
                log::info!("[+] psiphon active tunnels: {count}");
            }
        }
        "ConnectingServer" | "ActiveTunnel" | "Homepage" => {
            log::debug!("[psiphon] {kind} {data}");
        }
        "Warning" | "Alert" | "Error" | "InternalError" => {
            let text = pick(message, data);
            if expected_without_inproxy(&text) {
                log::debug!("[psiphon] {text}");
            } else if kind == "Error" || kind == "InternalError" {
                log::error!("[-] psiphon: {text}");
            } else {
                log::warn!("[-] psiphon: {text}");
            }
        }
        _ => log::debug!("[psiphon] {kind} {data}"),
    }
}

fn expected_without_inproxy(text: &str) -> bool {
    text.contains("DSL fetch failed")
        || text.contains("no broker specs")
        || text.contains("tactics request aborted: no capable servers")
}

fn pick<'a>(message: &'a str, data: &'a serde_json::Value) -> String {
    if message.is_empty() {
        data.to_string()
    } else {
        message.to_string()
    }
}

pub async fn start(
    state: &Path,
    socks: SocketAddr,
    http: Option<SocketAddr>,
    upstream: Option<String>,
    placement: Placement,
) -> Result<Running> {
    start_in(state, socks, http, upstream, placement, None).await
}

pub(crate) async fn start_for_region(
    state: &Path,
    upstream: Option<String>,
    region: &str,
) -> Result<Running> {
    start_in(
        state,
        BEHIND_HELD,
        None,
        upstream,
        Placement::BehindHeld,
        Some(region),
    )
    .await
}

async fn start_in(
    state: &Path,
    socks: SocketAddr,
    http: Option<SocketAddr>,
    upstream: Option<String>,
    placement: Placement,
    egress: Option<&str>,
) -> Result<Running> {
    let exe = binary().ok_or_else(|| PsiphonError::NotInstalled(install_hint()))?;

    std::fs::create_dir_all(state).map_err(|error| PsiphonError::StateDir {
        path: state.display().to_string(),
        error,
    })?;

    let config = build_config_in(state, socks, http, upstream, placement, egress)?;
    let config_path = state.join("aether-psiphon.json");
    // The config can carry the password of the upstream proxy.
    crate::config::write_private_file(&config_path, &config)
        .map_err(PsiphonError::ConfigNotSaved)?;

    log::info!("[*] starting psiphon from {}", exe.display());
    let entries = server_entries();
    if let Some(path) = &entries {
        log::info!(
            "[*] psiphon starts with the server entries in {}",
            path.display()
        );
    }

    let mut command = Command::new(&exe);
    command
        .args(client_arguments(&config_path, state, entries.as_deref()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        let parent_pid = std::process::id();
        command.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            // Close the fork-to-prctl race if the parent already exited.
            if libc::getppid() as u32 != parent_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    if let Some((key, value)) = ca_store_env() {
        log::info!("[*] psiphon trusts the ca store at {value}");
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(PsiphonError::NotStarted)?;

    #[cfg(windows)]
    let _job = {
        let guard = job_object::JobGuard::create();
        if let (Some(job), Some(handle)) = (&guard, child.raw_handle()) {
            let _ = job.assign(handle);
        }
        guard
    };

    let notices = child.stderr.take().ok_or(PsiphonError::NoNotices)?;
    let mut tasks = crate::relay::TaskGuard::new();

    if let Some(out) = child.stdout.take() {
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                log::debug!("[psiphon] {line}");
            }
        });
        tasks.push(reader.abort_handle());
    }

    let mut lines = BufReader::new(notices).lines();
    let mut socks_port: Option<u16> = None;
    let mut http_port: Option<u16> = None;
    let mut tunnelled = false;
    let mut early_output = EarlyOutput::default();

    let deadline = tokio::time::Instant::now() + ready_timeout();

    loop {
        let line = match tokio::time::timeout_at(deadline, lines.next_line()).await {
            Err(_) => return Err(PsiphonError::NotReadyInTime.into()),
            Ok(Err(e)) => return Err(PsiphonError::Io(e).into()),
            Ok(Ok(None)) => {
                let status = tokio::time::timeout(Duration::from_millis(500), child.wait())
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                let detail = format_early_exit_detail(status, &early_output.lines());
                return Err(PsiphonError::StoppedBeforeReady { detail }.into());
            }
            Ok(Ok(Some(line))) => line,
        };

        let notice: Notice = match serde_json::from_str(&line) {
            Ok(notice) => notice,
            Err(_) => {
                log::debug!("[psiphon] {line}");
                early_output.note(&line);
                continue;
            }
        };

        match notice.kind.as_str() {
            "ListeningSocksProxyPort" => {
                socks_port = notice
                    .data
                    .get("port")
                    .and_then(|p| p.as_u64())
                    .map(|p| p as u16);
            }
            "ListeningHttpProxyPort" => {
                http_port = notice
                    .data
                    .get("port")
                    .and_then(|p| p.as_u64())
                    .map(|p| p as u16);
            }
            "Tunnels" => {
                let count = notice
                    .data
                    .get("count")
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                if count > 0 {
                    tunnelled = true;
                } else if tunnelled {
                    log::warn!("[-] psiphon lost its tunnel; it is reconnecting");
                    tunnelled = false;
                }
            }
            other => note(other, &notice.data),
        }

        if tunnelled && socks_port.is_some() {
            break;
        }
    }

    let bound = effective_ip(socks, placement);
    let socks = SocketAddr::new(bound, socks_port.unwrap_or(socks.port()));
    let http = http.map(|address| SocketAddr::new(bound, http_port.unwrap_or(address.port())));

    let notice_task = tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            match serde_json::from_str::<Notice>(&line) {
                Ok(notice) => note(&notice.kind, &notice.data),
                Err(_) => log::debug!("[psiphon] {line}"),
            }
        }
    });
    tasks.push(notice_task.abort_handle());

    Ok(Running {
        child,
        socks,
        http,
        _tasks: tasks,
        #[cfg(windows)]
        _job,
    })
}

#[derive(Default)]
struct EarlyOutput {
    first: Vec<String>,
    last: Option<String>,
}

impl EarlyOutput {
    fn note(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let capped: String = line.chars().take(240).collect();
        if self.first.len() < 2 {
            self.first.push(capped);
        } else {
            self.last = Some(capped);
        }
    }

    fn lines(&self) -> Vec<&str> {
        self.first
            .iter()
            .map(String::as_str)
            .chain(self.last.as_deref())
            .collect()
    }
}

fn format_early_exit_detail(status: Option<std::process::ExitStatus>, lines: &[&str]) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(s) = status {
        parts.push(s.to_string());
    }
    if !lines.is_empty() {
        parts.push(lines.join(" | "));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(": {}", parts.join(": "))
    }
}

fn announce(proxy: SocketAddr, what: &'static str) {
    let proxy = crate::socks::dialable(proxy);
    tokio::spawn(async move {
        crate::exitloc::report_through_socks(proxy, what).await;
    });
}

/// The proxy psiphon dials through when no tunnel of aether's carries it: the one --upstream names,
/// so that what psiphon sends leaves where the rest of aether's traffic leaves.
fn upstream_url() -> Option<String> {
    let proxy = crate::upstream::configured()?;
    log::info!(
        "[*] psiphon dials out through the upstream proxy at {}",
        proxy.endpoint()
    );
    Some(proxy.psiphon_url())
}

/// Psiphon with no tunnel underneath it, reached on `listener`, which the core holds on `listen`
/// from its start, as it does Psiphon's http proxy; Psiphon listens behind them.
pub async fn run_only(
    listener: tokio::net::TcpListener,
    listen: SocketAddr,
    state: PathBuf,
) -> Result<()> {
    // The port the system gave, where --bind names port 0.
    let listen = listener.local_addr().unwrap_or(listen);
    let http = bind_http().await?;
    log::info!("[*] starting psiphon with no tunnel underneath it");

    let running = start(
        &state,
        BEHIND_HELD,
        http.as_ref().map(|_| BEHIND_HELD),
        upstream_url(),
        Placement::BehindHeld,
    )
    .await?;
    log::info!("[+] psiphon is ready; {listen} leaves through psiphon");
    announce(running.socks, "psiphon");

    relay_to(running, listen, listener, http, crate::socks::Count::Here).await
}

pub async fn run_chain(through: SocketAddr, state: PathBuf) -> Result<()> {
    // Without the program nothing would ever serve the listener the user dials: say so now, not
    // once the tunnel is up.
    binary().ok_or_else(|| PsiphonError::NotInstalled(install_hint()))?;
    let listen = listen_address();
    // Held from the start, as the core holds its own: the user dials Psiphon's listener while the
    // tunnel and Psiphon come up, and no other program may take it meanwhile. Psiphon listens on
    // ports of its own choosing behind them, and what comes in is passed on to it.
    let socks_listener =
        crate::socks::bind_listener("psiphon socks5", listen, "--psiphon-bind").await?;
    let listen = socks_listener.local_addr().unwrap_or(listen);
    let http = bind_http().await?;

    wait_for_proxy(through).await;
    log::info!("[*] starting psiphon through the tunnel at {through}");

    let running = start(
        &state,
        BEHIND_HELD,
        http.as_ref().map(|_| BEHIND_HELD),
        Some(format!("socks5://{through}")),
        Placement::BehindHeld,
    )
    .await?;
    log::info!("[+] psiphon is ready; {listen} leaves through psiphon, carried by the tunnel");
    announce(running.socks, "psiphon through the tunnel");

    relay_to(
        running,
        listen,
        socks_listener,
        http,
        crate::socks::Count::FurtherOn,
    )
    .await
}

/// Binds Psiphon's http proxy when one is asked for, with --psiphon-http, to be held for it: the
/// listener and the address it got.
async fn bind_http() -> Result<Option<(SocketAddr, tokio::net::TcpListener)>> {
    let Some(address) = http_listen_address() else {
        return Ok(None);
    };
    let listener =
        crate::socks::bind_listener("psiphon http proxy", address, "--psiphon-http").await?;
    Ok(Some((listener.local_addr().unwrap_or(address), listener)))
}

/// Passes what comes in on the listeners held for Psiphon, `socks_listener` on `listen` and the
/// http proxy's when there is one, on to Psiphon, which listens behind them where `running` says,
/// until Psiphon or that socks5 relay ends. The relays run inside this future: when it ends, or is
/// dropped as the core ends, so do they, letting go of the listeners. The http proxy failing
/// leaves the socks5 one serving, as Tor's does; its port is let go.
async fn relay_to(
    mut running: Running,
    listen: SocketAddr,
    socks_listener: tokio::net::TcpListener,
    http: Option<(SocketAddr, tokio::net::TcpListener)>,
    count: crate::socks::Count,
) -> Result<()> {
    let routed = crate::socks::routes_given();
    let through = crate::upstream::Upstream::parse(&format!("socks5://{}", running.socks))?;
    let connector = move |host: String, port: u16| {
        let through = through.clone();
        async move {
            through
                .connect_host(&host, port)
                .await
                .map_err(std::io::Error::other)
        }
    };
    let behind_socks = running.socks;
    let http_connector = connector.clone();
    let socks_relay = async move {
        if routed {
            crate::socks::serve_connector(socks_listener, "psiphon socks5", true, count, connector)
                .await
        } else {
            crate::socks::forward(socks_listener, "psiphon socks5", behind_socks, count).await
        }
    };
    let behind_http = running.http;
    let http_relay = async {
        match (http, behind_http) {
            (Some((address, listener)), _) if routed => {
                if let Err(e) = crate::socks::serve_http_connector(
                    listener,
                    "psiphon http proxy",
                    count,
                    http_connector,
                )
                .await
                {
                    log::error!("[-] psiphon's http proxy on {address} stopped: {e}");
                }
            }
            (Some((address, listener)), Some(behind)) if behind.port() != 0 => {
                log::info!("[+] psiphon http proxy on {address}");
                if let Err(e) =
                    crate::socks::forward(listener, "psiphon http proxy", behind, count).await
                {
                    log::error!("[-] psiphon's http proxy on {address} stopped: {e}");
                }
            }
            (Some((address, listener)), _) => {
                drop(listener);
                log::warn!(
                    "[-] psiphon did not say where its http proxy is; {address} stays closed"
                );
            }
            _ => {}
        }
        std::future::pending::<std::convert::Infallible>().await
    };

    tokio::select! {
        ended = running.wait() => ended,
        relayed = socks_relay => Err(PsiphonError::ListenerStopped {
            listen,
            reason: relayed.err().map(|e| format!(": {e}")).unwrap_or_default(),
        }
        .into()),
        never = http_relay => match never {},
    }
}

/// Where Psiphon listens behind a listener held for it: on the loopback address alone, whatever
/// address the held one has, on a port the system picks.
const BEHIND_HELD: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

/// Starts Psiphon for the tunnel to be dialled through: its socks5 address, and the handle that ends
/// it with the core.
pub async fn start_reverse(state: PathBuf) -> Result<(SocketAddr, crate::carrier::Carrier)> {
    let listen = listen_address();
    let http = http_listen_address();
    log::info!("[*] starting psiphon; the tunnel will be dialled through it");

    // The upstream is still the proxy aether was given: the caller points it at psiphon once psiphon is up.
    let mut running = start(&state, listen, http, upstream_url(), Placement::Dialled).await?;
    // Psiphon names the port it took; the tunnel dials it on the loopback address where Psiphon
    // listens on every address.
    let bound = running.socks;
    let socks = crate::socks::dialable(bound);
    log::info!("[+] psiphon is ready on {bound}; the tunnel goes out through {socks}");
    announce(socks, "psiphon");

    // Ended, it drops `running`, which stops the program.
    let waiting = tokio::spawn(async move { running.wait().await });

    Ok((socks, waiting))
}

/// Waits for the core's socks5 server on `through`: the core holds its listener from its start
/// and answers once a tunnel serves it.
async fn wait_for_proxy(through: SocketAddr) {
    crate::socks::until_answered(through, Duration::from_millis(500), || {
        log::info!("[*] psiphon is waiting for the tunnel on {through}")
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn hold() -> std::sync::MutexGuard<'static, ()> {
        ENV.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn clear() {
        for name in [
            "AETHER_PSIPHON",
            "AETHER_PSIPHON_BIND",
            "AETHER_PSIPHON_HTTP",
            "AETHER_PSIPHON_REGION",
            "AETHER_PSIPHON_DIR",
            "AETHER_PSIPHON_INTERFACE",
            "AETHER_PSIPHON_MODE",
            "AETHER_PSIPHON_CDN_IPS",
            "AETHER_PSIPHON_CDN_SNI",
            "AETHER_PSIPHON_CDN_SETS",
            "AETHER_PSIPHON_SERVER_ENTRIES",
            "AETHER_PSIPHON_CONFIG",
        ] {
            crate::settings::remove(name);
        }
    }

    #[test]
    fn a_server_entry_file_is_handed_to_the_client_when_one_is_named() {
        let _held = hold();

        clear();
        assert!(server_entries().is_none());
        crate::settings::set("AETHER_PSIPHON_SERVER_ENTRIES", "/nowhere/entries.txt");
        assert!(
            server_entries().is_none(),
            "a file that is not there is no file"
        );

        let path =
            std::env::temp_dir().join(format!("aether-psi-entries-{}.txt", std::process::id()));
        std::fs::write(&path, "0 0 0 0 {}\n").expect("write");
        crate::settings::set("AETHER_PSIPHON_SERVER_ENTRIES", path.to_string_lossy());
        assert_eq!(server_entries(), Some(path.clone()));

        let with = client_arguments(
            std::path::Path::new("cfg.json"),
            std::path::Path::new("state"),
            Some(&path),
        );
        assert_eq!(with.len(), 6);
        assert_eq!(with[0], "-config");
        assert_eq!(with[2], "-dataRootDirectory");
        assert_eq!(with[4], "-serverList");
        assert_eq!(with[5], path.clone().into_os_string());

        let without = client_arguments(
            std::path::Path::new("cfg.json"),
            std::path::Path::new("state"),
            None,
        );
        assert_eq!(without.len(), 4);
        assert!(!without.iter().any(|a| a == "-serverList"));

        let _ = std::fs::remove_file(&path);
        clear();
    }

    #[test]
    fn every_mode_has_a_spelling() {
        let _held = hold();

        clear();
        assert_eq!(mode(), Mode::Off);
        for written in ["1", "on", "chain", "yes"] {
            crate::settings::set("AETHER_PSIPHON", written);
            assert_eq!(mode(), Mode::Chain, "{written}");
        }
        for written in ["reverse", "rev", "warp-over-psiphon"] {
            crate::settings::set("AETHER_PSIPHON", written);
            assert_eq!(mode(), Mode::Reverse, "{written}");
        }
        for written in ["only", "alone", "psiphon-only", "direct"] {
            crate::settings::set("AETHER_PSIPHON", written);
            assert_eq!(mode(), Mode::Only, "{written}");
        }
        for written in ["off", "0", "no", "false"] {
            crate::settings::set("AETHER_PSIPHON", written);
            assert_eq!(mode(), Mode::Off, "{written}");
        }

        clear();
    }

    #[test]
    fn the_state_dir_sits_beside_the_identity_file() {
        let _held = hold();

        clear();
        assert_eq!(state_dir("/tmp/id"), PathBuf::from("/tmp/id-psiphon"));
        crate::settings::set("AETHER_PSIPHON_DIR", "/var/psi");
        assert_eq!(state_dir("/tmp/id"), PathBuf::from("/var/psi"));

        clear();
    }

    #[test]
    fn only_a_real_country_code_is_passed_on() {
        let _held = hold();

        clear();
        assert!(region().is_none());
        crate::settings::set("AETHER_PSIPHON_REGION", "de");
        assert_eq!(region().as_deref(), Some("DE"));
        crate::settings::set("AETHER_PSIPHON_REGION", "germany");
        assert!(region().is_none());

        clear();
    }

    #[test]
    fn a_config_with_comments_still_parses() {
        let _held = hold();
        let text = r#"
        /* psiphon ships these with comments */
        {
            "PropagationChannelId": "AAAA",
            "SponsorId": "BBBB"
        }
        "#;
        let parsed = json5_ish(text).expect("it should parse");
        assert_eq!(parsed["PropagationChannelId"], "AAAA");
        assert_eq!(parsed["SponsorId"], "BBBB");
    }

    #[test]
    fn a_url_inside_a_string_is_not_taken_for_a_comment() {
        let _held = hold();
        let text = r#"{"RemoteServerListURLs": "https://example.com/list"}"#;
        let parsed = json5_ish(text).expect("it should parse");
        assert_eq!(parsed["RemoteServerListURLs"], "https://example.com/list");
    }

    #[test]
    fn the_built_in_config_can_stand_on_its_own() {
        let _held = hold();

        clear();
        let dir = std::env::temp_dir();
        let text = build_config(
            &dir,
            "127.0.0.1:1821".parse().expect("an address"),
            None,
            None,
            Placement::Dialled,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");

        assert_eq!(parsed["PropagationChannelId"], PROPAGATION_CHANNEL_ID);
        assert_eq!(parsed["SponsorId"], SPONSOR_ID);
        assert!(parsed["RemoteServerListSignaturePublicKey"]
            .as_str()
            .is_some_and(|key| key.len() > 100));
        assert_eq!(parsed["LocalSocksProxyPort"], 1821);
        assert_eq!(parsed["DisableLocalHTTPProxy"], true);

        clear();
    }

    #[test]
    fn a_psiphon_behind_a_proxy_leaves_its_tactics_off() {
        let _held = hold();

        clear();
        let dir = std::env::temp_dir();
        let through = |upstream: Option<String>| {
            let text = build_config(
                &dir,
                "127.0.0.1:1821".parse().expect("an address"),
                None,
                upstream,
                Placement::BehindHeld,
            )
            .expect("a config");
            serde_json::from_str::<serde_json::Value>(&text).expect("valid json")
        };

        let chained = through(Some("socks5://127.0.0.1:1080".to_string()));
        assert_eq!(chained["DisableTactics"], true);
        assert_eq!(chained["UpstreamProxyURL"], "socks5://127.0.0.1:1080");

        let alone = through(None);
        assert_eq!(alone["DisableTactics"], serde_json::Value::Null);

        clear();
    }

    #[test]
    fn psiphon_errors_read_as_they_did_before_they_had_a_type() {
        let detail = |error: PsiphonError| crate::error::AetherError::from(error).detail();
        assert_eq!(
            detail(PsiphonError::NoNotices),
            "psiphon gave no notice stream"
        );
        assert_eq!(
            detail(PsiphonError::ConfigNotAnObject("base.json".into())),
            "psiphon config base.json is not a json object"
        );
        let listen: SocketAddr = "127.0.0.1:1821".parse().expect("an address");
        assert_eq!(
            detail(PsiphonError::ListenerStopped {
                listen,
                reason: String::new(),
            }),
            "psiphon's listener 127.0.0.1:1821 stopped"
        );
        assert_eq!(
            detail(PsiphonError::ListenerStopped {
                listen,
                reason: ": refused".into(),
            }),
            "psiphon's listener 127.0.0.1:1821 stopped: refused"
        );
    }

    #[test]
    fn the_log_says_tactics_are_off_only_when_the_final_config_has_them_off() {
        let config = |tactics: Option<bool>| {
            let mut map = serde_json::Map::new();
            if let Some(off) = tactics {
                map.insert("DisableTactics".into(), serde_json::Value::from(off));
            }
            map
        };
        assert!(proxy_note(true, &config(Some(true))).ends_with("its tactics are off"));
        assert!(proxy_note(true, &config(Some(false))).contains("its tactics are on"));
        assert!(proxy_note(true, &config(None)).contains("its tactics are on"));
        assert_eq!(proxy_note(false, &config(Some(true))), "");
    }

    #[test]
    fn the_server_list_url_travels_base64_encoded() {
        let _held = hold();

        clear();
        let dir = std::env::temp_dir();
        let text = build_config(
            &dir,
            "127.0.0.1:1821".parse().expect("an address"),
            None,
            None,
            Placement::Dialled,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        let encoded = parsed["RemoteServerListURLs"][0]["URL"]
            .as_str()
            .expect("a url");
        let decoded = BASE64.decode(encoded).expect("it decodes");
        assert_eq!(String::from_utf8(decoded).expect("utf8"), SERVER_LIST_URL);

        clear();
    }

    #[test]
    fn a_carried_psiphon_is_offered_no_udp_protocol() {
        let _held = hold();

        clear();
        let dir = std::env::temp_dir();
        let text = build_config(
            &dir,
            "127.0.0.1:1821".parse().expect("an address"),
            None,
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::Dialled,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");

        assert_eq!(parsed["UpstreamProxyURL"], "socks5://127.0.0.1:1819");
        let offered = parsed["LimitTunnelProtocols"]
            .as_array()
            .expect("a protocol list");
        assert!(!offered.is_empty());
        for name in offered {
            let name = name.as_str().expect("a name");
            assert!(
                !name.contains("QUIC") && !name.starts_with("INPROXY"),
                "{name} carries udp, which cannot cross a socks5 hop"
            );
        }

        clear();
    }

    #[test]
    fn a_config_of_your_own_is_laid_over_the_built_in_one() {
        let _held = hold();

        clear();
        let dir = std::env::temp_dir();
        let path = dir.join(format!("aether-psi-{}.json", std::process::id()));
        std::fs::write(&path, r#"{"SponsorId": "MINE"}"#).expect("write");
        crate::settings::set("AETHER_PSIPHON_CONFIG", path.to_string_lossy());

        let text = build_config(
            &dir,
            "127.0.0.1:1821".parse().expect("an address"),
            None,
            None,
            Placement::Dialled,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["SponsorId"], "MINE");
        assert_eq!(parsed["PropagationChannelId"], PROPAGATION_CHANNEL_ID);

        crate::settings::remove("AETHER_PSIPHON_CONFIG");
        let _ = std::fs::remove_file(&path);

        clear();
    }

    #[test]
    fn the_direct_shape_offers_no_fronting_without_an_upstream_either() {
        let _held = hold();

        clear();
        crate::settings::set("AETHER_PSIPHON_MODE", "direct");
        let text = build_config(
            &std::env::temp_dir(),
            "127.0.0.1:1821".parse().expect("an address"),
            None,
            None,
            Placement::Dialled,
        )
        .expect("a config");
        crate::settings::remove("AETHER_PSIPHON_MODE");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        let offered = parsed["LimitTunnelProtocols"]
            .as_array()
            .expect("a protocol list");
        assert!(!offered.is_empty());
        assert!(offered
            .iter()
            .all(|name| !name.as_str().unwrap_or("").starts_with("FRONTED")));

        clear();
    }

    #[test]
    fn the_cdn_shape_only_offers_fronted_meek() {
        let _held = hold();

        clear();
        crate::settings::set("AETHER_PSIPHON_MODE", "cdn");
        assert_eq!(shape(), Shape::Cdn);
        for name in chained_protocols(Shape::Cdn) {
            assert!(name.starts_with("FRONTED-MEEK-CDN"));
            assert!(!name.contains("QUIC"));
        }
        crate::settings::remove("AETHER_PSIPHON_MODE");

        clear();
    }

    #[test]
    fn the_cdn_sets_choose_among_the_edge_lists_built_into_psiphon() {
        let _held = hold();

        clear();
        // Nothing named: the built-in lists, all of them, as before.
        let mut map = serde_json::Map::new();
        put_cdn_fronting(&mut map);
        assert_eq!(map["FrontedMeekCDNScanUseBuiltInSpec"], true);
        assert!(!map.contains_key("FrontedMeekCDNScanBuiltInSets"));
        assert!(!map.contains_key("FrontedMeekCDNScanSpec"));

        // Sets named: those lists alone.
        crate::settings::set("AETHER_PSIPHON_CDN_SETS", "cloudflare, fastly");
        let mut map = serde_json::Map::new();
        put_cdn_fronting(&mut map);
        assert_eq!(map["FrontedMeekCDNScanUseBuiltInSpec"], true);
        assert_eq!(
            map["FrontedMeekCDNScanBuiltInSets"],
            serde_json::json!(["cloudflare", "fastly"])
        );
        assert!(!map.contains_key("FrontedMeekCDNScanSpec"));

        // Addresses of one's own beside the named sets: both are scanned, one's own first.
        crate::settings::set("AETHER_PSIPHON_CDN_IPS", "203.0.113.7");
        let mut map = serde_json::Map::new();
        put_cdn_fronting(&mut map);
        assert_eq!(
            map["FrontedMeekCDNScanSpec"]["IPCandidates"],
            serde_json::json!(["203.0.113.7"])
        );
        assert_eq!(map["FrontedMeekCDNScanUseBuiltInSpec"], true);
        assert_eq!(
            map["FrontedMeekCDNScanBuiltInSets"],
            serde_json::json!(["cloudflare", "fastly"])
        );

        // Addresses alone: no built-in list at all, as before.
        crate::settings::remove("AETHER_PSIPHON_CDN_SETS");
        let mut map = serde_json::Map::new();
        put_cdn_fronting(&mut map);
        assert!(map.contains_key("FrontedMeekCDNScanSpec"));
        assert!(!map.contains_key("FrontedMeekCDNScanUseBuiltInSpec"));
        assert!(!map.contains_key("FrontedMeekCDNScanBuiltInSets"));

        clear();
    }

    #[test]
    fn loopback_needs_no_interface_name() {
        let _held = hold();

        clear();
        assert!(listen_interface("127.0.0.1:1821".parse().expect("an address")).is_none());
        assert_eq!(
            effective_ip(
                "127.0.0.1:1821".parse().expect("an address"),
                Placement::Dialled
            ),
            std::net::Ipv4Addr::LOCALHOST
        );

        clear();
    }

    #[test]
    fn binding_everywhere_is_psiphons_word_any() {
        let _held = hold();

        clear();
        assert_eq!(
            listen_interface("0.0.0.0:1821".parse().expect("an address")).as_deref(),
            Some("any")
        );
        assert!(effective_ip(
            "0.0.0.0:1821".parse().expect("an address"),
            Placement::Dialled
        )
        .is_unspecified());

        clear();
    }

    #[test]
    fn a_named_interface_wins_over_the_address() {
        let _held = hold();

        clear();
        crate::settings::set("AETHER_PSIPHON_INTERFACE", "eth0");
        assert_eq!(
            listen_interface("127.0.0.1:1821".parse().expect("an address")).as_deref(),
            Some("eth0")
        );
        crate::settings::remove("AETHER_PSIPHON_INTERFACE");

        clear();
    }

    #[test]
    fn behind_a_held_listener_psiphon_listens_on_loopback_alone() {
        let _held = hold();

        clear();
        // Another interface is asked for both ways: by name, and in a config of the user's own,
        // where Psiphon reads a key whatever its case.
        crate::settings::set("AETHER_PSIPHON_INTERFACE", "eth0");
        let dir = std::env::temp_dir();
        let path = dir.join(format!("aether-psi-behind-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{"ListenInterface": "wlan0", "listenInterface": "any"}"#,
        )
        .expect("write");
        crate::settings::set("AETHER_PSIPHON_CONFIG", path.to_string_lossy());

        let text = build_config(
            &dir,
            BEHIND_HELD,
            Some(BEHIND_HELD),
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::BehindHeld,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        let named = parsed
            .as_object()
            .expect("an object")
            .keys()
            .any(|key| key.eq_ignore_ascii_case("ListenInterface"));
        assert!(!named, "{parsed}");
        assert_eq!(parsed["LocalSocksProxyPort"], 0);
        assert_eq!(parsed["LocalHttpProxyPort"], 0);
        assert_eq!(
            effective_ip(BEHIND_HELD, Placement::BehindHeld),
            std::net::Ipv4Addr::LOCALHOST
        );

        // Psiphon on the addresses the user dials still listens where it is asked to.
        let text = build_config(
            &dir,
            "127.0.0.1:1821".parse().expect("an address"),
            None,
            None,
            Placement::Dialled,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["ListenInterface"], "eth0");

        crate::settings::remove("AETHER_PSIPHON_CONFIG");
        let _ = std::fs::remove_file(&path);

        clear();
    }

    #[test]
    fn early_exit_detail_surfaces_stderr_lines_and_handles_empty() {
        assert_eq!(format_early_exit_detail(None, &[]), "");

        let mut output = EarlyOutput::default();
        output.note(
            r#"error: "/data/data/com.termux/files/usr/bin/pt/psiphon-tunnel-core" has unexpected e_type: 2"#,
        );
        let detail = format_early_exit_detail(None, &output.lines());
        assert!(detail.contains("unexpected e_type: 2"), "{detail}");
        let err = PsiphonError::StoppedBeforeReady { detail };
        assert!(
            err.to_string()
                .starts_with("psiphon stopped before it was ready: "),
            "{err}"
        );
    }

    #[test]
    fn a_go_panic_keeps_its_first_line_and_the_last() {
        let mut output = EarlyOutput::default();
        for line in [
            "panic: psiphon-tls: ConnectionState layout mismatch",
            "",
            "goroutine 1 [running]:",
            "github.com/Psiphon-Labs/psiphon-tls.init.0()",
            "\t/src/unsafe.go:44 +0x1d",
        ] {
            output.note(line);
        }
        assert_eq!(
            output.lines(),
            vec![
                "panic: psiphon-tls: ConnectionState layout mismatch",
                "goroutine 1 [running]:",
                "/src/unsafe.go:44 +0x1d",
            ]
        );
    }

    #[test]
    fn search_dirs_excludes_relative_cwd_and_config_strips_case_shadowed_keys() {
        let _held = hold();
        clear();

        let dirs = search_dirs();
        assert!(!dirs.contains(&PathBuf::from(".")), "{dirs:?}");
        assert!(!dirs.contains(&PathBuf::from("pt")), "{dirs:?}");

        let dir = std::env::temp_dir();
        let path = dir.join(format!("aether-psi-shadow-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{"upstreamProxyURL": "", "localSocksProxyPort": 9999, "disableLocalHTTPProxy": false}"#,
        )
        .expect("write");
        crate::settings::set("AETHER_PSIPHON_CONFIG", path.to_string_lossy());

        let text = build_config(
            &dir,
            BEHIND_HELD,
            None,
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::BehindHeld,
        )
        .expect("a config");
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        let obj = parsed.as_object().expect("an object");
        assert_eq!(obj.get("UpstreamProxyURL").and_then(|v| v.as_str()), Some("socks5://127.0.0.1:1819"));
        assert!(!obj.contains_key("upstreamProxyURL"), "case-shadowed key leaked: {parsed}");
        assert!(!obj.contains_key("localSocksProxyPort"), "case-shadowed port leaked: {parsed}");
        assert!(!obj.contains_key("disableLocalHTTPProxy"), "case-shadowed http flag leaked: {parsed}");
        assert_eq!(obj.get("DisableLocalHTTPProxy").and_then(|v| v.as_bool()), Some(true));

        crate::settings::remove("AETHER_PSIPHON_CONFIG");
        let _ = std::fs::remove_file(&path);
        clear();
    }

    #[test]
    fn the_default_listener_is_its_own_port() {
        let _held = hold();

        clear();
        assert_eq!(listen_address().port(), 1821);
        assert!(http_listen_address().is_none());

        clear();
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_creates_cleanly() {
        let guard = job_object::JobGuard::create();
        assert!(guard.is_some());
    }
}
