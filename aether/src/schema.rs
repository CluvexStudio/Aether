//! Canonical configuration schema (Single Source of Truth) shared across CLI (`--config-json`,
//! `--validate-config`, `--dump-config`), Control API (`control.rs`), and Client SDK v2 (`ffi.rs`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::error::{AetherError, Result};

pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationIssue {
    pub field: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub data_dir: Option<String>,
    pub config_path: Option<String>,
    pub masque_config: Option<String>,
    pub wg_config: Option<String>,
    pub native_lib_dir: Option<String>,
    pub ephemeral: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunSectionConfig {
    pub enabled: Option<bool>,
    pub fd: Option<i32>,
    pub name: Option<String>,
    pub mtu: Option<u16>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub no_route: Option<bool>,
    pub bypass_private: Option<bool>,
    pub wintun_dll: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalDnsConfig {
    pub listen: Option<String>,
    pub fake_ip: Option<bool>,
    pub fake_ip_cidr: Option<String>,
    pub block_dot_on_fakeip: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InboundConfig {
    pub socks: Option<String>,
    pub http: Option<String>,
    pub proxy_auth: Option<String>,
    pub allow_from: Option<String>,
    pub max_clients: Option<usize>,
    pub half_close_secs: Option<u64>,
    pub tun: TunSectionConfig,
    pub dns_server: LocalDnsConfig,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct H2FragmentConfig {
    pub enabled: Option<String>,
    pub mode: Option<String>,
    pub size: Option<String>,
    pub delay: Option<String>,
    pub sni: Option<String>,
    pub header: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MasqueConfig {
    pub h2: Option<bool>,
    pub h2_pool: Option<u8>,
    pub h2_peer: Option<String>,
    pub h2_keepalive_secs: Option<u64>,
    pub h2_keepalive_timeout_secs: Option<u64>,
    pub h2_fragment: H2FragmentConfig,
    pub mtu: Option<u16>,
    pub ports: Option<String>,
    pub sni: Option<String>,
    pub sni_file: Option<String>,
    pub oob_h2: Option<bool>,
    pub oob_h2_peer: Option<String>,
    pub oob_region: Option<String>,
    pub oob_proxy: Option<String>,
    pub quic_cc: Option<String>,
    pub quic_v2: Option<bool>,
    pub quic_ooo_init: Option<bool>,
    pub quic_primer: Option<String>,
    pub quic_keepalive_secs: Option<u64>,
    pub quic_migrate_secs: Option<u64>,
    pub startup_secs: Option<u64>,
    pub validate_secs: Option<u64>,
    pub reconnect_secs: Option<u64>,
    pub no_data_check: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardConfig {
    pub peer: Option<String>,
    pub ports: Option<String>,
    pub mtu: Option<u16>,
    pub keepalive_secs: Option<u16>,
    pub stale_secs: Option<u64>,
    pub endpoint_cooldown_secs: Option<u64>,
    pub validate_secs: Option<u64>,
    pub reconnect_secs: Option<u64>,
    pub no_data_check: Option<bool>,
    pub no_profile_retry: Option<bool>,
    pub gool_mode: Option<String>,
    pub gool_inner: Option<String>,
    pub mim_peers: Option<String>,
    pub mim_outer_peer: Option<String>,
    pub mim_inner_peer: Option<String>,
    pub mim_inner_h3: Option<bool>,
    pub wiw_peers: Option<String>,
    pub wiw_outer_peer: Option<String>,
    pub wiw_inner_peer: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    pub mode: Option<String>,
    pub ports: Option<String>,
    pub timeout_ms: Option<u64>,
    pub attempts: Option<u32>,
    pub ironclad_port: Option<u16>,
    pub max_bytes: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    pub protocol: Option<String>,
    pub auto: Option<bool>,
    pub peer: Option<String>,
    pub gateway: Option<String>,
    pub ip: Option<String>,
    pub scan: ScanConfig,
    pub masque: MasqueConfig,
    pub wireguard: WireGuardConfig,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NoizeSectionConfig {
    pub profile: Option<String>,
    pub preset: Option<String>,
    pub cps: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsSectionConfig {
    pub profile: Option<String>,
    pub chrome_pq: Option<bool>,
    pub ciphers: Option<String>,
    pub tls13_ciphers: Option<String>,
    pub groups: Option<String>,
    pub sigalgs: Option<String>,
    pub alps: Option<String>,
    pub cert_compression: Option<String>,
    pub key_shares: Option<String>,
    pub server_padding: Option<String>,
    pub disable_grease: Option<bool>,
    pub disable_ocsp_stapling: Option<bool>,
    pub disable_sct: Option<bool>,
    pub disable_session_ticket: Option<bool>,
    pub disable_extension_permutation: Option<bool>,
    pub enable_grease_sigalgs: Option<bool>,
    pub verify: Option<bool>,
    pub verify_api: Option<bool>,
    pub insecure: Option<bool>,
    pub trust_anchors: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EchSectionConfig {
    pub mode: Option<String>,
    pub domain: Option<String>,
    pub dns: Option<String>,
    pub grease: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ObfuscationConfig {
    pub noize: NoizeSectionConfig,
    pub tls: TlsSectionConfig,
    pub ech: EchSectionConfig,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsSectionConfig {
    pub servers: Option<String>,
    pub strategy: Option<String>,
    pub no_cache: Option<bool>,
    pub no_stale: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingSectionConfig {
    pub routes_file: Option<String>,
    pub direct: Option<String>,
    pub block: Option<String>,
    pub proxy: Option<String>,
    pub rulesets: Option<String>,
    pub sniff: Option<bool>,
    pub route_sniff: Option<bool>,
    pub route_sniff_ms: Option<u64>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressSectionConfig {
    pub mark: Option<u32>,
    pub iface: Option<String>,
    pub upstream: Option<String>,
    pub quick_reconnect: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PsiphonSectionConfig {
    pub enabled: Option<bool>,
    pub only: Option<bool>,
    pub reverse: Option<bool>,
    pub bin: Option<String>,
    pub dir: Option<String>,
    pub config: Option<String>,
    pub bind: Option<String>,
    pub http: Option<String>,
    pub region: Option<String>,
    pub interface: Option<String>,
    pub mode: Option<String>,
    pub ready_secs: Option<u64>,
    pub server_entries: Option<String>,
    pub server_list: Option<String>,
    pub propagation_channel_id: Option<String>,
    pub sponsor_id: Option<String>,
    pub cdn_ips: Option<String>,
    pub cdn_sni: Option<String>,
    pub cdn_sets: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TorSectionConfig {
    pub enabled: Option<bool>,
    pub dir: Option<String>,
    pub bind: Option<String>,
    pub http: Option<String>,
    pub bridges: Option<String>,
    pub bridge_file: Option<String>,
    pub bridge_secs: Option<u64>,
    pub pt: Option<String>,
    pub pt_dir: Option<String>,
    pub country: Option<String>,
    pub check: Option<bool>,
    pub direct_secs: Option<u64>,
    pub stall_secs: Option<u64>,
    pub log: Option<String>,
    pub relays: Option<String>,
    pub relay_ports: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CarriersConfig {
    pub psiphon: PsiphonSectionConfig,
    pub tor: TorSectionConfig,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountSectionConfig {
    pub team: Option<String>,
    pub team_endpoint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub email: Option<String>,
    pub token: Option<String>,
    pub api_host: Option<String>,
    pub api_sni: Option<String>,
    pub api_address: Option<String>,
    pub register: Option<String>,
    pub reprovision: Option<bool>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeSectionConfig {
    pub log_level: Option<String>,
    pub log_format: Option<String>,
    pub perf_profile: Option<String>,
    pub stats: Option<bool>,
    pub stats_secs: Option<u64>,
    pub exit_loc: Option<bool>,
    pub exit_loc_secs: Option<u64>,
    pub health_probe_secs: Option<u64>,
    pub health_probe_fails: Option<u32>,
    pub health_probe_dns: Option<String>,
    pub offline_guard: Option<bool>,
    pub tcp_connect_secs: Option<u64>,
    pub tcp_keepalive_secs: Option<u64>,
    pub udp_idle_secs: Option<u64>,
    pub netstack_tcp_rx: Option<usize>,
    pub netstack_tcp_tx: Option<usize>,
    pub api_listen: Option<String>,
    pub api_token: Option<String>,
}

/// Complete, strongly-typed Aether configuration schema shared by CLI, Control API, and Client SDK v2.
/// Accepts structured nested v2 sections while also allowing top-level convenience shortcuts
/// (`protocol`, `auto`, `peer`, `socks`, `http`, `noize`, `tun_fd`, `data_dir`, `native_lib_dir`, etc.).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AetherConfig {
    pub schema_version: Option<u32>,
    pub args: Vec<String>,
    pub storage: StorageConfig,
    pub inbound: InboundConfig,
    pub transport: TransportConfig,
    pub obfuscation: ObfuscationConfig,
    pub dns: DnsSectionConfig,
    pub routing: RoutingSectionConfig,
    pub egress: EgressSectionConfig,
    pub carriers: CarriersConfig,
    pub account: AccountSectionConfig,
    pub runtime: RuntimeSectionConfig,

    // Top-level convenience aliases (kept for concise configs & backward compatibility with v1 JSON).
    pub protocol: Option<String>,
    pub auto: Option<bool>,
    pub peer: Option<String>,
    pub socks: Option<String>,
    pub http: Option<String>,
    pub h2: Option<bool>,
    pub h2_pool: Option<u8>,
    pub oob_h2: Option<bool>,
    pub oob_h2_peer: Option<String>,
    pub oob_region: Option<String>,
    pub oob_proxy: Option<String>,
    pub noize: Option<String>,
    pub wg_mtu: Option<u16>,
    pub wg_ports: Option<String>,
    pub masque_mtu: Option<u16>,
    pub masque_sni: Option<String>,
    pub ech: Option<String>,
    pub tls_profile: Option<String>,
    pub tls_fragment: Option<String>,
    pub dns_servers: Option<String>,
    pub fake_ip: Option<bool>,
    pub tun_fd: Option<i32>,
    pub tun_mtu: Option<u16>,
    pub tun_ipv4: Option<String>,
    pub tun_ipv6: Option<String>,
    pub data_dir: Option<String>,
    pub native_lib_dir: Option<String>,
    pub routes_file: Option<String>,
    pub route_direct: Option<String>,
    pub route_block: Option<String>,
    pub route_proxy: Option<String>,
    pub upstream: Option<String>,
    pub mark: Option<u32>,
    pub egress_iface: Option<String>,
    pub log_level: Option<String>,

    /// Forward-compatible raw `AETHER_*` overrides.
    pub extra: HashMap<String, String>,
}

const SECRET_KEYS: &[&str] = &[
    "AETHER_ACCESS_CLIENT_SECRET",
    "AETHER_ACCESS_TOKEN",
    "AETHER_API_TOKEN",
    "AETHER_PROXY_AUTH",
];

impl AetherConfig {
    pub fn parse_json(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(trimmed)
            .map_err(|e| AetherError::Other(format!("invalid AetherConfig JSON: {e}")))
    }

    pub fn parse_file(path: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| AetherError::Other(format!("cannot read config JSON '{path}': {e}")))?;
        Self::parse_json(&raw)
    }

    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let mut push = |field: &str, msg: String| {
            issues.push(ValidationIssue {
                field: field.to_string(),
                message: msg,
            });
        };

        if let Some(v) = self.schema_version {
            if v == 0 || v > SCHEMA_VERSION {
                push(
                    "schema_version",
                    format!("unsupported schema_version {v}; expected 1..={SCHEMA_VERSION}"),
                );
            }
        }

        for (field, val) in [
            ("inbound.socks", &self.inbound.socks),
            ("socks", &self.socks),
            ("inbound.http", &self.inbound.http),
            ("http", &self.http),
            ("inbound.dns_server.listen", &self.inbound.dns_server.listen),
            ("runtime.api_listen", &self.runtime.api_listen),
        ] {
            if let Some(raw) = val {
                let t = raw.trim();
                if !t.is_empty()
                    && !t.eq_ignore_ascii_case("off")
                    && t.parse::<SocketAddr>().is_err()
                {
                    push(
                        field,
                        format!("invalid socket address '{t}' (expected ip:port)"),
                    );
                }
            }
        }

        if let Some(proto) = self
            .transport
            .protocol
            .as_deref()
            .or(self.protocol.as_deref())
        {
            let p = proto.trim().to_ascii_lowercase();
            if !p.is_empty()
                && !matches!(
                    p.as_str(),
                    "masque" | "wireguard" | "wg" | "warp" | "gool" | "mim" | "wiw" | "auto"
                )
            {
                push(
                    "transport.protocol",
                    format!("unknown protocol '{proto}'"),
                );
            }
        }

        if let Some(pool) = self.transport.masque.h2_pool.or(self.h2_pool) {
            if !(1..=8).contains(&pool) {
                push(
                    "transport.masque.h2_pool",
                    format!("h2_pool {pool} out of range (expected 1..=8)"),
                );
            }
        }

        if let Some(mtu) = self.transport.wireguard.mtu.or(self.wg_mtu) {
            if !(576..=1420).contains(&mtu) {
                push(
                    "transport.wireguard.mtu",
                    format!("wg mtu {mtu} out of range (expected 576..=1420)"),
                );
            }
        }

        if let Some(mtu) = self.transport.masque.mtu.or(self.masque_mtu) {
            if !(576..=1500).contains(&mtu) {
                push(
                    "transport.masque.mtu",
                    format!("masque mtu {mtu} out of range (expected 576..=1500)"),
                );
            }
        }

        if let Some(mtu) = self.inbound.tun.mtu.or(self.tun_mtu) {
            if !(576..=9000).contains(&mtu) {
                push(
                    "inbound.tun.mtu",
                    format!("tun mtu {mtu} out of range (expected 576..=9000)"),
                );
            }
        }

        if let Some(fd) = self.inbound.tun.fd.or(self.tun_fd) {
            if fd < 0 {
                push(
                    "inbound.tun.fd",
                    format!("invalid tun fd {fd} (expected >= 0)"),
                );
            }
        }

        if let Some(cidr) = self.inbound.tun.ipv4.as_deref().or(self.tun_ipv4.as_deref()) {
            let t = cidr.trim();
            if !t.is_empty() && t.parse::<Ipv4Net>().is_err() {
                push(
                    "inbound.tun.ipv4",
                    format!("invalid IPv4 CIDR '{t}'"),
                );
            }
        }
        if let Some(cidr) = self.inbound.tun.ipv6.as_deref().or(self.tun_ipv6.as_deref()) {
            let t = cidr.trim();
            if !t.is_empty() && t.parse::<Ipv6Net>().is_err() {
                push(
                    "inbound.tun.ipv6",
                    format!("invalid IPv6 CIDR '{t}'"),
                );
            }
        }
        if let Some(cidr) = self.inbound.dns_server.fake_ip_cidr.as_deref() {
            let t = cidr.trim();
            if !t.is_empty() && t.parse::<Ipv4Net>().is_err() {
                push(
                    "inbound.dns_server.fake_ip_cidr",
                    format!("invalid Fake-IP IPv4 CIDR '{t}'"),
                );
            }
        }

        if let Some(region) = self
            .transport
            .masque
            .oob_region
            .as_deref()
            .or(self.oob_region.as_deref())
        {
            let r = region.trim();
            if !r.is_empty()
                && !r.eq_ignore_ascii_case("auto")
                && (r.len() != 2 || !r.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                push(
                    "transport.masque.oob_region",
                    format!("invalid oob_region '{region}' (expected 'auto' or 2-letter ISO code like DE)"),
                );
            }
        }

        if let Some(lvl) = self
            .runtime
            .log_level
            .as_deref()
            .or(self.log_level.as_deref())
        {
            let l = lvl.trim().to_ascii_lowercase();
            if !l.is_empty() && !matches!(l.as_str(), "error" | "warn" | "info" | "debug" | "trace")
            {
                push(
                    "runtime.log_level",
                    format!("invalid log_level '{lvl}'"),
                );
            }
        }

        if let Some(fmt) = self.runtime.log_format.as_deref() {
            let f = fmt.trim().to_ascii_lowercase();
            if !f.is_empty() && !matches!(f.as_str(), "text" | "json") {
                push(
                    "runtime.log_format",
                    format!("invalid log_format '{fmt}' (expected text or json)"),
                );
            }
        }

        if let Some(ip_mode) = self.transport.ip.as_deref() {
            let m = ip_mode.trim().to_ascii_lowercase();
            if !m.is_empty() && !matches!(m.as_str(), "v4" | "ipv4" | "4" | "v6" | "ipv6" | "6" | "both" | "dual" | "auto") {
                push("transport.ip", format!("invalid ip mode '{ip_mode}'"));
            }
        }

        if let Some(peer) = self.transport.peer.as_deref().or(self.peer.as_deref()) {
            let t = peer.trim();
            if !t.is_empty() && t.parse::<SocketAddr>().is_err() && t.parse::<IpAddr>().is_err() {
                push("transport.peer", format!("invalid peer '{t}'"));
            }
        }

        issues
    }

    pub fn to_env_pairs(&self) -> Vec<(String, String)> {
        struct EnvOut(Vec<(String, String)>);
        impl EnvOut {
            fn str(&mut self, key: &str, primary: &Option<String>, fallback: Option<&Option<String>>) {
                let picked = primary
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        fallback
                            .and_then(|o| o.as_deref())
                            .filter(|s| !s.trim().is_empty())
                    });
                if let Some(val) = picked {
                    self.0.push((key.to_string(), val.trim().to_string()));
                }
            }
            fn flag(&mut self, key: &str, primary: Option<bool>, fallback: Option<bool>) {
                if let Some(b) = primary.or(fallback) {
                    self.0.push((key.to_string(), if b { "1" } else { "0" }.to_string()));
                }
            }
            fn num(&mut self, key: &str, primary: Option<u64>, fallback: Option<u64>) {
                if let Some(v) = primary.or(fallback) {
                    self.0.push((key.to_string(), v.to_string()));
                }
            }
            fn raw(&mut self, key: &str, val: String) {
                self.0.push((key.to_string(), val));
            }
        }

        let mut out = EnvOut(Vec::new());

        // 1. Storage
        out.str("AETHER_CONFIG_DIR", &self.storage.data_dir, Some(&self.data_dir));
        out.str("AETHER_CONFIG", &self.storage.config_path, None);
        out.str("AETHER_MASQUE_CONFIG", &self.storage.masque_config, None);
        out.str("AETHER_WG_CONFIG", &self.storage.wg_config, None);
        out.str(
            "AETHER_NATIVE_LIB_DIR",
            &self.storage.native_lib_dir,
            Some(&self.native_lib_dir),
        );
        out.flag("AETHER_EPHEMERAL", self.storage.ephemeral, None);

        // 2. Inbound
        out.str("AETHER_SOCKS", &self.inbound.socks, Some(&self.socks));
        out.str("AETHER_HTTP_PROXY", &self.inbound.http, Some(&self.http));
        out.str("AETHER_PROXY_AUTH", &self.inbound.proxy_auth, None);
        out.str("AETHER_ALLOW_FROM", &self.inbound.allow_from, None);
        out.num(
            "AETHER_MAX_CLIENTS",
            self.inbound.max_clients.map(|v| v as u64),
            None,
        );
        out.num("AETHER_HALF_CLOSE_SECS", self.inbound.half_close_secs, None);

        let tun_fd = self.inbound.tun.fd.or(self.tun_fd);
        if let Some(fd) = tun_fd {
            out.raw("AETHER_TUN_FD", fd.to_string());
            out.raw("AETHER_TUN", "1".to_string());
        } else {
            out.flag("AETHER_TUN", self.inbound.tun.enabled, None);
        }
        out.str("AETHER_TUN_NAME", &self.inbound.tun.name, None);
        out.num(
            "AETHER_TUN_MTU",
            self.inbound.tun.mtu.map(u64::from),
            self.tun_mtu.map(u64::from),
        );
        out.str("AETHER_TUN_IPV4", &self.inbound.tun.ipv4, Some(&self.tun_ipv4));
        out.str("AETHER_TUN_IPV6", &self.inbound.tun.ipv6, Some(&self.tun_ipv6));
        out.flag("AETHER_TUN_NO_ROUTE", self.inbound.tun.no_route, None);
        out.flag(
            "AETHER_TUN_BYPASS_PRIVATE",
            self.inbound.tun.bypass_private,
            None,
        );
        out.str("AETHER_WINTUN_DLL", &self.inbound.tun.wintun_dll, None);

        out.str("AETHER_DNS_LISTEN", &self.inbound.dns_server.listen, None);
        out.flag(
            "AETHER_DNS_FAKEIP",
            self.inbound.dns_server.fake_ip,
            self.fake_ip,
        );
        out.str(
            "AETHER_DNS_FAKEIP_CIDR",
            &self.inbound.dns_server.fake_ip_cidr,
            None,
        );
        out.flag(
            "AETHER_TUN_BLOCK_DOT_ON_FAKEIP",
            self.inbound.dns_server.block_dot_on_fakeip,
            None,
        );

        // 3. Transport
        out.str("AETHER_PROTOCOL", &self.transport.protocol, Some(&self.protocol));
        out.flag("AETHER_AUTO", self.transport.auto, self.auto);
        out.str("AETHER_PEER", &self.transport.peer, Some(&self.peer));
        out.str("AETHER_GATEWAY", &self.transport.gateway, None);
        out.str("AETHER_IP", &self.transport.ip, None);

        out.str("AETHER_SCAN", &self.transport.scan.mode, None);
        out.str("AETHER_PROBE_PORTS", &self.transport.scan.ports, None);
        out.num("AETHER_PROBE_TIMEOUT_MS", self.transport.scan.timeout_ms, None);
        out.num(
            "AETHER_PROBE_ATTEMPTS",
            self.transport.scan.attempts.map(u64::from),
            None,
        );
        out.num(
            "AETHER_IRONCLAD_PORT",
            self.transport.scan.ironclad_port.map(u64::from),
            None,
        );
        out.str("AETHER_SCAN_MAX_BYTES", &self.transport.scan.max_bytes, None);

        // MASQUE
        let m = &self.transport.masque;
        out.flag("AETHER_MASQUE_HTTP2", m.h2, self.h2);
        out.num(
            "AETHER_H2_POOL",
            m.h2_pool.map(u64::from),
            self.h2_pool.map(u64::from),
        );
        out.str("AETHER_MASQUE_H2_PEER", &m.h2_peer, None);
        out.num("AETHER_MASQUE_H2_KEEPALIVE_SECS", m.h2_keepalive_secs, None);
        out.num(
            "AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS",
            m.h2_keepalive_timeout_secs,
            None,
        );
        out.str(
            "AETHER_MASQUE_H2_FRAGMENT",
            &m.h2_fragment.enabled,
            Some(&self.tls_fragment),
        );
        out.str("AETHER_MASQUE_H2_FRAGMENT_MODE", &m.h2_fragment.mode, None);
        out.str("AETHER_MASQUE_H2_FRAGMENT_SIZE", &m.h2_fragment.size, None);
        out.str("AETHER_MASQUE_H2_FRAGMENT_DELAY", &m.h2_fragment.delay, None);
        out.str("AETHER_MASQUE_H2_FRAGMENT_SNI", &m.h2_fragment.sni, None);
        out.flag("AETHER_MASQUE_H2_FRAGMENT_HEADER", m.h2_fragment.header, None);
        out.num(
            "AETHER_MASQUE_MTU",
            m.mtu.map(u64::from),
            self.masque_mtu.map(u64::from),
        );
        out.str("AETHER_MASQUE_PORTS", &m.ports, None);
        out.str("AETHER_MASQUE_SNI", &m.sni, Some(&self.masque_sni));
        out.str("AETHER_MASQUE_SNI_FILE", &m.sni_file, None);
        out.flag("AETHER_QUIC_OOB_H2", m.oob_h2, self.oob_h2);
        out.str("AETHER_OOB_H2_PEER", &m.oob_h2_peer, Some(&self.oob_h2_peer));
        out.str("AETHER_OOB_REGION", &m.oob_region, Some(&self.oob_region));
        out.str("AETHER_OOB_PROXY", &m.oob_proxy, Some(&self.oob_proxy));
        out.str("AETHER_QUIC_CC", &m.quic_cc, None);
        out.flag("AETHER_QUIC_V2", m.quic_v2, None);
        out.flag("AETHER_QUIC_OOO_INIT", m.quic_ooo_init, None);
        out.str("AETHER_QUIC_PRIMER", &m.quic_primer, None);
        out.num("AETHER_QUIC_KEEPALIVE_SECS", m.quic_keepalive_secs, None);
        out.num("AETHER_QUIC_MIGRATE_SECS", m.quic_migrate_secs, None);
        out.num("AETHER_MASQUE_STARTUP_SECS", m.startup_secs, None);
        out.num("AETHER_MASQUE_VALIDATE_SECS", m.validate_secs, None);
        out.num("AETHER_MASQUE_RECONNECT_SECS", m.reconnect_secs, None);
        out.flag("AETHER_MASQUE_NO_DATA_CHECK", m.no_data_check, None);

        // WireGuard & Multi-hop
        let wg = &self.transport.wireguard;
        out.str("AETHER_WG_PEER", &wg.peer, None);
        out.str("AETHER_WG_PORTS", &wg.ports, Some(&self.wg_ports));
        out.num(
            "AETHER_WG_MTU",
            wg.mtu.map(u64::from),
            self.wg_mtu.map(u64::from),
        );
        out.num("AETHER_WG_KEEPALIVE", wg.keepalive_secs.map(u64::from), None);
        out.num("AETHER_WG_STALE_SECS", wg.stale_secs, None);
        out.num(
            "AETHER_WG_ENDPOINT_COOLDOWN_SECS",
            wg.endpoint_cooldown_secs,
            None,
        );
        out.num("AETHER_WG_VALIDATE_SECS", wg.validate_secs, None);
        out.num("AETHER_WG_RECONNECT_SECS", wg.reconnect_secs, None);
        out.flag("AETHER_WG_NO_DATA_CHECK", wg.no_data_check, None);
        out.flag("AETHER_WG_NO_PROFILE_RETRY", wg.no_profile_retry, None);
        out.str("AETHER_GOOL_MODE", &wg.gool_mode, None);
        out.str("AETHER_GOOL_INNER", &wg.gool_inner, None);
        out.str("AETHER_MIM_PEERS", &wg.mim_peers, None);
        out.str("AETHER_MIM_OUTER_PEER", &wg.mim_outer_peer, None);
        out.str("AETHER_MIM_INNER_PEER", &wg.mim_inner_peer, None);
        out.flag("AETHER_MIM_INNER_H3", wg.mim_inner_h3, None);
        out.str("AETHER_WIW_PEERS", &wg.wiw_peers, None);
        out.str("AETHER_WIW_OUTER_PEER", &wg.wiw_outer_peer, None);
        out.str("AETHER_WIW_INNER_PEER", &wg.wiw_inner_peer, None);

        // 4. Obfuscation
        out.str(
            "AETHER_NOIZE",
            &self.obfuscation.noize.preset,
            Some(&self.noize),
        );
        out.str("AETHER_NOIZE_PROFILE", &self.obfuscation.noize.profile, None);
        out.str("AETHER_NOIZE_CPS", &self.obfuscation.noize.cps, None);

        let t = &self.obfuscation.tls;
        out.str("AETHER_TLS_PROFILE", &t.profile, Some(&self.tls_profile));
        out.flag("AETHER_TLS_CHROME_PQ", t.chrome_pq, None);
        out.str("AETHER_TLS_CIPHERS", &t.ciphers, None);
        out.str("AETHER_TLS13_CIPHERS", &t.tls13_ciphers, None);
        out.str("AETHER_TLS_GROUPS", &t.groups, None);
        out.str("AETHER_TLS_SIGALGS", &t.sigalgs, None);
        out.str("AETHER_TLS_ALPS", &t.alps, None);
        out.str("AETHER_TLS_CERT_COMPRESSION", &t.cert_compression, None);
        out.str("AETHER_TLS_KEY_SHARES", &t.key_shares, None);
        out.str("AETHER_TLS_SERVER_PADDING", &t.server_padding, None);
        out.flag("AETHER_DISABLE_GREASE", t.disable_grease, None);
        out.flag("AETHER_DISABLE_OCSP_STAPLING", t.disable_ocsp_stapling, None);
        out.flag("AETHER_DISABLE_SCT", t.disable_sct, None);
        out.flag("AETHER_DISABLE_SESSION_TICKET", t.disable_session_ticket, None);
        out.flag(
            "AETHER_DISABLE_EXTENSION_PERMUTATION",
            t.disable_extension_permutation,
            None,
        );
        out.flag("AETHER_ENABLE_GREASE_SIGALGS", t.enable_grease_sigalgs, None);
        out.flag("AETHER_TLS_VERIFY", t.verify, None);
        out.flag("AETHER_TLS_VERIFY_API", t.verify_api, None);
        out.flag("AETHER_INSECURE", t.insecure, None);
        out.str("AETHER_TLS_TRUST_ANCHORS", &t.trust_anchors, None);

        out.str("AETHER_ECH", &self.obfuscation.ech.mode, Some(&self.ech));
        out.str("AETHER_ECH_DOMAIN", &self.obfuscation.ech.domain, None);
        out.str("AETHER_ECH_DNS", &self.obfuscation.ech.dns, None);
        out.flag("AETHER_ENABLE_ECH_GREASE", self.obfuscation.ech.grease, None);

        // 5. DNS
        out.str("AETHER_DNS", &self.dns.servers, Some(&self.dns_servers));
        out.str("AETHER_DNS_STRATEGY", &self.dns.strategy, None);
        out.flag("AETHER_DNS_NO_CACHE", self.dns.no_cache, None);
        out.flag("AETHER_DNS_NO_STALE", self.dns.no_stale, None);

        // 6. Routing
        out.str(
            "AETHER_ROUTES_FILE",
            &self.routing.routes_file,
            Some(&self.routes_file),
        );
        out.str(
            "AETHER_ROUTE_DIRECT",
            &self.routing.direct,
            Some(&self.route_direct),
        );
        out.str(
            "AETHER_ROUTE_BLOCK",
            &self.routing.block,
            Some(&self.route_block),
        );
        out.str(
            "AETHER_ROUTE_PROXY",
            &self.routing.proxy,
            Some(&self.route_proxy),
        );
        out.str("AETHER_ROUTE_RULESET", &self.routing.rulesets, None);
        out.flag("AETHER_SNIFF", self.routing.sniff, None);
        out.flag("AETHER_ROUTE_SNIFF", self.routing.route_sniff, None);
        out.num("AETHER_ROUTE_SNIFF_MS", self.routing.route_sniff_ms, None);

        // 7. Egress
        out.num(
            "AETHER_MARK",
            self.egress.mark.map(u64::from),
            self.mark.map(u64::from),
        );
        out.str(
            "AETHER_EGRESS_IFACE",
            &self.egress.iface,
            Some(&self.egress_iface),
        );
        out.str("AETHER_UPSTREAM", &self.egress.upstream, Some(&self.upstream));
        out.flag("AETHER_QUICK_RECONNECT", self.egress.quick_reconnect, None);

        // 8. Carriers (Psiphon & Tor)
        let ps = &self.carriers.psiphon;
        out.flag("AETHER_PSIPHON", ps.enabled, None);
        out.flag("AETHER_PSIPHON_ONLY", ps.only, None);
        out.flag("AETHER_PSIPHON_REVERSE", ps.reverse, None);
        out.str("AETHER_PSIPHON_BIN", &ps.bin, None);
        out.str("AETHER_PSIPHON_DIR", &ps.dir, None);
        out.str("AETHER_PSIPHON_CONFIG", &ps.config, None);
        out.str("AETHER_PSIPHON_BIND", &ps.bind, None);
        out.str("AETHER_PSIPHON_HTTP", &ps.http, None);
        out.str("AETHER_PSIPHON_REGION", &ps.region, None);
        out.str("AETHER_PSIPHON_INTERFACE", &ps.interface, None);
        out.str("AETHER_PSIPHON_MODE", &ps.mode, None);
        out.num("AETHER_PSIPHON_READY_SECS", ps.ready_secs, None);
        out.str("AETHER_PSIPHON_SERVER_ENTRIES", &ps.server_entries, None);
        out.str("AETHER_PSIPHON_SERVER_LIST", &ps.server_list, None);
        out.str(
            "AETHER_PSIPHON_PROPAGATION_CHANNEL_ID",
            &ps.propagation_channel_id,
            None,
        );
        out.str("AETHER_PSIPHON_SPONSOR_ID", &ps.sponsor_id, None);
        out.str("AETHER_PSIPHON_CDN_IPS", &ps.cdn_ips, None);
        out.str("AETHER_PSIPHON_CDN_SNI", &ps.cdn_sni, None);
        out.str("AETHER_PSIPHON_CDN_SETS", &ps.cdn_sets, None);

        let tor = &self.carriers.tor;
        out.flag("AETHER_TOR", tor.enabled, None);
        out.str("AETHER_TOR_DIR", &tor.dir, None);
        out.str("AETHER_TOR_BIND", &tor.bind, None);
        out.str("AETHER_TOR_HTTP", &tor.http, None);
        out.str("AETHER_TOR_BRIDGES", &tor.bridges, None);
        out.str("AETHER_TOR_BRIDGE_FILE", &tor.bridge_file, None);
        out.num("AETHER_TOR_BRIDGE_SECS", tor.bridge_secs, None);
        out.str("AETHER_TOR_PT", &tor.pt, None);
        out.str("AETHER_TOR_PT_DIR", &tor.pt_dir, None);
        out.str("AETHER_TOR_COUNTRY", &tor.country, None);
        out.flag("AETHER_TOR_CHECK", tor.check, None);
        out.num("AETHER_TOR_DIRECT_SECS", tor.direct_secs, None);
        out.num("AETHER_TOR_STALL_SECS", tor.stall_secs, None);
        out.str("AETHER_TOR_LOG", &tor.log, None);
        out.str("AETHER_TOR_RELAYS", &tor.relays, None);
        out.str("AETHER_TOR_RELAY_PORTS", &tor.relay_ports, None);

        // 9. Account
        let ac = &self.account;
        out.str("AETHER_TEAM", &ac.team, None);
        out.str("AETHER_TEAM_ENDPOINT", &ac.team_endpoint, None);
        out.str("AETHER_ACCESS_CLIENT_ID", &ac.client_id, None);
        out.str("AETHER_ACCESS_CLIENT_SECRET", &ac.client_secret, None);
        out.str("AETHER_ACCESS_EMAIL", &ac.email, None);
        out.str("AETHER_ACCESS_TOKEN", &ac.token, None);
        out.str("AETHER_API_HOST", &ac.api_host, None);
        out.str("AETHER_API_SNI", &ac.api_sni, None);
        out.str("AETHER_API_ADDRESS", &ac.api_address, None);
        out.str("AETHER_REGISTER", &ac.register, None);
        out.flag("AETHER_REPROVISION", ac.reprovision, None);

        // 10. Runtime
        let rt = &self.runtime;
        out.str("AETHER_LOG_LEVEL", &rt.log_level, Some(&self.log_level));
        out.str("AETHER_LOG_FORMAT", &rt.log_format, None);
        out.str("AETHER_PERF_PROFILE", &rt.perf_profile, None);
        out.flag("AETHER_STATS", rt.stats, None);
        out.num("AETHER_STATS_SECS", rt.stats_secs, None);
        out.flag("AETHER_EXIT_LOC", rt.exit_loc, None);
        out.num("AETHER_EXIT_LOC_SECS", rt.exit_loc_secs, None);
        out.num("AETHER_HEALTH_PROBE_SECS", rt.health_probe_secs, None);
        out.num(
            "AETHER_HEALTH_PROBE_FAILS",
            rt.health_probe_fails.map(u64::from),
            None,
        );
        out.str("AETHER_HEALTH_PROBE_DNS", &rt.health_probe_dns, None);
        out.flag("AETHER_OFFLINE_GUARD", rt.offline_guard, None);
        out.num("AETHER_TCP_CONNECT_SECS", rt.tcp_connect_secs, None);
        out.num("AETHER_TCP_KEEPALIVE_SECS", rt.tcp_keepalive_secs, None);
        out.num("AETHER_UDP_IDLE_SECS", rt.udp_idle_secs, None);
        out.num(
            "AETHER_NETSTACK_TCP_RX",
            rt.netstack_tcp_rx.map(|v| v as u64),
            None,
        );
        out.num(
            "AETHER_NETSTACK_TCP_TX",
            rt.netstack_tcp_tx.map(|v| v as u64),
            None,
        );
        out.str("AETHER_API_LISTEN", &rt.api_listen, None);
        out.str("AETHER_API_TOKEN", &rt.api_token, None);

        // Extra overrides (sorted for determinism)
        let mut extra_keys: Vec<&String> = self.extra.keys().collect();
        extra_keys.sort();
        for key in extra_keys {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                if let Some(val) = self.extra.get(key) {
                    out.raw(trimmed, val.trim().to_string());
                }
            }
        }
        out.0
    }

    pub fn apply_to_context(&self, ctx: &crate::context::InstanceContext) -> usize {
        let pairs = self.to_env_pairs();
        let count = pairs.len();
        for (k, v) in pairs {
            ctx.settings.set(k, v);
        }
        count
    }

    pub fn apply_to_current(&self, overwrite: bool) -> usize {
        let mut applied = 0usize;
        for (k, v) in self.to_env_pairs() {
            let already_set = crate::settings::var(&k)
                .map(|existing| !existing.trim().is_empty())
                .unwrap_or(false);
            if overwrite || !already_set {
                crate::settings::set(&k, &v);
                applied += 1;
            }
        }
        applied
    }
}

/// Resolves the base config path, anchoring relative paths under `AETHER_CONFIG_DIR` (`storage.data_dir`)
/// when set so Android apps (whose CWD is read-only `/`) never write outside their private files dir.
pub fn resolve_base_config_path(default_name: &str) -> String {
    let raw_cfg = crate::settings::var("AETHER_CONFIG")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_name.to_string());
    let cfg_path = PathBuf::from(&raw_cfg);
    if cfg_path.is_absolute() {
        return raw_cfg;
    }
    if let Ok(data_dir) = crate::settings::var("AETHER_CONFIG_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            let dir = PathBuf::from(trimmed);
            if !crate::settings::flag("AETHER_EPHEMERAL") {
                let _ = std::fs::create_dir_all(&dir);
            }
            return dir.join(cfg_path).to_string_lossy().into_owned();
        }
    }
    raw_cfg
}

/// Exports the active `AETHER_*` settings as redacted JSON for CLI `--dump-config` / diagnostics.
pub fn dump_active_redacted_json() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    let pairs: Vec<(String, String)> = if let Some(ctx) = crate::context::current() {
        ctx.settings.snapshot().into_iter().collect()
    } else {
        std::env::vars()
            .filter(|(k, _)| k.starts_with("AETHER_"))
            .collect()
    };
    let mut merged: std::collections::BTreeMap<String, String> = pairs.into_iter().collect();
    // Overlay settings::var for process-wide overrides set by CLI flags.
    for key in [
        "AETHER_CONFIG_DIR",
        "AETHER_CONFIG",
        "AETHER_PROTOCOL",
        "AETHER_AUTO",
        "AETHER_PEER",
        "AETHER_SOCKS",
        "AETHER_HTTP_PROXY",
        "AETHER_MASQUE_HTTP2",
        "AETHER_H2_POOL",
        "AETHER_NOIZE",
        "AETHER_TLS_PROFILE",
        "AETHER_ECH",
        "AETHER_DNS",
        "AETHER_DNS_FAKEIP",
        "AETHER_TUN",
        "AETHER_TUN_FD",
        "AETHER_TUN_MTU",
        "AETHER_WG_MTU",
        "AETHER_MASQUE_MTU",
        "AETHER_LOG_LEVEL",
        "AETHER_OFFLINE_GUARD",
        "AETHER_NATIVE_LIB_DIR",
    ] {
        if let Ok(v) = crate::settings::var(key) {
            merged.insert(key.to_string(), v);
        }
    }
    for (k, v) in merged {
        let value = if SECRET_KEYS.contains(&k.as_str())
            || (k == "AETHER_UPSTREAM" && v.contains('@'))
        {
            "<redacted>".to_string()
        } else {
            v
        };
        map.insert(k, serde_json::Value::String(value));
    }
    serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "settings": map,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_v2_config_parses_validates_and_emits_canonical_keys() {
        let raw = r#"{
            "schema_version": 2,
            "storage": { "data_dir": "/data/user/0/app/files/aether", "native_lib_dir": "/data/app/lib/arm64" },
            "inbound": {
                "socks": "127.0.0.1:1819",
                "tun": { "fd": 42, "mtu": 1280, "ipv4": "172.16.0.2/30" },
                "dns_server": { "fake_ip": true, "fake_ip_cidr": "198.18.0.0/15", "block_dot_on_fakeip": true }
            },
            "transport": {
                "protocol": "masque",
                "auto": true,
                "masque": { "h2_pool": 4, "quic_ooo_init": true, "quic_keepalive_secs": 20 },
                "wireguard": { "mtu": 1280, "keepalive_secs": 25 }
            },
            "obfuscation": {
                "noize": { "preset": "stealth" },
                "tls": { "profile": "chrome", "chrome_pq": true }
            },
            "runtime": { "log_level": "info", "offline_guard": true }
        }"#;
        let cfg = AetherConfig::parse_json(raw).expect("parse v2 json");
        assert!(cfg.validate().is_empty(), "unexpected validation errors: {:?}", cfg.validate());
        let pairs: HashMap<String, String> = cfg.to_env_pairs().into_iter().collect();
        assert_eq!(pairs.get("AETHER_CONFIG_DIR").map(String::as_str), Some("/data/user/0/app/files/aether"));
        assert_eq!(pairs.get("AETHER_NATIVE_LIB_DIR").map(String::as_str), Some("/data/app/lib/arm64"));
        assert_eq!(pairs.get("AETHER_TUN_FD").map(String::as_str), Some("42"));
        assert_eq!(pairs.get("AETHER_TUN").map(String::as_str), Some("1"));
        assert_eq!(pairs.get("AETHER_H2_POOL").map(String::as_str), Some("4"));
        assert_eq!(pairs.get("AETHER_QUIC_OOO_INIT").map(String::as_str), Some("1"));
        assert_eq!(pairs.get("AETHER_TUN_BLOCK_DOT_ON_FAKEIP").map(String::as_str), Some("1"));
    }

    #[test]
    fn invalid_config_reports_field_level_errors() {
        let raw = r#"{
            "schema_version": 99,
            "inbound": { "socks": "not-an-addr", "tun": { "fd": -5, "mtu": 200 } },
            "transport": { "protocol": "bogus", "masque": { "h2_pool": 12 }, "wireguard": { "mtu": 2000 } }
        }"#;
        let cfg = AetherConfig::parse_json(raw).expect("parse invalid values");
        let issues = cfg.validate();
        let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
        assert!(fields.contains(&"schema_version"), "{fields:?}");
        assert!(fields.contains(&"inbound.socks"), "{fields:?}");
        assert!(fields.contains(&"inbound.tun.fd"), "{fields:?}");
        assert!(fields.contains(&"inbound.tun.mtu"), "{fields:?}");
        assert!(fields.contains(&"transport.protocol"), "{fields:?}");
        assert!(fields.contains(&"transport.masque.h2_pool"), "{fields:?}");
        assert!(fields.contains(&"transport.wireguard.mtu"), "{fields:?}");
    }

    #[tokio::test]
    async fn resolve_base_config_roots_relative_path_under_data_dir() {
        let ctx = std::sync::Arc::new(crate::context::InstanceContext::new());
        let tmp = std::env::temp_dir().join(format!("aether_datadir_test_{}", std::process::id()));
        ctx.settings.set("AETHER_CONFIG_DIR", tmp.to_string_lossy().as_ref());
        let resolved = crate::context::scope(ctx, async {
            resolve_base_config_path("aether.toml")
        })
        .await;
        assert_eq!(PathBuf::from(&resolved), tmp.join("aether.toml"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
