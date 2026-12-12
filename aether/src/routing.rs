use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use ipnet::IpNet;
use regex::{Regex, RegexSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Proxy,
    Direct,
    Block,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Proxy => "proxy",
            Action::Direct => "direct",
            Action::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProto {
    Tcp,
    Udp,
}

impl TransportProto {
    fn bit(self) -> u8 {
        match self {
            TransportProto::Tcp => 1 << 0,
            TransportProto::Udp => 1 << 1,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Host<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

#[derive(Debug, Clone, Copy)]
pub struct RouteQuery<'a> {
    pub host: Host<'a>,
    pub port: u16,
    pub proto: Option<TransportProto>,
}

#[derive(Debug)]
enum Matcher {
    DomainSuffix(String),
    DomainFull(String),
    DomainKeyword(String),
    DomainRegex(String),
    Net(IpNet),
    Ports(u16, u16),
    Private,
    Proto(TransportProto),
}

impl Matcher {
    fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim();
        if entry.is_empty() || entry.starts_with('#') {
            return None;
        }
        if let Some(domain) = parse_hosts_line(entry) {
            return Some(Matcher::DomainSuffix(domain));
        }
        if let Some(net) = parse_net(entry) {
            return Some(Matcher::Net(net));
        }

        let (kind, value) = match entry.split_once(':') {
            Some((kind, value)) if !kind.contains('.') && !kind.contains('/') => {
                (kind.trim().to_ascii_lowercase(), value.trim())
            }
            _ => (String::new(), entry),
        };

        match kind.as_str() {
            "domain" | "suffix" | "domain-suffix" => {
                Some(Matcher::DomainSuffix(normalize_domain(value)?))
            }
            "full" | "exact" | "domain-full" => Some(Matcher::DomainFull(normalize_domain(value)?)),
            "keyword" | "domain-keyword" => {
                let needle = value.trim().to_ascii_lowercase();
                if needle.is_empty() {
                    None
                } else {
                    Some(Matcher::DomainKeyword(needle))
                }
            }
            "regexp" | "regex" | "domain-regex" => match Regex::new(value) {
                Ok(_) => Some(Matcher::DomainRegex(value.to_string())),
                Err(error) => {
                    log::warn!("[-] ignoring invalid routing regex {value:?}: {error}");
                    None
                }
            },
            "ip" | "cidr" | "ip-cidr" => parse_net(value).map(Matcher::Net),
            "port" => parse_ports(value).map(|(lo, hi)| Matcher::Ports(lo, hi)),
            "proto" | "network" => match value.to_ascii_lowercase().as_str() {
                "tcp" => Some(Matcher::Proto(TransportProto::Tcp)),
                "udp" => Some(Matcher::Proto(TransportProto::Udp)),
                _ => {
                    log::warn!("[-] ignoring unknown routing proto rule: {entry}");
                    None
                }
            },
            "geoip" | "geosite" => {
                if value.eq_ignore_ascii_case("private") {
                    Some(Matcher::Private)
                } else {
                    log::warn!(
                        "[-] ignoring unsupported inline {kind}:{value} rule (load external lists via --route-ruleset)"
                    );
                    None
                }
            }
            "" => {
                if value.eq_ignore_ascii_case("private") {
                    return Some(Matcher::Private);
                }
                if let Some(net) = parse_net(value) {
                    return Some(Matcher::Net(net));
                }
                normalize_domain(value).map(Matcher::DomainSuffix)
            }
            _ => None,
        }
    }
}

fn parse_hosts_line(line: &str) -> Option<String> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let second = parts.next()?;
    if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return normalize_domain(second);
    }
    None
}

fn normalize_domain(value: &str) -> Option<String> {
    let cleaned = value
        .trim()
        .trim_start_matches('*')
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn lower_domain_stack<'a>(raw: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > buf.len() {
        return None;
    }
    for (dst, &src) in buf.iter_mut().zip(trimmed.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..trimmed.len()]).ok()
}

fn parse_net(value: &str) -> Option<IpNet> {
    let value = value.trim();
    if let Ok(net) = value.parse::<IpNet>() {
        return Some(net);
    }
    value.parse::<IpAddr>().ok().map(IpNet::from)
}

fn parse_ports(value: &str) -> Option<(u16, u16)> {
    let value = value.trim();
    match value.split_once('-') {
        Some((lo, hi)) => {
            let lo = lo.trim().parse::<u16>().ok()?;
            let hi = hi.trim().parse::<u16>().ok()?;
            Some(if hi < lo { (hi, lo) } else { (lo, hi) })
        }
        None => {
            let single = value.parse::<u16>().ok()?;
            Some((single, single))
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

pub fn is_private(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

#[derive(Debug, Default)]
struct TrieNode {
    terminal: bool,
    children: Vec<(String, usize)>,
}

#[derive(Debug)]
struct DomainTrie {
    nodes: Vec<TrieNode>,
}

impl Default for DomainTrie {
    fn default() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }
}

impl DomainTrie {
    fn insert(&mut self, domain: &str) {
        let mut curr = 0usize;
        for label in domain.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            if self.nodes[curr].terminal {
                return;
            }
            let next = match self.nodes[curr]
                .children
                .binary_search_by(|(k, _)| k.as_str().cmp(label))
            {
                Ok(idx) => self.nodes[curr].children[idx].1,
                Err(pos) => {
                    let id = self.nodes.len();
                    self.nodes.push(TrieNode::default());
                    self.nodes[curr]
                        .children
                        .insert(pos, (label.to_string(), id));
                    id
                }
            };
            curr = next;
        }
        self.nodes[curr].terminal = true;
    }

    fn matches(&self, lower_domain: &str) -> bool {
        if self.nodes.len() <= 1 && !self.nodes[0].terminal {
            return false;
        }
        let mut curr = 0usize;
        for label in lower_domain.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            match self.nodes[curr]
                .children
                .binary_search_by(|(k, _)| k.as_str().cmp(label))
            {
                Ok(idx) => {
                    curr = self.nodes[curr].children[idx].1;
                    if self.nodes[curr].terminal {
                        return true;
                    }
                }
                Err(_) => return false,
            }
        }
        false
    }
}

fn merge_ranges<T: Copy + Ord>(
    mut ranges: Vec<(T, T)>,
    next_of: fn(T) -> Option<T>,
) -> Vec<(T, T)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(lo, hi)| (lo, hi));
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some(last) = out.last_mut() {
            let adjacent = next_of(last.1).is_some_and(|n| lo <= n);
            if lo <= last.1 || adjacent {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

fn range_contains<T: Copy + Ord>(ranges: &[(T, T)], value: T) -> bool {
    let idx = ranges.partition_point(|&(lo, _)| lo <= value);
    idx > 0 && value <= ranges[idx - 1].1
}

#[derive(Debug, Default)]
struct CompiledBucket {
    suffix_trie: DomainTrie,
    exact: HashSet<String>,
    keywords: Vec<String>,
    regex_set: Option<RegexSet>,
    regex_fallback: Vec<Regex>,
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    ports: Vec<(u16, u16)>,
    protos: u8,
    match_private: bool,
    rule_count: usize,
    has_domains: bool,
    has_ip_rules: bool,
}

impl CompiledBucket {
    fn compile(matchers: Vec<Matcher>) -> Self {
        let mut bucket = CompiledBucket::default();
        let mut suffixes: Vec<String> = Vec::new();
        let mut regexes: Vec<String> = Vec::new();
        let mut v4_raw: Vec<(u32, u32)> = Vec::new();
        let mut v6_raw: Vec<(u128, u128)> = Vec::new();
        let mut ports_raw: Vec<(u16, u16)> = Vec::new();

        for m in matchers {
            bucket.rule_count += 1;
            match m {
                Matcher::DomainSuffix(s) => {
                    bucket.has_domains = true;
                    suffixes.push(s);
                }
                Matcher::DomainFull(f) => {
                    bucket.has_domains = true;
                    bucket.exact.insert(f);
                }
                Matcher::DomainKeyword(k) => {
                    bucket.has_domains = true;
                    bucket.keywords.push(k);
                }
                Matcher::DomainRegex(r) => {
                    bucket.has_domains = true;
                    regexes.push(format!("(?i){r}"));
                }
                Matcher::Net(net) => {
                    bucket.has_ip_rules = true;
                    match net {
                        IpNet::V4(v4) => {
                            let lo = u32::from(v4.network());
                            let hi = u32::from(v4.broadcast());
                            v4_raw.push((lo, hi));
                        }
                        IpNet::V6(v6) => {
                            if let (Some(lo_v4), Some(hi_v4)) = (
                                v6.network().to_ipv4_mapped(),
                                v6.broadcast().to_ipv4_mapped(),
                            ) {
                                v4_raw.push((u32::from(lo_v4), u32::from(hi_v4)));
                            } else {
                                let lo = u128::from(v6.network());
                                let hi = u128::from(v6.broadcast());
                                v6_raw.push((lo, hi));
                            }
                        }
                    }
                }
                Matcher::Ports(lo, hi) => ports_raw.push((lo, hi)),
                Matcher::Private => {
                    bucket.match_private = true;
                    bucket.has_ip_rules = true;
                }
                Matcher::Proto(p) => bucket.protos |= p.bit(),
            }
        }

        // Pre-sort suffixes in reverse-label order so each trie node appends at the end (O(N log N)
        // instead of O(N^2) Vec::insert shifting on 50k+ domain lists).
        suffixes.sort_unstable_by(|a, b| a.rsplit('.').cmp(b.rsplit('.')));
        suffixes.dedup();
        for s in &suffixes {
            bucket.suffix_trie.insert(s);
        }

        if !regexes.is_empty() {
            match RegexSet::new(&regexes) {
                Ok(set) => bucket.regex_set = Some(set),
                Err(error) => {
                    log::warn!(
                        "[-] routing RegexSet exceeded DFA size ({error}); falling back to individual regexes"
                    );
                    bucket.regex_fallback =
                        regexes.iter().filter_map(|p| Regex::new(p).ok()).collect();
                }
            }
        }
        bucket.v4_ranges = merge_ranges(v4_raw, |v| v.checked_add(1));
        bucket.v6_ranges = merge_ranges(v6_raw, |v| v.checked_add(1));
        bucket.ports = merge_ranges(ports_raw, |v| v.checked_add(1));
        bucket
    }

    fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        let canon = canonical_ip(ip);
        if self.match_private && is_private(canon) {
            return true;
        }
        match canon {
            IpAddr::V4(v4) => range_contains(&self.v4_ranges, u32::from(v4)),
            IpAddr::V6(v6) => range_contains(&self.v6_ranges, u128::from(v6)),
        }
    }

    fn matches_domain(&self, raw: &str) -> bool {
        let mut stack = [0u8; 256];
        let owned;
        let name = match lower_domain_stack(raw, &mut stack) {
            Some(s) => s,
            None => {
                owned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                if owned.is_empty() {
                    return false;
                }
                owned.as_str()
            }
        };
        if self.match_private && name == "localhost" {
            return true;
        }
        if !self.exact.is_empty() && self.exact.contains(name) {
            return true;
        }
        if self.suffix_trie.matches(name) {
            return true;
        }
        if !self.keywords.is_empty() && self.keywords.iter().any(|k| name.contains(k.as_str())) {
            return true;
        }
        if let Some(ref set) = self.regex_set {
            if set.is_match(name) {
                return true;
            }
        } else if !self.regex_fallback.is_empty()
            && self.regex_fallback.iter().any(|r| r.is_match(name))
        {
            return true;
        }
        false
    }

    fn matches_query(&self, q: RouteQuery<'_>) -> bool {
        if self.is_empty() {
            return false;
        }
        if !self.ports.is_empty() && range_contains(&self.ports, q.port) {
            return true;
        }
        if let Some(proto) = q.proto {
            if (self.protos & proto.bit()) != 0 {
                return true;
            }
        }
        match q.host {
            Host::Ip(ip) => self.matches_ip(ip),
            Host::Domain(name) => self.matches_domain(name),
        }
    }
}

#[derive(Debug, Default)]
pub struct RuleSet {
    block: CompiledBucket,
    direct: CompiledBucket,
    proxy: CompiledBucket,
}

static GLOBAL_ROUTES: LazyLock<RwLock<Arc<RuleSet>>> =
    LazyLock::new(|| RwLock::new(Arc::new(RuleSet::from_env())));

pub fn global() -> Arc<RuleSet> {
    Arc::clone(
        &GLOBAL_ROUTES
            .read()
            .unwrap_or_else(PoisonError::into_inner),
    )
}

pub fn reload() {
    *GLOBAL_ROUTES
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Arc::new(RuleSet::from_env());
}

impl RuleSet {
    fn from_parts(block: Vec<Matcher>, direct: Vec<Matcher>, proxy: Vec<Matcher>) -> Self {
        Self {
            block: CompiledBucket::compile(block),
            direct: CompiledBucket::compile(direct),
            proxy: CompiledBucket::compile(proxy),
        }
    }

    pub fn from_env() -> Self {
        let mut block = crate::settings::var("AETHER_ROUTE_BLOCK").unwrap_or_default();
        let mut direct = crate::settings::var("AETHER_ROUTE_DIRECT").unwrap_or_default();
        let mut proxy = crate::settings::var("AETHER_ROUTE_PROXY").unwrap_or_default();
        let mut rulesets = crate::settings::var("AETHER_ROUTE_RULESET").unwrap_or_default();

        if let Ok(path) = crate::settings::var("AETHER_ROUTES_FILE") {
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let (file_block, file_direct, file_proxy, file_rulesets) =
                        split_sections_full(&text);
                    push_list(&mut block, &file_block);
                    push_list(&mut direct, &file_direct);
                    push_list(&mut proxy, &file_proxy);
                    push_list(&mut rulesets, &file_rulesets);
                }
                Err(error) => {
                    log::warn!("[-] could not read the routing file {path}: {error}");
                }
            }
        }

        for spec in rulesets.split(['\n', ',', ';']) {
            let spec = spec.trim();
            if spec.is_empty() || spec.starts_with('#') {
                continue;
            }
            let Some((kind, path)) = spec.split_once(':') else {
                log::warn!("[-] ignoring malformed ruleset entry (expected action:path): {spec}");
                continue;
            };
            let path = path.trim();
            match std::fs::read_to_string(path) {
                Ok(content) => match kind.trim().to_ascii_lowercase().as_str() {
                    "block" => push_list(&mut block, &content),
                    "direct" => push_list(&mut direct, &content),
                    "proxy" => push_list(&mut proxy, &content),
                    other => {
                        log::warn!("[-] ignoring unknown ruleset action {other:?} for {path}");
                    }
                },
                Err(error) => {
                    log::warn!("[-] could not read ruleset file {path}: {error}");
                }
            }
        }

        Self::parse_full(&block, &direct, &proxy)
    }

    pub fn parse(block: &str, direct: &str) -> Self {
        Self::parse_full(block, direct, "")
    }

    pub fn parse_full(block: &str, direct: &str, proxy: &str) -> Self {
        let set = Self::from_parts(parse_list(block), parse_list(direct), parse_list(proxy));

        if !set.is_empty() {
            if set.proxy.rule_count > 0 {
                log::info!(
                    "[+] routing rules loaded: {} block, {} direct, {} proxy",
                    set.block.rule_count,
                    set.direct.rule_count,
                    set.proxy.rule_count
                );
            } else {
                log::info!(
                    "[+] routing rules loaded: {} block, {} direct",
                    set.block.rule_count,
                    set.direct.rule_count
                );
            }
        }
        set
    }

    pub fn is_empty(&self) -> bool {
        self.block.is_empty() && self.direct.is_empty() && self.proxy.is_empty()
    }

    pub fn has_domain_rules(&self) -> bool {
        self.block.has_domains || self.direct.has_domains || self.proxy.has_domains
    }

    pub fn has_ip_rules(&self) -> bool {
        self.block.has_ip_rules || self.direct.has_ip_rules || self.proxy.has_ip_rules
    }

    pub fn decide(&self, host: Host<'_>, port: u16) -> Action {
        self.decide_query(RouteQuery {
            host,
            port,
            proto: None,
        })
    }

    pub fn decide_query(&self, q: RouteQuery<'_>) -> Action {
        if self.proxy.matches_query(q) {
            return Action::Proxy;
        }
        if self.block.matches_query(q) {
            return Action::Block;
        }
        if self.direct.matches_query(q) {
            return Action::Direct;
        }
        Action::Proxy
    }

    pub fn decide_with_sniff(
        &self,
        target: Host<'_>,
        sniffed: Option<&str>,
        port: u16,
        proto: Option<TransportProto>,
    ) -> Action {
        let target_q = RouteQuery {
            host: target,
            port,
            proto,
        };
        if let Some(name) = sniffed {
            let sniff_q = RouteQuery {
                host: Host::Domain(name),
                port,
                proto,
            };
            // Target proxy carve-outs and target IP blocks always precede client-controlled sniffed names.
            if self.proxy.matches_query(target_q) {
                return Action::Proxy;
            }
            if self.block.matches_query(target_q) {
                return Action::Block;
            }
            if self.proxy.matches_query(sniff_q) {
                return Action::Proxy;
            }
            if self.block.matches_query(sniff_q) {
                return Action::Block;
            }
            if self.direct.matches_query(target_q) {
                return Action::Direct;
            }
            if self.direct.matches_query(sniff_q) {
                // Never let a spoofed SNI/Host escalate loopback, link-local, or cloud metadata IPs to Direct.
                let sensitive_ip = matches!(
                    target,
                    Host::Ip(ip)
                        if ip.is_loopback()
                            || ip.is_unspecified()
                            || ip.is_multicast()
                            || crate::proxy_guard::is_link_local_or_metadata(ip)
                );
                if !sensitive_ip {
                    return Action::Direct;
                }
            }
            return Action::Proxy;
        }
        self.decide_query(target_q)
    }

    pub fn decide_resolved_ip(
        &self,
        ip: IpAddr,
        port: u16,
        proto: Option<TransportProto>,
    ) -> Action {
        if !self.has_ip_rules() {
            return Action::Proxy;
        }
        self.decide_query(RouteQuery {
            host: Host::Ip(ip),
            port,
            proto,
        })
    }
}

fn parse_list(raw: &str) -> Vec<Matcher> {
    raw.split(['\n', ',', ';'])
        .filter_map(Matcher::parse)
        .collect()
}

fn push_list(target: &mut String, extra: &str) {
    if extra.trim().is_empty() {
        return;
    }
    if !target.trim().is_empty() {
        target.push('\n');
    }
    target.push_str(extra);
}

#[cfg(test)]
fn split_sections(text: &str) -> (String, String) {
    let (block, direct, _, _) = split_sections_full(text);
    (block, direct)
}

fn split_sections_full(text: &str) -> (String, String, String, String) {
    let mut block = String::new();
    let mut direct = String::new();
    let mut proxy = String::new();
    let mut ruleset = String::new();
    let mut current: Option<&mut String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let lowered = trimmed.to_ascii_lowercase();
        if lowered == "[block]" {
            current = Some(&mut block);
            continue;
        }
        if lowered == "[direct]" {
            current = Some(&mut direct);
            continue;
        }
        if lowered == "[proxy]" {
            current = Some(&mut proxy);
            continue;
        }
        if lowered == "[ruleset]" || lowered == "[rulesets]" {
            current = Some(&mut ruleset);
            continue;
        }
        if lowered.starts_with('[') {
            current = None;
            continue;
        }

        if let Some(target) = current.as_deref_mut() {
            target.push_str(trimmed);
            target.push('\n');
        }
    }

    (block, direct, proxy, ruleset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn a_bare_ipv6_network_or_address_is_a_rule() {
        for entry in ["fd00::/8", "2a03:2880::/32", "::1", "2606:4700::1111"] {
            assert!(
                matches!(Matcher::parse(entry), Some(Matcher::Net(_))),
                "{entry}"
            );
        }
        assert!(matches!(
            Matcher::parse("ip:fd00::/8"),
            Some(Matcher::Net(_))
        ));
        assert!(matches!(
            Matcher::parse("domain:example.com"),
            Some(Matcher::DomainSuffix(_))
        ));
    }

    fn rules(block: &str, direct: &str) -> RuleSet {
        RuleSet::from_parts(parse_list(block), parse_list(direct), Vec::new())
    }

    #[test]
    fn an_empty_rule_set_sends_everything_through_the_proxy() {
        let set = rules("", "");
        assert!(set.is_empty());
        assert_eq!(set.decide(Host::Domain("example.com"), 443), Action::Proxy);
        assert_eq!(
            set.decide(Host::Ip("1.1.1.1".parse().unwrap()), 443),
            Action::Proxy
        );
    }

    #[test]
    fn a_bare_domain_matches_itself_and_its_subdomains() {
        let set = rules("ads.example", "");
        assert_eq!(set.decide(Host::Domain("ads.example"), 443), Action::Block);
        assert_eq!(
            set.decide(Host::Domain("tracker.ads.example"), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Domain("notads.example"), 443),
            Action::Proxy
        );
        assert_eq!(
            set.decide(Host::Domain("ads.example.org"), 443),
            Action::Proxy
        );
    }

    #[test]
    fn a_full_rule_matches_only_the_exact_name() {
        let set = rules("full:example.com", "");
        assert_eq!(set.decide(Host::Domain("example.com"), 443), Action::Block);
        assert_eq!(
            set.decide(Host::Domain("www.example.com"), 443),
            Action::Proxy
        );
    }

    #[test]
    fn a_keyword_rule_matches_anywhere_in_the_name() {
        let set = rules("keyword:doubleclick", "");
        assert_eq!(
            set.decide(Host::Domain("stats.doubleclick.net"), 443),
            Action::Block
        );
        assert_eq!(set.decide(Host::Domain("example.com"), 443), Action::Proxy);
    }

    #[test]
    fn a_regex_rule_is_honoured() {
        let set = rules(r"regexp:^ad[0-9]+\.", "");
        assert_eq!(
            set.decide(Host::Domain("ad42.example.com"), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Domain("ads.example.com"), 443),
            Action::Proxy
        );
    }

    #[test]
    fn a_cidr_rule_matches_addresses_inside_it() {
        let set = rules("", "10.0.0.0/8");
        assert_eq!(
            set.decide(Host::Ip("10.1.2.3".parse().unwrap()), 22),
            Action::Direct
        );
        assert_eq!(
            set.decide(Host::Ip("11.1.2.3".parse().unwrap()), 22),
            Action::Proxy
        );
    }

    #[test]
    fn a_bare_address_is_treated_as_a_single_host_rule() {
        let set = rules("1.2.3.4", "");
        assert_eq!(
            set.decide(Host::Ip("1.2.3.4".parse().unwrap()), 80),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Ip("1.2.3.5".parse().unwrap()), 80),
            Action::Proxy
        );
    }

    #[test]
    fn a_port_rule_can_carve_out_a_range() {
        let set = rules("port:25", "port:3000-3010");
        assert_eq!(set.decide(Host::Domain("mail.example"), 25), Action::Block);
        assert_eq!(
            set.decide(Host::Domain("dev.example"), 3005),
            Action::Direct
        );
        assert_eq!(set.decide(Host::Domain("dev.example"), 3011), Action::Proxy);
    }

    #[test]
    fn the_private_keyword_covers_lan_and_loopback_and_cgnat() {
        let set = rules("", "private");
        for address in [
            "10.1.1.1",
            "192.168.1.5",
            "172.16.9.9",
            "127.0.0.1",
            "100.96.0.2",
        ] {
            assert_eq!(
                set.decide(Host::Ip(address.parse().unwrap()), 80),
                Action::Direct,
                "{address} should be direct"
            );
        }
        assert_eq!(
            set.decide(Host::Ip("8.8.8.8".parse().unwrap()), 80),
            Action::Proxy
        );
        assert_eq!(set.decide(Host::Domain("localhost"), 80), Action::Direct);
    }

    #[test]
    fn ipv6_private_ranges_are_recognised() {
        assert!(is_private("::1".parse().unwrap()));
        assert!(is_private("fd00::1".parse().unwrap()));
        assert!(is_private("fe80::1".parse().unwrap()));
        assert!(!is_private("2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn domain_rules_are_reported_so_a_tunnel_can_recover_the_name() {
        assert!(!rules("", "").has_domain_rules());
        assert!(!rules("10.0.0.0/8, port:25", "private").has_domain_rules());
        assert!(rules("ads.example", "").has_domain_rules());
        assert!(rules("", "keyword:internal").has_domain_rules());
        assert!(rules("", r"regexp:^ad[0-9]+\.").has_domain_rules());
        assert!(rules("full:example.com", "").has_domain_rules());
    }

    #[test]
    fn block_wins_over_direct_when_both_match() {
        let set = rules("example.com", "example.com");
        assert_eq!(set.decide(Host::Domain("example.com"), 443), Action::Block);
    }

    #[test]
    fn lists_accept_commas_newlines_and_comments() {
        let set = rules("a.example, b.example\n# a comment\nc.example", "");
        for name in ["a.example", "b.example", "c.example"] {
            assert_eq!(set.decide(Host::Domain(name), 443), Action::Block, "{name}");
        }
        assert_eq!(set.decide(Host::Domain("comment"), 443), Action::Proxy);
    }

    #[test]
    fn a_leading_wildcard_is_tolerated() {
        let set = rules("*.example.com", "");
        assert_eq!(
            set.decide(Host::Domain("a.example.com"), 443),
            Action::Block
        );
        assert_eq!(set.decide(Host::Domain("example.com"), 443), Action::Block);
    }

    #[test]
    fn a_rules_file_is_split_into_its_two_sections() {
        let text =
            "# routing\n[block]\nads.example\nkeyword:tracker\n\n[direct]\nprivate\n10.0.0.0/8\n";
        let (block, direct) = split_sections(text);
        assert!(block.contains("ads.example"));
        assert!(block.contains("keyword:tracker"));
        assert!(direct.contains("private"));
        assert!(direct.contains("10.0.0.0/8"));
        assert!(!block.contains("private"));
    }

    #[test]
    fn an_unknown_section_is_ignored_rather_than_misfiled() {
        let (block, direct) = split_sections("[proxy]\nexample.com\n[block]\nads.example\n");
        assert!(!block.contains("example.com"));
        assert!(block.contains("ads.example"));
        assert!(direct.trim().is_empty());
    }

    #[test]
    fn malformed_entries_are_dropped_without_panicking() {
        let set = rules("regexp:[unclosed, port:abc, ip:not-an-ip, geoip:cn, :", "");
        assert!(set.is_empty() || set.decide(Host::Domain("example.com"), 443) == Action::Proxy);
    }

    #[test]
    fn bypass_vectors_trailing_dot_mapped_v6_hosts_and_cidr_boundaries_work() {
        let set = RuleSet::parse_full(
            "ads.example, full:exact.test, 203.0.113.0/24, ::ffff:198.51.100.0/120, ::1 v6host-blocked.example, :: v6any-blocked.example, proto:udp",
            "direct.example, private, 10.0.0.0/8",
            "safe.ads.example, 198.51.100.42",
        );

        assert_eq!(set.decide(Host::Domain("ads.example."), 443), Action::Block);
        assert_eq!(
            set.decide(Host::Domain("SUB.ADS.EXAMPLE."), 443),
            Action::Block
        );
        assert_eq!(set.decide(Host::Domain("EXACT.TEST."), 443), Action::Block);
        assert_eq!(
            set.decide(Host::Domain("safe.ads.example."), 443),
            Action::Proxy
        );
        assert_eq!(
            set.decide(Host::Domain("v6host-blocked.example"), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Domain("v6any-blocked.example"), 443),
            Action::Block
        );

        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped_blocked: IpAddr = "::ffff:203.0.113.42".parse().unwrap();
        assert!(is_private(mapped_loopback));
        assert!(is_private("198.18.0.5".parse().unwrap()));
        assert!(is_private("224.0.0.251".parse().unwrap()));
        assert!(is_private("ff02::1".parse().unwrap()));
        assert_eq!(set.decide(Host::Ip(mapped_loopback), 80), Action::Direct);
        assert_eq!(set.decide(Host::Ip(mapped_blocked), 443), Action::Block);
        // IPv4-mapped IPv6 CIDR matches both IPv4 and mapped IPv6 targets.
        assert_eq!(
            set.decide(Host::Ip("198.51.100.7".parse().unwrap()), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Ip("::ffff:198.51.100.7".parse().unwrap()), 443),
            Action::Block
        );

        // --route-proxy overrides IP block even inside decide_with_sniff.
        assert_eq!(
            set.decide_with_sniff(
                Host::Ip("198.51.100.42".parse().unwrap()),
                Some("ads.example"),
                443,
                Some(TransportProto::Tcp),
            ),
            Action::Proxy
        );
        assert_eq!(
            set.decide_with_sniff(
                Host::Ip("198.51.100.7".parse().unwrap()),
                Some("direct.example"),
                443,
                Some(TransportProto::Tcp),
            ),
            Action::Block
        );
        assert_eq!(
            set.decide_with_sniff(
                Host::Ip("1.1.1.1".parse().unwrap()),
                Some("direct.example"),
                443,
                Some(TransportProto::Tcp),
            ),
            Action::Direct
        );
        assert_eq!(
            set.decide_with_sniff(
                Host::Ip("1.1.1.1".parse().unwrap()),
                None,
                443,
                Some(TransportProto::Udp),
            ),
            Action::Block
        );
        assert_eq!(
            set.decide_resolved_ip(
                "203.0.113.9".parse().unwrap(),
                443,
                Some(TransportProto::Tcp)
            ),
            Action::Block
        );

        // CIDR /0, /32, and /128 boundary checks (must never overflow next_of).
        let boundary = RuleSet::parse("0.0.0.0/0, 255.255.255.255/32, ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "");
        assert_eq!(
            boundary.decide(Host::Ip("255.255.255.255".parse().unwrap()), 80),
            Action::Block
        );
        assert_eq!(
            boundary.decide(
                Host::Ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
                80
            ),
            Action::Block
        );
    }

    #[tokio::test]
    async fn route_ruleset_file_loads_rules_per_action() {
        let _options = crate::tls::hold_options().await;
        let mut path = std::env::temp_dir();
        path.push(format!("aether-ruleset-test-{}.txt", std::process::id()));
        std::fs::write(&path, "::1 ads-from-ruleset.example\n203.0.113.0/24\n").unwrap();
        crate::settings::set("AETHER_ROUTE_RULESET", format!("block:{}", path.display()));
        let set = RuleSet::from_env();
        crate::settings::remove("AETHER_ROUTE_RULESET");
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            set.decide(Host::Domain("ads-from-ruleset.example"), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Ip("203.0.113.5".parse().unwrap()), 443),
            Action::Block
        );
    }

    #[test]
    fn large_rule_set_trie_and_interval_table_scale_cleanly() {
        let mut domains = String::new();
        for i in 0..5_000 {
            domains.push_str(&format!("d{i}.ads.example\n"));
        }
        domains.push_str("0.0.0.0 hosts-blocked.example\n");
        let mut cidrs = String::new();
        for i in 1..200 {
            cidrs.push_str(&format!("10.{i}.0.0/16\n"));
        }
        let set = RuleSet::parse(&domains, &cidrs);
        assert_eq!(
            set.decide(Host::Domain("sub.d4999.ads.example."), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Domain("hosts-blocked.example"), 443),
            Action::Block
        );
        assert_eq!(
            set.decide(Host::Ip("10.150.23.4".parse().unwrap()), 80),
            Action::Direct
        );
        assert_eq!(
            set.decide(Host::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 443),
            Action::Proxy
        );
        assert!(!is_private(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn spoofed_sni_cannot_bypass_ip_block_or_escalate_private_ip_to_direct() {
        let rules = RuleSet::parse_full("10.0.0.0/8", "allowed.example", "proxied.example");

        // Spoofed SNI matching --route-proxy must not bypass --route-block on the target IP.
        assert_eq!(
            rules.decide_with_sniff(
                Host::Ip("10.1.2.3".parse().unwrap()),
                Some("proxied.example"),
                443,
                Some(TransportProto::Tcp),
            ),
            Action::Block
        );

        // Spoofed SNI matching --route-direct must not escalate loopback/metadata/link-local IPs to Direct.
        for sensitive in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.1",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::169.254.169.254",
        ] {
            assert_eq!(
                rules.decide_with_sniff(
                    Host::Ip(sensitive.parse().unwrap()),
                    Some("allowed.example"),
                    443,
                    Some(TransportProto::Tcp),
                ),
                Action::Proxy,
                "spoofed SNI must not escalate {sensitive} to Direct"
            );
        }

        // Public IP with sniffed --route-direct domain still routes Direct.
        assert_eq!(
            rules.decide_with_sniff(
                Host::Ip("93.184.216.34".parse().unwrap()),
                Some("allowed.example"),
                443,
                Some(TransportProto::Tcp),
            ),
            Action::Direct
        );
    }
}
