//! Automated pairwise schema v2 validation matrix (80 combinations) and
//! 6-instance concurrent `InstanceContext` isolation tests.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use aether::context::InstanceContext;
use aether::schema::AetherConfig;
use serde_json::json;

#[tokio::test]
async fn pairwise_schema_v2_transports_inbounds_and_modifiers_matrix() {
    let transports = [
        ("masque_h3", json!({"protocol": "masque", "ip": "v4"})),
        ("masque_h2", json!({"protocol": "masque", "ip": "v4", "masque": {"h2": true}})),
        ("masque_h2_pool", json!({"protocol": "masque", "masque": {"h2": true, "h2_pool": 4}})),
        ("masque_oob_h2", json!({"protocol": "masque", "masque": {"oob_h2": true}})),
        ("masque_oob_region_auto", json!({"protocol": "masque", "masque": {"oob_region": "auto"}})),
        ("masque_oob_region_de", json!({"protocol": "masque", "masque": {"oob_region": "DE"}})),
        ("masque_oob_proxy", json!({"protocol": "masque", "masque": {"oob_proxy": "socks5://127.0.0.1:18195"}})),
        ("wireguard", json!({"protocol": "wireguard", "wireguard": {"mtu": 1280, "keepalive_secs": 15}})),
        ("gool", json!({"protocol": "gool", "ip": "v4"})),
        ("mim", json!({"protocol": "mim", "ip": "v4"})),
    ];

    let inbounds = [
        ("socks_only", json!({"socks": "127.0.0.1:1819"})),
        ("socks_http", json!({"socks": "127.0.0.1:1819", "http": "127.0.0.1:1820"})),
        (
            "socks_fakeip",
            json!({
                "socks": "127.0.0.1:1819",
                "dns_server": {"listen": "127.0.0.1:1053", "fake_ip": true, "fake_ip_cidr": "198.18.0.0/15"}
            }),
        ),
        (
            "socks_tun_fd",
            json!({
                "socks": "127.0.0.1:1819",
                "tun": {"enabled": true, "fd": 42, "mtu": 1280, "ipv4": "172.16.0.2/30"}
            }),
        ),
    ];

    let modifiers = [
        (
            "ephemeral_and_auth",
            json!({
                "storage": {"ephemeral": true},
                "inbound_extra": {"proxy_auth": "user:pass123", "allow_from": "127.0.0.1/32"},
                "routing": {"block": "ads.example"}
            }),
        ),
        (
            "auto_and_budget",
            json!({
                "storage": {"data_dir": "/tmp/aether-matrix"},
                "scan": {"mode": "stealth", "max_bytes": "512K"},
                "routing": {"direct": "lan.local", "exit_loc": "!IR"}
            }),
        ),
    ];

    let mut checked = 0usize;
    for (t_name, transport) in &transports {
        for (i_name, inbound) in &inbounds {
            for (m_name, modifier) in &modifiers {
                let mut t_obj = transport.clone();
                if let Some(scan) = modifier.get("scan") {
                    t_obj["scan"] = scan.clone();
                }
                let mut i_obj = inbound.clone();
                if let Some(extra) = modifier.get("inbound_extra").and_then(|v| v.as_object()) {
                    for (k, v) in extra {
                        i_obj[k] = v.clone();
                    }
                }
                let doc = json!({
                    "schema_version": 2,
                    "storage": modifier["storage"],
                    "inbound": i_obj,
                    "transport": t_obj,
                    "routing": modifier["routing"],
                });
                let raw = doc.to_string();
                let parsed = AetherConfig::parse_json(&raw).unwrap_or_else(|e| {
                    panic!("parse failed for ({t_name}, {i_name}, {m_name}): {e}")
                });
                let issues = parsed.validate();
                assert!(
                    issues.is_empty(),
                    "validation failed for ({t_name}, {i_name}, {m_name}): {issues:?}"
                );

                let ctx = Arc::new(InstanceContext::new());
                let expected_ephemeral = modifier["storage"]
                    .get("ephemeral")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                aether::context::scope(Arc::clone(&ctx), async move {
                    let applied = parsed.apply_to_current(true);
                    assert!(applied >= 2);
                    assert_eq!(aether::settings::flag("AETHER_EPHEMERAL"), expected_ephemeral);
                    assert!(aether::settings::var("AETHER_PROTOCOL").is_ok());
                })
                .await;
                checked += 1;
            }
        }
    }
    assert_eq!(checked, transports.len() * inbounds.len() * modifiers.len());
}

#[tokio::test]
async fn concurrent_multi_instance_isolation_with_doze_and_net_change() {
    let mut handles = Vec::new();
    for idx in 0..6u32 {
        handles.push(tokio::spawn(async move {
            let ctx = Arc::new(InstanceContext::new());
            let proto = if idx.is_multiple_of(2) { "masque" } else { "wireguard" };
            let dns_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, (idx + 1) as u8));
            ctx.settings.set("AETHER_PROTOCOL", proto);
            ctx.settings.set("AETHER_EPHEMERAL", if idx.is_multiple_of(2) { "1" } else { "0" });

            aether::context::scope(Arc::clone(&ctx), async move {
                ctx.notify_power_state(idx.is_multiple_of(3));
                ctx.notify_network_changed(Some(vec![dns_ip]));
                tokio::task::yield_now().await;

                assert_eq!(aether::settings::var("AETHER_PROTOCOL").unwrap(), proto);
                assert_eq!(aether::settings::flag("AETHER_EPHEMERAL"), idx.is_multiple_of(2));
                assert_eq!(aether::context::is_power_idle(), idx.is_multiple_of(3));
                assert_eq!(aether::context::injected_system_dns(), vec![dns_ip]);
            })
            .await;
        }));
    }
    for h in handles {
        h.await.expect("instance task clean");
    }
}
