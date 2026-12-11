# Aether Client SDK v2 & Embedding Reference

Aether builds as both a standalone binary (`aether`) and native libraries (`libaether.a`, `libaether.so`, `libaether.dylib`, `aether.dll`). Client applications on Android, iOS, Windows, macOS, and Linux should target **SDK v2** declared in [`aether/include/aether.h`](../aether/include/aether.h).

## Core Guarantees

- **Multi-instance isolation**: Each handle from `aether_instance_new()` runs in its own `InstanceContext` (settings, `storage.data_dir`, `protect_fd` callback, live stats, routing trie, DNS overrides, network/power state, and event stream).
- **Single canonical schema**: `AetherConfig` (`schema_version = 2`) is shared across CLI (`--config-json`, `--validate-config`, `--dump-config`), Control API, and C-ABI.
- **Memory & thread safety**: Every function returning `char *` allocates a UTF-8 JSON string that callers must free with `aether_string_free()`. Panics never unwind across `extern "C"`.

## C-ABI v2 Lifecycle

```c
char *ver = aether_version();
aether_string_free(ver);

char *created = aether_instance_new(config_json);
// Parse {"ok":true,"id":<u64>}
aether_string_free(created);

aether_instance_set_protect_fd_cb(id, my_protect_cb, user_ctx);
aether_instance_set_event_cb(id, my_event_cb, user_ctx);

aether_instance_start(id);
// Optional runtime hooks:
aether_instance_notify_network_changed(id, "1.1.1.1,8.8.8.8");
aether_instance_notify_power_state(id, 1); // 1 = Doze / idle, 0 = active
aether_instance_update_config(id, "{\"routing\":{\"block\":\"ads.example\"}}");

char *stats = aether_instance_stats(id);
aether_string_free(stats);

aether_instance_stop(id);
aether_instance_free(id);
```

## Canonical Schema v2 Example

Validate any config before embedding with `aether --validate-config config.json` or `aether_config_validate(json)`:

```json
{
  "schema_version": 2,
  "storage": {
    "data_dir": "/data/user/0/com.example.vpn/files/aether",
    "native_lib_dir": "/data/app/.../lib/arm64",
    "ephemeral": false
  },
  "inbound": {
    "socks": "127.0.0.1:1819",
    "tun": { "enabled": true, "fd": 42, "mtu": 1280, "ipv4": "172.16.0.2/30" },
    "dns_server": { "fake_ip": true, "block_dot_on_fakeip": true }
  },
  "transport": {
    "protocol": "masque",
    "ip_version": "v4",
    "masque": {
      "oob_region": "auto",
      "quic_cc": "bbr2",
      "quic_migrate_secs": 30
    },
    "scan": { "mode": "balanced", "max_bytes": "2M" }
  },
  "runtime": {
    "log_level": "info",
    "log_format": "json",
    "offline_guard": true
  }
}
```

## Platform Templates

| Platform | Reference Template | Notes |
| --- | --- | --- |
| Android (Kotlin + JNI) | [`aether/examples/android/AetherVpnService.kt`](../aether/examples/android/AetherVpnService.kt), [`aether_jni.c`](../aether/examples/android/aether_jni.c) | Bridges `VpnService.protect(fd)`, `tun_fd`, `ConnectivityManager`, and `PowerManager` Doze hooks. |
| iOS (`NEPacketTunnelProvider`) | [`aether/examples/ios/AetherPacketTunnelProvider.swift`](../aether/examples/ios/AetherPacketTunnelProvider.swift) | Runs in `UltraLow` memory tier for the 15 MB NetworkExtension Jetsam ceiling. |
| Windows (C99) | [`aether/examples/windows/aether_win_example.c`](../aether/examples/windows/aether_win_example.c) | Direct C99 embedding against `aether.dll` / `aether.lib`. |
| Linux (`systemd`) | [`aether/examples/linux/aether.service`](../aether/examples/linux/aether.service) | `Type=notify` (`sd_notify READY=1`), `DynamicUser=yes`, seccomp/capability hardening. |
| OpenWrt (`procd` + `nftables`) | [`aether/examples/openwrt/aether.init`](../aether/examples/openwrt/aether.init), [`aether.nft`](../aether/examples/openwrt/aether.nft) | Static `musl` binary with `SO_MARK` loop-avoidance rules. |
| macOS (`pf`) | [`aether/examples/macos/aether-pf.conf`](../aether/examples/macos/aether-pf.conf) | Optional anchor rules for `utun` routing isolation. |
| Generic C99 Smoke | [`aether/examples/sdk_smoke.c`](../aether/examples/sdk_smoke.c) | Minimal compile/link verification harness. |

## CLI Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Generic runtime error |
| `2` | Invalid CLI flag, configuration, or schema validation failure |
| `3` | Network error, no clean endpoint found, or transport/tunnel failure |
| `4` | Authentication, identity refusal, TLS pin, or ECH verification failure |
| `5` | Local OS, permission, TUN, egress, or socket I/O failure |
| `130` | Cancelled (SIGINT / SIGTERM / CTRL_CLOSE) |
