# Contributing to Aether

## Repository Layout

- `aether/src/`: Core Rust library (`libaether`) and CLI (`aether`).
  - Transports: `quic.rs`, `masque.rs`, `masque_h2.rs`, `h2_pool.rs`, `oob_quic.rs`, `wireguard.rs`, `modes/`
  - Anti-DPI & TLS: `noize.rs`, `aethernoize.rs`, `fragment.rs`, `tls.rs`, `ech.rs`, `sni.rs`, `sniff.rs`
  - Network stack & OS integration: `netstack.rs`, `tun.rs`, `egress.rs`, `socks.rs`, `local_dns.rs`, `dns.rs`, `resolver.rs`, `routing.rs`, `proxy_guard.rs`
  - Operations & SDK: `cli.rs`, `schema.rs`, `control.rs`, `context.rs`, `ffi.rs`, `sysprofile.rs`, `watchdog.rs`, `doctor.rs`, `carrier.rs`
- `aether/tests/`: Integration and combinatorial stress suites (`combinatorial_matrix.rs`).
- `aether/include/aether.h`: Canonical C-ABI header (SDK v2).
- `aether/examples/`: Ready-to-use templates for Android (JNI/Kotlin), iOS (`NEPacketTunnelProvider`), Windows (C99), Linux (`systemd`), macOS (`pf`), and OpenWrt (`procd` + `nftables`).
- `quiche/`: Patched `quiche` dependency used for BoringSSL fingerprint and QUIC transport control.

## Verification Gates

Workspace lints are pinned in `aether/Cargo.toml` (`[lints.rust]` + `[lints.clippy]`) and `aether/clippy.toml` (`future-size-threshold = 16384`, `array-size-threshold = 4096`, `msrv = "1.88.0"`), enforcing `unsafe_op_in_unsafe_fn`, `undocumented_unsafe_blocks`, `large_futures`, `large_stack_arrays`, `unwrap_used`, `await_holding_lock`, `cast_ptr_alignment`, `mem_forget`, and `allow_attributes_without_reason`.

Before opening a pull request, every change must pass on Linux, Windows, and macOS:

```bash
cd aether
cargo clippy --all-targets -- -D warnings
cargo clippy --features tor --lib -- -D warnings
cargo test --lib
cargo test --tests
```

Optional supply-chain and UB verification:

```bash
cd aether
cargo deny check
cargo +nightly miri test --lib zeroize
```

If modifying `aether/include/aether.h` or `aether/src/ffi.rs`, compile the C examples strictly:

```bash
cc -std=c99 -Wall -Wextra -Werror -Wshadow -Wconversion -Wstrict-prototypes -Iaether/include -fsyntax-only aether/examples/sdk_smoke.c
```

## Guidelines

1. Keep changes minimal, modular, and scoped to one problem per PR.
2. Add unit or integration tests for new logic, edge cases, and regressions.
3. Never commit personal credentials, identity files (`aether*.toml`), local build artifacts, or ISP/personal metadata.
4. Keep documentation (`Docs/DOCS.{en,fa}.md`, `Docs/SDK.md`, `--help`) aligned with CLI flags and schema v2 fields.
