# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Aether, please report it privately rather than opening a public GitHub issue:

- Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) on the repository Security tab, or contact the maintainers via the channel listed in [README.md](README.md).
- Include: affected version/commit, reproduction steps, threat model, and observed impact.
- Avoid including live ISP identifiers, personal tokens, or private keys in reports.

## Threat Model & Security Controls

Aether is a censorship circumvention client designed to operate under hostile network observation (DPI, active probing, DNS poisoning, and captive portals). Key security boundaries:

1. **Local Proxy & Control API Surface**
   - Default listeners bind strictly to loopback (`127.0.0.1:1819` for SOCKS5, opt-in `--http-proxy`, opt-in `--api-listen`).
   - Expose non-loopback listeners only with `--proxy-auth <user:pass>` and `--allow-from <cidrs>` (and `--api-token` for the Control API).
   - Authentication checks use constant-time byte comparison (`ct_eq`) and per-IP exponential lockout (`AuthRateLimiter`) on repeated failures.
   - HTTP proxy handlers reject ambiguous `Transfer-Encoding` + `Content-Length` and whitespace-before-colon smuggling patterns (RFC 9112 §6.3).
   - Control API validates `Host` and `Origin` headers to block cross-site DNS rebinding and CSRF.

2. **TLS & Certificate Pinning**
   - Consumer WARP MASQUE mode defaults to BoringSSL Chrome-like fingerprints; use `--tls-verify` to enforce bundled Cloudflare MASQUE SPKI pins (`--team` enables `--tls-verify` automatically).
   - Emergency backup SPKI SHA-256 pins can be supplied at runtime via `AETHER_EXTRA_MASQUE_PINS` (comma-separated 64-hex digests) without rebuilding.
   - `--insecure` disables certificate verification and logs an explicit warning.

3. **Credential Hygiene & Zero-Disk Mode**
   - Identity private keys (`account.rs`) and Zero Trust service credentials (`zerotrust.rs`) are overwritten in memory on `Drop`.
   - `--ephemeral` (`AETHER_EPHEMERAL=1`, `storage.ephemeral=true`) disables all disk reads/writes (identity files, `lastconn`, auto-transport strategy cache, and TUN crash journals).

4. **Known Limits**
   - Aether provides transport obfuscation and WARP/Tor/Psiphon tunneling; it does not replace browser-level fingerprinting defenses or OS firewall policies.
   - Windows native TUN installs split routes and a crash-recovery journal (`aether --cleanup`); a kernel-level WFP dynamic kill-switch is not yet bundled.
