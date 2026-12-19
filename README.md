# Aether

![Aether](Docs/Aether_ar.png)

<a href="https://trendshift.io/repositories/112657" target="_blank"><img src="https://trendshift.io/api/badge/repositories/112657" alt="CluvexStudio%2FAether | Trendshift" style="width: 250px; height: 55px;" width="250" height="55"/></a>

[![Documentation](https://img.shields.io/badge/Documentation-Wiki-0969da?style=for-the-badge&logo=github&logoColor=white)](https://github.com/CluvexStudio/Aether/wiki)
[![Release](https://img.shields.io/github/v/release/CluvexStudio/Aether?style=for-the-badge&label=release)](https://github.com/CluvexStudio/Aether/releases/latest)
[![Telegram](https://img.shields.io/badge/Telegram-CluvexStudio-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/CluvexStudio)

Aether tunnels your traffic through Cloudflare's WARP network over MASQUE or WireGuard and serves it as a SOCKS5 proxy on `127.0.0.1:1819`. It is made for filtered networks: it looks for a gateway that actually passes traffic on yours before it trusts one, and reconnects on its own when the path breaks.

The documentation is in the [wiki](https://github.com/CluvexStudio/Aether/wiki). [فارسی](README.fa.md)

## Install

Download the archive for your system from [Releases](https://github.com/CluvexStudio/Aether/releases/latest). Each one comes with a `.sha256` file.

Termux:

```sh
curl -fsSL https://raw.githubusercontent.com/CluvexStudio/aether/main/aether.sh -o aether.sh && chmod +x aether.sh && ./aether.sh install
```

Docker:

```sh
docker run -it -p 127.0.0.1:1819:1819 -v aether-data:/data ghcr.io/cluvexstudio/aether:latest
```

OpenWrt, macOS and building from source are in the [documentation](https://github.com/CluvexStudio/Aether/wiki/Install).

## Usage

```sh
aether
```

With no options it asks which protocol to use and how to scan. Every question has a flag:

```sh
aether --masque --turbo -4
aether --gool --nat64 GB
aether --masque --tor
```

Then point your applications at the proxy:

```sh
curl -x socks5h://127.0.0.1:1819 https://www.cloudflare.com/cdn-cgi/trace
```

`aether help` lists every flag and environment variable.

## Build

Stable Rust, a C/C++ compiler and CMake. quiche lives next to `aether` in this repository.

```sh
cd aether
cargo build --release
```

Add `--features tor` for the Tor modes.

## Contributing

Pull requests are welcome from people who know networking. Keep them small and clean; vibe-coded patches will be closed.

## Donate

- TRX: `TRxVSHcoADZnBfztFmFb2TQopusAwWYEVR`
- BTC: `bc1qnjnvzsa5avgj7n0uy383cv5zdxfjnvvp257egm`
- TON: `UQAH75bXaaRUhZMwiF0ZujOXFDDmvLSPASKoOsWF0HNasiaM`

## License

See [LICENSE](LICENSE). MASQUE is built on Cloudflare's [quiche](https://github.com/cloudflare/quiche).

Made by CluvexStudio :))
