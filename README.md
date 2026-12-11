<p align="center">
  <img src="./docs/images/brandIdentity.png" alt="masqr" width="50%" />
</p>

<p align="center">
  <b>Cross-platform MASQUE (CONNECT-IP) split-tunneling core, written in Rust</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows_%7C_Android-0078D6?style=flat-square" alt="Windows | Android">
  <img src="https://img.shields.io/badge/Rust-2024-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Version-0.1.1-F38020?style=flat-square" alt="0.1.1">
  <img src="https://img.shields.io/badge/License-MIT_%2F_Apache--2.0-22C55E?style=flat-square" alt="MIT / Apache-2.0">
</p>

`masqr` is a MASQUE (`CONNECT-IP`, RFC 9484) split-tunneling core for Cloudflare WARP and custom MASQUE endpoints.

It builds both as a Windows standalone executable (`masqr.exe` driving a Wintun adapter, internal policy DNS resolver, and the `\\.\pipe\masqr` JSON-lines control pipe) and as a Rust library crate embedded into Android `VpnService` apps via UniFFI.

## Features

- **Dual MASQUE carriers (`auto` | `h3` | `h2`)**: prefers HTTP/3 over QUIC (`CONNECT-IP` datagrams) with automatic HTTP/2 TCP capsule fallback and background HTTP/3 promotion.
- **DPI-resistant TLS ClientHello strategies**: `named`, `no-sni`, `split`, `split-slow`, and `fronted` with dynamic SNI candidate pool rotation.
- **Policy-driven split-tunnel DNS and routing (`up` / `dns`)**: internal DNS resolver that leases `/32` and `/128` tunnel routes on demand, plus a standalone DNS-only mode without a Wintun adapter.
- **Transparent Telegram IPv4-to-IPv6 NAT64 (`tg_nat64`)**: automatically translates Telegram DC2/DC4 and web IPv4 packets to IPv6 inside the tunnel when IPv4 egress is blackholed.
- **WARP and custom MASQUE identities**: supports Cloudflare WARP enrolment (`register`) and external MASQUE lease identities with live `reload` over the control pipe.
- **Clean recovery**: `names` and `watchdog --pid <pid>` restore Windows NRPT name-policy rules on abnormal supervisor exit.

## Commands

Every subcommand sweeps leftover Windows name-policy rules on startup except `watchdog`, which waits for its `--pid` parent to exit first.

### Subcommands

| Command | Description |
| :--- | :--- |
| `masqr version` | Print the build version and exit. |
| `masqr register` | Register a new WARP identity at `--identity` or print the existing one. |
| `masqr probe` | Open a tunnel, resolve a test name through it, and exit (default subcommand). |
| `masqr up` | Create the Wintun adapter, serve `--dns-listen`, open `\\.\pipe\masqr`, and forward packets. |
| `masqr dns` | Run the policy DNS resolver and `\\.\pipe\masqr` without opening a Wintun adapter or tunnel. |
| `masqr names` | Remove Windows NRPT rules created by `masqr` and exit. |
| `masqr handshake` | Test ClientHello handshake strategies against the configured endpoint and report results. |
| `masqr watchdog` | Watch `--pid <pid>` and release Windows NRPT rules if that parent exits unexpectedly. |

### Options

| Flag | Default | Applies to | Description |
| :--- | :--- | :--- | :--- |
| `--identity <path>` | `identity.json` | `register`, `probe`, `up`, `handshake` | Path to the device or lease identity JSON file. |
| `--wintun <path>` | beside executable | `up` | Explicit path to `wintun.dll`. |
| `--target <prefix>` | none | `up` | Repeatable CIDR prefix (`ip` or `ip/len`) routed through the adapter at startup. |
| `--dns-listen <addr>` | none | `up`, `dns` | Local `ip:port` socket for the policy DNS resolver. |
| `--pid <pid>` | none | `watchdog` | Parent process PID monitored until exit. |
| `--log-level <level>` | `info` | all | Minimum log level: `error`, `warn`, `notice`, `info`, or `debug`. |
| `--handshake <mode>` | `fronted` | `up`, `probe` | ClientHello strategy: `named`, `no-sni`, `split`, `split-slow`, or `fronted`. |
| `--sni <name>` | `www.cloudflare.com` | `up`, `probe`, `handshake` | Fronted SNI hostname (repeatable; comma-separated pools accepted over control pipe). |
| `--transport <carrier>` | `auto` | `up`, `probe` | Tunnel carrier: `auto`, `h3`, or `h2`. |
| `--mtu <bytes>` | `1280` | `up` | Wintun adapter MTU (`1280..=9000`). |

### Examples

```powershell
# Register a WARP identity
masqr register --identity .\identity.json

# Start the tunnel and policy DNS server
masqr up --identity .\identity.json --dns-listen 127.0.0.1:53 --transport auto --handshake fronted

# Probe which TLS ClientHello strategies pass on the current network
masqr handshake --identity .\identity.json

# Restore Windows name-policy state after an unclean shutdown
masqr names
```

## Build

Requires Windows with the Rust `MSVC` toolchain and `wintun.dll` placed beside the binary (or passed via `--wintun <path>`):

```powershell
cargo build --release
cargo clippy --all-targets -- -D warnings
cargo test
```

## Documentation

[`docs/index.md`](docs/index.md) documents the architecture, named-pipe control protocol, CLI reference, and design boundaries. `cargo doc --no-deps --open` generates module-level API documentation from source comments.

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
