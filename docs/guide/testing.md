# Testing Guide

```powershell
cargo test
```

The test suite comprises 188 unit, protocol, and loopback integration tests across the library and binary targets. All tests execute locally in roughly 1.5 seconds without requiring external internet access or Administrator elevation.

## Test Coverage by Subsystem

| Module | Verified Invariants |
| ------ | ------------------- |
| `dns::message` | Bounds-checked parsing of untrusted DNS wire packets: RFC 1035 compression pointer loops, truncated headers, invalid label lengths, and resource record extraction. |
| `dns::policy` | First-match-wins evaluation order, DNS label-boundary suffix matching, process filter matching, and validation of malformed policy inputs. |
| `dns::lease` | Minimum (`MIN_LEASE`) and maximum (`MAX_LEASE`) TTL clamping, atomic packet-path lease renewal (`touch`), multi-name reference tracking, and soonest-expiry eviction at `MAX_LEASES`. |
| `dns::asker` | Loopback UDP port-to-process attribution, snapshot TTL caching, and miss-cooldown refresh behaviour for newly bound ephemeral ports. |
| `dns::upstream` | Automatic UDP retry on dropped datagrams (`UDP_FIRST_TRY`) and wire-level transaction ID validation. |
| `transport::varint` | RFC 9000 variable-length integer encoding and decoding across 1-, 2-, 4-, and 8-byte classes. |
| `transport::capsule` | RFC 9297 capsule stream framing over HTTP/2 and oversized capsule rejection. |
| `transport::huffman` | RFC 7541 Huffman decoding, canonical table verification, full byte round-trips, and strict EOS padding validation. |
| `transport::qpack` | Static-table QPACK request encoding, literal and Huffman header decoding, and rejection of dynamic-table references. |
| `transport::http3` | Partial frame reassembly, unknown frame skipping, control stream state machine rules, `SETTINGS` parsing, and QUIC datagram quarter-stream-ID framing. |
| `transport::quic` | End-to-end HTTP/3 `CONNECT-IP` against an in-process loopback QUIC server: SPKI key pinning, `SETTINGS` exchange, datagram forwarding, 403 refusal handling, and `GOAWAY` termination. |
| `transport::handshake` | Byte-level verification of `ClientHello` records produced by `named`, `no-sni`, `split`, `split-slow`, and `fronted`, plus candidate SNI rotation ordering. |
| `transport::tls` | Per-identity and per-ALPN caching of `rustls::ClientConfig` and client certificate generation. |
| `transport::carrier` | Carrier selection plans across `auto`, `h3`, and `h2`, compatibility with TCP-split handshakes, and HTTP/3 parking durations. |
| `queue` | 64-bucket `fq_codel` fairness, ECN `CE` marking with IPv4 checksum updates, CoDel dropping, TCP ACK thinning, and stale packet flushing on tunnel reconnect. |
| `probe` & `diagnose` | IPv6 UDP pseudo-header checksum verification, IPv4 ICMP echo and DNS packet construction, and strict reply filtering. |
| `tun` | Deterministic adapter GUID calculation (`{90D868D8-6AD7-F602-7322-B275D3ECB2E4}`), differential route table updates under partial failure, `ERROR_ALREADY_EXISTS` retry polling, and outside source IP selection. |
| `control` | JSON deserialisation of all control-pipe commands (`status`, `routes`, `dns`, `names`, `sni`, `handshake`, `transport`, `log`, `reconnect`, `stop`). |

## Live OS Contract Tests

Several tests invoke real Windows APIs directly rather than mocks to verify OS contract compatibility:

- **Registry Enumeration (`names`)**: Exercises `RegOpenKeyExW` and `RegEnumKeyExW` against standard Windows registry keys so buffer sizing and UTF-16 NUL-termination match Win32 semantics.
- **Dynamic Symbol Resolution (`names`)**: Loads `dnsapi.dll` and verifies that `DnsFlushResolverCache` resolves cleanly on the host OS.
- **Interface Notification Lifecycle (`link`)**: Registers and unregisters a live `NotifyIpInterfaceChange` callback with the Windows IP Helper subsystem.
- **Loopback Route Resolution (`tun::outside`)**: Queries the live Windows IPv4 routing table for `127.0.0.1` and verifies interface and source address resolution.

## End-to-End Verification on a Live Network

Full end-to-end verification on a target machine uses the built-in diagnostic commands:

1. **Tunnel Transport & Framing**: Run `masqr probe` (and `masqr probe --transport h3` / `masqr probe --transport h2`) to verify `CONNECT-IP` and DNS packet forwarding against Cloudflare's edge.
2. **Middlebox DPI Assessment**: Run `masqr handshake` to test all five `ClientHello` strategies across HTTP/3 and HTTP/2 on the current ISP link.
3. **Adapter & Route Integration**: Run `masqr up` in an elevated shell, execute `curl.exe -s https://1.1.1.1/cdn-cgi/trace`, and stop with `Ctrl-C` to confirm clean adapter teardown and exit code `0`.
