# Tunnel Transport and Queue Management

This document describes how `masqr` registers a WARP device, authenticates the TLS session, negotiates `CONNECT-IP` over HTTP/3 or HTTP/2, shapes outbound traffic, and maintains tunnel availability across network disruptions.

Implementation modules: `src/warp/`, `src/transport/`, `src/queue.rs`, `src/engine.rs`, `src/link.rs`, `src/probe.rs`.

## Device Enrolment and Lifecycle

Registering a fresh installation with Cloudflare WARP requires a two-step HTTPS exchange against `api.cloudflareclient.com`:

1. **`POST /reg`**: Enrols an initial device record using a 32-byte Curve25519 public key. The registration endpoint requires WireGuard key parameters on initial creation; this key pair is discarded immediately after the request completes.
2. **`PATCH /reg/{id}`**: Enrols a freshly generated NIST P-256 public key and switches the device tunnel type to `masque`. The response provides the inside IPv4 and IPv6 addresses, the MASQUE endpoint addresses, and the endpoint's public key used to verify future TLS handshakes.

The resulting credentials are saved to [`identity.json`](../reference/identity.md) and reused across runs. Registration is the only operation in `masqr` that resolves a hostname (`api.cloudflareclient.com`). All subsequent tunnel connections dial literal IP addresses stored in the identity file, eliminating any bootstrap dependency on system DNS.

### Automatic Replacement of Refused Devices

If Cloudflare invalidates a registered device, retrying with the same credentials will fail permanently. `warp::Enrolment` replaces a rejected registration under strict conditions:

- The replacement is triggered only by an explicit HTTP `401` or `403` refusal on the authoritative HTTP/2 control path. Network timeouts and transport resets never trigger re-registration.
- At least ten minutes (`MIN_INTERVAL`) must have elapsed since the previous registration to prevent a flapping network from exhausting registration quotas.

Once a replacement identity is written to disk, the core initiates an orderly stop so the supervising process restarts it with the newly assigned inside IPv4 and IPv6 addresses.

## Mutual TLS and Session Caching

WARP authenticates the tunnel at the TLS layer rather than through HTTP headers:

- **Client Certificate Authentication**: The client generates a self-signed X.509 certificate backed by the enrolled P-256 private key and presents it during the TLS 1.3 handshake.
- **Pinned Endpoint SPKI Verification**: Rather than validating the server certificate against public Certificate Authorities, `masqr` verifies that the server certificate's SubjectPublicKeyInfo (SPKI) matches the public key returned during registration (`endpoint_public_key_pem`).
- **Cached TLS Configuration and Resumption**: `transport::tls::client_config` caches the constructed `rustls::ClientConfig` (including the generated client certificate and the in-memory TLS 1.3 session store) per identity and ALPN protocol (`h3` or `h2`). Reconnects and background HTTP/3 upgrade probes reuse both the parsed cryptographic material and TLS session tickets.

## Dual-Carrier `CONNECT-IP` Architecture

`masqr` supports two transport carriers for `CONNECT-IP` against the same WARP identity:

| Property | HTTP/3 Carrier | HTTP/2 Carrier |
| -------- | -------------- | -------------- |
| Underlying Transport | QUIC over UDP/443 (`quinn`) | TLS 1.3 over TCP/443 (`tokio-rustls` + `h2`) |
| Endpoint Address | `endpoint_v4` from registration (fallback `162.159.198.2`) | `endpoint_h2_v4` (`162.159.197.1`) |
| Packet Encapsulation | Native QUIC `DATAGRAM` frames | RFC 9297 Capsule stream inside HTTP/2 `DATA` frames |
| Loss Behaviour | Per-flow recovery without head-of-line blocking | Outer TCP retransmission stalls all concurrent flows |
| Liveness Mechanism | QUIC 2 s keep-alive and incoming frame activity | Explicit HTTP/2 `PING` frames every 5 s |
| RTT Measurement | QUIC smoothed RTT from path acknowledgements | HTTP/2 `PING` round-trip time |

### HTTP/3 Carrier (`src/transport/quic.rs`, `http3.rs`, `qpack.rs`)

Over HTTP/3, `masqr` sends an Extended `CONNECT` request with `:protocol = cf-connect-ip`, `capsule-protocol = ?1`, and an empty `user-agent`. Once the endpoint responds with `200 OK`, IP packets are exchanged as QUIC datagrams formatted as `varint(stream_id / 4) || 0x00 || ip_packet`.

To satisfy Cloudflare's MASQUE edge implementation without pulling in a C-based HTTP/3 dependency, `masqr` implements a self-contained, zero-dynamic-table HTTP/3 and QPACK layer over `quinn`:

- **20-Byte Connection IDs**: Uses a 20-byte local QUIC Connection ID generator to avoid intermittent `PROTOCOL_VIOLATION` rejections observed with shorter IDs.
- **Dual Datagram Settings**: Advertises both RFC 9297 `H3_DATAGRAM` (`0x33`) and draft-00 (`0x276`) in the HTTP/3 `SETTINGS` frame.
- **Path MTU Verification**: Starts QUIC at 1200 bytes and waits up to 2 seconds (`PATH_WAIT`) for DPLPMTUD to confirm capacity for the full adapter MTU (1280 bytes plus framing overhead) before handing the tunnel to the packet pump.

### HTTP/2 Carrier (`src/transport/tcp.rs`, `capsule.rs`)

Over HTTP/2, `masqr` issues a `CONNECT` request to `cloudflareaccess.com:443` with headers `cf-connect-proto: cf-connect-ip` and `pq-enabled: false`. The request and response bodies form a bidirectional RFC 9297 capsule stream where each capsule of type `0x00` (`DATAGRAM`) carries one raw IP packet. Outbound packet batches of up to 32 packets are coalesced into a single buffer before being written to the HTTP/2 stream, minimising TLS record and syscall overhead.

### Carrier Selection, SNI Fallback, and Live Promotion

The `--transport` flag (and the `transport` control-pipe command) selects `auto` (default), `h3`, or `h2`.

Under `auto` with the default `fronted` handshake strategy, `src/transport/connect_ip.rs` performs carrier-aware SNI discovery across any candidate pool supplied by the caller via `--sni` or the `sni` control-pipe command:

1. **HTTP/3 Attempt with SNI Fallback**: `masqr` attempts HTTP/3 using the active fronted SNI.
   - If the QUIC handshake succeeds but the `CONNECT` exchange goes unanswered (`H3Unanswered`, indicating SNI-based filtering after the Initial packet), `masqr` immediately rotates through the remaining candidate SNIs over HTTP/3.
   - If the QUIC Initial itself receives no reply (`QuicUnavailable`), `masqr` tests one alternate SNI over HTTP/3 to distinguish SNI-specific Initial filtering from a network that blocks UDP/443 outright.
2. **HTTP/2 Fallback with SNI Fallback**: If HTTP/3 cannot be established, `masqr` parks HTTP/3 for 10 minutes (`PARK_FOR`) and falls back to HTTP/2 within the same connection attempt. If a TCP TLS handshake is reset (`HandshakeCut`), it rotates through the remaining candidate SNIs over HTTP/2.
3. **Zero-Downtime Background Promotion**: While running over HTTP/2, a background task checks every 30 seconds (`UPGRADE_EVERY`) whether HTTP/3 is unparked. When eligible, it establishes an HTTP/3 tunnel alongside the active HTTP/2 tunnel and hot-swaps the packet pump without dropping a single packet or modifying the routing table.

| Constant | Value | Purpose |
| -------- | ----- | ------- |
| `HANDSHAKE_WAIT` | 4 s | Maximum wait for QUIC handshake completion |
| `EXCHANGE_WAIT` | 4 s | Maximum wait for HTTP/3 `SETTINGS` and `CONNECT` response |
| `PATH_WAIT` | 2 s | Maximum wait for QUIC path MTU discovery to fit the adapter MTU |
| `PARK_FOR` | 10 min | Duration HTTP/3 remains parked after UDP failure unless unparked early |
| `UPGRADE_EVERY` | 30 s | Interval for background HTTP/3 promotion checks while on HTTP/2 |

## Outbound Flow Queueing (`src/queue.rs`)

Inbound packets from the tunnel are written directly to the Wintun ring buffer. Outbound packets from the Wintun reader pass through `PacketQueue`, an implementation of `fq_codel` tailored for tunnel encapsulation:

- **Deficit Round-Robin Across 64 Flow Buckets**: Packets are hashed by 5-tuple into 64 independent FIFO queues. Sparse flows (such as DNS lookups, TLS handshakes, and interactive HTTP requests) are prioritised ahead of backlogged bulk-transfer flows, while packet order within each individual flow is strictly preserved.
- **RTT-Adaptive CoDel**: Over HTTP/2, the outer TCP stream hides packet loss from inner TCP connections, causing unchecked congestion window growth (TCP-over-TCP meltdown). CoDel measures each packet's sojourn time in the queue and signals congestion when standing delay exceeds the target (`interval / 20`) for a full interval. The interval adapts dynamically to `4 * tunnel_rtt` clamped between 50 ms and 300 ms.
- **ECN Marking Before Dropping**: If an overloaded flow's packet advertises ECN capability (`ECT(0)` or `ECT(1)`), `PacketQueue` rewrites the ECN field to `CE` (Congestion Experienced) and updates the IPv4 header checksum in place instead of dropping the packet.
- **TCP ACK Thinning**: Modelled on Linux `sch_cake`, when a pure TCP acknowledgement with no TCP options enters a backlogged flow bucket, older redundant ACKs for the same connection are removed while preserving at least two ACKs in flight for fast-retransmit signalling.
- **Stale Packet Flushing**: When a tunnel reconnects after an outage, any queued packet older than 1 second (`STALE_AFTER`, RFC 6298 initial RTO) is discarded and the bucket's CoDel state is reset so the new tunnel starts clean.

## Volume-Based Censor Detection

On certain filtered links, deep packet inspection allows a flow to complete its handshake and transfer a small amount of data (typically ~19 KiB) before silently dropping all subsequent packets. `engine.rs` tracks the lifetime and byte volume of every tunnel session. If three consecutive tunnels (`CUT_SHORT_RUN`) terminate within 60 seconds (`CUT_SHORT_WITHIN`) having carried less than 256 KiB (`CUT_SHORT_BYTES`), `masqr` logs a diagnostic notice and, if running over HTTP/3, parks HTTP/3 so HTTP/2 can take over behind the system's packet-level DPI bypass.

## Health Supervision and Network Transitions

A broken network path frequently leaves sockets half-open without delivering a TCP `RST` or QUIC close frame. `engine::run` bounds detection time to at most **10 seconds**:

| Constant | Value | Purpose |
| -------- | ----- | ------- |
| `PING_EVERY` | 5 s | Interval between tunnel liveness probes |
| `PING_TIMEOUT` | 5 s | Maximum wait for a liveness probe response |
| `CONNECT_TIMEOUT` | 20 s | Overall timeout for a single tunnel establishment attempt |
| `SETTLING` | 300 ms | Quiet period after a Windows interface notification before probing |
| `BACKOFF` | 1, 2, 4, 8, 15 s | Reconnect backoff schedule across consecutive failures |

`src/link.rs` subscribes to Windows `NotifyIpInterfaceChange` events (filtering out changes on `masqr`'s own Wintun LUID). When a physical or Wi-Fi interface changes state, the engine wakes after `SETTLING` (300 ms) and immediately probes the tunnel. If the local source IP address used to reach the HTTP/3 endpoint has changed (`EndpointLine::moved`), HTTP/3 is automatically unparked so the new network path is tested for QUIC support immediately.

## End-to-End IPv6 Carriage Probe (`src/probe.rs`)

Before installing any IPv6 routes into Windows, `probe::carries_ipv6` sends a raw IPv6 UDP DNS query (with a full RFC 8200 pseudo-header checksum) to `2606:4700:4700::1111` through the newly opened tunnel. If no response arrives within 800 ms (`PROBE_RETRY_AFTER`), a second probe datagram is transmitted within the 2-second `PROBE_TIMEOUT` window so a single dropped UDP packet does not falsely disable IPv6 for the session. Only when a valid reply arrives does `core::Core` enable IPv6 route installation.

## Transparent Telegram IPv4-to-IPv6 Translation (`src/tg_nat64.rs`)

When IPv6 carriage is available, `tg_nat64::probe_v4_blackhole` tests whether IPv4 TCP to Telegram's European datacenters is blackholed by the WARP exit (`149.154.167.51:443` vs `2001:67c:4e8:f002::a:443`). When IPv4 fails while IPv6 responds, `engine.rs` enables transparent L3/L4 NAT64 translation inside the tunnel packet pump (`TgNat64`) for Telegram DC2 (`149.154.164.0/22` → `2001:67c:4e8:f002::a`), DC4 (`149.154.167.90–98` and `91.108.4.0/22` → `2001:67c:4e8:f004::a`), and web endpoints (`149.154.167.99` → `2001:67c:4e8:f004::9`), translating TCP checksums, MSS options, and ephemeral NAT ports without requiring a local MTProto proxy.
