# Architecture Overview

`masqr` separates control-plane identity, transport establishment, split-tunnel DNS, and packet forwarding into isolated layers:

```text
  Host Client / Supervisor
        │  JSON lines via \\.\pipe\masqr (or Rust library API)
        ▼
  control.rs ──► dns/server.rs + names.rs (NRPT / watchdog)
        │
        ├──► core.rs (Wintun adapter + route/lease table)
        │
        └──► engine.rs (reconnect loop, backoff, PING keepalive, EndpointLine)
                  │
                  ├──► warp/enrolment.rs (WARP /reg + custom MASQUE disk reload)
                  │
                  └──► transport/{carrier,handshake,quic,h2,connect_ip}.rs
```

## Key Invariants

- **Routes live on the adapter, not the socket**: `Wintun` stays up across tunnel reconnects (`engine::run`), so no packet leaks outside the tunnel during transient drops or carrier switches.
- **Non-blocking dual pump**: adapter reads feed a prioritized `PacketQueue`; upstream writes and downstream reads run concurrently so neither direction stalls the other.
- **Carrier resilience (`auto`)**: prefers HTTP/3 (`quic.rs`) for UDP datagram encapsulation. Repeated short-lived H3 failures park H3 temporarily and fall back to HTTP/2 TCP capsules (`h2` + `tcp.rs`), while periodically probing H3 upgrades every 30 seconds (`UPGRADE_EVERY`).
- **Dual Identity Support**: handles both Cloudflare WARP consumer tokens and custom MASQUE lease identities (`x-masque-lease` header + P-256 SEC1 identity key), supporting arbitrary `ip:port` endpoints as well as bare IPv4/IPv6 addresses.
