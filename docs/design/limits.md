# Design Scope and Architectural Boundaries

This document outlines the intentional boundaries of `masqr`. Each boundary is a direct consequence of the [route-based split-tunnel architecture](decisions.md) rather than an unimplemented feature.

## Consequences of Routing-Table Forwarding

Because `masqr` operates at Layer 3 using the Windows IP routing table rather than intercepting all traffic through a default route and terminating transport connections in user space, three capabilities of connection-terminating proxies are intentionally out of scope:

### 1. Per-Process Exclusion from Already-Routed Addresses

The Windows routing table selects the outbound interface strictly by destination IP address. While `masqr` can selectively route domains resolved by a specific executable (and can answer another executable's DNS queries without installing routes), once an IP address is installed in the routing table, traffic to that IP from any process on the host will traverse the tunnel. Excluding a specific process from a routed IP would require intercepting its sockets and re-injecting its packets onto the physical interface.

### 2. SNI Inspection on Direct IP Literal Connections

`masqr` learns domain names by answering DNS queries for them. If an application connects directly to a hardcoded IP literal without performing a DNS lookup, no DNS query occurs, and `masqr` does not inspect or terminate the outbound TLS `ClientHello` to extract an SNI hostname. Such destinations are routed using static CIDR prefixes (`routes`).

### 3. Port-Based Routing Rules

Routing table entries match destination IP prefixes (`address/length`) and do not inspect Layer 4 TCP or UDP ports. Once an IP prefix is routed into the Wintun adapter, traffic to all ports on that destination IP enters the tunnel.

## Curated Prefix Sets vs. Unfiltered Cloud ASN Ranges

Because every static prefix in `routes` installs a row in the Windows kernel forwarding table, passing thousands of unpruned cloud provider CIDRs directly into the routing table is neither necessary nor desirable. Large IP ranges should be pruned to the relevant service prefixes by the supervising application, while domain-based targets rely on `masqr`'s DNS lease mechanism to install narrow `/32` and `/128` host routes only for addresses actively resolved on the machine.

## Single-Purpose Engine Scope

`masqr` is not a general-purpose multi-protocol proxy framework:

- **Single Protocol**: Implements Cloudflare WARP / MASQUE (`CONNECT-IP` over HTTP/3 and HTTP/2).
- **Single Platform**: Purpose-built for Windows (`x86_64-pc-windows-msvc`), integrating directly with Wintun, Windows IP Helper, NRPT, and Win32 named pipes.
- **Supervisor-Driven Configuration**: Controlled over an IPC pipe (`\\.\pipe\masqr`) with zero configuration file parsers or scripting engines.

## Inherent Protocol Trade-Offs

- **TCP-over-TCP When Running on HTTP/2 Fallback**: On networks that block UDP/443 completely, `masqr` carries traffic over HTTP/2 (TCP). To mitigate TCP-over-TCP queuing delay, `masqr` runs an RTT-adaptive `fq_codel` packet queue with ECN marking and TCP ACK thinning in front of the tunnel and automatically promotes the session to HTTP/3 in the background if UDP connectivity becomes available.
- **Mutual TLS Handshake Profile**: Cloudflare WARP authenticates the client via a TLS 1.3 client certificate during the handshake. Because standard web browsers rarely present client certificates, the handshake cannot be made byte-identical to a browser's post-ServerHello flight. Instead, `masqr` prevents middlebox classification on the cleartext `ClientHello` by presenting allowlisted SNI hostnames (`fronted` with automatic SNI rotation) or splitting TCP segments (`split` / `split-slow`).
