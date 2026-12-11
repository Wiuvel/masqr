# Architectural Decisions

Five core engineering decisions define the architecture of `masqr`. Each decision was validated against live network measurements and chosen over specific alternatives documented below.

## 1. Selective Host Routing Instead of Default-Route Capture

The Wintun adapter is configured only with its assigned inside `/32` and `/128` addresses and receives only traffic matching explicit prefix routes or DNS-leased host routes. Direct traffic never enters the virtual adapter.

- **Rejected Alternative**: Capturing the default route (`0.0.0.0/0` and `::/0`), terminating every TCP and UDP socket in user space, and re-originating direct connections on the physical interface. That model requires a full user-space TCP/IP stack (such as `smoltcp` or `lwIP`), socket association tracking, and double buffering for every local connection on the machine.
- **Architectural Payoff**: Because routes point to the persistent Wintun adapter rather than to a specific socket or session, reconnecting a dropped tunnel or promoting a session from HTTP/2 to HTTP/3 takes a fraction of a second and leaves the Windows routing table untouched. This makes aggressive 5-second health probing practical without disrupting active connections.

## 2. Integrated Policy DNS Forwarder with Traffic-Renewed Leases

Routing by static IP lists fails on modern CDNs where edge addresses rotate continuously and are shared across services. `masqr` acts as the system DNS forwarder, evaluates each domain query against the active policy, and installs `/32` and `/128` host routes for leased answers before returning the DNS packet to the caller.

- **Single DNS Cache**: `masqr` does not cache DNS wire answers because Windows `Dnscache` already caches them. `masqr` tracks only the leased IP addresses and their expiration times.
- **Active-Traffic Lease Renewal**: Removing a route while a connection is active changes the source IP of subsequent packets and kills the flow. Every lease has a 10-minute floor (`MIN_LEASE`) and is atomically renewed (`Leases::touch`) whenever the outbound pump forwards packets to that destination IP.
- **Verified NRPT Redirection**: System DNS is claimed via a single Windows Name Resolution Policy Table (NRPT) registry rule rather than by mutating physical adapter DNS properties, and `names::take_over` verifies that a live OS `getaddrinfo` lookup reaches the local listener before reporting success.

## 3. Process-Based Route Inclusion at Resolution Time

When a local process sends a DNS query to `127.0.0.1:53`, `masqr` maps the source UDP port to the owning PID and executable path via `GetExtendedUdpTable`. Policy rules can therefore route domains resolved by specific applications into the tunnel.

- **Intentional Asymmetry**: Once a destination IP address is routed into the Wintun adapter, the Windows routing table directs all traffic for that IP to the adapter regardless of which process sends it. Consequently, process rules can pull an application's destinations into the tunnel (inclusion) or resolve an application's queries without creating routes, but cannot exclude a single process from an IP address that another rule has already routed.

## 4. Measured Dual-Stack IPv6 Routing

The Wintun adapter is assigned both its IPv4 and IPv6 addresses at startup, and the DNS forwarder returns `A` and `AAAA` records unmodified so Windows and browsers retain standard Happy Eyeballs (RFC 8305) behaviour.

However, IPv6 routes are installed into the Windows routing table only when two conditions hold: the supervisor enabled IPv6 (`ipv6: true`) **and** `probe::carries_ipv6` verified that the active tunnel forwards IPv6 UDP datagrams end to end.

- **Why Measurement Is Mandatory**: Windows decides whether IPv6 is reachable based on the presence of routes in the routing table. Installing IPv6 routes into a tunnel exit that drops IPv6 causes Windows to prefer the broken IPv6 path and wait out connection timeouts before falling back to IPv4, making dual-stack connections slower than if IPv6 were omitted entirely.
- **Asymmetric Re-Verification**: A positive IPv6 measurement (`Carries`) is re-verified on every reconnect because an exit change could drop IPv6 support, whereas a negative measurement (`DoesNot`) is retained for the session to avoid adding probe latency on IPv4-only exits.

## 5. HTTP/3 Primary Transport with Automatic HTTP/2 Fallback and Zero-Dynamic-Table QPACK

`masqr` prefers `CONNECT-IP` over HTTP/3 (where each IP packet travels as an independent QUIC datagram) and falls back automatically to HTTP/2 over TCP when UDP/443 is blocked or degraded.

- **Eliminating Head-of-Line Blocking**: Over HTTP/2, all tunnelled flows share a single outer TCP byte stream; a single lost packet stalls every flow and hides congestion signals from inner TCP senders. Over HTTP/3, packet loss affects only the specific flow whose datagram was lost.
- **Self-Contained HTTP/3 Layer Over `quinn`**: Standard Rust HTTP/3 crates cannot express Cloudflare's custom `:protocol = cf-connect-ip` extended `CONNECT` exchange and dual `H3_DATAGRAM` settings without modification, while `quiche` introduces a separate C/BoringSSL build dependency. Implementing the minimal HTTP/3 control stream and static-table QPACK (`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`) directly over `quinn` shares a single pure-Rust `rustls` + `ring` cryptographic stack across both HTTP/3 and HTTP/2.
