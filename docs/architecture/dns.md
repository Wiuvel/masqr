# DNS Forwarder and Route Leases

The local DNS subsystem couples split-tunnel routing directly to domain name resolution. Rather than relying on static IP lists that quickly drift from content delivery network (CDN) edge assignments, `masqr` intercepts local DNS queries, routes them to policy-selected upstreams, and installs host routes for resolved addresses before returning the answer to the application.

Implementation modules: `src/dns/`.

## Transparent Wire Forwarding

`src/dns/server.rs` operates as a transparent DNS forwarder rather than a recursive or caching resolver:

- **Byte-Exact Responses**: Incoming queries are matched against the active policy, forwarded to the selected upstream, and returned to the caller unmodified (preserving all resource records, TTLs, flags, and record ordering).
- **Single-Cache Model**: `masqr` does not cache DNS wire responses because the Windows DNS Client service (`Dnscache`) already maintains the system cache. Instead, `masqr` extracts the resolved IPv4 (`A`) and IPv6 (`AAAA`) addresses into its route lease table.
- **Explicit `SERVFAIL` Generation**: The only DNS packet `masqr` constructs is a 12-byte header edit converting a query into a `SERVFAIL` (`RCODE = 2`) reply when an upstream fails or times out, preventing the caller from hanging on an unanswered loopback socket.
- **Dual-Stack Transport**: The listener serves both UDP and TCP on the configured `--dns-listen` address (`127.0.0.1:53` in production) to support large responses that exceed UDP payload limits.

| Parameter | Value | Purpose |
| --------- | ----- | ------- |
| `MAX_IN_FLIGHT` | 512 | Maximum concurrent DNS queries processed across UDP and TCP |
| `MAX_MESSAGE` | 65535 | Maximum DNS wire message size in bytes |
| `TCP_IDLE` | 30 s | Idle timeout for persistent inbound TCP DNS connections |

## Defensive Wire Parsing (`src/dns/message.rs`)

`src/dns/message.rs` parses DNS queries and responses without containing any packet serialisation code. Because DNS packets arrive from untrusted network upstreams, every offset, label length, and RFC 1035 compression pointer hop is strictly bounds-checked with a hard jump limit so malformed or cyclic messages return a structured error and never panic or loop indefinitely.

## Policy Evaluation (`src/dns/policy.rs`)

DNS policies are delivered over the control pipe via the [`dns`](../reference/control-pipe.md#dns) command and replaced atomically using an `ArcSwap`-style lock pattern. Policies are never mutated in place or partially merged.

Rules are evaluated in declaration order (**first match wins**). Each rule specifies two independent actions:

1. **Upstream Selection (`resolver` and `via`)**: Determines which upstream server answers the query and whether the query travels through the WARP tunnel (`via: "tunnel"`, exposing the WARP exit location to the resolver) or over the physical network interface (`via: "direct"`, exposing the domestic ISP address for accurate regional CDN geolocation).
2. **Route Installation (`route`)**: Determines whether `A` and `AAAA` addresses in the response are leased and added to the Wintun routing table. Keeping upstream selection separate from route installation allows GeoDNS/Smart DNS resolvers to return proxy edge addresses that remain on the direct link while other domains are routed into the tunnel.

Domain matching operates strictly on DNS label boundaries (case-insensitive ASCII): a `suffix` rule for `example.com` matches `example.com` and `sub.example.com`, but never matches `notexample.com`.

## Route Leases (`src/dns/lease.rs`)

Removing a host route while a TCP or QUIC connection is actively using that destination IP forces subsequent packets out the physical interface with a different source IP, immediately breaking the connection. `Leases` prevents mid-connection route eviction through three rules:

- **Minimum Lease Floor (`MIN_LEASE = 10 min`)**: CDN records frequently advertise 30-second TTLs for load balancing. Every leased address is held for at least 10 minutes regardless of how short the DNS record's TTL is.
- **Packet-Path Renewal (`Leases::touch`)**: Whenever the outbound packet pump forwards a packet to a leased destination IP, it extends the lease expiry to at least `now + MIN_LEASE` via a relaxed atomic update, deduplicated per destination across each 32-packet batch. Active connections never lose their route.
- **Maximum Lease Ceiling (`MAX_LEASE = 1 h`) and Capacity Bound (`MAX_LEASES = 8192`)**: Record TTLs longer than 1 hour are clamped to `MAX_LEASE`, and if the table reaches 8192 entries, the entry closest to expiration is evicted first. Multiple domain names resolving to a shared CDN anycast address are tracked in a per-lease set of names.

## Process Attribution (`src/dns/asker.rs`)

When a local DNS query arrives from `127.0.0.1:<port>`, `Asker::who_holds` identifies the originating Windows process by querying `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) and resolving the PID to its executable path via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` and `QueryFullProcessImageNameW`.

To keep per-query overhead near zero while accurately catching newly bound ephemeral UDP sockets (such as RFC 5452 random source ports allocated per query by `Dnscache`, `Discord.exe`, or `steam.exe`):

- **Port Snapshot Cache (`TABLE_TTL = 1 s`, `MISS_COOLDOWN = 20 ms`)**: Hits against known ports are served from memory with zero syscalls for up to 1 second. If a query arrives from a newly allocated port not present in the snapshot, the table refreshes immediately provided at least 20 ms have elapsed since the previous snapshot read.
- **Process Image Cache (`MAX_IMAGES = 512`)**: Resolved PID-to-executable paths are cached across snapshots for as long as the PID remains active in the UDP table.

Policy rules can match processes either by executable basename (for example, `discord.exe`) or by full normalized path.

## Upstream Transports (`src/dns/upstream.rs`)

`masqr` supports two upstream resolver protocols, both configured by literal IP address to avoid recursive bootstrap dependencies:

- **Plain DNS (`kind: "plain"`)**: Sends queries over UDP with automatic retry after 1.5 seconds (`UDP_FIRST_TRY`) inside the 4-second timeout window (`PLAIN_TIMEOUT`) so a single dropped Wi-Fi datagram recovers rapidly, and falls back to TCP automatically when the response has the `TC` (truncated) bit set.
- **DNS-over-HTTPS (`kind: "doh"`)**: Sends wire-format DNS queries via HTTP/2 `POST` (`application/dns-message`) to the configured `url`, dialling the literal `address` directly while verifying the server's TLS certificate against the hostname in `url`.

### Strong-Host Source Binding for Direct Upstreams

Public DNS addresses (such as `1.1.1.1` or `8.8.8.8`) are frequently routed into the Wintun adapter so browser DoH traffic passes through WARP, while simultaneously being used as `via: "direct"` upstreams by the local forwarder. To ensure `via: "direct"` queries bypass the Wintun adapter, `tun::outside::source_for` inspects the Windows IP routing table excluding the Wintun interface LUID, selects the best physical interface by longest prefix match and lowest combined route + interface metric, and binds the outbound UDP/TCP socket to that interface's local IP address. Under the Windows strong host model, packets from a socket bound to a physical interface's IP never enter the Wintun adapter.
