# Structured Logging Reference

`masqr` writes one structured line per event to **standard output**, formatted with the severity level in the first column followed by the subsystem scope and message:

```text
LEVEL  scope    message
```

Example output:

```text
INFO   dns      A youtube.com → remote (rule 12) · 4 address(es), routed · 38 ms
NOTICE route    +4 -0, 482 prefixes now
NOTICE tunnel   ipv6 is carried
NOTICE tunnel   HTTP/3 did not open (…); carrying over HTTP/2. HTTP/3 is tried again when …
NOTICE warp     the endpoint refused this device (401); a new one is registered in …
DEBUG  stop     asking the reader to leave
```

## Design Principles

- **Standard Output Channel**: All operational logs are emitted on standard output so parent supervisors can consume and classify lines through a single stream.
- **Supervisor Timestamping**: `masqr` omits wall-clock timestamps from its output lines because parent supervisors attach their own monotonic and wall-clock timestamps upon receipt, avoiding dual-timestamp formatting noise.
- **Atomic Line Serialisation**: Every line is formatted and written in a single `writeln!` call while holding a stdout mutex lock, preventing interleaved output across concurrent Tokio tasks and OS threads.

## Severity Levels

| Level | Semantics |
| ----- | --------- |
| `error` | Unrecoverable failure of an operation or subsystem that cannot be resolved by automatic retry. |
| `warn` | Unexpected or degraded condition (such as an upstream DNS timeout) while the core continues operating. |
| `notice` | Significant state transition or autonomous recovery action (route table changes, carrier fallback, SNI rotation, IPv6 verification). |
| `info` | Standard operational telemetry, including one summary line per DNS query. **Default level.** |
| `debug` | Detailed packet-path, route-entry, and periodic queue/path telemetry for troubleshooting. |

Setting a level enables that level and all higher-severity levels. The initial level is set via `--log-level` and can be updated at runtime without restarting via the [`log` control-pipe command](control-pipe.md#log).

## Zero-Cost Filtering on the Packet Path

The active log level is stored in a single `AtomicU8` and checked before evaluating format arguments. A `debug!` statement on the packet path that is disabled at the current level costs a single relaxed atomic load and comparison with zero string formatting or heap allocation.

## Queue and QUIC Path Telemetry (`debug`)

While the tunnel is up, `masqr` emits periodic telemetry every 2 seconds (`REPORT_EVERY`) at `debug` level (and prints a final session summary at `info` level upon shutdown):

### `queue` Scope

```text
queue  14 pkt / 17.8 KiB in 3 flow(s) · worst wait 8 ms of 100 ms
          told to slow down: 21 marked, 4 dropped · 0 over limit · 96 acks thinned · 0 stale
```

- `worst wait <ms> of <ms>`: Longest packet sojourn time in `PacketQueue` compared against CoDel's current adaptive interval (`4 * tunnel_rtt`).
- `marked` / `dropped`: Packets ECN-marked (`CE`) or dropped by CoDel to signal congestion to inner TCP flows. Non-zero values under heavy upload indicate normal active queue management.
- `over limit`: Packets dropped because total queued bytes reached the hard 2 MiB ceiling.
- `acks thinned`: Redundant pure TCP ACKs removed from backlogged flows.
- `stale`: Packets discarded upon tunnel reconnect because they waited longer than 1 second (`STALE_AFTER`).

### `path` Scope (HTTP/3 Only)

```text
path   rtt 36 ms · cwnd 1.4 MiB · 12 of 48210 pkt lost · 39104 datagram(s) in, 39104 read
```

- `rtt` / `cwnd`: QUIC's smoothed round-trip time and current congestion window in bytes.
- `lost` / `sent`: Outbound QUIC packets lost on the network path vs. total sent since the tunnel opened.
- `datagram(s) in` / `read`: QUIC datagrams received from the endpoint vs. packets read by the inbound pump. A gap between `in` and `read` indicates local UDP/QUIC receive buffer pressure.

## Subsystem Scopes

| Scope | Description |
| ----- | ----------- |
| `warp` | Device registration, credential loading, and automatic device replacement |
| `tunnel` | Tunnel connection lifecycle, carrier fallback, SNI rotation, and IPv6 probing |
| `adapter` | Wintun adapter creation and stale handle waiting |
| `route` | Routing table additions and removals (`+` / `-` prefix logs at `debug`) |
| `dns` | DNS query forwarding, policy rule attribution, and upstream errors |
| `names` | NRPT registry rule installation, verification, and cleanup |
| `link` | Windows network interface change notifications |
| `log` | Runtime log level changes |
| `stop` | Step-by-step shutdown progress |
| `traffic` | Cumulative outbound and inbound packet and byte counters |
| `queue` | Outbound `fq_codel` queue state and congestion signals |
| `path` | QUIC transport path metrics on HTTP/3 tunnels |

## Panic Reporting and Native Faults

`main.rs` installs a custom panic hook that formats any Rust panic as a structured log line before chaining to the standard hook:

```text
ERROR  panic    <message> — at <file>:<line>
```

Kernel or driver faults (such as an access violation, `0xC0000005`) terminate the process directly via the Windows kernel without invoking user-space panic hooks. Parent supervisors should inspect the process exit code and decode unsigned 32-bit `NTSTATUS` values (`0xC0000005`, `0xC0000409`, `0xC0000374`) when logging unexpected terminations.
