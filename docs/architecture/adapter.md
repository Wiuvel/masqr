# Virtual Adapter and Route Synchronisation

This document covers the Wintun virtual network adapter, its IP configuration, Windows IP Helper route management, and the ordered shutdown sequence required by the kernel driver.

Implementation modules: `src/tun/mod.rs`, `src/tun/sys.rs`, `src/tun/outside.rs`.

## Adapter Configuration

`masqr` creates a single Wintun adapter named `masqr` with a default MTU of **1280 bytes** (matching Cloudflare's official WARP client and the IPv6 minimum link MTU). The adapter is configured with the exact inside IPv4 (`/32`) and IPv6 (`/128`) addresses assigned to the device during WARP registration, with Duplicate Address Detection (DAD) state set to `IpDadStatePreferred` so sockets can bind immediately without waiting out tentative address checks.

No default route is installed on the adapter. Only prefixes explicitly requested by the supervisor or leased through the DNS forwarder are routed to the adapter interface. Because Windows selects the adapter's assigned address as the source IP for any connection matching those routes, outbound packets arrive from the OS kernel with the exact source address Cloudflare expects, eliminating any need for user-space NAT or packet header rewriting.

## Process-Bound Ownership and Deterministic GUID

The Wintun adapter handle is owned by the `masqr` process. When the adapter handle is closed (or when the process terminates), Windows automatically removes the virtual network interface and deletes all IP addresses and routing table rows bound to its `InterfaceLuid`.

Wintun derives the adapter's device GUID deterministically from its name using `md5("wintun" + name)` (`{90D868D8-6AD7-F602-7322-B275D3ECB2E4}` for `"masqr"`). Reusing a deterministic GUID prevents Windows from creating a new "Unidentified network" profile on every launch and allows parent supervisors to identify and clean up orphaned tunnel adapters regardless of OS display-language localisation.

### Handling `ERROR_ALREADY_EXISTS` on Rapid Restarts

When `masqr` exits and is restarted immediately, `WintunCreateAdapter` can return `ERROR_ALREADY_EXISTS` (error 183) for two reasons:

1. **Asynchronous PnP Removal**: When the previous process closed its handle, Windows PnP began removing the kernel device node asynchronously. `create_waiting` polls every `NAME_RELEASE_POLL` (200 ms) up to `NAME_RELEASE_BUDGET` (12 s) until the removal finishes.
2. **Residual Device Node**: If the adapter name remains held after 2 seconds (10 poll attempts), `Adapter::create` invokes `WintunOpenAdapter` followed by `WintunCloseAdapter` to release any stale device node left behind by an unclean exit before continuing to poll.

All other creation errors (such as `ERROR_ACCESS_DENIED` when running without Administrator privileges) fail immediately without polling.

## Differential Route Synchronisation (`tun::Routes`)

Routing is managed through `CreateIpForwardEntry2` and `DeleteIpForwardEntry2` in `windows-sys`. `Routes::apply` takes the complete desired set of `(IpAddr, u8)` prefixes and computes the differential against the currently installed set:

- **Removals Preceding Additions**: Obsolete prefixes are removed before new prefixes are added, ensuring overlapping prefix updates never leave duplicate entries in the forwarding table.
- **Fault Isolation**: If Windows rejects an individual route addition or removal, `Routes::apply` continues processing the remaining prefixes, updates its internal tracking set to reflect the exact kernel state, and returns the first encountered error after completing the pass.
- **Unified Route Union**: `core::Core` maintains the installed set as the union of static prefixes (`asked`) and active DNS leases (`leases`). IPv6 prefixes are filtered out of the union unless the supervisor enabled IPv6 and the tunnel passed the live IPv6 carriage probe.

## Session Splitting (`Reader` and `Writer`)

Wintun permits at most one concurrent reader and one concurrent writer on a session ring (`RING_CAPACITY = 4 MiB` per direction). `Session::split` enforces this invariant at the type level by consuming the `Session` and returning a single `Reader` (moved to a dedicated blocking OS thread) and a single `Writer` (held by the asynchronous inbound tunnel task).

## Ordered Shutdown Protocol

Terminating a Wintun session while another thread is actively calling `WintunReceivePacket` causes an immediate kernel/driver access violation (`0xC0000005`). Simply calling `WintunEndSession` to wake a blocked reader thread is unsafe because the reader thread may be between `WaitForSingleObject` and `WintunReceivePacket`.

To guarantee crash-free teardown under load, `Session` creates a manual-reset Windows event (`quit`) alongside Wintun's `read_event`. The reader thread waits on both handles simultaneously:

```rust
let waiting = [self.session.read_event, self.session.quit];
let woke = unsafe { WaitForMultipleObjects(2, waiting.as_ptr(), 0, WAIT_FOREVER) };
if woke != WAIT_OBJECT_0 {
    return None;
}
```

When `masqr` stops, it executes the following strict sequence:

```text
1. Release the NRPT DNS rule           Restore normal system DNS resolution before stopping the listener
2. Drop the interface-change watcher   Prevent late OS callbacks from referencing a stopping core
3. Call writer.stop_reading()          Signal the manual-reset quit event without touching Wintun
4. Wait on reader_left channel (2 s)   Confirm the reader thread has exited WintunReceivePacket
5. Call writer.close()                 Invoke WintunEndSession once with zero active threads in the driver
6. Drop Adapter                        Invoke WintunCloseAdapter, removing the interface and all routes
```

If the reader thread does not exit within `READER_HANDOVER` (2 seconds), `masqr` exits the process cleanly without calling `WintunEndSession`, allowing the Windows kernel to reclaim the process handles safely after all user threads have terminated.
