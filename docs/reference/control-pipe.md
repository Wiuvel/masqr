# Control Pipe Reference

`masqr up` and `masqr dns` expose a Windows named pipe at:

```text
\\.\pipe\masqr
```

Security descriptor restricts access to Administrators and `SYSTEM`. Each request and response is a single newline-delimited JSON object (`\n`).

Success replies include `"ok": true`; failures include `"ok": false` and `"error": "<message>"`.

## Commands

### `status`

```json
{"command":"status"}
```

Returns current tunnel state, active transport/handshake/SNI, transport stage timings (`stages`), live QUIC/H2 path metrics (`path`), installed `routes`, `traffic` byte/packet counters, DNS stats, active route lease count, and IPv6 support state.

In `masqr dns` mode (`dns_only`), `tunnel` reports:

```json
{
  "state": "up",
  "mode": "dns_only",
  "transport": "direct",
  "handshake": "direct"
}
```

### `routes`

Replaces the statically routed CIDR set on the Wintun adapter:

```json
{"command":"routes","set":["104.16.0.0/12"],"ipv6":false}
```

Reply:

```json
{"ok":true,"added":["104.16.0.0/12"],"removed":[]}
```

In `dns_only` mode, returns empty `added` and `removed` arrays without failing.

### `dns`

Replaces the live DNS policy rules and upstream resolvers, then invalidates cached system DNS answers so new rules apply immediately:

```json
{"command":"dns","rules":[...],"resolvers":[...]}
```

Reply:

```json
{"ok":true,"rules":2,"resolvers":2,"tunnelled":1}
```

### `names`

Claims (`true`) or releases (`false`) Windows NRPT / machine name resolution against `--dns-listen`:

```json
{"command":"names","claim":true}
```

If DNS is not listening (`--dns-listen` omitted), `claim: true` returns `"ok": false`.

### `sni`

Updates the SNI fronting hostname (or comma-separated / array candidate pool) and unparks transport selection:

```json
{"command":"sni","name":"www.cloudflare.com","candidates":["www.cloudflare.com","cdn.jsdelivr.net"],"strict":false}
```

### `handshake`

Switches the active ClientHello strategy (`named`, `no-sni`, `split`, `split-slow`, `fronted`) for subsequent tunnels:

```json
{"command":"handshake","mode":"fronted","sni":"www.cloudflare.com"}
```

Refuses `split` / `split-slow` when transport is locked to `h3`.

### `transport`

Switches transport carrier (`auto`, `h3`, `h2`) for subsequent tunnels:

```json
{"command":"transport","mode":"auto"}
```

### `log`

Adjusts the live log verbosity (`error`, `warn`, `notice`, `info`, `debug`):

```json
{"command":"log","level":"debug"}
```

### `reload`

Re-reads the identity JSON file from disk (`--identity`) without calling an upstream registration API:

```json
{"command":"reload"}
```

Reply (active tunnel):

```json
{
  "ok": true,
  "reloaded": true,
  "same_addresses": true,
  "restart_required": false,
  "endpoint": "198.51.100.10:443",
  "license": "masque"
}
```

When `same_addresses` is `true` (`assigned_v4` and `assigned_v6` are unchanged), `masqr` immediately triggers an in-place tunnel reconnect against the newly loaded identity/lease/endpoint. When `same_addresses` is `false`, `restart_required` is `true` so the supervisor knows to restart `masqr up` to re-address the Wintun interface.

### `reconnect`

Drops the active MASQUE connection and immediately opens a fresh one while keeping the adapter and routes intact:

```json
{"command":"reconnect"}
```

### `stop`

Stops the engine (or DNS-only loop), releases adapter/name state, and exits cleanly:

```json
{"command":"stop"}
```
