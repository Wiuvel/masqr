# DNS & Windows Names (`names` / `masqr dns`)

`masqr` implements policy-based split-tunnel DNS so routed traffic triggers only for explicitly matched domains without forcing all system DNS through the tunnel.

## Policy Resolver (`dns/server.rs` & `dns/policy.rs`)

- Listens on `--dns-listen <ip:port>` (optional in `masqr up`, primary in `masqr dns`).
- Policies arrive atomically over `\\.\pipe\masqr` via `{"command":"dns", ...}` and replace any prior ruleset in full.
- After every policy install, `masqr` flushes cached Windows NRPT/resolver entries (`names::forget_answers()`) so subsequent lookups use the new rules immediately.
- Answers returned for tunnelled rules install timed `/32` or `/128` leases into `core.leases()`, which a background sweeper removes when their TTL expires (`LEASE_SWEEP`).

## Windows NRPT Takeover & Watchdog Recovery

- Issuing `{"command":"names","claim":true}` points Windows name resolution at `--dns-listen`.
- Every CLI subcommand (`version`, `register`, `probe`, `up`, `dns`, `names`, `handshake`, `watchdog`) sweeps leftover `masqr` name-policy rules on startup.
- For long-lived desktop supervision, `masqr watchdog --pid <supervisor_pid>` watches the parent process and restores Windows DNS/NRPT rules immediately if the parent crashes or is killed.

## Standalone DNS Mode (`masqr dns`)

`masqr dns` runs the DNS resolver and named pipe server without creating a Wintun adapter or opening a MASQUE tunnel:

- `status` reports `"mode": "dns_only"`, `"transport": "direct"`, and `"handshake": "direct"`.
- `routes`, `reconnect`, and `reload` respond harmlessly without adapter side effects.
- `stop` triggers clean shutdown and releases system DNS claims.
