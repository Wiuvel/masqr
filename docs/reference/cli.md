# CLI Reference

Every subcommand runs a startup sweep of leftover Windows name-policy rules before doing its own work.

## Subcommands

### `masqr version`

Prints the build version and exits.

### `masqr register`

Loads `--identity <path>` if present; otherwise registers a new WARP device, saves it to disk, and prints the device summary.

### `masqr probe`

Opens a MASQUE tunnel using `--identity`, resolves a test name through it, and exits.

### `masqr up`

Full split-tunnel runtime:

1. Loads `wintun.dll` and creates the Wintun adapter with the identity's `assigned_v4` and `assigned_v6`.
2. Installs any initial `--target <prefix>` routes.
3. Optionally binds the internal policy DNS server at `--dns-listen <addr>`.
4. Opens the control pipe `\\.\pipe\masqr` and starts the self-healing tunnel pump.

### `masqr dns`

Runs the internal policy DNS resolver and `\\.\pipe\masqr` control interface **without** creating a Wintun adapter or opening a MASQUE tunnel. Useful when routing relies solely on split DNS / NRPT (`status` reports `"mode": "dns_only"`).

Requires `--dns-listen <addr>` (or responds over DNS when configured).

### `masqr names`

Releases any Windows NRPT / system name-policy rules left behind by `masqr` and exits immediately. Serves as a standalone recovery command for supervisors.

### `masqr handshake`

Tests each ClientHello strategy (`named`, `no-sni`, `split`, `split-slow`, `fronted`) against the configured endpoint and reports which handshakes succeed.

### `masqr watchdog`

Monitors a supervisor process by `--pid <pid>` and releases `masqr` Windows name-policy rules automatically if that parent process exits before cleanup runs.

## Flags

| Flag | Default | Applies to | Description |
| :--- | :--- | :--- | :--- |
| `--identity <path>` | `identity.json` | `register`, `probe`, `up`, `handshake` | Path to device/lease identity JSON. |
| `--wintun <path>` | beside binary | `up` | Explicit path to `wintun.dll`. |
| `--target <prefix>` | none | `up` | Repeatable CIDR prefix (`ip` or `ip/len`) routed through the adapter at startup. |
| `--dns-listen <addr>` | none | `up`, `dns` | Local `ip:port` for the policy DNS resolver. |
| `--pid <pid>` | none | `watchdog` | Supervisor PID to monitor until exit. |
| `--log-level <level>` | `info` | all | `error`, `warn`, `notice`, `info`, or `debug`. |
| `--handshake <mode>` | `fronted` | `up`, `probe` | `named`, `no-sni`, `split`, `split-slow`, or `fronted`. |
| `--sni <name>` | `www.cloudflare.com` | `up`, `probe`, `handshake` | SNI host(s) used by `fronted` (comma-separated pool supported). |
| `--transport <carrier>` | `auto` | `up`, `probe` | `auto`, `h3`, or `h2`. |
| `--mtu <bytes>` | `1280` | `up` | Wintun adapter MTU (`1280..=9000`). |
