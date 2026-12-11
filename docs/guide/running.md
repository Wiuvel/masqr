# Running `masqr`

## Prerequisites

- Windows 10/11 (Administrator privileges required to create the Wintun adapter and configure NRPT rules).
- `wintun.dll` matching the binary architecture (`x64`), located beside `masqr.exe` or specified via `--wintun`.

## Interactive Quick Start

1. Register or prepare `identity.json`:

   ```powershell
   .\masqr.exe register --identity .\identity.json
   ```

2. Verify ClientHello reachability against your endpoint:

   ```powershell
   .\masqr.exe handshake --identity .\identity.json --sni www.cloudflare.com
   ```

3. Start the split-tunnel core with local policy DNS:

   ```powershell
   .\masqr.exe up --identity .\identity.json --dns-listen 127.0.0.1:5354 --log-level info
   ```

4. To run policy DNS without a tunnel adapter:

   ```powershell
   .\masqr.exe dns --dns-listen 127.0.0.1:5354
   ```

## Supervisor Recovery

- Launch a sibling watchdog when supervising `masqr up` / `masqr dns` from an Electron/service host so unexpected supervisor termination still releases Windows DNS takeover:

  ```powershell
  .\masqr.exe watchdog --pid <SUPERVISOR_PID>
  ```

- If a process was terminated forcefully during development, clean up leftover NRPT rules manually with:

  ```powershell
  .\masqr.exe names
  ```

## Live MASQUE Lease Reload

When an external supervisor refreshes `identity.json` (for example after rotating a lease token or switching MASQUE server IPs), issue:

```json
{"command":"reload"}
```

over `\\.\pipe\masqr`. If `same_addresses` is `true`, the running core keeps the Wintun interface untouched and immediately opens a fresh MASQUE tunnel using the new credentials and endpoint.
