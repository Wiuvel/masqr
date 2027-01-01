# Identity Format

`masqr` reads and writes its device credentials as a JSON file (`--identity`, default `identity.json`). Two modes share the same schema:

1. **Standard WARP identity**: created by `masqr register` or auto-registered on first startup.
2. **Custom MASQUE lease identity**: written by an external client/control plane, identified by `license: "masque"` (or legacy `"multi-plus"`) or a token containing `.` (`access_token`).

## Fields

| Field | Required | Description |
| :--- | :--- | :--- |
| `device_id` | Yes | Device identifier presented to the endpoint or stored for telemetry. |
| `access_token` | Yes | Bearer credential or custom MASQUE session token. For leased MASQUE servers (`x-masque-lease`), carries the signed lease payload when connecting. |
| `license` | No | `""` for standard WARP, or `"masque"` (`"multi-plus"`) for custom MASQUE servers. |
| `private_key_sec1` | Yes | PEM-encoded EC P-256 private key (SEC1 / PKCS#8). Used for TLS mutual auth / QUIC keypair setup with the MASQUE endpoint. |
| `endpoint_public_key_pem` | Yes | PEM-encoded EC P-256 public key of the endpoint (custom MASQUE server or Cloudflare WARP pin). |
| `assigned_v4` | Yes | Tunnel inside IPv4 address assigned to the Wintun adapter (`/32`). |
| `assigned_v6` | Yes | Tunnel inside IPv6 address assigned to the Wintun adapter (`/128`). |
| `endpoint_v4` | Yes | Primary HTTP/3 endpoint (`ip` defaulting to `:443`, or `ip:port`). |
| `endpoint_h2_v4` | Yes | HTTP/2 fallback endpoint (`ip` defaulting to `:443`, or `ip:port`). |
| `endpoint_v6` | No | Optional IPv6 endpoint (`ip` or `ip:port`). |

## Refresh vs Hot-Reload

- **Standard WARP (`license` not `"masque"` / `"multi-plus"` and `!access_token.contains('.')`)**: when the upstream endpoint returns a client error (`4xx`), `Enrolment::refresh` rate-limits re-registration to once every 10 minutes (`MIN_INTERVAL = 600s`), calls the Cloudflare registration API, saves the new file, and retries.
- **Custom MASQUE (`license` is `"masque"` / `"multi-plus"` or `access_token` contains `.`)**: `Enrolment` never calls Cloudflare's registration API. Both automatic `Enrolment::refresh` and the pipe `{"command":"reload"}` command re-read `identity.json` from disk so externally refreshed leases, keys, or endpoint IPs take effect without tearing down the Wintun adapter (provided `assigned_v4` / `assigned_v6` remain unchanged).
