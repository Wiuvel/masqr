# Documentation Index

Technical documentation for the `masqr` tunnel engine, covering system architecture, transport protocols, DNS-driven routing, operational guides, and wire specifications. Begin with the [Architecture Overview](architecture/overview.md) for a high-level model of the system.

## Architecture

- [Overview](architecture/overview.md): Core architectural model, module responsibilities, concurrency layout, and startup/shutdown sequences.
- [Tunnel Transport](architecture/tunnel.md): Device enrolment, mutual TLS authentication, `CONNECT-IP` over HTTP/3 and HTTP/2, carrier-aware SNI fallback, `fq_codel` packet queueing, and health supervision.
- [Virtual Adapter](architecture/adapter.md): Wintun lifecycle, deterministic GUIDs, IP Helper route synchronisation, stale adapter reclamation, and the thread-safe shutdown sequence.
- [DNS Forwarder](architecture/dns.md): Policy evaluation, process attribution, route leases, and plain UDP/TCP and DoH upstream clients.
- [System Name Resolution](architecture/names.md): Windows Name Resolution Policy Table (NRPT) integration, end-to-end verification probes, and crash recovery.

## Reference

- [Command Line Interface](reference/cli.md): Commands, flags, diagnostic workflows, and exit codes.
- [Control Pipe Protocol](reference/control-pipe.md): Line-delimited JSON RPC specification over `\\.\pipe\masqr`, security descriptors, and request/response schemas.
- [Identity Specification](reference/identity.md): Schema and lifecycle of `identity.json`.
- [Structured Logging](reference/logging.md): Output format, severity levels, subsystem scopes, and queue/path telemetry fields.

## Guides

- [Building](guide/building.md): Toolchain requirements, release profile settings, and pre-commit verification checks.
- [Running & Supervision](guide/running.md): Runtime prerequisites, system state modifications, and best practices for parent process supervisors.
- [Testing](guide/testing.md): Unit, protocol, and OS integration test suites.

## Design

- [Architectural Decisions](design/decisions.md): Key engineering trade-offs and the alternatives evaluated for each.
- [Design Scope & Boundaries](design/limits.md): Intentional architectural boundaries of a routing-table split tunnel.

## Documentation Conventions

- **Source and Rustdoc Integration**: Module-level docstrings (`cargo doc --no-deps --open`) document internal invariants near the code, while `docs/` explains cross-cutting interactions and wire contracts.
- **Stable Code References**: References to implementation files name the module path and symbol (for example, `src/dns/policy.rs`, `Policy::decide`) rather than line numbers.
- **Current-State Accuracy**: All documents describe the active implementation as shipped in the current release.
