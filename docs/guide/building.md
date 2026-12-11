# Building from Source

```powershell
cargo build --release --locked
```

The compiled executable is written to `target\x86_64-pc-windows-msvc\release\masqr.exe`.

## Toolchain and Target Pinning

Reproducible builds rely on two repository configuration files:

- **`rust-toolchain.toml`**: Pins the Rust compiler version (`1.95.0`) and required components (`clippy`, `rustfmt`). Building with `rustup` ensures the exact compiler version is used automatically.
- **`.cargo/config.toml`**: Pins the target triple to `x86_64-pc-windows-msvc`.

Verify the build environment and output version with:

```powershell
rustc --version
cargo build --release --locked
.\target\x86_64-pc-windows-msvc\release\masqr.exe version
```

## Release Profile Configuration

`Cargo.toml` configures the release profile for maximum runtime throughput and minimal binary size:

```toml
[profile.release]
opt-level = 3
lto = true
codegen-units = 1
strip = true
```

Full link-time optimisation (`lto = true`) with a single codegen unit enables cross-crate inlining across the packet path, and symbol stripping keeps the shipped executable compact.

## External Runtime Dependency (`wintun.dll`)

`wintun.dll` is a signed redistributable binary provided by the WireGuard project and is loaded dynamically at runtime via `LoadLibraryExW` (`LOAD_WITH_ALTERED_SEARCH_PATH`). Place the `x86_64` build of `wintun.dll` in the same directory as `masqr.exe` or pass its path via `--wintun`.

## Pre-Commit Verification Suite

Before submitting changes or packaging a release binary, run the complete verification suite:

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

All targets must pass `clippy` with `-D warnings` and `cargo doc --no-deps` with zero broken intra-doc links.

## Common Build Troubleshooting

| Symptom | Resolution |
| ------- | ---------- |
| Unresolved Win32 symbol during linking | Enable the corresponding `Win32_*` feature flag on the `windows-sys` dependency in `Cargo.toml`. |
| `rustls` panics with "no crypto provider installed" | Ensure `rustls::crypto::ring::default_provider().install_default()` is called before constructing any TLS configuration. |
| `wintun.dll could not be loaded` at runtime | Place the 64-bit `wintun.dll` beside `masqr.exe` or specify its path with `--wintun <path>`. |
