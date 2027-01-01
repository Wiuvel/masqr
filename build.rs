//! Embed Windows version metadata into `masqr.exe`.
//! Checks `CARGO_CFG_TARGET_OS` (not `#[cfg(windows)]`) so cross-compiling for
//! Android from a Windows host is a clean no-op.

#[cfg(windows)]
fn find_sdk_toolkit() -> Option<std::path::PathBuf> {
    let bin = std::path::PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<std::path::PathBuf> = std::fs::read_dir(&bin)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("10."))
        })
        .collect();
    versions.sort();
    versions
        .into_iter()
        .rev()
        .map(|p| p.join("x64"))
        .find(|p| p.join("rc.exe").exists())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set("CompanyName", "Wiuvel");
        res.set("ProductName", "masqr");
        res.set("FileDescription", env!("CARGO_PKG_DESCRIPTION"));
        res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
        res.set("FileVersion", env!("CARGO_PKG_VERSION"));
        res.set("OriginalFilename", "masqr.exe");
        res.set("LegalCopyright", "Copyright (c) 2026 Wiuvel");
        if let Some(toolkit) = find_sdk_toolkit() {
            res.set_toolkit_path(&toolkit.to_string_lossy());
        }
        res.compile()
            .expect("failed to compile the Windows resource — install the Windows SDK so rc.exe is available");
    }
}
