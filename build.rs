// Project:   hyperi-agent
// File:      build.rs
// Purpose:   Embeds the Windows version resource in hyperi-agent.exe
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Gives the Windows build a version resource, so Windows Installer, Explorer and inventory
//! tools read the release version from the exe.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // Windows builds are native, so the host's cfg is the target's.
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        // FileVersion and ProductVersion come from CARGO_PKG_VERSION.
        let compiled = winresource::WindowsResource::new()
            .set("ProductName", "HyperI Agent")
            .set("FileDescription", "HyperI Agent")
            .set("CompanyName", "HYPERI PTY LIMITED")
            .set("LegalCopyright", "(c) 2026 HYPERI PTY LIMITED")
            .compile();
        if let Err(e) = compiled {
            println!("cargo::error=the Windows version resource did not compile: {e}");
        }
    }
}
