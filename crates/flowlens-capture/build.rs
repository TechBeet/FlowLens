//! Build script for `flowlens-capture`.
//!
//! Two jobs:
//!
//! 1. Npcap import libraries — the `pcap` dependency links against Npcap's
//!    import libraries (`wpcap.lib` and `Packet.lib`) on Windows. Those import
//!    libraries are vendored in the repository at `wpdlib/`, but the linker
//!    only finds them if we emit the corresponding search path. Emitting it
//!    here (instead of relying on a machine-specific `.cargo/config.toml`)
//!    keeps `cargo test` / `cargo build` working on any checkout.
//!
//! 2. WinDivert runtime files — with the `windivert` feature, the
//!    `windivert-sys` crate (vendored) compiles `WinDivert.dll` into *its*
//!    build `OUT_DIR`, and the linker records the import against that path.
//!    The Windows loader does **not** search build `OUT_DIR`s at run time,
//!    so the final executable fails to start with
//!    `STATUS_DLL_NOT_FOUND` (0xC0000135) unless `WinDivert.dll` sits next
//!    to the executable. We copy the artifacts produced by `windivert-sys`
//!    into the profile output directory (`target/<profile>/`) here.
//!
//!    Note: the vendored build produces `WinDivert.dll`/`WinDivert.lib`
//!    only; the kernel driver `WinDivert64.sys` is *not* built from source
//!    (it requires the WDK). The driver file must be supplied separately
//!    (official WinDivert release) and placed next to the executable, or
//!    installed as a service via the `.inf`.
fn main() {
    // Re-run only when the build script itself changes.
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is always set by cargo");
    let wpdlib = std::path::Path::new(&manifest_dir).join("../../wpdlib");

    if wpdlib.join("wpcap.lib").exists() {
        println!("cargo:rustc-link-search=native={}", wpdlib.display());
        println!("cargo:rustc-link-lib=wpcap");
        println!("cargo:rustc-link-lib=Packet");
    } else {
        // The SDK is not vendored in this checkout; Npcap may still be
        // discovered through the system library search path.
        println!(
            "cargo:warning=wpdlib/wpcap.lib not found at {}; relying on the system Npcap SDK",
            wpdlib.display()
        );
    }

    // `windivert-sys` compiled WinDivert.dll into its own OUT_DIR. Locate
    // that directory and copy the runtime artifacts next to the final
    // executable (the profile directory that contains the build outputs).
    if std::env::var("CARGO_FEATURE_WINDIVERT").is_ok() {
        copy_windivert_runtime_files();
    }
}

/// Locate `windivert-sys`'s OUT_DIR under the shared target directory and
/// copy the WinDivert runtime files into the profile output directory so the
/// loader can find them next to the final executable.
fn copy_windivert_runtime_files() {
    // Resolve the profile output directory (`target/<profile>/`) from OUT_DIR,
    // whose layout is always `<target>/<profile>/build/<pkg>-<hash>/out`.
    // (CARGO_TARGET_DIR / CARGO_PROFILE are not reliably set for build
    // scripts, so resolve from OUT_DIR instead.)
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is always set by cargo");
    let out_path = std::path::Path::new(&out_dir);
    // out -> <pkg>-<hash> -> build -> <profile> -> <target>
    let pkg_hash_dir = out_path.parent();
    let build_dir = pkg_hash_dir.and_then(|p| p.parent());
    let Some(build_dir) = build_dir else {
        println!("cargo:warning=flowlens-capture: unexpected OUT_DIR layout; skipping WinDivert.dll copy");
        return;
    };
    let Some(profile_dir) = build_dir.parent() else {
        println!("cargo:warning=flowlens-capture: unexpected OUT_DIR layout; skipping WinDivert.dll copy");
        return;
    };
    let _ = profile_dir; // silence unused warning while iterating below

    let mut copied = 0usize;
    // `build_dir` is `target/<profile>/build`, which is where windivert-sys
    // keeps its per-hash OUT_DIRs (`windivert-sys/<hash>/out`).
    let sys_build_root = build_dir;
    let read_dir = match std::fs::read_dir(&sys_build_root) {
        Ok(d) => d,
        Err(_) => {
            println!("cargo:warning=windivert-sys build output not found under {}; skipping WinDivert.dll copy", sys_build_root.display());
            return;
        }
    };

    for entry in read_dir.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        // windivert-sys/<hash>/out — the crate's OUT_DIRs live one level
        // below `windivert-sys`; there can be several stale hashes, the
        // newest simply overwrites on each copy.
        if name != "windivert-sys" {
            continue;
        }
        let hash_dirs = match std::fs::read_dir(entry.path()) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for hash_dir in hash_dirs.flatten() {
            let out = hash_dir.path().join("out");
            println!("cargo:warning=flowlens-capture: probing {}", out.display());
            for artifact in ["WinDivert.dll", "WinDivert.lib"] {
                let src = out.join(artifact);
                if !src.exists() {
                    continue;
                }
                let dst = profile_dir.join(artifact);
                match std::fs::copy(&src, &dst) {
                    Ok(_) => {
                        copied += 1;
                        println!("cargo:warning=flowlens-capture: copied {} -> {}", src.display(), dst.display());
                    }
                    Err(e) => {
                        println!("cargo:warning=failed to copy {}: {e}", src.display());
                    }
                }
            }
        }
    }

    if copied == 0 {
        println!("cargo:warning=windivert-sys output contained no WinDivert.dll; is the vendored build enabled?");
    }
}
