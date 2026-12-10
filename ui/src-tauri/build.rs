fn main() {
    tauri_build::build();

    // Copy the bundled WinDivert kernel driver next to the final executable so
    // the WinDivert DLL can find it at load time (it searches the exe's own
    // directory for WinDivert64.sys) and so `install_driver` can register the
    // service against it. In packaged builds the driver ships via
    // tauri.conf.json `bundle.resources` instead.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is always set by cargo");
    let driver_src = std::path::Path::new(&manifest_dir).join("resources/driver/WinDivert64.sys");
    if !driver_src.exists() {
        println!("cargo:warning=resources/driver/WinDivert64.sys not found; skipping driver copy");
        return;
    }
    // Resolve the profile output directory (`target/<profile>/`) from OUT_DIR,
    // whose layout is `<target>/<profile>/build/<pkg>-<hash>/out` — the
    // profile dir is four parents above OUT_DIR.
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is always set by cargo");
    let out_path = std::path::Path::new(&out_dir);
    let Some(profile_dir) = out_path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
    else {
        println!("cargo:warning=unexpected OUT_DIR layout; skipping WinDivert64.sys copy");
        return;
    };
    let dst = profile_dir.join("WinDivert64.sys");
    match std::fs::copy(&driver_src, &dst) {
        Ok(_) => {}
        Err(e) => println!("cargo:warning=failed to copy WinDivert64.sys: {e}"),
    }
}
