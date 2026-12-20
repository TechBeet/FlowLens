//! Build script for the `flowlens-driver` crate.
//!
//! [`wdk_build::configure_wdk_binary_build`] turns the package's
//! `[package.metadata.wdk.driver-model]` section into the linker settings a
//! kernel-mode cdylib needs (`/DRIVER`, WDK `Lib` search paths, static CRT
//! verification). It locates the WDK through the `WDKContentRoot` /
//! `Version_Number` environment variables or the `KitsRoot10` registry key.
//!
//! The WFP filter-engine entry points (`FwpsCalloutRegister0`, ...) live in
//! `fwpkclnt.lib`, which is not part of wdk-build's default library set, so
//! it is added explicitly.

fn main() -> Result<(), wdk_build::ConfigError> {
    wdk_build::configure_wdk_binary_build()?;
    println!("cargo:rustc-link-lib=fwpkclnt");
    Ok(())
}
