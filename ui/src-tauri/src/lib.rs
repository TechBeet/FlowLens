//! FlowLens UI library root.
//!
//! In production this module exposes:
//! - `run()` — Tauri app builder with state registration
//! - TypeScript bindings generated via ts_rs under feature `typescript`

mod commands;
pub use commands::*;

pub fn invoke_handler() -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    commands::generate_handler()
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_lib_compiles() {
        // Placeholder to ensure lib.rs is valid
    }
}
