#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(flowlens_ui_backend::AppState::new())
        .invoke_handler(flowlens_ui_backend::invoke_handler())
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
