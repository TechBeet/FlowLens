#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod lib;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::Builder::default().build())
        .plugin(tauri_plugin_fs::Builder::default().build())
        .plugin(tauri_plugin_shell::Builder::default().build())
        .plugin(tauri_plugin_opener::Builder::default().build())
        .invoke_handler(tauri::generate_handler![commands::get_ui_state, commands::set_theme, commands::list_transactions])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}