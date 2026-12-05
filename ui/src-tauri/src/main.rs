#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod lib;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::Builder::default().build())
        .plugin(tauri_plugin_fs::Builder::default().build())
        .plugin(tauri_plugin_shell::Builder::default().build())
        .plugin(tauri_plugin_opener::Builder::default().build())
        .manage(commands::AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::get_ui_state,
            commands::set_theme,
            commands::list_transactions,
            commands::list_devices,
            commands::start_capture,
            commands::stop_capture,
            commands::replay_transaction,
            commands::rewrite_transaction,
            commands::get_ca_status,
            commands::generate_ca,
            commands::install_ca,
            commands::get_domain_policy,
            commands::toggle_domain_decrypt,
            commands::add_domain_rule,
            commands::remove_domain_rule,
            commands::list_filter_rules,
            commands::add_filter_rule,
            commands::update_filter_rule,
            commands::remove_filter_rule,
            commands::toggle_filter_rule,
            commands::export_har,
            commands::import_har,
            commands::import_saz,
            commands::search_transactions,
            commands::get_traffic_stats,
            commands::get_session_detail,
            commands::list_auto_respond_rules,
            commands::add_auto_respond_rule,
            commands::remove_auto_respond_rule,
            commands::toggle_auto_respond_rule,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
