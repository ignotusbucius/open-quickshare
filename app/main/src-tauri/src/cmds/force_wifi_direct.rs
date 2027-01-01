use tauri::AppHandle;

use crate::AppState;

/// Nothing if this system has no direct links, and so no such setting.
#[tauri::command]
pub fn get_force_wifi_direct(app_handle: AppHandle) -> Option<bool> {
    crate::store::get_force_wifi_direct(&app_handle)
}

/// "Always use Wi-Fi Direct". Stored here rather than by the frontend, so that
/// what is stored and what is in force can't differ.
#[tauri::command]
pub fn set_force_wifi_direct(
    enabled: bool,
    app_handle: AppHandle,
    state: tauri::State<'_, AppState>,
) {
    info!("set_force_wifi_direct: {enabled}");

    crate::store::set_force_wifi_direct(&app_handle, enabled);
    state.rqs.lock().unwrap().set_force_wifi_direct(enabled);
}
