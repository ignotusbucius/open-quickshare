use tauri::AppHandle;

use crate::store;

/// Experimental: join the phone's network on a second Wi-Fi interface, so the
/// computer stays on its own network. Turning it on makes the interface right
/// away, which asks for the administrator password. An error is a short code
/// the window translates (`card`, `helper`, `refused`, `failed`, `no_wifi`).
#[tauri::command]
pub async fn set_keep_wifi(app: AppHandle, enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    rqs_lib::hdl::set_keep_wifi(enabled)
        .await
        .map_err(|e| e.code().to_string())?;
    #[cfg(not(target_os = "linux"))]
    if enabled {
        return Err("helper".into());
    }
    store::set_keep_wifi(&app, enabled);
    Ok(())
}
