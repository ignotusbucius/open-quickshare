use std::path::PathBuf;

use tauri::AppHandle;
use tauri_plugin_autostart::ManagerExt;

use crate::integration::{flatpak_id, host_base_dir, Launcher};

/// Start at login, on or off.
///
/// The autostart plugin writes an entry that runs the current executable,
/// into the XDG config directory. Both are wrong inside a Flatpak: the path
/// is one inside the sandbox and the directory is the app's private one. So
/// there the entry is written here, into the session's own autostart
/// directory, and runs `flatpak run <id>`.
#[tauri::command]
pub fn set_autostart(app: AppHandle, enabled: bool) -> Result<(), String> {
    let Some(id) = flatpak_id() else {
        let manager = app.autolaunch();
        return if enabled {
            manager.enable()
        } else {
            manager.disable()
        }
        .map_err(|e| e.to_string());
    };

    let path = flatpak_autostart_file(&id).ok_or("no home directory")?;
    if !enabled {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    let entry = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Open QuickShare\n\
         Icon={id}\n\
         Exec={}\n\
         X-Flatpak={id}\n",
        Launcher::Flatpak(id.clone()).desktop_exec(),
    );
    if std::fs::read_to_string(&path).is_ok_and(|existing| existing == entry) {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, entry).map_err(|e| e.to_string())
}

fn flatpak_autostart_file(id: &str) -> Option<PathBuf> {
    Some(host_base_dir("XDG_CONFIG_HOME", ".config")?.join(format!("autostart/{id}.desktop")))
}
