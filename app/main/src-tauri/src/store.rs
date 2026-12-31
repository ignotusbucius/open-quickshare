use std::{path::PathBuf, sync::Arc, time::Duration};

use rqs_lib::Visibility;
use tauri::{AppHandle, Emitter, Runtime, Wry};
use tauri_plugin_store::{Store, StoreExt};

fn _get_store(app_handle: &AppHandle) -> Arc<Store<Wry>> {
    app_handle
        .store_builder(".settings.json")
        // Saves within `set`: a delayed save could start just as we exit, and
        // cut short it leaves the file empty.
        .auto_save(Duration::ZERO)
        .build()
        .unwrap()
}

/// Waits for a save under way, e.g. from the frontend. To be called before
/// exiting other than through Tauri, which does it by itself.
pub fn flush(app_handle: &AppHandle) {
    if let Err(e) = _get_store(app_handle).save() {
        warn!("couldn't save the settings: {e}");
    }
}

pub fn init_default(app_handle: &AppHandle) {
    let store = _get_store(app_handle);

    if !store.has("autostart") {
        store.set("autostart", true);
    }

    if !store.has("realclose") {
        store.set("realclose", false);
    }

    if !store.has("visibility") {
        store.set("visibility", Visibility::Visible as u8);
    }

    if !store.has("startminimized") {
        store.set("startminimized", false);
    }

    if !store.has("filemanager_menu") {
        store.set("filemanager_menu", true);
    }
}

pub fn get_file_manager_menu(app_handle: &AppHandle) -> bool {
    _get_store(app_handle)
        .get("filemanager_menu")
        .and_then(|json| json.as_bool())
        .unwrap_or(true)
}

pub fn set_file_manager_menu(app_handle: &AppHandle, enabled: bool) {
    _get_store(app_handle).set("filemanager_menu", enabled);
}

pub fn get_realclose(app_handle: &AppHandle) -> bool {
    let store = _get_store(app_handle);

    store
        .get("realclose")
        .and_then(|json| json.as_bool())
        .unwrap_or_default()
}

pub fn get_port(app_handle: &AppHandle) -> Option<u32> {
    let store = _get_store(app_handle);

    store
        .get("port")
        .and_then(|json| json.as_u64().map(|v| v as u32))
}

/// Interface names and/or IPv4 addresses the receiver should listen on
/// (`"bind": ["wlan0"]` or `"bind": "192.168.1.5"`). Empty = every interface.
pub fn get_bind(app_handle: &AppHandle) -> Vec<String> {
    let store = _get_store(app_handle);

    match store.get("bind") {
        Some(serde_json::Value::String(s)) => vec![s],
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

pub fn get_visibility(app_handle: &AppHandle) -> Visibility {
    let store = _get_store(app_handle);

    store
        .get("visibility")
        .and_then(|json| json.as_u64().map(Visibility::from_raw_value))
        .unwrap_or(Visibility::Visible)
}

pub fn set_visibility(app_handle: &AppHandle, v: Visibility) -> Result<(), anyhow::Error> {
    let store = _get_store(app_handle);

    store.set("visibility", v as u8);
    app_handle.emit("visibility_updated", ())?;

    Ok(())
}

pub fn get_device_name(app_handle: &AppHandle) -> Option<String> {
    let store = _get_store(app_handle);

    store
        .get("device_name")
        .and_then(|json| json.as_str().map(String::from))
        .filter(|s| !s.trim().is_empty())
}

/// The id phones recognise this device by. Picked at random on the first start
/// and kept from then on; "Reset" in Settings removes it, so the next start
/// picks a new one.
pub fn get_or_create_device_id(app_handle: &AppHandle) -> [u8; 4] {
    device_id_from(&_get_store(app_handle))
}

fn device_id_from<R: Runtime>(store: &Store<R>) -> [u8; 4] {
    if let Some(id) = store
        .get("device_id")
        .and_then(|json| json.as_str().and_then(parse_device_id))
    {
        return id;
    }

    let id = rqs_lib::utils::gen_endpoint_id();
    store.set("device_id", String::from_utf8_lossy(&id));
    if let Err(e) = store.save() {
        warn!("couldn't save the device id, the next start will pick another: {e}");
    }
    id
}

/// Exactly four ASCII letters or digits; the settings file can be hand-edited.
fn parse_device_id(id: &str) -> Option<[u8; 4]> {
    let id: [u8; 4] = id.as_bytes().try_into().ok()?;
    id.iter().all(u8::is_ascii_alphanumeric).then_some(id)
}

pub fn get_download_path(app_handle: &AppHandle) -> Option<PathBuf> {
    let store = _get_store(app_handle);

    store
        .get("download_path")
        .and_then(|json| json.as_str().map(PathBuf::from))
}

/// The language picked in Settings: a tag such as "de", or "system".
pub fn get_language(app_handle: &AppHandle) -> Option<String> {
    _get_store(app_handle)
        .get("language")
        .and_then(|json| json.as_str().map(String::from))
}

pub fn get_logging_level(app_handle: &AppHandle) -> Option<String> {
    let store = _get_store(app_handle);

    store
        .get("debug_level")
        .and_then(|json| json.as_str().map(String::from))
}

pub fn get_startminimized(app_handle: &AppHandle) -> bool {
    let store = _get_store(app_handle);

    store
        .get("startminimized")
        .and_then(|json| json.as_bool())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_well_formed_device_id_is_reused() {
        assert_eq!(parse_device_id("aB12"), Some(*b"aB12"));
        for bad in ["", "abc", "abcde", "ab-1", "é12"] {
            assert_eq!(parse_device_id(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_device_id_survives_restarts_until_reset() {
        let path = std::env::temp_dir().join(format!("oqs-device-id-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        // Each start is an app of its own, which reads the file afresh.
        let start = |reset_afterwards: bool| {
            let app = tauri::test::mock_builder()
                .plugin(tauri_plugin_store::Builder::new().build())
                .build(tauri::test::mock_context(tauri::test::noop_assets()))
                .unwrap();
            let store = app.store_builder(&path).build().unwrap();
            let id = device_id_from(&store);
            if reset_afterwards {
                store.delete("device_id");
                store.save().unwrap();
            }
            id
        };

        let first = start(false);
        assert_eq!(start(true), first);
        let second = start(false);
        assert_ne!(second, first);
        assert_eq!(start(false), second);
        std::fs::remove_file(path).unwrap();
    }
}
