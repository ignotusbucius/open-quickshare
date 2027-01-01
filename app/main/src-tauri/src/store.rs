use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rqs_lib::Visibility;
use tauri::{AppHandle, Emitter, Runtime, Wry};
use tauri_plugin_store::{resolve_store_path, Store, StoreExt};

type Settings = HashMap<String, serde_json::Value>;

/// Where a copy of the settings goes; set by [`restore`]. `None` if nothing may
/// be saved, as that would overwrite settings which can't be read.
static BACKUP: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Brings the settings back if the last save was cut short: the plugin empties
/// the file before writing it. To be called before anything reads them. Returns
/// whether that was necessary.
pub fn restore(app_handle: &AppHandle) -> bool {
    let Ok(path) = resolve_store_path(app_handle, ".settings.json") else {
        return false;
    };
    let backup = path.with_extension("json.bak");
    match restore_damaged(&path, &backup) {
        Ok(restored) => {
            let _ = BACKUP.set(Some(backup));
            restored
        }
        Err(e) => {
            eprintln!("can't read or restore the settings, won't save any: {e}");
            let _ = BACKUP.set(None);
            false
        }
    }
}

fn intact(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Settings>(bytes).is_ok()
}

fn restore_damaged(path: &Path, backup: &Path) -> std::io::Result<bool> {
    let without_backup = match std::fs::read(path) {
        Ok(bytes) if intact(&bytes) => return Ok(false),
        // A first start, or the user's way to start over.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Ok(_) => Ok(false),
        // May well be intact.
        Err(e) => Err(e),
    };
    match std::fs::read(backup) {
        // Writing to it wouldn't make an unreadable file readable, and fails
        // for a read-only one.
        Ok(bytes) if intact(&bytes) => without_backup
            .and_then(|_| std::fs::write(path, &bytes))
            .or_else(|_| replace_file(path, &bytes))
            .map(|()| true),
        Err(e) if e.kind() != ErrorKind::NotFound => {
            // Out of the way of the next save, for the user to recover.
            std::fs::rename(backup, backup.with_extension("unreadable"))?;
            without_backup
        }
        _ => without_backup,
    }
}

/// Called for each save, before the plugin touches the file.
fn serialize_with_backup(
    settings: &Settings,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let bytes = serde_json::to_vec_pretty(settings)?;
    if let Some(backup) = BACKUP.get() {
        let backup = backup
            .as_ref()
            .ok_or("the settings on disk can't be read")?;
        update_backup(backup, &bytes)?;
    }
    Ok(bytes)
}

/// If this fails the settings file must not be touched: the backup is outdated or
/// damaged, and nothing else would be left if that save were cut short.
fn update_backup(backup: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let Err(e) = replace_file(backup, bytes) else {
        return Ok(());
    };
    if !backup.exists() {
        warn!("can't back up the settings: {e}");
        return Ok(());
    }
    // In a read-only directory it can only be written in place. That will do if
    // the settings file is intact meanwhile, which a failed save may have ended.
    let settings = backup.with_extension("");
    if !std::fs::read(settings).is_ok_and(|bytes| intact(&bytes)) {
        return Err(e);
    }
    let mut file = File::options().write(true).truncate(true).open(backup)?;
    file.write_all(bytes)
}

/// The file has either its old content or the new one at any time.
fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let new = path.with_extension("new");
    std::fs::create_dir_all(path.parent().unwrap_or(path))?;
    let replaced = std::fs::write(&new, bytes).and_then(|()| std::fs::rename(&new, path));
    if replaced.is_err() {
        // It may take up the last of the space.
        let _ = std::fs::remove_file(new);
    }
    replaced
}

fn _get_store(app_handle: &AppHandle) -> Arc<Store<Wry>> {
    app_handle
        .store_builder(".settings.json")
        // Saves within `set`: a delayed save could start just as we exit, and
        // cut short it leaves the file empty.
        .auto_save(Duration::ZERO)
        .serialize(serialize_with_backup)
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
    fn only_damaged_settings_are_restored() {
        let dir = std::env::temp_dir().join(format!("oqs-settings-{}", std::process::id()));
        let path = dir.join(".settings.json");
        let backup = dir.join(".settings.json.bak");
        let (current, saved) = (r#"{"port":1}"#, r#"{"port":2}"#);
        replace_file(&backup, saved.as_bytes()).unwrap();

        assert!(!restore_damaged(&path, &backup).unwrap());
        assert!(!path.exists());
        std::fs::write(&path, current).unwrap();
        assert!(!restore_damaged(&path, &backup).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), current);
        for damaged in ["", r#"{"port":"#] {
            std::fs::write(&path, damaged).unwrap();
            assert!(restore_damaged(&path, &backup).unwrap(), "{damaged:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
        }
        std::fs::write(&path, "").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        assert!(restore_damaged(&path, &backup).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
        std::fs::write(&path, "").unwrap();
        std::fs::write(&backup, "").unwrap();
        assert!(!restore_damaged(&path, &backup).unwrap());

        // A directory stands for a file that can't be read, even by root.
        std::fs::remove_file(&backup).unwrap();
        std::fs::create_dir(&backup).unwrap();
        assert!(!restore_damaged(&path, &backup).unwrap());
        assert!(!backup.exists());
        assert!(dir.join(".settings.json.unreadable").exists());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(restore_damaged(&path, &backup).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_backup_is_never_left_outdated() {
        let dir = std::env::temp_dir().join(format!("oqs-backup-{}", std::process::id()));
        let backup = dir.join(".settings.json.bak");
        update_backup(&backup, b"1").unwrap();
        // It can't be replaced any more, only written to.
        std::fs::create_dir_all(dir.join(".settings.json.new")).unwrap();
        std::fs::write(dir.join(".settings.json"), "{}").unwrap();
        update_backup(&backup, b"2").unwrap();
        assert_eq!(std::fs::read(&backup).unwrap(), b"2");
        // It is all there is if the settings themselves are damaged.
        std::fs::write(dir.join(".settings.json"), "").unwrap();
        assert!(update_backup(&backup, b"3").is_err());
        assert_eq!(std::fs::read(&backup).unwrap(), b"2");
        std::fs::write(dir.join(".settings.json"), "{}").unwrap();
        // Not even that.
        std::fs::remove_file(&backup).unwrap();
        std::fs::create_dir(&backup).unwrap();
        assert!(update_backup(&backup, b"3").is_err());
        // Without any, settings can still be saved.
        std::fs::write(dir.join("file"), "").unwrap();
        assert!(update_backup(&dir.join("file/.bak"), b"4").is_ok());
        std::fs::remove_dir_all(dir).unwrap();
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
