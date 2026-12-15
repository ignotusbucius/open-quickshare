//! The app id changed from `com.github.…` to `io.github.…` in 0.21.0, and the
//! data directory is named after it. Carry an existing one over, so settings,
//! trusted devices and the theme survive the update.

use std::path::{Path, PathBuf};

const OLD_ID: &str = "com.github.ignotusbucius.openquickshare";
const NEW_ID: &str = "io.github.ignotusbucius.openquickshare";

/// Must run before Tauri starts, which creates the new directory.
pub fn data_dir() {
    let Some(base) = data_home() else { return };
    match move_dir(&base.join(OLD_ID), &base.join(NEW_ID)) {
        Ok(true) => eprintln!("moved the app's data from {OLD_ID} to {NEW_ID}"),
        Ok(false) => {}
        Err(e) => eprintln!("could not move the app's data from {OLD_ID}: {e}"),
    }
}

fn data_home() -> Option<PathBuf> {
    match std::env::var_os("XDG_DATA_HOME") {
        Some(dir) if Path::new(&dir).is_absolute() => Some(dir.into()),
        _ => Some(PathBuf::from(std::env::var_os("HOME")?).join(".local/share")),
    }
}

/// Moves `old` to `new` only when there is something to move and nothing in
/// the way. Returns whether it moved.
fn move_dir(old: &Path, new: &Path) -> std::io::Result<bool> {
    if !old.is_dir() || new.exists() {
        return Ok(false);
    }
    std::fs::rename(old, new)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oqs-migrate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn moves_an_existing_directory() {
        let base = scratch("moves");
        std::fs::create_dir(base.join("old")).unwrap();
        std::fs::write(base.join("old/.settings.json"), "{}").unwrap();
        assert!(move_dir(&base.join("old"), &base.join("new")).unwrap());
        assert!(base.join("new/.settings.json").exists());
        assert!(!base.join("old").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn leaves_newer_data_alone() {
        let base = scratch("keeps");
        std::fs::create_dir(base.join("old")).unwrap();
        std::fs::create_dir(base.join("new")).unwrap();
        assert!(!move_dir(&base.join("old"), &base.join("new")).unwrap());
        assert!(base.join("old").exists());
        assert!(!move_dir(&base.join("missing"), &base.join("other")).unwrap());
        std::fs::remove_dir_all(base).unwrap();
    }
}
