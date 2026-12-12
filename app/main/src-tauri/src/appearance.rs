//! Follow the desktop's light/dark preference.
//!
//! The window's "System" theme goes by the web view's `prefers-color-scheme`,
//! which WebKitGTK takes from GTK's `gtk-application-prefer-dark-theme`. GTK 3
//! only learns that from the GTK theme the desktop configures, and that does
//! not reach every package: inside a Flatpak the desktop's GTK settings are
//! out of sight, and a plain "Adwaita" theme says nothing either way. The
//! desktop's own answer is the settings portal's `color-scheme`, available
//! everywhere, sandbox included; this reads it and keeps following it.

use tauri::AppHandle;
use zbus::export::futures_util::StreamExt;
use zbus::zvariant::{OwnedValue, Value};

const NAMESPACE: &str = "org.freedesktop.appearance";
const KEY: &str = "color-scheme";

/// Start following the desktop's preference. A `GTK_THEME` in the
/// environment is somebody's explicit choice and is left alone.
pub fn follow_system(app: &AppHandle) {
    if std::env::var_os("GTK_THEME").is_some() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = follow(app).await {
            debug!("appearance: not following the desktop's colour scheme: {e}");
        }
    });
}

async fn follow(app: AppHandle) -> zbus::Result<()> {
    let connection = zbus::Connection::session().await?;
    let settings = zbus::Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings",
    )
    .await?;
    // Subscribe before reading, so a change in between is not lost.
    let mut changes = settings.receive_signal("SettingChanged").await?;

    // `ReadOne` is the current method; older portals only have `Read`, which
    // wraps the value in one more variant.
    let value: OwnedValue = match settings.call("ReadOne", &(NAMESPACE, KEY)).await {
        Ok(value) => value,
        Err(_) => settings.call("Read", &(NAMESPACE, KEY)).await?,
    };
    apply(&app, scheme_of(value));

    while let Some(message) = changes.next().await {
        let Ok((namespace, key, value)) =
            message.body().deserialize::<(String, String, OwnedValue)>()
        else {
            continue;
        };
        if namespace == NAMESPACE && key == KEY {
            apply(&app, scheme_of(value));
        }
    }
    Ok(())
}

/// The portal's value: 0 no preference, 1 dark, 2 light. Unwraps the extra
/// variant layer of the old `Read`.
fn scheme_of(value: OwnedValue) -> Option<u32> {
    match &*value {
        Value::U32(scheme) => Some(*scheme),
        Value::Value(inner) => match &**inner {
            Value::U32(scheme) => Some(*scheme),
            _ => None,
        },
        _ => None,
    }
}

fn apply(app: &AppHandle, scheme: Option<u32>) {
    let dark = match scheme {
        Some(1) => true,
        Some(2) => false,
        // No preference (or an answer we can't read): leave GTK's own setting.
        _ => return,
    };
    info!(
        "appearance: the desktop prefers {}",
        if dark { "dark" } else { "light" }
    );
    // GTK may only be touched from the main thread.
    let _ = app.run_on_main_thread(move || {
        use gtk::prelude::GtkSettingsExt;
        if let Some(settings) = gtk::Settings::default() {
            settings.set_gtk_application_prefer_dark_theme(dark);
        }
    });
}
