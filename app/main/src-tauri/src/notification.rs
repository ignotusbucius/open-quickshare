#[cfg(target_os = "linux")]
use crate::dto::{ChannelAction, ChannelDirection, FrontChannelMessage};
#[cfg(target_os = "linux")]
use notify_rust::Notification;
#[cfg(target_os = "linux")]
use rqs_lib::Visibility;
use tauri::AppHandle;

use crate::i18n::tr;
#[cfg(target_os = "linux")]
use tauri::Manager;
#[cfg(not(target_os = "linux"))]
use tauri_plugin_notification::NotificationExt;

#[cfg(target_os = "linux")]
use crate::cmds;

/// The app's name as notification servers should show it. Without this,
/// notify-rust sends the executable's name ("open-quickshare").
pub const APP_NAME: &str = "Open QuickShare";

/// A notification carrying our name and icon.
#[cfg(target_os = "linux")]
fn notification() -> Notification {
    let mut n = Notification::new();
    n.appname(APP_NAME);
    if let Some(icon) = crate::integration::app_icon() {
        n.icon(&icon.to_string_lossy());
    }
    n
}

/// Plain notification (title + body), for the frontend.
#[tauri::command]
pub fn notify(app: AppHandle, title: String, body: String) {
    #[cfg(target_os = "linux")]
    {
        let _ = &app;
        in_background(move || {
            if let Err(e) = notification().summary(&title).body(&body).show() {
                error!("Couldn't show notification: {e}");
            }
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = app
        .notification()
        .builder()
        .title(&title)
        .body(&body)
        .show();
}

pub fn send_request_notification(
    name: String,
    pin: Option<String>,
    id: String,
    app_handle: &AppHandle,
) {
    // Is not used in macos, get rid of warning
    let _ = id;

    let mut body = tr(app_handle, "notif_wants_to_share", &[("name", &name)]);
    // The notification can accept on its own, so it has to show what there is
    // to compare with the other screen.
    if let Some(pin) = pin {
        body.push_str(&format!("\nPIN: {pin}"));
    }

    #[cfg(not(target_os = "linux"))]
    let _ = app_handle
        .notification()
        .builder()
        .title(APP_NAME)
        .body(&body)
        .show();

    #[cfg(target_os = "linux")]
    {
        let accept = tr(app_handle, "accept", &[]);
        let decline = tr(app_handle, "decline", &[]);
        let capp_handle = app_handle.clone();
        // On its own thread: showing a notification and waiting for its
        // button are blocking D-Bus calls, and a notification service that
        // does not answer must not hold up the transfer it announces.
        in_background(move || {
            let shown = notification()
                .summary(APP_NAME)
                .body(&body)
                .action("accept", &accept)
                .action("reject", &decline)
                .show();
            let n = match shown {
                Ok(n) => n,
                Err(e) => {
                    error!("Couldn't show notification: {e}");
                    return;
                }
            };
            n.wait_for_action(|action| {
                let action = match action {
                    "accept" => ChannelAction::AcceptTransfer,
                    "reject" => ChannelAction::RejectTransfer,
                    _ => return,
                };
                let _ = cmds::send_to_rs(
                    FrontChannelMessage {
                        id,
                        direction: ChannelDirection::FrontToLib,
                        action: Some(action),
                        ..Default::default()
                    },
                    capp_handle.state(),
                );
            });
        });
    }
}

pub fn send_temporarily_notification(app_handle: &AppHandle) {
    let body = tr(app_handle, "notif_hidden", &[]);

    #[cfg(not(target_os = "linux"))]
    let _ = app_handle
        .notification()
        .builder()
        .title(APP_NAME)
        .body(&body)
        .show();

    #[cfg(target_os = "linux")]
    {
        let visible = tr(app_handle, "notif_be_visible", &[]);
        let ignore = tr(app_handle, "notif_ignore", &[]);
        let capp_handle = app_handle.clone();
        in_background(move || {
            let shown = notification()
                .summary(APP_NAME)
                .body(&body)
                .action("visible", &visible)
                .action("ignore", &ignore)
                .id(1919)
                .show();
            match shown {
                Ok(n) => n.wait_for_action(|action| {
                    if action == "visible" {
                        cmds::change_visibility(Visibility::Temporarily, capp_handle.state());
                    }
                }),
                Err(e) => error!("Couldn't show notification: {e}"),
            }
        });
    }
}

/// Run a notification's blocking calls away from the async runtime.
#[cfg(target_os = "linux")]
fn in_background(work: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new()
        .name("notification".into())
        .spawn(work)
    {
        error!("Couldn't start the notification thread: {e}");
    }
}
