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
use zbus::export::futures_util::StreamExt;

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

pub fn send_request_notification(name: String, id: String, app_handle: &AppHandle) {
    // Is not used in macos, get rid of warning
    let _ = id;

    let body = tr(app_handle, "notif_wants_to_share", &[("name", &name)]);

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
        tauri::async_runtime::spawn(async move {
            let actions = ["accept", &accept, "reject", &decline];
            let action = match wait_for_transfer_action(&body, &actions).await {
                Ok(Some(action)) => action,
                Ok(None) => return,
                Err(e) => {
                    error!("Couldn't handle transfer notification: {e}");
                    return;
                }
            };
            if let Err(e) = cmds::send_to_rs(
                FrontChannelMessage {
                    id,
                    direction: ChannelDirection::FrontToLib,
                    action: Some(action),
                    ..Default::default()
                },
                capp_handle.state(),
            ) {
                error!("Couldn't dispatch transfer notification action: {e}");
            }
        });
    }
}

#[cfg(target_os = "linux")]
async fn wait_for_transfer_action(
    body: &str,
    actions: &[&str],
) -> zbus::Result<Option<ChannelAction>> {
    const SERVICE: &str = "org.freedesktop.Notifications";
    let connection = zbus::Connection::session().await?;
    let proxy = zbus::Proxy::new(
        &connection,
        SERVICE,
        "/org/freedesktop/Notifications",
        SERVICE,
    )
    .await?;
    // GNOME sends actions directly to the connection that called Notify.
    // Subscribe first and keep action and close signals in arrival order.
    let mut signals = proxy.receive_all_signals().await?;
    let hints = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
    let icon = notification().icon;
    let id: u32 = proxy
        .call(
            "Notify",
            &(APP_NAME, 0u32, icon, APP_NAME, body, actions, hints, -1i32),
        )
        .await?;
    debug!("Listening for actions on transfer notification {id}");

    while let Some(signal) = signals.next().await {
        match signal.header().member().map(|name| name.as_str()) {
            Some("ActionInvoked") => {
                let (notification_id, action) = signal.body().deserialize::<(u32, String)>()?;
                if notification_id == id {
                    match action.as_str() {
                        "accept" => return Ok(Some(ChannelAction::AcceptTransfer)),
                        "reject" => return Ok(Some(ChannelAction::RejectTransfer)),
                        _ => {}
                    }
                }
            }
            Some("NotificationClosed") => {
                let (notification_id, _) = signal.body().deserialize::<(u32, u32)>()?;
                if notification_id == id {
                    return Ok(None);
                }
            }
            _ => {}
        }
    }

    Ok(None)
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
