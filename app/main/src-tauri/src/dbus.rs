//! A small D-Bus interface on the session bus, for scripts and desktop
//! integrations (see docs/DBUS_API.md).
//!
//! It can read the device name, read and change the visibility, hand files
//! to the window for sending and follow transfers. It cannot accept a
//! transfer: that stays with the person at the screen.

use rqs_lib::Visibility;
use tauri::{AppHandle, Manager};
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface};

use crate::dto::{FrontChannelMessage, TransferType};
use crate::AppState;

pub const NAME: &str = "com.github.ignotusbucius.openquickshare";
pub const PATH: &str = "/com/github/ignotusbucius/openquickshare";

/// The live connection, kept in the app's state for emitting signals.
pub struct Bus(pub zbus::Connection);

struct Api {
    app: AppHandle,
}

pub fn visibility_name(v: Visibility) -> &'static str {
    match v {
        Visibility::Visible => "Visible",
        Visibility::Invisible => "Invisible",
        Visibility::Temporarily => "Temporarily",
    }
}

#[interface(name = "com.github.ignotusbucius.OpenQuickShare1")]
impl Api {
    /// The name other devices see.
    #[zbus(property)]
    fn device_name(&self) -> String {
        let state: tauri::State<AppState> = self.app.state();
        let name = state.rqs.lock().unwrap().get_device_name();
        name
    }

    #[zbus(property)]
    fn version(&self) -> String {
        self.app.package_info().version.to_string()
    }

    /// "Visible", "Invisible" or "Temporarily" (visible for one minute).
    #[zbus(property)]
    fn visibility(&self) -> String {
        visibility_name(crate::store::get_visibility(&self.app)).to_string()
    }

    #[zbus(property)]
    fn set_visibility(&self, value: String) -> zbus::Result<()> {
        let v = match value.as_str() {
            "Visible" => Visibility::Visible,
            "Invisible" => Visibility::Invisible,
            "Temporarily" => Visibility::Temporarily,
            other => {
                return Err(fdo::Error::InvalidArgs(format!(
                    "{other:?} is not Visible, Invisible or Temporarily"
                ))
                .into())
            }
        };
        info!("dbus: visibility {v:?}");
        // The visibility watcher stores it, tells the window and the tray,
        // and announces the changed property.
        let state: tauri::State<AppState> = self.app.state();
        state.rqs.lock().unwrap().change_visibility(v);
        Ok(())
    }

    /// Bring the window to the front.
    fn show_window(&self) {
        crate::open_main_window(&self.app);
    }

    /// Open the window with these files ready to send; the person picks the
    /// device there. Paths must be absolute (or file:// URIs) and regular
    /// files; returns how many were taken.
    fn send_files(&self, paths: Vec<String>) -> fdo::Result<u32> {
        let args = std::iter::once("--send".to_string()).chain(paths);
        let files = crate::integration::parse_send_args(args, std::path::Path::new("/"))
            .unwrap_or_default();
        if files.is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "none of the paths is a regular file".into(),
            ));
        }
        let taken = files.len() as u32;
        crate::integration::queue_send(&self.app, files);
        Ok(taken)
    }

    /// A transfer changed state. `direction` is "Inbound" or "Outbound";
    /// `state` is one of the library's states, the ones worth acting on being
    /// WaitingForUserConsent, ReceivingFiles, SendingFiles, Finished,
    /// Cancelled, Rejected and Disconnected. `files` is empty for text.
    #[zbus(signal)]
    async fn transfer_changed(
        emitter: &SignalEmitter<'_>,
        id: &str,
        device: &str,
        direction: &str,
        state: &str,
        files: Vec<String>,
    ) -> zbus::Result<()>;
}

/// Claim the name and start answering.
pub async fn serve(app: AppHandle) -> zbus::Result<zbus::Connection> {
    zbus::connection::Builder::session()?
        .name(NAME)?
        .serve_at(PATH, Api { app })?
        .build()
        .await
}

async fn emitter(app: &AppHandle) -> Option<zbus::object_server::InterfaceRef<Api>> {
    let bus = app.try_state::<Bus>()?;
    bus.0.object_server().interface::<_, Api>(PATH).await.ok()
}

/// Announce a transfer's new state.
pub async fn transfer_changed(app: &AppHandle, message: &FrontChannelMessage) {
    let Some(state) = &message.state else {
        return;
    };
    let Some(iface) = emitter(app).await else {
        return;
    };
    let meta = message.meta.as_ref();
    let device = meta
        .and_then(|m| m.source.as_ref())
        .map(|s| s.name.as_str())
        .unwrap_or_default();
    let direction = match message.rtype {
        Some(TransferType::Outbound) => "Outbound",
        _ => "Inbound",
    };
    let files = meta.and_then(|m| m.files.clone()).unwrap_or_default();
    if let Err(e) = Api::transfer_changed(
        iface.signal_emitter(),
        &message.id,
        device,
        direction,
        &format!("{state:?}"),
        files,
    )
    .await
    {
        debug!("dbus: TransferChanged not sent: {e}");
    }
}

/// Announce that the Visibility property changed.
pub async fn visibility_changed(app: &AppHandle) {
    let Some(iface) = emitter(app).await else {
        return;
    };
    let api = iface.get().await;
    if let Err(e) = api.visibility_changed(iface.signal_emitter()).await {
        debug!("dbus: Visibility change not announced: {e}");
    }
}
