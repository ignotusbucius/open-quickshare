#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

#[macro_use]
extern crate log;

use std::sync::{Arc, Mutex};

use rqs_lib::channel::ChannelMessage;
use rqs_lib::{EndpointInfo, SendInfo, TransferState, Visibility, RQS};
use store::get_startminimized;
#[cfg(target_os = "macos")]
use tauri::image::Image;
use tauri::{
    menu::{CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, Window, WindowEvent,
};
use tauri_plugin_autostart::MacosLauncher;
use tokio::sync::{broadcast, mpsc, watch};

use crate::logger::set_up_logging;
use crate::notification::{send_request_notification, send_temporarily_notification};
use crate::store::{
    get_bind, get_device_name, get_download_path, get_force_wifi_direct, get_port, get_realclose,
    get_visibility, init_default, set_visibility,
};

#[cfg(target_os = "linux")]
mod appearance;
mod cmds;
#[cfg(target_os = "linux")]
mod dbus;
mod dto;
mod i18n;
mod integration;
mod logger;
#[cfg(target_os = "linux")]
mod migrate;
mod notification;
mod store;

use crate::dto::FrontChannelMessage;

/// The tray's "Visible to nearby devices" item, to keep its tick in step with
/// changes made elsewhere (the window, a notification, D-Bus).
pub struct TrayVisibility(pub tauri::menu::CheckMenuItem<tauri::Wry>);

pub struct AppState {
    pub message_sender: broadcast::Sender<ChannelMessage>,
    pub dch_sender: broadcast::Sender<EndpointInfo>,
    pub visibility_sender: Arc<Mutex<watch::Sender<Visibility>>>,
    pub sender_file: mpsc::Sender<SendInfo>,
    pub ble_receiver: broadcast::Receiver<()>,
    pub rqs: Mutex<RQS>,
}

fn main() -> Result<(), anyhow::Error> {
    // Must run before any other thread exists: set_var is not thread-safe.
    #[cfg(target_os = "linux")]
    webkit_workarounds();
    #[cfg(target_os = "linux")]
    migrate::data_dir();

    tokio::runtime::Runtime::new()?.block_on(run())
}

/// The bundled WebKitGTK renders through the *host's* GPU driver, and its
/// DMA-BUF renderer crashes WebKitWebProcess on some GPU/Mesa combinations
/// (e.g. recent AMD Framework laptops on Fedora-based distros), leaving the
/// window blank. Falling back to the shared-memory path costs nothing
/// noticeable for this UI. A value already set by the user wins.
#[cfg(target_os = "linux")]
fn webkit_workarounds() {
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
}

async fn run() -> Result<(), anyhow::Error> {
    // Define tauri async runtime to be tokio
    tauri::async_runtime::set(tokio::runtime::Handle::current());

    // Build and run Tauri app
    tauri::Builder::default()
        .plugin(tauri_plugin_store::Builder::new().build())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_single_instance::init(|app, argv, cwd| {
            trace!("tauri_plugin_single_instance: instance already running");
            // `open-quickshare --send <files>` from the file manager while
            // we're already running: hand the files to this instance.
            match integration::parse_send_args(argv, std::path::Path::new(&cwd)) {
                Some(files) => integration::queue_send(app, files),
                None => open_main_window(app),
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .invoke_handler(tauri::generate_handler![
            cmds::change_download_path,
            cmds::change_visibility,
            cmds::copy_text,
            cmds::set_autostart,
            cmds::start_discovery,
            cmds::stop_discovery,
            cmds::get_hostname,
            cmds::open_path,
            cmds::get_device_name,
            cmds::set_device_name,
            cmds::get_force_wifi_direct,
            cmds::set_force_wifi_direct,
            cmds::resolve_paste,
            cmds::send_payload,
            cmds::send_to_rs,
            integration::take_pending_send,
            notification::notify,
            integration::set_file_manager_menu,
        ])
        .setup(|app| {
            // Setting up logging inside file for the app
            set_up_logging(app.app_handle())?;

            debug!("Starting setup of Open QuickShare app");

            // Initialize default values for the store
            init_default(app.app_handle());

            // "Send via Quick Share" in file managers, kept pointed at this
            // binary/AppImage; and files passed to this launch via --send.
            app.manage(integration::PendingSend::default());
            #[cfg(target_os = "linux")]
            if let Err(e) = integration::sync_file_manager_menu(
                crate::store::get_file_manager_menu(app.app_handle()),
            ) {
                warn!("file-manager menu: {e}");
            }
            if let Some(files) = integration::parse_send_args(
                std::env::args(),
                &std::env::current_dir().unwrap_or_default(),
            ) {
                integration::queue_send(app.app_handle(), files);
            }

            // Initialize system Tray
            let name = MenuItemBuilder::new("Open QuickShare")
                .enabled(false)
                .build(app)?;
            let tr = |key: &str| i18n::tr(app.app_handle(), key, &[]);
            let show = MenuItemBuilder::with_id("show", tr("tray_show")).build(app)?;
            let initial_visible = matches!(get_visibility(app.app_handle()), Visibility::Visible);
            let vis_toggle = CheckMenuItemBuilder::with_id("visibility", tr("tray_visible"))
                .checked(initial_visible)
                .build(app)?;
            let quit = MenuItemBuilder::with_id("quit", tr("tray_quit")).build(app)?;
            let menu = MenuBuilder::new(app)
                .item(&name)
                .separator()
                .items(&[&show, &vis_toggle, &quit])
                .build()?;
            let vis_for_handler = vis_toggle.clone();
            app.manage(TrayVisibility(vis_toggle.clone()));

            #[cfg(target_os = "macos")]
            let icon = Image::from_bytes(include_bytes!("../icons/tray.png")).unwrap();
            #[cfg(not(target_os = "macos"))]
            let icon = app.default_window_icon().unwrap().clone();

            let tray = TrayIconBuilder::new()
                .icon(icon)
                .menu(&menu)
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "show" => {
                        trace!("tray_show");
                        open_main_window(app);
                    }
                    "visibility" => {
                        // CheckMenuItem toggles itself before this fires; its
                        // checked state is the NEW desired visibility.
                        let checked = vis_for_handler.is_checked().unwrap_or(true);
                        let v = if checked {
                            Visibility::Visible
                        } else {
                            Visibility::Invisible
                        };
                        info!("tray_visibility: {v:?}");
                        let _ = set_visibility(app.app_handle(), v);
                        let state: tauri::State<AppState> = app.state();
                        state.rqs.lock().unwrap().change_visibility(v);
                        // Keep the frontend's settings in sync.
                        let _ = app.emit("rs2js_visibility", if checked { 0 } else { 1 });
                    }
                    "quit" => {
                        trace!("tray_quit");
                        kill_app(app.app_handle());
                    }
                    _ => (),
                })
                .build(app)?;

            let _ = tray.set_icon_as_template(true);

            // Fetch initial configuration values
            let visibility = get_visibility(app.app_handle());
            let port_number = get_port(app.app_handle());
            let bind = get_bind(app.app_handle());
            let download_path = get_download_path(app.app_handle());
            let device_name = get_device_name(app.app_handle());
            let force_wifi_direct = get_force_wifi_direct(app.app_handle()).unwrap_or_default();

            let app_handle = app.app_handle().clone();
            // This is not optimal, but until I find a better way to init log
            // (inside file and stdout) before starting the lib, I'll keep it as
            // is. This allow me to get the whole log :)
            tokio::task::block_in_place(|| {
                tauri::async_runtime::block_on(async move {
                    trace!("Beginning of RQS start");
                    // Start the Quick Share service
                    let mut rqs = RQS::new(visibility, port_number, download_path, device_name);
                    rqs.set_bind(&bind);
                    rqs.set_force_wifi_direct(force_wifi_direct);
                    let (sender_file, ble_receiver) = rqs.run().await.unwrap();

                    // Define state for tauri app
                    app_handle.manage(AppState {
                        message_sender: rqs.message_sender.clone(),
                        dch_sender: broadcast::channel(10).0,
                        visibility_sender: rqs.visibility_sender.clone(),
                        sender_file,
                        ble_receiver,
                        rqs: Mutex::new(rqs),
                    });
                });
            });

            spawn_receiver_tasks(app.app_handle());

            #[cfg(target_os = "linux")]
            appearance::follow_system(app.app_handle());

            #[cfg(target_os = "linux")]
            {
                let app_handle = app.app_handle().clone();
                tauri::async_runtime::spawn(async move {
                    match dbus::serve(app_handle.clone()).await {
                        Ok(connection) => {
                            info!("dbus: serving {} on the session bus", dbus::NAME);
                            app_handle.manage(dbus::Bus(connection));
                        }
                        Err(e) => warn!("dbus: interface not available: {e}"),
                    }
                });
            }
            Ok(())
        })
        .on_window_event(handle_window_event)
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| match event {
            tauri::RunEvent::Ready { .. } => {
                trace!("RunEvent::Ready");
                // Launched from the file manager with files to send: show
                // the window even if "start minimized" is on.
                let sending = app_handle
                    .try_state::<integration::PendingSend>()
                    .is_some_and(|p| p.0.lock().unwrap().is_some());
                if get_startminimized(app_handle) && !sending {
                    #[cfg(not(target_os = "macos"))]
                    app_handle
                        .get_webview_window("main")
                        .unwrap()
                        .hide()
                        .unwrap();
                    #[cfg(target_os = "macos")]
                    app_handle.hide().unwrap();
                }
            }
            tauri::RunEvent::ExitRequested { code, .. } => {
                trace!("RunEvent::ExitRequested");
                if code != Some(-1) {
                    kill_app(app_handle);
                }
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => {
                trace!("RunEvent::Reopen");
                open_main_window(app_handle);
            }
            _ => {}
        });

    info!("Application stopped");
    Ok(())
}

fn spawn_receiver_tasks(app_handle: &AppHandle) {
    let capp_handle = app_handle.clone();
    tauri::async_runtime::spawn(async move {
        let state: tauri::State<'_, AppState> = capp_handle.state();
        let receiver = state.message_sender.subscribe();

        forward_messages(receiver, |info| {
            if FrontChannelMessage::lib_state(&info) == Some(TransferState::WaitingForUserConsent) {
                let name = FrontChannelMessage::lib_source_name(&info)
                    .unwrap_or_else(|| i18n::tr(&capp_handle, "unknown_device", &[]));
                send_request_notification(name, info.id.clone(), &capp_handle);
            }
            rs2js_channelmessage(info, &capp_handle);
        })
        .await;
    });

    #[cfg(target_os = "linux")]
    {
        let capp_handle = app_handle.clone();
        tauri::async_runtime::spawn(async move {
            let state: tauri::State<'_, AppState> = capp_handle.state();
            let mut receiver = state.message_sender.subscribe();

            loop {
                match receiver.recv().await {
                    Ok(info) => {
                        if let Some(front) = FrontChannelMessage::from_lib(info) {
                            dbus::transfer_changed(&capp_handle, &front).await;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                    Err(e) => warn!("dbus: signals lost: {e}"),
                }
            }
        });
    }

    let capp_handle = app_handle.clone();
    tauri::async_runtime::spawn(async move {
        let state: tauri::State<'_, AppState> = capp_handle.state();
        let mut dch_receiver = state.dch_sender.subscribe();

        loop {
            let rinfo = dch_receiver.recv().await;

            match rinfo {
                Ok(info) => rs2js_endpointinfo(info, &capp_handle),
                Err(e) => {
                    error!("RecvError: dch_sender: {e}");
                }
            }
        }
    });

    let capp_handle = app_handle.clone();
    tauri::async_runtime::spawn(async move {
        let state: tauri::State<'_, AppState> = capp_handle.state();
        let mut visibility_receiver = state.visibility_sender.lock().unwrap().subscribe();

        loop {
            let rinfo = visibility_receiver.changed().await;

            match rinfo {
                Ok(_) => {
                    let v = *visibility_receiver.borrow_and_update();
                    let _ = set_visibility(&capp_handle, v);
                    if let Some(item) = capp_handle.try_state::<TrayVisibility>() {
                        let _ = item.0.set_checked(!matches!(v, Visibility::Invisible));
                    }
                    #[cfg(target_os = "linux")]
                    dbus::visibility_changed(&capp_handle).await;
                }
                Err(e) => {
                    error!("RecvError: visibility_receiver: {e}");
                }
            }
        }
    });

    let capp_handle = app_handle.clone();
    tauri::async_runtime::spawn(async move {
        let state: tauri::State<'_, AppState> = capp_handle.state();
        let mut ble_receiver = state.ble_receiver.resubscribe();
        let mut last_sent = std::time::Instant::now() - std::time::Duration::from_secs(120);

        loop {
            let rinfo = ble_receiver.recv().await;

            match rinfo {
                Ok(_) => {
                    let v = get_visibility(&capp_handle);
                    trace!("Tauri: ble received: {:?}", v);

                    if v == Visibility::Invisible
                        && last_sent.elapsed() >= std::time::Duration::from_secs(120)
                    {
                        send_temporarily_notification(&capp_handle);
                        last_sent = std::time::Instant::now();
                    }
                }
                Err(e) => {
                    error!("RecvError: ble_receiver: {e}");
                }
            }
        }
    });
}

/// Hand every message to the window. Takes a plain function on purpose: the
/// channel holds only a few messages, so waiting for anything else here, like a
/// session bus that stalls, would lose the end of a transfer. The window then
/// keeps that transfer open and allows no other send.
async fn forward_messages(
    mut receiver: broadcast::Receiver<ChannelMessage>,
    mut show: impl FnMut(ChannelMessage),
) {
    loop {
        match receiver.recv().await {
            Ok(info) => show(info),
            Err(broadcast::error::RecvError::Closed) => return,
            Err(e) => error!("RecvError: message_sender: {e}"),
        }
    }
}

fn handle_window_event(w: &Window, event: &WindowEvent) {
    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
        if get_realclose(w.app_handle()) {
            trace!("handle_window_event: real close");
            return;
        }

        trace!("handle_window_event: prevent close");
        w.hide().unwrap();
        api.prevent_close();
    }
}

fn rs2js_channelmessage(message: ChannelMessage, manager: &AppHandle) {
    // Only library → frontend messages are forwarded; convert to the flat
    // shape the Vue UI expects.
    let Some(front) = FrontChannelMessage::from_lib(message) else {
        return;
    };

    info!("rs2js_channelmessage: {:?}", front);
    manager.emit("rs2js_channelmessage", &front).unwrap();
}

fn rs2js_endpointinfo(message: EndpointInfo, manager: &AppHandle) {
    info!("rs2js_endpointinfo: {:?}", message);
    manager.emit("rs2js_endpointinfo", &message).unwrap();
}

fn open_main_window(app_handle: &AppHandle) {
    if let Some(webview_window) = app_handle.get_webview_window("main") {
        let _ = webview_window.show();
        let _ = webview_window.set_focus();
        return;
    }

    warn!("open_main_window: no main window found");
}

fn kill_app(app_handle: &AppHandle) {
    let state: tauri::State<'_, AppState> = app_handle.state();

    tokio::task::block_in_place(|| {
        #[allow(clippy::await_holding_lock)]
        tauri::async_runtime::block_on(async move {
            let _ = state.rqs.lock().unwrap().stop().await;
        });
    });

    app_handle.exit(-1);
}

#[cfg(test)]
mod tests {
    use rqs_lib::channel::{Message, MessageClient, TransferKind};

    use super::*;

    fn message(id: &str, state: TransferState) -> ChannelMessage {
        ChannelMessage {
            id: id.to_owned(),
            msg: Message::Client(MessageClient {
                kind: TransferKind::Outbound,
                state: Some(state),
                metadata: None,
                over_bluetooth: false,
            }),
        }
    }

    #[tokio::test]
    async fn a_stalled_session_bus_costs_the_window_no_event() {
        // As many as the library's channel holds.
        let (sender, _) = broadcast::channel(50);
        // The signals' own task, stuck in its first one for good.
        let mut signals = sender.subscribe();
        tokio::spawn(async move {
            let _ = signals.recv().await;
            std::future::pending::<()>().await;
        });
        let mut shown = Vec::new();
        let forward = forward_messages(sender.subscribe(), |m| shown.push(m));
        let transfers = async move {
            let _ = sender.send(message("ble://phone", TransferState::Disconnected));
            for _ in 0..100 {
                let _ = sender.send(message("another", TransferState::ReceivingFiles));
                tokio::task::yield_now().await;
            }
        };
        tokio::join!(forward, transfers);
        assert_eq!(shown.len(), 101);
        assert_eq!(shown[0].id, "ble://phone");
    }
}
