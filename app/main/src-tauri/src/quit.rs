//! Quitting. Dying on the spot would skip the service's cleanup: the mDNS
//! goodbye, without which phones keep listing a PC that is gone, and the way
//! back from a temporary Wi-Fi network to the user's own.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Once, PoisonError};
use std::time::Duration;

use rqs_lib::{SendInfo, RQS};
use tauri::{AppHandle, Manager};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::AppState;

/// How long quitting waits for the service to stop. Bluetooth teardown can
/// hang on D-Bus, and a process that ignores SIGTERM holds up a logout.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// What `RQS::run` returns.
type ServiceChannels = (mpsc::Sender<SendInfo>, broadcast::Receiver<()>);

/// Ends the process after [`STOP_TIMEOUT`], whatever state it is in by then:
/// on a thread of its own, as the runtime's may all be blocked.
fn start_deadline() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(STOP_TIMEOUT);
            // Logging blocks while the disk doesn't respond: give it a moment, no
            // more.
            std::thread::spawn(|| {
                warn!("the service didn't stop within {STOP_TIMEOUT:?}, quitting anyway");
            });
            std::thread::sleep(Duration::from_millis(100));
            std::process::exit(0);
        });
    });
}

/// The returned token is cancelled on SIGTERM (logout, `systemctl stop`,
/// `kill`) or SIGINT (Ctrl-C). From this call on they no longer end the process
/// by themselves, but start the deadline for doing so.
pub fn quit_on_signal() -> CancellationToken {
    let quit = CancellationToken::new();
    #[cfg(unix)]
    if let Err(e) = watch_signals(quit.clone()) {
        warn!("quit_on_signal: can't listen for signals: {e}");
    }
    quit
}

/// On a thread and runtime of its own, for the same reason as the deadline.
#[cfg(unix)]
fn watch_signals(quit: CancellationToken) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (mut term, mut int) = {
        let _guard = runtime.enter();
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        )
    };
    std::thread::spawn(move || {
        let name = runtime.block_on(async {
            tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            }
        });
        // Before logging, which may block.
        start_deadline();
        quit.cancel();
        info!("{name} received, quitting");
    });
    Ok(())
}

/// Stops the service and exits. Returns at once; asking again while that is
/// under way changes nothing.
pub fn quit_app(app_handle: &AppHandle) {
    static QUITTING: AtomicBool = AtomicBool::new(false);
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    start_deadline();

    let app_handle = app_handle.clone();
    tauri::async_runtime::spawn(async move {
        // The lock must not be held while waiting: D-Bus calls and commands
        // take it on the threads the service needs to wind down.
        let stopped = app_handle
            .state::<AppState>()
            .rqs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_stop();
        stopped.await;
        app_handle.exit(-1);
    });
}

/// Starts the service, or exits if asked to quit meanwhile: it is on the air
/// before `run()` is done with Bluetooth, which can take a while.
pub async fn start_service(
    app_handle: &AppHandle,
    mut rqs: RQS,
    quit: &CancellationToken,
) -> (RQS, ServiceChannels) {
    let quitting = quit.clone();
    // Off the worker threads: connecting to D-Bus can block.
    let started = tauri::async_runtime::spawn_blocking(move || {
        tauri::async_runtime::block_on(async move {
            tokio::select! {
                biased;
                _ = quitting.cancelled() => (rqs, None),
                started = rqs.run() => (rqs, Some(started.unwrap())),
            }
        })
    });

    match started.await.unwrap() {
        (rqs, Some(channels)) => (rqs, channels),
        (mut rqs, None) => {
            rqs.stop().await;
            crate::store::flush(app_handle);
            std::process::exit(0);
        }
    }
}
