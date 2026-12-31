//! Quitting. Dying on the spot would skip the service's mDNS goodbye, and
//! phones would keep listing a PC that is gone.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::PoisonError;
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

/// SIGTERM (logout, `systemctl stop`, `kill`) and SIGINT (Ctrl-C). From
/// `new()` on they no longer end the process: `recv()` must be awaited.
pub struct QuitSignal {
    #[cfg(unix)]
    signals: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
}

impl QuitSignal {
    #[cfg(unix)]
    pub fn new() -> Self {
        use tokio::signal::unix::{signal, SignalKind};

        let signals = signal(SignalKind::terminate())
            .and_then(|term| Ok((term, signal(SignalKind::interrupt())?)))
            .inspect_err(|e| warn!("QuitSignal: can't listen for signals: {e}"))
            .ok();
        Self { signals }
    }

    #[cfg(not(unix))]
    pub fn new() -> Self {
        Self {}
    }

    /// Waits for a signal, including one that came in since `new()`.
    pub async fn recv(&mut self) {
        #[cfg(unix)]
        if let Some((term, int)) = &mut self.signals {
            let name = tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            };
            info!("{name} received, quitting");
            return;
        }
        std::future::pending().await
    }
}

/// Stops the service and exits. Returns at once; asking again while that is
/// under way changes nothing.
pub fn quit_app(app_handle: &AppHandle) {
    static QUITTING: AtomicBool = AtomicBool::new(false);
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }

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
        wait_stopped(stopped).await;
        app_handle.exit(-1);
    });
}

/// Starts the service, or exits if asked to quit meanwhile: it is on the air
/// before `run()` is done with Bluetooth, which can take a while.
pub async fn start_service(mut rqs: RQS, quit_signal: &mut QuitSignal) -> (RQS, ServiceChannels) {
    // Off the worker threads: connecting to D-Bus can block, and the signal and
    // the timeout below need a worker to be noticed.
    let quit = CancellationToken::new();
    let quitting = quit.clone();
    let mut starting = tauri::async_runtime::spawn_blocking(move || {
        tauri::async_runtime::block_on(async move {
            tokio::select! {
                started = rqs.run() => return Some((rqs, started.unwrap())),
                _ = quitting.cancelled() => {}
            }
            rqs.stop().await;
            None
        })
    });

    tokio::select! {
        started = &mut starting => started.unwrap().expect("only cancelled below"),
        _ = quit_signal.recv() => {
            quit.cancel();
            wait_stopped(async {
                // It may have finished starting at the same moment.
                if let Ok(Some((mut rqs, _))) = starting.await {
                    rqs.stop().await;
                }
            })
            .await;
            std::process::exit(0);
        }
    }
}

async fn wait_stopped(stopped: impl Future<Output = ()>) {
    if tokio::time::timeout(STOP_TIMEOUT, stopped).await.is_err() {
        warn!("the service didn't stop within {STOP_TIMEOUT:?}, quitting anyway");
    }
}
