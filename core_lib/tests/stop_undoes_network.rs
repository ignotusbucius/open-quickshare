//! Stopping while a transfer runs over a temporary network must bring the
//! user's own Wi-Fi back, even if the transfer's task never gets to clean up.
//! In a test binary of its own, as it puts a fake `nmcli` on the PATH.
#![cfg(all(feature = "experimental", target_os = "linux"))]

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use rqs_lib::RQS;
use rqs_lib::hdl::{join_wifi, start_hotspot};

const FAKE_NMCLI: &str = r#"#!/bin/sh
echo "$*" >> "$0.log"
case "$*" in
  "-t -f DEVICE,TYPE device") echo "wlan0:wifi" ;;
  *"--active") echo "Home:wlan0" ;;
  "-g IP4.ADDRESS"*) echo "192.168.49.2/24" ;;
  "connection up Home") sleep 1 ;;
esac
"#;

#[test]
fn stopping_restores_the_previous_wifi() {
    let dir = std::env::temp_dir().join(format!("oqs-fake-nmcli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let nmcli = dir.join("nmcli");
    std::fs::write(&nmcli, FAKE_NMCLI).unwrap();
    std::fs::set_permissions(&nmcli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
    // SAFETY: the only test of this binary, and no other thread runs yet.
    unsafe { std::env::set_var("PATH", path) };

    let log = dir.join("nmcli.log");
    let take_log = || {
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_file(&log);
        calls
    };

    // One thread: anything blocking in the cleanup would stall the ticks.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut rqs = RQS::default();

        let joined = join_wifi("DIRECT-phone", "password").await.unwrap();
        take_log();
        let stopped = rqs.begin_stop();
        // What a cancelled session does; must neither block nor undo twice.
        let started = Instant::now();
        drop(joined);
        assert!(started.elapsed() < Duration::from_millis(500));

        let mut ticks = 0;
        tokio::select! {
            _ = stopped => {}
            _ = async { loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                ticks += 1;
            } } => {}
        }
        assert!(ticks > 5, "the cleanup blocked the runtime");
        assert_eq!(
            take_log(),
            "connection delete packet-qs-join\nconnection up Home\n"
        );

        // A session still running must not take the PC off its Wi-Fi again.
        assert!(join_wifi("DIRECT-phone", "password").await.is_err());
        assert!(start_hotspot().await.is_err());
        let calls = take_log();
        assert!(!calls.contains("connection add"), "{calls}");
        assert!(!calls.contains("wifi hotspot"), "{calls}");
    });
    std::fs::remove_dir_all(dir).unwrap();
}
