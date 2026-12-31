//! Stopping while a transfer runs over a temporary network must bring the
//! user's own Wi-Fi back, even if the transfer's task never gets to clean up.
//! In a test binary of its own, as it puts a fake `nmcli` on the PATH.
#![cfg(all(feature = "experimental", target_os = "linux"))]

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use rqs_lib::RQS;
use rqs_lib::hdl::{allow_network_changes, join_wifi, start_hotspot};

/// Keeps the profiles as files, and is as slow as the real one: a profile only
/// exists some time after the command creating it started. The file `active` has
/// the Wi-Fi interface's connection. The user's own only comes back when asked
/// for by UUID, as if it didn't autoconnect.
const FAKE_NMCLI: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
cd "$(dirname "$0")"
if [ "$*" = "-t -f UUID,DEVICE,NAME connection show --active" ]; then
  echo "11111111-aaaa:eth0:Wired"
  cat active
  exit
fi
echo "$*" >> log
case "$*" in
  "-t -f DEVICE,TYPE device") echo "wlan0:wifi" ;;
  "-g IP4.ADDRESS"*) echo "192.168.49.2/24" ;;
  "connection up uuid 22222222-bbbb ifname wlan0")
    sleep 0.3; cat home > active; echo "restored" >> log ;;
  *"connection up packet-qs-join") echo "44444444-dddd:wlan0:packet-qs-join" > active ;;
  "connection add"*) sleep 0.6; touch packet-qs-join ;;
  "device wifi hotspot"*)
    sleep 0.6; touch packet-qs-hotspot
    echo "55555555-eeee:wlan0:packet-qs-hotspot" > active ;;
  "connection delete"*)
    sleep 0.1; rm "$3" || exit 10
    if grep -q "$3" active; then : > active; fi ;;
esac
"#;

#[test]
fn stopping_restores_the_previous_wifi() {
    let dir = std::env::temp_dir().join(format!("oqs-fake-nmcli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let nmcli = dir.join("nmcli");
    std::fs::write(&nmcli, FAKE_NMCLI).unwrap();
    std::fs::set_permissions(&nmcli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = "22222222-bbbb:wlan0:Home\\:5G\n";
    std::fs::write(dir.join("home"), home).unwrap();
    let active = dir.join("active");
    std::fs::write(&active, home).unwrap();
    // Nothing but the fake: if it can't be executed (a noexec temp directory),
    // the real nmcli must not be found instead and switch the host's Wi-Fi.
    // SAFETY: the only test of this binary, and no other thread runs yet.
    unsafe { std::env::set_var("PATH", &dir) };

    // What was logged since the last call.
    let mut seen = 0;
    let mut take_log = || {
        let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        let new = log[seen..].to_string();
        seen = log.len();
        new
    };
    let left_behind =
        || dir.join("packet-qs-join").exists() || dir.join("packet-qs-hotspot").exists();
    let pause = |ms| tokio::time::sleep(Duration::from_millis(ms));

    // One thread: anything blocking would hold up the timers.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // A transfer over the phone's network is still running.
        let joined = join_wifi("DIRECT-phone", "password").await.unwrap();
        assert!(left_behind());
        take_log();
        RQS::default().begin_stop().await;
        assert!(!left_behind());
        assert_eq!(
            take_log(),
            "connection delete packet-qs-join\n\
             connection up uuid 22222222-bbbb ifname wlan0\nrestored\n"
        );
        drop(joined);

        // Same over a network of our own. A second transfer must not touch it.
        allow_network_changes();
        let hosted = start_hotspot().await.unwrap();
        assert!(left_behind());
        take_log();
        assert!(join_wifi("DIRECT-phone", "password").await.is_err());
        assert!(start_hotspot().await.is_err());
        assert_eq!(take_log(), "");
        RQS::default().begin_stop().await;
        assert!(!left_behind());
        assert_eq!(
            take_log(),
            "connection delete packet-qs-hotspot\n\
             connection up uuid 22222222-bbbb ifname wlan0\nrestored\n"
        );
        drop(hosted);

        // The user has picked another network meanwhile: that one stays.
        for host in [true, false] {
            allow_network_changes();
            let (_hosted, _joined);
            if host {
                _hosted = start_hotspot().await.unwrap();
            } else {
                _joined = join_wifi("DIRECT-phone", "password").await.unwrap();
            }
            std::fs::write(&active, "33333333-cccc:wlan0:Cafe\n").unwrap();
            take_log();
            RQS::default().begin_stop().await;
            assert!(!left_behind());
            let calls = take_log();
            assert!(!calls.contains("connection up"), "{calls}");
            std::fs::write(&active, home).unwrap();
        }

        // A session still running must not take the PC off its Wi-Fi again.
        assert!(join_wifi("DIRECT-phone", "password").await.is_err());
        assert!(start_hotspot().await.is_err());
        let calls = take_log();
        assert!(!calls.contains("connection add"), "{calls}");
        assert!(!calls.contains("wifi hotspot"), "{calls}");

        // The transfer has just ended, and its cleanup is under way.
        allow_network_changes();
        let joined = join_wifi("DIRECT-phone", "password").await.unwrap();
        take_log();
        let started = Instant::now();
        drop(joined);
        assert!(started.elapsed() < Duration::from_millis(100), "blocked");
        pause(50).await;
        RQS::default().begin_stop().await;
        assert!(!left_behind());
        assert_eq!(
            take_log(),
            "connection delete packet-qs-join\n\
             connection up uuid 22222222-bbbb ifname wlan0\nrestored\n"
        );

        // The network is only being set up; cancelled or not, nmcli goes on.
        for cancelled in [true, false] {
            allow_network_changes();
            let mut join = Box::pin(join_wifi("DIRECT-phone", "password"));
            while !take_log().contains("connection add") {
                tokio::select! { _ = &mut join => panic!(), _ = pause(10) => {} }
            }
            let session = (!cancelled).then(|| tokio::spawn(join));
            RQS::default().begin_stop().await;
            pause(700).await;
            assert!(!left_behind(), "cancelled: {cancelled}");
            // It never left the user's network, which must not be interrupted.
            assert_eq!(std::fs::read_to_string(&active).unwrap(), home);
            let calls = take_log();
            assert!(!calls.contains("connection up"), "{calls}");
            if let Some(session) = session {
                assert!(session.await.unwrap().is_err());
            }

            allow_network_changes();
            let mut host = Box::pin(start_hotspot());
            while !take_log().contains("wifi hotspot") {
                tokio::select! { _ = &mut host => panic!(), _ = pause(10) => {} }
            }
            let session = (!cancelled).then(|| tokio::spawn(host));
            RQS::default().begin_stop().await;
            pause(700).await;
            assert!(!left_behind(), "cancelled: {cancelled}");
            assert!(take_log().ends_with("restored\n"));
            drop(session);
        }

        // The next transfer waits for the previous one's cleanup.
        allow_network_changes();
        drop(join_wifi("DIRECT-phone", "password").await.unwrap());
        let _joined = join_wifi("DIRECT-phone", "password").await.unwrap();
        pause(600).await;
        assert!(left_behind());
    });

    // Without a running runtime: dropped outside of it, or just before it
    // stops being driven.
    let joined = runtime.block_on(join_wifi("DIRECT-phone", "password"));
    take_log();
    drop(joined.unwrap());
    assert!(!left_behind());
    assert!(take_log().ends_with("restored\n"));

    runtime.block_on(async { drop(join_wifi("DIRECT-phone", "password").await.unwrap()) });
    std::thread::sleep(Duration::from_millis(1000));
    assert!(!left_behind());
    assert!(take_log().ends_with("restored\n"));
    std::fs::remove_dir_all(dir).unwrap();
}
