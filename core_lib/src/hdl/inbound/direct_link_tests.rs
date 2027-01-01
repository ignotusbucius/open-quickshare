//! Receives that move to a direct link, against a scripted sender, and a real
//! sender and receiver against each other.
use std::net::Ipv4Addr;

use tokio::io::DuplexStream;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;
use crate::hdl::FakeNm;
use crate::hdl::testing::*;
use crate::hdl::{MigratableStream, OutboundRequest, ble_session_id};
use crate::listen::BIND_LIST;
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::Medium;
use crate::location_nearby_connections::v1_frame::FrameType;

const ID: &str = "ble-test-1";
const FILE: i64 = 7;

/// A receive past the handshake, waiting for the introduction. Its sender is on
/// no network of ours and can host one.
fn keyed(
    socket: DuplexStream,
    sender: &Sender<ChannelMessage>,
    side: bool,
) -> (InboundRequest<MigratableStream>, FakeNm) {
    // Files land here, not in the user's downloads.
    *crate::CUSTOM_DOWNLOAD.write().unwrap() = Some(std::env::temp_dir());
    let socket = MigratableStream::Ble(socket);
    let mut ir = InboundRequest::new(socket, ID.to_owned(), sender.clone());
    let (nm, radio) = FakeNm::new();
    ir.radio = radio;
    set_keys(&mut ir.state, side);
    ir.state.state = TransferState::ReceivedPairedKeyResult;
    ir.set_bwu_tcp_port(1);
    ir.set_local_endpoint_id(*b"RECV");
    ir.remote_ip = Some([203, 0, 113, 1]);
    ir.peer_can_host_wifi = true;
    ir.bwu_try_hotspot = true;
    // Another test may just have the setting on.
    ir.force_direct = false;
    (ir, nm)
}

/// The other device, the user, and the machine around a receive.
struct Receive {
    peer: Peer<DuplexStream>,
    sender: Sender<ChannelMessage>,
    ui: broadcast::Receiver<ChannelMessage>,
    nm: FakeNm,
    radio: std::sync::Arc<Radio>,
    file: TestFile,
}

fn receive() -> (InboundRequest<MigratableStream>, Receive) {
    receive_over(64 * 1024)
}

/// Over a link that takes only so many bytes unread.
fn receive_over(capacity: usize) -> (InboundRequest<MigratableStream>, Receive) {
    let (sender, ui) = broadcast::channel(50);
    let (ours, theirs) = tokio::io::duplex(capacity);
    let (ir, nm) = keyed(ours, &sender, true);
    let r = Receive {
        radio: ir.radio.clone(),
        peer: Peer::new(theirs),
        sender,
        ui,
        nm,
        file: TestFile::missing(),
    };
    (ir, r)
}

type Ended = (InboundRequest<MigratableStream>, anyhow::Error);

async fn run(mut ir: InboundRequest<MigratableStream>) -> Ended {
    loop {
        if let Err(e) = ir.step().await {
            return (ir, e);
        }
    }
}

async fn ended(run: JoinHandle<Ended>) -> Ended {
    patiently(run).await.unwrap()
}

/// Offer one file, which the user accepts.
async fn consent(r: &mut Receive, size: u64) {
    r.peer
        .send_sharing(&introduction(&[(FILE, &r.file.name(), size)]))
        .await;
    sleep(Duration::from_millis(100)).await;
    command(&r.sender, ID, TransferAction::ConsentAccept);
}

async fn requested(r: &mut Receive) {
    assert_eq!(r.peer.recv_upgrade().await.0, EventType::UpgradePathRequest);
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Everything the session still has to say in the next `seconds`.
async fn hear(peer: &mut Peer<DuplexStream>, seconds: u64) -> Vec<OfflineFrame> {
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut frames = Vec::new();
    while let Ok(Some(frame)) = tokio::time::timeout_at(end, peer.recv()).await {
        frames.push(frame);
    }
    frames
}

/// Where in the upgrade something happens.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    Before,
    RoleSwitch,
    Join,
    HostedWait,
    Drain,
}

/// Bring the upgrade of an accepted receive to `stage`. Returns the new
/// channel, if there is one.
async fn advance(r: &mut Receive, stage: Stage, n: u8) -> Option<TcpStream> {
    if stage == Stage::Before {
        return None;
    }
    requested(r).await;
    match stage {
        Stage::Before | Stage::RoleSwitch => None,
        Stage::Join => {
            r.nm.set(|nm| nm.activation = Duration::from_secs(15));
            r.peer.send(hotspot_offer(1, false)).await;
            sleep(Duration::from_secs(8)).await;
            assert_eq!(r.nm.active().as_deref(), Some("packet-qs-join"));
            None
        }
        Stage::HostedWait => {
            r.nm.set(|nm| nm.address = format!("127.0.0.{n}"));
            r.peer.send(upgrade(EventType::UpgradeFailure, None)).await;
            assert_eq!(
                r.peer.recv_upgrade().await.0,
                EventType::UpgradePathAvailable
            );
            None
        }
        Stage::Drain => {
            let (listener, port) = listen().await;
            r.peer.send(hotspot_offer(port, false)).await;
            let mut tcp = accepted(&listener).await;
            read_plain(&mut tcp).await;
            assert_eq!(
                r.peer.recv_upgrade().await.0,
                EventType::LastWriteToPriorChannel
            );
            Some(tcp)
        }
    }
}

async fn assert_undone(tcp: Option<TcpStream>, nm: &FakeNm, radio: &Radio) {
    if let Some(tcp) = tcp {
        assert!(Peer::new(tcp).recv().await.is_none());
    }
    radio.free().await;
    assert_eq!(nm.active().as_deref(), Some("Home"));
}

#[tokio::test(start_paused = true)]
async fn a_due_upgrade_wakes_the_session() {
    let (mut ir, mut r) = receive();
    let start = Instant::now();
    ir.bwu_retry_at = Some(start + Duration::from_secs(6));
    // The first half of a frame arrives meanwhile.
    let bytes = r.peer.seal(&keepalive(false));
    let (first, second) = bytes.split_at(bytes.len() / 2);
    r.peer.socket.write_all(first).await.unwrap();
    timeout(Duration::from_secs(60), ir.handle())
        .await
        .expect("nothing wakes the session")
        .unwrap();
    assert_eq!(start.elapsed().as_secs(), 6);
    assert!(ir.bwu_retry_due());
    r.peer.socket.write_all(second).await.unwrap();
    ir.handle().await.unwrap();
    assert_eq!(
        frame_type(&r.peer.recv().await.unwrap()),
        FrameType::KeepAlive
    );
}

#[tokio::test(start_paused = true)]
async fn the_answer_to_a_keepalive_is_not_answered() {
    let (mut ir, mut r) = receive();
    r.peer.send(keepalive(true)).await;
    r.peer.send(keepalive(false)).await;
    ir.handle().await.unwrap();
    ir.handle().await.unwrap();
    assert_eq!(hear(&mut r.peer, 1).await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_ack_is_consumed_and_only_waited_for_if_announced() {
    for announced in [false, true] {
        let (ir, mut r) = receive();
        let run = tokio::spawn(run(ir));
        consent(&mut r, LARGE).await;
        requested(&mut r).await;
        let (listener, port) = listen().await;
        r.peer.send(hotspot_offer(port, announced)).await;
        let mut tcp = accepted(&listener).await;
        read_plain(&mut tcp).await;
        let start = Instant::now();
        if announced {
            // Later than the 3 s this used to be waited for.
            sleep(Duration::from_secs(4)).await;
            write_plain(&mut tcp, &upgrade(EventType::ClientIntroductionAck, None)).await;
        }
        assert_eq!(
            r.peer.recv_upgrade().await.0,
            EventType::LastWriteToPriorChannel
        );
        assert_eq!(start.elapsed().as_secs(), if announced { 4 } else { 0 });
        r.peer
            .send(upgrade(EventType::LastWriteToPriorChannel, None))
            .await;
        r.peer
            .send(upgrade(EventType::SafeToClosePriorChannel, None))
            .await;
        // The next frame on the new channel is read as what it is, and ours
        // follow the last one the peer got.
        let mut peer = r.peer.on(tcp);
        peer.send(keepalive(false)).await;
        assert_eq!(
            frame_type(&peer.recv().await.unwrap()),
            FrameType::KeepAlive
        );
        peer.send_sharing(&cancel()).await;
        let (ir, e) = ended(run).await;
        assert!(is_not_an_error(&e), "{e}");
        assert_eq!(ir.state.state, TransferState::Cancelled);
        assert!(matches!(ir.socket, MigratableStream::Tcp(_)));
    }
}

#[tokio::test(start_paused = true)]
async fn a_missing_or_wrong_ack_ends_the_session() {
    let ack = prefixed(&upgrade(EventType::ClientIntroductionAck, None).encode_to_vec());
    let wrong = prefixed(&keepalive(false).encode_to_vec());
    for answer in [&[][..], &ack[..ack.len() - 1], &wrong] {
        let (ir, mut r) = receive();
        let run = tokio::spawn(ir.run(CancellationToken::new()));
        consent(&mut r, LARGE).await;
        requested(&mut r).await;
        let (listener, port) = listen().await;
        r.peer.send(hotspot_offer(port, true)).await;
        let mut tcp = accepted(&listener).await;
        read_plain(&mut tcp).await;
        let start = Instant::now();
        tcp.write_all(answer).await.unwrap();
        patiently(run).await.unwrap();
        assert!(start.elapsed() <= Duration::from_millis(10_010));
        let rest = r.peer.recv_rest().await;
        assert!(rest.iter().all(|f| event(f).is_none()));
        let states = states(&mut r.ui, ID);
        assert_eq!(states.last(), Some(&TransferState::Disconnected));
        assert_undone(Some(tcp), &r.nm, &r.radio).await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_senders_cancel_is_seen_during_an_upgrade() {
    for stage in [
        Stage::RoleSwitch,
        Stage::Join,
        Stage::HostedWait,
        Stage::Drain,
    ] {
        for hangs_up in [false, true] {
            let (ir, mut r) = receive();
            let run = tokio::spawn(run(ir));
            consent(&mut r, LARGE).await;
            let tcp = advance(&mut r, stage, 21).await;
            let start = Instant::now();
            // Its Cancel, or its app just closing the session.
            let expected = if hangs_up {
                r.peer.send(disconnection()).await;
                TransferState::Disconnected
            } else {
                r.peer.send_sharing(&cancel()).await;
                TransferState::Cancelled
            };
            let (ir, e) = ended(run).await;
            assert!(is_not_an_error(&e), "{stage:?}: {e}");
            assert!(start.elapsed() < Duration::from_secs(1), "{stage:?}");
            assert_eq!(ir.state.state, expected);
            drop(ir);
            assert_undone(tcp, &r.nm, &r.radio).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_users_cancel_is_seen_during_an_upgrade() {
    for stage in [
        Stage::Before,
        Stage::RoleSwitch,
        Stage::Join,
        Stage::HostedWait,
        Stage::Drain,
    ] {
        let (ir, mut r) = receive();
        let run = tokio::spawn(run(ir));
        if stage == Stage::Before {
            // Accept and Cancel are both there before the session sees either.
            let introduction = introduction(&[(FILE, &r.file.name(), LARGE)]);
            r.peer.send_sharing(&introduction).await;
            sleep(Duration::from_millis(100)).await;
            command(&r.sender, ID, TransferAction::ConsentAccept);
        } else {
            consent(&mut r, LARGE).await;
        }
        let tcp = advance(&mut r, stage, 22).await;
        if stage != Stage::Before {
            flood(&r.sender).await;
        }
        command(&r.sender, ID, TransferAction::TransferCancel);
        flood(&r.sender).await;
        let start = Instant::now();
        let (ir, e) = ended(run).await;
        assert!(is_not_an_error(&e), "{stage:?}: {e}");
        assert!(start.elapsed() < Duration::from_secs(1), "{stage:?}");
        assert_eq!(ir.state.state, TransferState::Cancelled);
        drop(ir);
        if matches!(stage, Stage::Before | Stage::RoleSwitch) {
            assert_eq!(r.nm.count("nmcli"), 0);
        }
        assert_undone(tcp, &r.nm, &r.radio).await;
    }
}

#[tokio::test(start_paused = true)]
async fn both_users_cancelling_at_once_is_reported_once() {
    let (ir, mut r) = receive();
    let run = tokio::spawn(run(ir));
    consent(&mut r, LARGE).await;
    advance(&mut r, Stage::RoleSwitch, 0).await;
    r.peer.send_sharing(&cancel()).await;
    reported(&mut r.ui, ID, TransferState::Cancelled).await;
    command(&r.sender, ID, TransferAction::TransferCancel);
    let (ir, e) = ended(run).await;
    assert!(is_not_an_error(&e));
    assert!(ir.commands.cancel.is_cancelled());
    assert_eq!(states(&mut r.ui, ID), []);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_cannot_keep_the_radio() {
    for stage in [Stage::RoleSwitch, Stage::Join, Stage::HostedWait] {
        let (ir, mut r) = receive();
        let run = tokio::spawn(run(ir));
        consent(&mut r, LARGE).await;
        advance(&mut r, stage, 23).await;
        let start = Instant::now();
        ping_without_reading(&mut r.peer).await;
        let (ir, e) = ended(run).await;
        assert!(ends_session(&e) && !is_not_an_error(&e), "{stage:?}: {e}");
        assert!(
            start.elapsed() < WRITE_LIMIT + Duration::from_secs(1),
            "{stage:?}"
        );
        drop(ir);
        r.radio.free().await;
        assert_eq!(r.nm.active().as_deref(), Some("Home"));
    }
}

#[tokio::test(start_paused = true)]
async fn no_switch_unless_the_peer_can_be_told_to_close_the_old_channel() {
    let (ir, mut r) = receive_over(64);
    let run = tokio::spawn(run(ir));
    consent(&mut r, LARGE).await;
    let tcp = advance(&mut r, Stage::Drain, 0).await;
    // The peer is done with the old channel, but no longer reads our answer.
    for event in [
        EventType::SafeToClosePriorChannel,
        EventType::LastWriteToPriorChannel,
    ] {
        r.peer.send(upgrade(event, None)).await;
    }
    let (ir, e) = ended(run).await;
    assert!(ends_session(&e) && !is_not_an_error(&e), "{e}");
    assert!(matches!(ir.socket, MigratableStream::Ble(_)));
    drop(ir);
    assert_undone(tcp, &r.nm, &r.radio).await;
}

#[tokio::test(start_paused = true)]
async fn the_last_chunk_during_the_drain_finishes_the_receive() {
    let (ir, mut r) = receive();
    let run = tokio::spawn(run(ir));
    consent(&mut r, LARGE).await;
    let mut tcp = advance(&mut r, Stage::Drain, 0).await.unwrap();
    let half = LARGE / 32;
    let mut offset = 0;
    while offset < LARGE {
        let size = half.min(LARGE - offset);
        let chunk = file_chunk(FILE, LARGE, offset, vec![5; size as usize]);
        r.peer.send(chunk).await;
        offset += size;
    }
    r.peer
        .send(file_chunk(FILE, LARGE, LARGE, Vec::new()))
        .await;
    // The old channel closes right behind it; the new one is still open.
    drop(r.peer);
    let (ir, e) = ended(run).await;
    assert!(is_not_an_error(&e), "{e}");
    assert_eq!(ir.state.state, TransferState::Finished);
    assert!(matches!(ir.socket, MigratableStream::Ble(_)));
    drop(ir);
    assert!(
        read_frame_resumable(&mut tcp, &mut Vec::new())
            .await
            .is_err()
    );
    assert_eq!(std::fs::metadata(&r.file.0).unwrap().len(), LARGE);
}

#[tokio::test(start_paused = true)]
async fn an_accept_after_a_long_wait_is_not_lost() {
    let (mut ir, mut r) = receive();
    // As with a phone on our network: an upgrade is under way before the user
    // has been asked. What it waits for doesn't matter here.
    let introduction = introduction(&[(FILE, &r.file.name(), 1000)]);
    r.peer.send_sharing(&introduction).await;
    ir.while_serving(async {
        sleep(Duration::from_secs(1)).await;
        flood(&r.sender).await;
        command(&r.sender, ID, TransferAction::ConsentAccept);
        flood(&r.sender).await;
    })
    .await
    .unwrap();
    assert_eq!(ir.state.state, TransferState::WaitingForUserConsent);
    ir.handle().await.unwrap();
    assert_eq!(ir.state.state, TransferState::ReceivingFiles);
}

#[tokio::test(start_paused = true)]
async fn a_second_accept_does_not_reopen_the_files() {
    let (mut ir, mut r) = receive();
    let introduction = introduction(&[(FILE, &r.file.name(), 1000)]);
    r.peer.send_sharing(&introduction).await;
    ir.handle().await.unwrap();
    ir.handle().await.unwrap();
    command(&r.sender, ID, TransferAction::ConsentAccept);
    ir.handle().await.unwrap();
    r.peer.send(file_chunk(FILE, 1000, 0, vec![5; 400])).await;
    ir.handle().await.unwrap();
    for again in [
        TransferAction::ConsentAccept,
        TransferAction::ConsentDecline,
    ] {
        command(&r.sender, ID, again);
        tokio::task::yield_now().await;
        ir.handle().await.unwrap();
        assert_eq!(ir.state.state, TransferState::ReceivingFiles);
        assert_eq!(std::fs::metadata(&r.file.0).unwrap().len(), 400);
    }
}

#[test]
fn bluetooth_receives_do_not_share_an_id() {
    assert_ne!(ble_session_id("ble-l2cap"), ble_session_id("ble-l2cap"));
}

#[tokio::test(start_paused = true)]
async fn a_failed_join_is_reported_and_followed_by_no_offer_of_our_own() {
    // The network can't be joined, or nobody listens there, or the offer
    // doesn't say what to join.
    for case in 0..3 {
        let (ir, mut r) = receive();
        let run = tokio::spawn(run(ir));
        consent(&mut r, LARGE).await;
        requested(&mut r).await;
        let mut offer = hotspot_offer(1, false);
        r.nm.set(|nm| nm.slow = vec![("connection up uuid", Duration::from_secs(3))]);
        match case {
            0 => {
                r.nm.set(|nm| nm.failing = vec!["connection up packet-qs-join"])
            }
            1 => {}
            _ => {
                let bwu = offer.v1.as_mut().unwrap();
                let bwu = bwu.bandwidth_upgrade_negotiation.as_mut().unwrap();
                let info = bwu.upgrade_path_info.as_mut().unwrap();
                info.wifi_hotspot_credentials = None;
            }
        }
        r.peer.send(offer).await;
        let (answer, info) = r.peer.recv_upgrade().await;
        assert_eq!(answer, EventType::UpgradeFailure);
        assert_eq!(info.medium(), Medium::WifiHotspot);
        assert!(r.radio.lease().is_some(), "the radio is still taken");
        // The next attempt is due after 6 s.
        let heard = hear(&mut r.peer, 5).await;
        assert!(heard.iter().all(|f| event(f).is_none()), "{heard:?}");
        assert_eq!(r.nm.count("hotspot ifname"), 0);

        // The phone tries again by itself.
        r.peer.send(hotspot_offer(1, false)).await;
        let (answer, info) = r.peer.recv_upgrade().await;
        assert_eq!(answer, EventType::UpgradeFailure);
        assert_eq!(info.medium(), Medium::WifiHotspot);
        run.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_radio_in_use_is_left_alone() {
    let (ir, mut r) = receive();
    let _other = r.radio.lease().unwrap();
    let run = tokio::spawn(run(ir));
    consent(&mut r, LARGE).await;
    // The phone isn't asked to host either.
    let heard = hear(&mut r.peer, 5).await;
    assert!(heard.iter().all(|f| event(f).is_none()), "{heard:?}");
    assert_eq!(r.nm.count("nmcli"), 0);
    assert!(!run.is_finished());
    run.abort();
}

#[tokio::test(start_paused = true)]
async fn a_hosted_link_needs_an_introduction() {
    for wrong in [None, Some(keepalive(false)), Some(empty_introduction())] {
        let (ir, mut r) = receive();
        let run = tokio::spawn(run(ir));
        consent(&mut r, LARGE).await;
        advance(&mut r, Stage::HostedWait, 23).await;
        let mut tcp = join_hotspot(23).await;
        if let Some(wrong) = &wrong {
            write_plain(&mut tcp, wrong).await;
        }
        sleep(Duration::from_secs(if wrong.is_some() { 1 } else { 11 })).await;
        assert!(Peer::new(tcp).recv().await.is_none());
        assert_eq!(r.nm.active().as_deref(), Some("Home"));
        // The phone is still on Bluetooth, and so are we.
        r.peer.send(keepalive(false)).await;
        let answer = r.peer.recv().await.unwrap();
        assert_eq!(frame_type(&answer), FrameType::KeepAlive);
        run.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_lost_during_the_role_switch_starts_no_hotspot() {
    let (ir, mut r) = receive();
    let run = tokio::spawn(ir.run(CancellationToken::new()));
    consent(&mut r, LARGE).await;
    requested(&mut r).await;
    drop(r.peer);
    timeout(Duration::from_secs(1), run).await.unwrap().unwrap();
    assert_eq!(r.nm.count("nmcli"), 0);
    let states = states(&mut r.ui, ID);
    assert_eq!(states.last(), Some(&TransferState::Disconnected));
}

#[tokio::test(start_paused = true)]
async fn an_unexpected_end_is_reported_once() {
    use TransferState::{Cancelled, Disconnected, Initial, ReceivingFiles, SentUkeyServerInit};
    for (state, reported) in [
        (Initial, 0),
        (SentUkeyServerInit, 1),
        (ReceivingFiles, 1),
        (Cancelled, 0),
    ] {
        let (mut ir, mut r) = receive();
        ir.state.state = state;
        drop(r.peer);
        patiently(ir.run(CancellationToken::new())).await;
        let mut messages = 0;
        while let Ok(msg) = r.ui.try_recv() {
            assert_eq!(msg.msg.as_client().unwrap().state, Some(Disconnected));
            messages += 1;
        }
        assert_eq!(messages, reported);
    }
}

#[tokio::test(start_paused = true)]
async fn stopping_ends_an_idle_receive_and_takes_its_link_down() {
    let (ir, mut r) = receive();
    let ctk = CancellationToken::new();
    let tracker = TaskTracker::new();
    tracker.spawn(ir.run(ctk.clone()));
    tracker.close();
    consent(&mut r, LARGE).await;
    let tcp = advance(&mut r, Stage::Drain, 0).await.unwrap();
    for e in [
        EventType::LastWriteToPriorChannel,
        EventType::SafeToClosePriorChannel,
    ] {
        r.peer.send(upgrade(e, None)).await;
    }
    // On the new link, whose peer says nothing any more.
    let mut peer = r.peer.on(tcp);
    assert_eq!(
        frame_type(&peer.recv().await.unwrap()),
        FrameType::KeepAlive
    );
    assert!(r.radio.lease().is_none());

    r.nm.set(|nm| nm.slow = vec![("connection up uuid", Duration::from_secs(3))]);
    let start = Instant::now();
    ctk.cancel();
    r.radio.close();
    patiently(tracker.wait()).await;
    assert_eq!(start.elapsed().as_secs(), 0);
    r.radio.free_or_give_up().await;
    assert_eq!(start.elapsed().as_secs(), 3);
    assert_eq!(r.nm.active().as_deref(), Some("Home"));
    let states = states(&mut r.ui, ID);
    assert_eq!(states.last(), Some(&TransferState::Disconnected));
}

#[tokio::test(start_paused = true)]
async fn ending_before_the_keys_exist_is_no_panic() {
    for cancelled in [false, true] {
        let (sender, _ui) = broadcast::channel(50);
        let (ours, theirs) = tokio::io::duplex(4096);
        let socket = MigratableStream::Ble(ours);
        let mut ir = InboundRequest::new(socket, ID.to_owned(), sender.clone());
        ir.state.state = TransferState::ReceivedConnectionRequest;
        let theirs = if cancelled {
            command(&sender, ID, TransferAction::TransferCancel);
            tokio::task::yield_now().await;
            Some(theirs)
        } else {
            drop(theirs);
            None
        };
        let e = ir.handle().await.unwrap_err();
        assert_eq!(is_not_an_error(&e), cancelled);
        assert_eq!(ir.state.state == TransferState::Cancelled, cancelled);
        drop(theirs);
    }
}

#[tokio::test(start_paused = true)]
async fn many_small_files_do_not_flood_the_ui() {
    let (sender, mut ui) = broadcast::channel(4096);
    let (ours, theirs) = tokio::io::duplex(4 * 1024 * 1024);
    let (ir, _nm) = keyed(ours, &sender, true);
    let mut peer = Peer::new(theirs);
    let files: Vec<_> = (0..200).map(|_| TestFile::missing()).collect();
    let names: Vec<_> = files.iter().map(TestFile::name).collect();
    let offered: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| (i as i64, name.as_str(), 10))
        .collect();
    let run = tokio::spawn(run(ir));
    peer.send_sharing(&introduction(&offered)).await;
    sleep(Duration::from_millis(100)).await;
    command(&sender, ID, TransferAction::ConsentAccept);
    sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    for (id, _, size) in offered {
        peer.send(file_chunk(id, size, 0, vec![5; 10])).await;
        peer.send(file_chunk(id, size, size, Vec::new())).await;
    }
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
    let seconds = start.elapsed().as_secs_f64();

    let mut progress = Vec::new();
    while let Ok(msg) = ui.try_recv() {
        if let Some(client) = msg.msg.as_client()
            && client.state == Some(TransferState::ReceivingFiles)
        {
            progress.push(client.metadata.as_ref().unwrap().ack_bytes);
        }
    }
    assert_eq!(progress.last(), Some(&2000));
    // One for the state itself, and the first and the last progress.
    assert!(
        progress.len() as f64 <= 3.0 + 20.0 * seconds,
        "{progress:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_long_hotspot_start_loses_no_payload() {
    use crate::hdl::ble_client::bridge;

    let (mut ir, r) = receive();
    // The real bridge, over a link with little room of its own.
    let (link, far) = tokio::io::duplex(4096);
    let (ours, local) = tokio::io::duplex(64 * 1024);
    ir.socket = MigratableStream::Ble(ours);
    tokio::spawn(bridge(link, local, Vec::new()));
    let (theirs, local) = tokio::io::duplex(64 * 1024);
    tokio::spawn(bridge(far, local, Vec::new()));
    let Receive {
        peer,
        sender,
        nm,
        file,
        ..
    } = r;
    let mut peer = peer.on(theirs);

    // 9 s for a stale profile, 9 s to create the new one, 15 s to connect.
    nm.set(|nm| {
        nm.address = "127.0.0.24".to_owned();
        nm.slow = vec![
            ("connection delete", Duration::from_secs(9)),
            ("device wifi hotspot", Duration::from_secs(9)),
        ];
        nm.activation = Duration::from_secs(15);
    });
    let run = tokio::spawn(run(ir));
    peer.send_sharing(&introduction(&[(FILE, &file.name(), LARGE)]))
        .await;
    sleep(Duration::from_millis(100)).await;
    command(&sender, ID, TransferAction::ConsentAccept);
    assert_eq!(peer.recv_upgrade().await.0, EventType::UpgradePathRequest);
    let start = Instant::now();
    peer.send(upgrade(EventType::UpgradeFailure, None)).await;

    // The phone keeps sending, more than fits into the bridge.
    let mut offset = 0;
    let mut heard = Instant::now();
    let mut longest = Duration::ZERO;
    loop {
        tokio::select! {
            frame = peer.recv() => {
                let frame = frame.unwrap();
                if event(&frame) == Some(EventType::UpgradePathAvailable) {
                    break;
                }
                assert_eq!(frame_type(&frame), FrameType::KeepAlive);
                longest = longest.max(heard.elapsed());
                heard = Instant::now();
            }
            _ = sleep(Duration::from_millis(50)), if offset < 300 * 1024 => {
                let chunk = file_chunk(FILE, LARGE, offset, vec![5; 1024]);
                timeout(Duration::from_secs(1), peer.send(chunk))
                    .await
                    .expect("the bridge is blocked");
                offset += 1024;
            }
        }
    }
    longest = longest.max(heard.elapsed());
    assert!(start.elapsed() > Duration::from_secs(30));
    assert_eq!(offset, 300 * 1024);
    assert!(longest <= Duration::from_millis(5100), "{longest:?}");

    // The rest goes over the new link, and the file is whole.
    let mut tcp = join_hotspot(24).await;
    write_plain(&mut tcp, &upgrade(EventType::ClientIntroduction, None)).await;
    read_plain(&mut tcp).await;
    peer.send(upgrade(EventType::LastWriteToPriorChannel, None))
        .await;
    peer.send(upgrade(EventType::SafeToClosePriorChannel, None))
        .await;
    // Read it until it closes, or the bridge stays behind.
    peer.recv_rest().await;
    let mut peer = peer.on(tcp);
    let rest = vec![5; (LARGE - offset) as usize];
    peer.send(file_chunk(FILE, LARGE, offset, rest)).await;
    peer.send(file_chunk(FILE, LARGE, LARGE, Vec::new())).await;
    let (ir, e) = ended(run).await;
    assert!(is_not_an_error(&e), "{e}");
    assert_eq!(ir.state.state, TransferState::Finished);
    let content = std::fs::read(&file.0).unwrap();
    assert_eq!(content.len() as u64, LARGE);
    assert!(content.iter().all(|b| *b == 5));
}

/// A receive from a device on our own network, as soon as the connection is up.
fn on_our_lan(ir: &mut InboundRequest<MigratableStream>, force_direct: bool) {
    ir.remote_ip = crate::utils::listen_ipv4();
    ir.bwu_try_hotspot = false;
    ir.bwu_pending = true;
    ir.force_direct = force_direct;
}

fn is_upgrade(frame: &OfflineFrame) -> bool {
    event(frame).is_some()
}

#[tokio::test(start_paused = true)]
async fn a_forced_receive_never_offers_the_lan() {
    let _our_lan = BIND_LIST.read().await;
    let (mut ir, mut r) = receive();
    on_our_lan(&mut ir, true);
    let run = tokio::spawn(run(ir));
    // Nothing before the user agrees, and then at once.
    assert!(!hear(&mut r.peer, 10).await.iter().any(is_upgrade));
    consent(&mut r, LARGE).await;
    let start = Instant::now();
    advance(&mut r, Stage::HostedWait, 25).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(r.nm.count("hotspot ifname"), 1);
    r.peer.send(upgrade(EventType::UpgradeFailure, None)).await;

    // From then on the sender is only asked to host, however it answers.
    let mut failed = Instant::now();
    for after in [6, 15, 30] {
        requested(&mut r).await;
        assert_eq!(failed.elapsed().as_secs(), after);
        assert_eq!(r.nm.active().as_deref(), Some("Home"));
        r.peer.send(upgrade(EventType::UpgradeFailure, None)).await;
        failed = Instant::now();
    }
    assert!(!hear(&mut r.peer, 60).await.iter().any(is_upgrade));
    assert_eq!(r.nm.count("hotspot ifname"), 1);
    run.abort();
}

#[tokio::test(start_paused = true)]
async fn a_radio_in_use_does_not_lead_a_forced_receive_to_the_lan() {
    let _our_lan = BIND_LIST.read().await;
    let (mut ir, mut r) = receive();
    on_our_lan(&mut ir, true);
    let other = r.radio.lease().unwrap();
    let run = tokio::spawn(run(ir));
    consent(&mut r, LARGE).await;
    assert!(!hear(&mut r.peer, 5).await.iter().any(is_upgrade));
    drop(other);
    requested(&mut r).await;
    run.abort();
}

#[tokio::test(start_paused = true)]
async fn a_small_forced_receive_stays_on_bluetooth() {
    let _our_lan = BIND_LIST.read().await;
    let (mut ir, mut r) = receive();
    on_our_lan(&mut ir, true);
    let run = tokio::spawn(run(ir));
    consent(&mut r, 1000).await;
    assert!(!hear(&mut r.peer, 60).await.iter().any(is_upgrade));
    assert_eq!(r.nm.count("nmcli"), 0);
    r.peer.send(file_chunk(FILE, 1000, 0, vec![5; 1000])).await;
    r.peer.send(file_chunk(FILE, 1000, 1000, Vec::new())).await;
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test]
async fn a_receive_keeps_the_setting_it_started_with() {
    // The download path is shared by the process, other tests included.
    let downloads = Some(std::env::temp_dir());
    let rqs = crate::RQS::new(crate::Visibility::Invisible, None, downloads, None);
    let (sender, _ui) = broadcast::channel(50);
    let receive = || {
        let (ours, _theirs) = tokio::io::duplex(64);
        InboundRequest::new(ours, ID.to_owned(), sender.clone())
    };
    let before = receive();
    rqs.set_force_wifi_direct(true);
    let during = receive();
    rqs.set_force_wifi_direct(false);
    let after = receive();
    let forced = [&before, &during, &after].map(|ir| ir.force_direct);
    assert_eq!(forced, [false, true, false]);
}

/// A real sender and a real receiver, each with a Wi-Fi of its own. The
/// receiver asks the sender to host, at 127.0.0.`n`.
struct Pair {
    send: JoinHandle<(OutboundRequest<MigratableStream>, anyhow::Error)>,
    receive: JoinHandle<Ended>,
    /// Commands and events of the two users.
    sender: Sender<ChannelMessage>,
    receiver: Sender<ChannelMessage>,
    host: FakeNm,
    guest: FakeNm,
    source: TestFile,
    /// Where the copy lands: next to the source, under another name.
    copy: TestFile,
}

const SEND_ID: &str = "ble://pair";

async fn pair(n: u8) -> Pair {
    pair_with(n, Duration::from_millis(100), |_, _| {}).await
}

/// The user accepts `after` a while.
async fn pair_with(
    n: u8,
    after: Duration,
    prepare: impl FnOnce(&mut OutboundRequest<MigratableStream>, &mut InboundRequest<MigratableStream>),
) -> Pair {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (sender, _) = broadcast::channel(50);
    let (receiver, _) = broadcast::channel(50);
    let source = TestFile::missing();
    std::fs::write(&source.0, vec![6; LARGE as usize]).unwrap();
    let copy = TestFile(source.0.with_file_name(format!(
        "{} (1).txt",
        source.0.file_stem().unwrap().to_str().unwrap()
    )));

    let (host, radio) = FakeNm::new();
    host.set(|nm| nm.address = format!("127.0.0.{n}"));
    let socket = MigratableStream::Ble(a);
    let mut or = OutboundRequest::keyed(socket, SEND_ID, &sender, vec![source.path()]);
    or.use_radio(radio);
    let (mut ir, guest) = keyed(b, &receiver, false);
    // The one frame neither of them has sent at this point.
    ir.send_encrypted_frame(&paired_key_result()).await.unwrap();
    prepare(&mut or, &mut ir);

    let send = tokio::spawn(async move {
        loop {
            if let Err(e) = or.handle().await {
                return (or, e);
            }
        }
    });
    let receive = tokio::spawn(run(ir));
    sleep(after).await;
    command(&receiver, ID, TransferAction::ConsentAccept);
    Pair {
        send,
        receive,
        sender,
        receiver,
        host,
        guest,
        source,
        copy,
    }
}

#[tokio::test(start_paused = true)]
async fn two_computers_move_to_a_direct_link() {
    let p = pair(31).await;
    let (ir, e) = ended(p.receive).await;
    assert!(is_not_an_error(&e), "{e}");
    assert_eq!(ir.state.state, TransferState::Finished);
    assert!(matches!(ir.socket, MigratableStream::Tcp(_)));
    drop(ir);
    let (or, e) = patiently(p.send).await.unwrap();
    assert!(is_not_an_error(&e), "{e}");
    assert_eq!(or.state.state, TransferState::Finished);
    assert_eq!(
        std::fs::read(&p.copy.0).unwrap(),
        std::fs::read(&p.source.0).unwrap()
    );
}

#[tokio::test(start_paused = true)]
async fn computers_on_one_network_use_a_direct_link_if_either_is_told_to() {
    let _our_lan = BIND_LIST.read().await;
    // The other user takes their time, while an unforced receiver offers its LAN
    // address every few seconds.
    for (forced_send, forced_receive) in [(true, false), (true, true), (false, true)] {
        let p = pair_with(33, Duration::from_secs(40), |or, ir| {
            or.set_force_direct(forced_send);
            on_our_lan(ir, forced_receive);
            if forced_send {
                ir.remote_ip = None; // it doesn't say
            }
        })
        .await;
        let start = Instant::now();
        let (ir, e) = ended(p.receive).await;
        assert!(is_not_an_error(&e), "{e}");
        assert_eq!(ir.state.state, TransferState::Finished);
        assert!(ir.join_guard.is_some(), "not over a direct link");
        assert!(start.elapsed() < Duration::from_secs(20));
        drop(ir);
        let (or, _) = patiently(p.send).await.unwrap();
        assert_eq!(or.state.state, TransferState::Finished);
        drop(or);
        assert_eq!(std::fs::metadata(&p.copy.0).unwrap().len(), LARGE);
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancel_on_one_computer_ends_the_other_during_the_upgrade() {
    for by_sender in [false, true] {
        // The guest takes its time to join, so that both are in the middle of
        // the upgrade; and once in the middle of the hosting.
        for hosting in [false, true] {
            let p = pair(32).await;
            let slow = if hosting { &p.host } else { &p.guest };
            slow.set(|nm| nm.activation = Duration::from_secs(12));
            sleep(Duration::from_secs(3)).await;
            let (id, user) = if by_sender {
                (SEND_ID, &p.sender)
            } else {
                (ID, &p.receiver)
            };
            command(user, id, TransferAction::TransferCancel);
            let start = Instant::now();
            let (ir, e) = ended(p.receive).await;
            assert!(is_not_an_error(&e), "{e}");
            let (or, e) = patiently(p.send).await.unwrap();
            assert!(is_not_an_error(&e), "{e}");
            assert!(start.elapsed() < Duration::from_secs(1));
            let (theirs, ours) = if by_sender {
                (&ir.state.state, &or.state.state)
            } else {
                (&or.state.state, &ir.state.state)
            };
            assert_eq!(*ours, TransferState::Cancelled);
            assert_eq!(*theirs, TransferState::Disconnected);
            assert!(matches!(ir.socket, MigratableStream::Ble(_)));
            // Accepted, but not a byte of it arrived.
            assert_eq!(std::fs::metadata(&p.copy.0).unwrap().len(), 0);
        }
    }
}
