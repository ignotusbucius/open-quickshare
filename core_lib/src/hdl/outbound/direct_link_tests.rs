//! Sends that move to a direct link, against a scripted receiver.
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;

use tokio::io::DuplexStream;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use super::*;
use crate::channel::TransferAction;
use crate::hdl::FakeNm;
use crate::hdl::testing::*;
use crate::hdl::{MigratableStream, is_not_an_error};
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;
use crate::location_nearby_connections::v1_frame::FrameType;

const ID: &str = "ble://phone";
const WINDOWS: i32 = location_nearby_connections::os_info::OsType::Windows as i32;

#[allow(private_bounds)]
impl<S: AsyncRead + AsyncWrite + Unpin + WifiUpgradable> OutboundRequest<S> {
    /// A send past the handshake; what's missing is the receiver's
    /// `PAIRED_KEY_RESULT`.
    pub(crate) fn keyed(
        socket: S,
        id: &str,
        sender: &Sender<ChannelMessage>,
        files: Vec<String>,
    ) -> Self {
        let mut or = Self::new(
            *b"SEND",
            socket,
            id.to_owned(),
            sender.clone(),
            OutboundPayload::Files(files),
            RemoteDeviceInfo {
                name: "phone".to_owned(),
                device_type: DeviceType::Phone,
            },
        );
        set_keys(&mut or.state, true);
        or.state.state = TransferState::SentPairedKeyResult;
        // Depends on the networks of the machine that runs the test.
        or.bwu_declined_direct = true;
        or
    }

    pub(crate) fn use_radio(&mut self, radio: std::sync::Arc<Radio>) {
        self.radio = radio;
    }
}

type Ended<S> = (OutboundRequest<S>, anyhow::Error);

async fn run<S: AsyncRead + AsyncWrite + Unpin + WifiUpgradable>(
    mut or: OutboundRequest<S>,
) -> Ended<S> {
    loop {
        if let Err(e) = or.handle().await {
            return (or, e);
        }
    }
}

struct Send {
    or: OutboundRequest<MigratableStream>,
    peer: Peer<DuplexStream>,
    sender: Sender<ChannelMessage>,
    ui: broadcast::Receiver<ChannelMessage>,
    nm: FakeNm,
    radio: std::sync::Arc<Radio>,
    _file: TestFile,
}

/// A send over Bluetooth that is too large to stay there.
fn send() -> Send {
    send_over(64 * 1024)
}

/// The same, over a link that takes only so many bytes unread.
fn send_over(capacity: usize) -> Send {
    let file = TestFile::new(LARGE);
    let (sender, ui) = broadcast::channel(50);
    let (ours, theirs) = tokio::io::duplex(capacity);
    let (nm, radio) = FakeNm::new();
    let socket = MigratableStream::Ble(ours);
    let mut or = OutboundRequest::keyed(socket, ID, &sender, vec![file.path()]);
    or.use_radio(radio.clone());
    Send {
        or,
        peer: Peer::new(theirs),
        sender,
        ui,
        nm,
        radio,
        _file: file,
    }
}

/// Let the send introduce its files, and the user accept them.
async fn consent<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) {
    introduced(peer).await;
    peer.send_sharing(&accept()).await;
}

async fn introduced<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) {
    peer.send_sharing(&paired_key_result()).await;
    for _ in 0..4 {
        peer.recv().await.unwrap(); // the introduction and the sender's accept
    }
}

fn asks_us_to_host() -> OfflineFrame {
    upgrade(EventType::UpgradePathRequest, Some(Default::default()))
}

/// The peer's side of draining the old channel.
async fn drain(peer: &mut Peer<DuplexStream>) {
    assert_eq!(
        peer.recv_upgrade().await.0,
        EventType::LastWriteToPriorChannel
    );
    peer.send(upgrade(EventType::LastWriteToPriorChannel, None))
        .await;
    assert_eq!(
        peer.recv_upgrade().await.0,
        EventType::SafeToClosePriorChannel
    );
    peer.send(upgrade(EventType::SafeToClosePriorChannel, None))
        .await;
}

/// Receive the file and hang up as a phone does. Returns the bytes received.
async fn receive_file<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) -> usize {
    let mut received = 0;
    loop {
        let frame = peer.recv().await.unwrap();
        if !is_file(&frame) {
            continue;
        }
        let chunk = frame.v1.unwrap().payload_transfer.unwrap().payload_chunk;
        let chunk = chunk.unwrap();
        received += chunk.body().len();
        if chunk.flags() & 1 == 1 {
            break;
        }
    }
    peer.send(disconnection()).await;
    received
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Host the network the send joins, and take the file there.
async fn host(mut peer: Peer<DuplexStream>, listener: TcpListener) -> usize {
    let mut tcp = accepted(&listener).await;
    let introduction = read_plain(&mut tcp).await;
    assert_eq!(event(&introduction), Some(EventType::ClientIntroduction));
    drain(&mut peer).await;
    receive_file(&mut peer.on(tcp)).await
}

async fn ended<S>(run: JoinHandle<Ended<S>>) -> Ended<S> {
    patiently(run).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn takes_the_peers_offer_when_our_hotspot_does_not_start() {
    // An Open QuickShare receiver, which reports Windows, first has to bring
    // up its own hotspot. A phone answers at once.
    for (os, answers_after) in [(None, 0), (Some(WINDOWS), 40)] {
        let mut s = send();
        s.or.bwu_declined_direct = false;
        s.or.peer_os = os;
        s.nm.set(|nm| {
            nm.failing = vec!["device wifi hotspot"];
            nm.slow = vec![("connection delete", Duration::from_secs(2))];
        });
        let run = tokio::spawn(run(s.or));
        consent(&mut s.peer).await;
        s.peer.send(asks_us_to_host()).await;
        // Our side is done with the radio by the time it says so.
        assert_eq!(s.peer.recv_upgrade().await.0, EventType::UpgradeFailure);

        sleep(Duration::from_secs(answers_after)).await;
        let (listener, port) = listen().await;
        s.peer.send(hotspot_offer(port, false)).await;
        assert_eq!(host(s.peer, listener).await as u64, LARGE);
        let (or, e) = ended(run).await;
        assert!(is_not_an_error(&e));
        assert_eq!(or.state.state, TransferState::Finished);
    }
}

#[tokio::test(start_paused = true)]
async fn a_phone_that_does_not_host_instead_ends_the_send_in_15_s() {
    let mut s = send();
    s.nm.set(|nm| nm.failing = vec!["device wifi hotspot"]);
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    let start = Instant::now();
    s.peer.send(asks_us_to_host()).await;
    let (or, _) = ended(run).await;
    assert_eq!(or.state.state, TransferState::Cancelled);
    assert!(start.elapsed() < Duration::from_secs(17));
}

#[tokio::test(start_paused = true)]
async fn a_radio_in_use_ends_the_upgrade_untouched() {
    for frame in [asks_us_to_host(), hotspot_offer(1, false)] {
        let mut s = send();
        let _other = s.radio.lease().unwrap();
        let run = tokio::spawn(run(s.or));
        consent(&mut s.peer).await;
        let start = Instant::now();
        s.peer.send(frame).await;
        assert_eq!(s.peer.recv_upgrade().await.0, EventType::UpgradeFailure);
        let (or, _) = ended(run).await;
        assert_eq!(or.state.state, TransferState::Cancelled);
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(s.nm.count("nmcli"), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_gone_before_our_refusal_is_a_lost_connection() {
    for frame in [asks_us_to_host(), hotspot_offer(1, false)] {
        let mut s = send();
        let _other = s.radio.lease().unwrap();
        let run = tokio::spawn(run(s.or));
        consent(&mut s.peer).await;
        s.peer.send(frame).await;
        drop(s.peer);
        let (or, e) = ended(run).await;
        assert!(ends_session(&e) && !is_not_an_error(&e), "{e}");
        assert_ne!(or.state.state, TransferState::Cancelled);
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_direct_offer_is_declined_if_there_is_a_lan() {
    let mut s = send();
    s.or.bwu_declined_direct = false;
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    let (listener, port) = listen().await;
    s.peer.send(hotspot_offer(port, false)).await;
    // The machine that runs the test may have no network at all.
    if crate::utils::local_ipv4().is_some() {
        assert_eq!(s.peer.recv_upgrade().await.0, EventType::UpgradeFailure);
        s.peer.send(hotspot_offer(port, false)).await;
    }
    host(s.peer, listener).await;
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test(start_paused = true)]
async fn the_first_direct_offer_is_taken_if_forced() {
    let mut s = send();
    s.or.bwu_declined_direct = false;
    s.or.set_force_direct(true);
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    let (listener, port) = listen().await;
    s.peer.send(hotspot_offer(port, false)).await;
    assert_eq!(host(s.peer, listener).await as u64, LARGE);
    let (or, _) = ended(run).await;
    assert_eq!(or.state.state, TransferState::Finished);
    // It still counts as a send over Bluetooth.
    assert!(matches!(or.socket, MigratableStream::Tcp(_)));
    assert!(or.over_bluetooth);
}

#[tokio::test(start_paused = true)]
async fn a_forced_send_does_not_mention_the_lan() {
    use crate::utils::local_ipv4;

    for forced in [false, true] {
        let mut s = send();
        s.or.set_force_direct(forced);
        s.or.set_mediums(vec![5, 8, 3, 10]);
        s.or.send_connection_request().await.unwrap();
        let request = read_plain(&mut s.peer.socket).await.v1.unwrap();
        let request = request.connection_request.unwrap();
        let address = request.medium_metadata.unwrap().ip_address;
        if forced {
            assert_eq!(request.mediums, [8, 3, 10]);
            assert_eq!(address, None);
        } else {
            assert_eq!(request.mediums, [5, 8, 3, 10]);
            assert_eq!(address, local_ipv4().map(|ip| ip.to_vec()));
        }
    }
}

/// A LAN offer is declined at once, and nobody connects there.
async fn assert_lan_declined(peer: &mut Peer<DuplexStream>) {
    let lan = TcpListener::bind((Ipv4Addr::from(LAN_HOST), 0))
        .await
        .unwrap();
    let start = Instant::now();
    peer.send(lan_offer(lan.local_addr().unwrap().port())).await;
    let (answer, info) = peer.recv_upgrade().await;
    assert_eq!(answer, EventType::UpgradeFailure);
    assert_eq!(info.medium(), Medium::WifiLan);
    assert!(start.elapsed() < Duration::from_secs(1));
    let connected = timeout(Duration::from_millis(100), lan.accept());
    assert!(connected.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_forced_send_declines_the_lan_and_waits_for_a_direct_link() {
    let mut s = send();
    s.or.set_force_direct(true);
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    // Offered again and again until the user accepts, more than would be
    // tolerated afterwards.
    for _ in 0..2 * BWU_MAX_FALLBACKS {
        assert_lan_declined(&mut s.peer).await;
        sleep(Duration::from_secs(4)).await;
    }
    s.peer.send_sharing(&accept()).await;
    for _ in 0..2 {
        assert_lan_declined(&mut s.peer).await;
        sleep(Duration::from_secs(4)).await;
    }
    let (listener, port) = listen().await;
    s.peer.send(hotspot_offer(port, false)).await;
    assert_eq!(host(s.peer, listener).await as u64, LARGE);
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test(start_paused = true)]
async fn a_lan_offer_takes_the_place_of_an_earlier_direct_one() {
    let mut s = send();
    s.or.set_force_direct(true);
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    // Nobody listens there any more by the time the user accepts.
    s.peer.send(hotspot_offer(1, false)).await;
    assert_lan_declined(&mut s.peer).await;
    s.peer.send_sharing(&accept()).await;
    let (listener, port) = listen().await;
    s.peer.send(hotspot_offer(port, false)).await;
    assert_eq!(host(s.peer, listener).await as u64, LARGE);
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_only_offers_the_lan_ends_a_forced_send() {
    let mut s = send();
    s.or.set_force_direct(true);
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    for _ in 0..BWU_MAX_FALLBACKS {
        assert_lan_declined(&mut s.peer).await;
    }
    let start = Instant::now();
    s.peer.send(lan_offer(1)).await;
    let (or, e) = ended(run).await;
    assert!(is_not_an_error(&e), "{e}");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(or.state.state, TransferState::Cancelled);
    assert!(matches!(or.socket, MigratableStream::Ble(_)));
    drop(or);
    assert_undone(s.peer, None, &s.nm, &s.radio).await;
}

#[tokio::test(start_paused = true)]
async fn an_ack_that_was_not_announced_is_not_waited_for() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    let (listener, port) = listen().await;
    s.peer.send(hotspot_offer(port, false)).await;
    let mut tcp = accepted(&listener).await;
    read_plain(&mut tcp).await;
    let start = Instant::now();
    drain(&mut s.peer).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    receive_file(&mut s.peer.on(tcp)).await;
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test(start_paused = true)]
async fn an_announced_ack_is_not_mistaken_for_the_next_frame() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    let (listener, port) = listen().await;
    s.peer.send(hotspot_offer(port, true)).await;
    let mut tcp = accepted(&listener).await;
    read_plain(&mut tcp).await;
    // Later than the 3 s this used to be waited for.
    sleep(Duration::from_secs(4)).await;
    write_plain(&mut tcp, &upgrade(EventType::ClientIntroductionAck, None)).await;
    drain(&mut s.peer).await;
    receive_file(&mut s.peer.on(tcp)).await;
    // The phone's goodbye was read, so it follows the ACK correctly.
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test(start_paused = true)]
async fn a_missing_or_wrong_ack_ends_the_session() {
    let ack = prefixed(&upgrade(EventType::ClientIntroductionAck, None).encode_to_vec());
    let wrong = prefixed(&keepalive(false).encode_to_vec());
    for answer in [&[][..], &ack[..ack.len() - 1], &wrong] {
        let mut s = send();
        let run = tokio::spawn(run(s.or));
        consent(&mut s.peer).await;
        let (listener, port) = listen().await;
        s.peer.send(hotspot_offer(port, true)).await;
        let mut tcp = accepted(&listener).await;
        read_plain(&mut tcp).await;
        let start = Instant::now();
        tcp.write_all(answer).await.unwrap();
        let (or, e) = ended(run).await;
        assert!(start.elapsed() <= Duration::from_secs(10) + Duration::from_millis(10));
        // The driver reports it as disconnected.
        assert!(ends_session(&e) && !is_not_an_error(&e));
        assert!(!or.state.state.is_final());
        drop(or);
        let rest = s.peer.recv_rest().await;
        assert!(rest.iter().all(|f| event(f).is_none() && !is_file(f)));
        s.radio.free().await;
        assert_eq!(s.nm.active().as_deref(), Some("Home"));
    }
}

/// Where in the upgrade something happens.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    Before,
    OfferWait,
    Join,
    HostedWait,
    Drain,
}

/// Bring an upgrade to `stage`. The connection is the new channel, if there is
/// one. `n` keeps apart the addresses of tests that run at the same time.
async fn advance(
    s: &mut Peer<DuplexStream>,
    nm: &FakeNm,
    stage: Stage,
    n: u8,
) -> Option<TcpStream> {
    match stage {
        Stage::Before => None,
        Stage::OfferWait => {
            s.send_sharing(&accept()).await;
            sleep(Duration::from_secs(1)).await;
            None
        }
        Stage::Join => {
            nm.set(|nm| nm.activation = Duration::from_secs(15));
            s.send_sharing(&accept()).await;
            s.send(hotspot_offer(1, false)).await;
            sleep(Duration::from_secs(8)).await;
            assert_eq!(nm.active().as_deref(), Some("packet-qs-join"));
            None
        }
        Stage::HostedWait => {
            nm.set(|nm| nm.address = format!("127.0.0.{n}"));
            s.send_sharing(&accept()).await;
            s.send(asks_us_to_host()).await;
            assert_eq!(s.recv_upgrade().await.0, EventType::UpgradePathAvailable);
            None
        }
        Stage::Drain => {
            let (listener, port) = listen().await;
            s.send_sharing(&accept()).await;
            s.send(hotspot_offer(port, false)).await;
            let mut tcp = accepted(&listener).await;
            read_plain(&mut tcp).await;
            assert_eq!(s.recv_upgrade().await.0, EventType::LastWriteToPriorChannel);
            Some(tcp)
        }
    }
}

/// Nothing of the file went out, and the machine is back on its own network.
async fn assert_undone(
    mut peer: Peer<DuplexStream>,
    tcp: Option<TcpStream>,
    nm: &FakeNm,
    radio: &Radio,
) {
    assert!(peer.recv_rest().await.iter().all(|f| !is_file(f)));
    if let Some(tcp) = tcp {
        assert!(Peer::new(tcp).recv().await.is_none());
    }
    radio.free().await;
    assert_eq!(nm.active().as_deref(), Some("Home"));
}

#[tokio::test(start_paused = true)]
async fn the_peers_cancel_is_seen_during_an_upgrade() {
    for stage in [
        Stage::OfferWait,
        Stage::Join,
        Stage::HostedWait,
        Stage::Drain,
    ] {
        for began_before in [false, true] {
            let mut s = send();
            let run = tokio::spawn(run(s.or));
            introduced(&mut s.peer).await;
            let [first, second] = split(&cancel());
            if began_before {
                s.peer.send(first.clone()).await;
            }
            let tcp = advance(&mut s.peer, &s.nm, stage, 11).await;
            if !began_before {
                s.peer.send(first).await;
            }
            let start = Instant::now();
            s.peer.send(second).await;
            let (or, e) = ended(run).await;
            assert!(is_not_an_error(&e), "{stage:?}: {e}");
            assert!(start.elapsed() < Duration::from_secs(1), "{stage:?}");
            assert_eq!(or.state.state, TransferState::Cancelled);
            drop(or);
            let states = states(&mut s.ui, ID);
            assert_eq!(states.last(), Some(&TransferState::Cancelled));
            assert_undone(s.peer, tcp, &s.nm, &s.radio).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_users_cancel_is_seen_during_an_upgrade() {
    for stage in [
        Stage::Before,
        Stage::OfferWait,
        Stage::Join,
        Stage::HostedWait,
        Stage::Drain,
    ] {
        let mut s = send();
        let run = tokio::spawn(run(s.or));
        introduced(&mut s.peer).await;
        let tcp = advance(&mut s.peer, &s.nm, stage, 12).await;
        flood(&s.sender).await;
        command(&s.sender, ID, TransferAction::TransferCancel);
        flood(&s.sender).await;
        let start = Instant::now();
        if stage == Stage::Before {
            // Cancelled first, and accepted by the other user right after.
            let bytes: Vec<u8> = split(&accept())
                .iter()
                .flat_map(|f| s.peer.seal(f))
                .collect();
            let _ = s.peer.socket.write_all(&bytes).await;
        }
        let (or, e) = ended(run).await;
        assert!(is_not_an_error(&e), "{stage:?}: {e}");
        assert!(start.elapsed() < Duration::from_secs(1), "{stage:?}");
        assert_eq!(or.state.state, TransferState::Cancelled);
        drop(or);
        if matches!(stage, Stage::Before | Stage::OfferWait) {
            assert_eq!(s.nm.count("nmcli"), 0);
        }
        assert_undone(s.peer, tcp, &s.nm, &s.radio).await;
    }
}

#[tokio::test(start_paused = true)]
async fn both_users_cancelling_at_once_is_reported_once() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    advance(&mut s.peer, &s.nm, Stage::OfferWait, 0).await;
    s.peer.send_sharing(&cancel()).await;
    reported(&mut s.ui, ID, TransferState::Cancelled).await;
    command(&s.sender, ID, TransferAction::TransferCancel);
    let (or, e) = ended(run).await;
    assert!(is_not_an_error(&e));
    assert!(or.commands.cancel.is_cancelled());
    assert_eq!(states(&mut s.ui, ID), []);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_cannot_keep_the_radio() {
    for stage in [Stage::OfferWait, Stage::Join, Stage::HostedWait] {
        let mut s = send();
        let run = tokio::spawn(run(s.or));
        introduced(&mut s.peer).await;
        advance(&mut s.peer, &s.nm, stage, 13).await;
        let start = Instant::now();
        ping_without_reading(&mut s.peer).await;
        let (or, e) = ended(run).await;
        assert!(ends_session(&e) && !is_not_an_error(&e), "{stage:?}: {e}");
        assert!(
            start.elapsed() < WRITE_LIMIT + Duration::from_secs(1),
            "{stage:?}"
        );
        drop(or);
        s.radio.free().await;
        assert_eq!(s.nm.active().as_deref(), Some("Home"));
    }
}

#[tokio::test(start_paused = true)]
async fn no_switch_unless_the_peer_can_be_told_to_close_the_old_channel() {
    let mut s = send_over(64);
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    let tcp = advance(&mut s.peer, &s.nm, Stage::Drain, 0).await;
    // The peer is done with the old channel, but no longer reads our answer.
    for event in [
        EventType::SafeToClosePriorChannel,
        EventType::LastWriteToPriorChannel,
    ] {
        s.peer.send(upgrade(event, None)).await;
    }
    let (or, e) = ended(run).await;
    assert!(ends_session(&e) && !is_not_an_error(&e), "{e}");
    assert!(matches!(or.socket, MigratableStream::Ble(_)));
    drop(or);
    let mut new = Peer::new(tcp.unwrap());
    assert!(new.recv().await.is_none(), "nothing of the file went out");
    s.radio.free().await;
    assert_eq!(s.nm.active().as_deref(), Some("Home"));
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_closes_the_old_channel_early_still_gets_the_file() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    let tcp = advance(&mut s.peer, &s.nm, Stage::Drain, 0).await;
    for event in [
        EventType::SafeToClosePriorChannel,
        EventType::LastWriteToPriorChannel,
    ] {
        s.peer.send(upgrade(event, None)).await;
    }
    // Before our answer to that can be written.
    let mut peer = s.peer.on(tcp.unwrap());
    assert_eq!(receive_file(&mut peer).await as u64, LARGE);
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
}

#[tokio::test(start_paused = true)]
async fn a_cancel_that_waits_when_the_receiver_accepts_keeps_the_radio_alone() {
    // The very moment the session turns to the upgrade.
    let mut s = send();
    let cancel = s.or.commands.cancel.clone();
    s.peer.send_sharing(&paired_key_result()).await;
    s.or.handle().await.unwrap();
    s.or.handle().await.unwrap();
    assert_eq!(s.or.state.state, TransferState::SentIntroduction);
    s.peer.send_sharing(&accept()).await;
    s.peer.send(asks_us_to_host()).await;
    s.or.handle().await.unwrap();
    let last = read_frame_resumable(&mut s.or.socket, &mut s.or.rx_buf);
    let last = last.await.unwrap();
    cancel.cancel();
    let e = s.or._handle(last).await.unwrap_err();
    assert!(is_not_an_error(&e));
    assert_eq!(s.or.state.state, TransferState::Cancelled);
    assert_eq!(s.nm.count("nmcli"), 0);
}

#[tokio::test(start_paused = true)]
async fn the_peer_hanging_up_during_an_upgrade_ends_the_send() {
    for stage in [
        Stage::OfferWait,
        Stage::Join,
        Stage::HostedWait,
        Stage::Drain,
    ] {
        let mut s = send();
        let run = tokio::spawn(run(s.or));
        introduced(&mut s.peer).await;
        let tcp = advance(&mut s.peer, &s.nm, stage, 13).await;
        s.peer.send(disconnection()).await;
        let (or, e) = ended(run).await;
        assert!(is_not_an_error(&e), "{stage:?}: {e}");
        assert_eq!(or.state.state, TransferState::Disconnected);
        drop(or);
        // No goodbye to a peer that has already said its own.
        let rest = s.peer.recv_rest().await;
        assert!(
            rest.iter()
                .all(|f| frame_type(f) != FrameType::Disconnection)
        );
        assert_undone(s.peer, tcp, &s.nm, &s.radio).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancel_counts_though_the_goodbye_fails() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    let mut tcp = advance(&mut s.peer, &s.nm, Stage::Drain, 0).await.unwrap();
    // The peer closes the old channel behind its Cancel; the new one is open.
    for f in split(&cancel()) {
        s.peer.send(f).await;
    }
    drop(s.peer);
    let (or, e) = ended(run).await;
    assert!(is_not_an_error(&e), "{e}");
    assert_eq!(or.state.state, TransferState::Cancelled);
    assert!(matches!(or.socket, MigratableStream::Ble(_)));
    drop(or);
    assert!(
        read_frame_resumable(&mut tcp, &mut Vec::new())
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn a_frame_cut_in_two_by_the_phones_arrival_is_read_whole() {
    for is_cancel in [false, true] {
        let mut s = send();
        let run = tokio::spawn(run(s.or));
        introduced(&mut s.peer).await;
        advance(&mut s.peer, &s.nm, Stage::HostedWait, 14).await;
        let frame = if is_cancel {
            let [first, second] = split(&cancel());
            s.peer.send(first).await;
            second
        } else {
            upgrade(EventType::LastWriteToPriorChannel, None)
        };
        let bytes = s.peer.seal(&frame);
        let (first, second) = bytes.split_at(bytes.len() / 2);
        s.peer.socket.write_all(first).await.unwrap();
        sleep(Duration::from_millis(100)).await;

        let mut tcp = join_hotspot(14).await;
        write_plain(&mut tcp, &upgrade(EventType::ClientIntroduction, None)).await;
        let ack = read_plain(&mut tcp).await;
        assert_eq!(event(&ack), Some(EventType::ClientIntroductionAck));
        s.peer.socket.write_all(second).await.unwrap();
        if is_cancel {
            let (or, _) = ended(run).await;
            assert_eq!(or.state.state, TransferState::Cancelled);
            drop(or);
            assert_undone(s.peer, Some(tcp), &s.nm, &s.radio).await;
        } else {
            assert_eq!(
                s.peer.recv_upgrade().await.0,
                EventType::LastWriteToPriorChannel
            );
            assert_eq!(
                s.peer.recv_upgrade().await.0,
                EventType::SafeToClosePriorChannel
            );
            s.peer
                .send(upgrade(EventType::SafeToClosePriorChannel, None))
                .await;
            receive_file(&mut s.peer.on(tcp)).await;
            assert_eq!(ended(run).await.0.state.state, TransferState::Finished);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_hosted_link_needs_an_introduction() {
    for wrong in [None, Some(keepalive(false)), Some(empty_introduction())] {
        let mut s = send();
        let run = tokio::spawn(run(s.or));
        introduced(&mut s.peer).await;
        advance(&mut s.peer, &s.nm, Stage::HostedWait, 15).await;
        let mut tcp = join_hotspot(15).await;
        let start = Instant::now();
        if let Some(wrong) = &wrong {
            write_plain(&mut tcp, wrong).await;
        }
        let (or, _) = ended(run).await;
        let limit = if wrong.is_some() { 2 } else { 13 };
        assert!(start.elapsed() < Duration::from_secs(limit));
        assert_eq!(or.state.state, TransferState::Cancelled); // too large for BLE
        drop(or);
        assert_undone(s.peer, Some(tcp), &s.nm, &s.radio).await;
    }
}

/// A send whose link is a TCP-like line the test controls.
fn over_line(
    files: Vec<String>,
) -> (
    OutboundRequest<Line>,
    Peer<DuplexStream>,
    std::sync::Arc<LineControl>,
    broadcast::Receiver<ChannelMessage>,
) {
    let (sender, ui) = broadcast::channel(4096);
    let (line, peer, control) = Line::new();
    let or = OutboundRequest::keyed(line, ID, &sender, files);
    (or, peer, control, ui)
}

/// Read everything of the file without hanging up.
async fn take_file<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) {
    loop {
        let frame = peer.recv().await.unwrap();
        if is_file(&frame) {
            let transfer = frame.v1.unwrap().payload_transfer.unwrap();
            if transfer.payload_chunk.unwrap().flags() & 1 == 1 {
                return;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_finished_send_ends_though_the_peer_stays_connected() {
    // Seen everything arrive or not, by a Windows-type peer or a phone.
    for (os, arrives, state) in [
        (Some(WINDOWS), true, TransferState::Finished),
        (Some(WINDOWS), false, TransferState::Disconnected),
        (None, true, TransferState::Disconnected),
    ] {
        let file = TestFile::new(100);
        let (mut or, mut peer, control, _ui) = over_line(vec![file.path()]);
        or.peer_os = os;
        control.unsent.store(100, Ordering::Relaxed);
        let run = tokio::spawn(run(or));
        consent(&mut peer).await;
        take_file(&mut peer).await;
        let start = Instant::now();
        // Past the wait for the send queue, into the grace period.
        sleep(Duration::from_secs(14)).await;
        if arrives {
            control.unsent.store(0, Ordering::Relaxed);
            sleep(Duration::from_millis(200)).await;
        }
        // Our answer to this is still under way at the end.
        control.unsent.store(20, Ordering::Relaxed);
        peer.send(keepalive(false)).await;
        let (or, e) = ended(run).await;
        assert!(is_not_an_error(&e));
        assert_eq!(or.state.state, state);
        assert!(start.elapsed() < Duration::from_secs(29));
        drop(or);
        let goodbyes = peer.recv_rest().await;
        let goodbyes = goodbyes
            .iter()
            .filter(|f| frame_type(f) == FrameType::Disconnection);
        assert_eq!(goodbyes.count(), usize::from(os.is_none()));
    }
}

#[tokio::test(start_paused = true)]
async fn an_unknown_send_queue_confirms_nothing() {
    for (hangs_up, state) in [
        (true, TransferState::Finished),
        (false, TransferState::Disconnected),
    ] {
        let file = TestFile::new(100);
        let (mut or, mut peer, control, _ui) = over_line(vec![file.path()]);
        or.peer_os = Some(WINDOWS);
        control.unsent.store(usize::MAX, Ordering::Relaxed);
        let run = tokio::spawn(run(or));
        consent(&mut peer).await;
        take_file(&mut peer).await;
        let _open = (!hangs_up).then_some(peer);
        assert_eq!(ended(run).await.0.state.state, state);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_cannot_hold_up_the_end() {
    let file = TestFile::new(100);
    let (or, mut peer, control, _ui) = over_line(vec![file.path()]);
    let run = tokio::spawn(run(or));
    consent(&mut peer).await;
    take_file(&mut peer).await;
    let start = Instant::now();
    control.blocked.store(true, Ordering::Relaxed);
    peer.send(keepalive(false)).await;
    let (mut or, e) = ended(run).await;
    assert!(is_not_an_error(&e));
    assert_eq!(or.state.state, TransferState::Disconnected);
    assert!(start.elapsed() < CLOSE_GRACE + Duration::from_secs(1));
    // Nothing may follow the frame that was cut off.
    control.blocked.store(false, Ordering::Relaxed);
    assert!(or.disconnection().await.is_err());
    drop(or);
    assert!(peer.recv_rest().await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn many_small_files_do_not_flood_the_ui() {
    let files: Vec<_> = (0..200).map(|_| TestFile::new(10)).collect();
    let (or, mut peer, _control, mut ui) = over_line(files.iter().map(TestFile::path).collect());
    let run = tokio::spawn(run(or));
    consent(&mut peer).await;
    let start = Instant::now();
    let mut done = 0;
    while done < 200 {
        take_file(&mut peer).await;
        done += 1;
    }
    let seconds = start.elapsed().as_secs_f64();
    peer.send(disconnection()).await;
    assert_eq!(ended(run).await.0.state.state, TransferState::Finished);

    let mut progress = Vec::new();
    while let Ok(msg) = ui.try_recv() {
        let client = msg.msg.as_client().unwrap();
        if client.state == Some(TransferState::SendingFiles) {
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
async fn the_users_cancel_stops_the_files() {
    // More than fits into the line, so that the send is stuck in a chunk.
    let file = TestFile::new(LARGE);
    let (or, mut peer, _control, _ui) = over_line(vec![file.path()]);
    let cancel = or.commands.cancel.clone();
    // Closes the line at the end.
    let run = tokio::spawn(async move {
        let (or, e) = run(or).await;
        (or.state.state.clone(), e)
    });
    consent(&mut peer).await;
    sleep(Duration::from_secs(1)).await;
    cancel.cancel();
    let rest = peer.recv_rest().await;
    let (state, e) = patiently(run).await.unwrap();
    assert!(is_not_an_error(&e));
    assert_eq!(state, TransferState::Cancelled);
    let chunks = rest.iter().filter(|f| is_file(f)).count();
    assert!(chunks < LARGE as usize / WIFI_PAYLOAD_CHUNK, "{chunks}");
    let last = rest.last().unwrap();
    assert_eq!(frame_type(last), FrameType::Disconnection);
}

#[tokio::test(start_paused = true)]
async fn ending_before_the_keys_exist_is_no_panic() {
    for cancelled in [false, true] {
        let (sender, _ui) = broadcast::channel(50);
        let (ours, theirs) = tokio::io::duplex(4096);
        let mut or = OutboundRequest::new(
            *b"SEND",
            MigratableStream::Ble(ours),
            ID.to_owned(),
            sender.clone(),
            OutboundPayload::Files(Vec::new()),
            RemoteDeviceInfo {
                name: "phone".to_owned(),
                device_type: DeviceType::Phone,
            },
        );
        or.send_connection_request().await.unwrap();
        or.send_ukey2_client_init().await.unwrap();
        let theirs = if cancelled {
            command(&sender, ID, TransferAction::TransferCancel);
            tokio::task::yield_now().await;
            Some(theirs)
        } else {
            drop(theirs);
            None
        };
        let e = or.handle().await.unwrap_err();
        assert_eq!(is_not_an_error(&e), cancelled);
        assert_eq!(or.state.state == TransferState::Cancelled, cancelled);
        drop(theirs);
    }
}

#[tokio::test(start_paused = true)]
async fn a_long_join_keeps_the_bluetooth_link_alive() {
    use crate::hdl::ble_client::bridge;

    let mut s = send();
    // The real bridge, over a link with little room of its own.
    let (link, far) = tokio::io::duplex(4096);
    let (ours, local) = tokio::io::duplex(64 * 1024);
    s.or.socket = MigratableStream::Ble(ours);
    tokio::spawn(bridge(link, local, Vec::new()));
    let (theirs, local) = tokio::io::duplex(64 * 1024);
    tokio::spawn(bridge(far, local, Vec::new()));
    let mut peer = s.peer.on(theirs);

    s.nm.set(|nm| {
        nm.slow = vec![
            ("connection add", Duration::from_secs(9)),
            ("connection up packet-qs-join", Duration::from_secs(9)),
        ];
        nm.activation = Duration::from_secs(16);
    });
    let run = tokio::spawn(run(s.or));
    consent(&mut peer).await;
    let (listener, port) = listen().await;
    let start = Instant::now();
    peer.send(hotspot_offer(port, false)).await;
    // More than fits into the bridge.
    let junk = file_chunk(1, 1 << 20, 0, vec![0; 1024]);
    let mut sent = 0;
    let mut heard = Instant::now();
    let mut longest = Duration::ZERO;
    let mut tcp = loop {
        tokio::select! {
            accepted = listener.accept() => break accepted.unwrap().0,
            frame = peer.recv() => {
                assert_eq!(frame_type(&frame.unwrap()), FrameType::KeepAlive);
                longest = longest.max(heard.elapsed());
                heard = Instant::now();
            }
            _ = sleep(Duration::from_millis(50)) => {
                if sent < 300 {
                    timeout(Duration::from_secs(1), peer.send(junk.clone()))
                        .await
                        .expect("the bridge is blocked");
                    sent += 1;
                }
            }
        }
    };
    longest = longest.max(heard.elapsed());
    assert!(start.elapsed() > Duration::from_secs(30));
    assert_eq!(sent, 300);
    assert!(longest <= Duration::from_millis(5100), "{longest:?}");
    read_plain(&mut tcp).await;
    assert_eq!(
        peer.recv_upgrade().await.0,
        EventType::LastWriteToPriorChannel
    );
    run.abort();
}

#[tokio::test(start_paused = true)]
async fn the_answer_to_a_keepalive_is_not_answered() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    consent(&mut s.peer).await;
    s.peer.send(keepalive(true)).await;
    s.peer.send(keepalive(false)).await;
    s.peer.send_sharing(&cancel()).await;
    let (or, _) = ended(run).await;
    drop(or);
    let answers = s.peer.recv_rest().await;
    let answers = answers
        .iter()
        .filter(|f| frame_type(f) == FrameType::KeepAlive);
    assert_eq!(answers.count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_connection_lost_during_a_join_ends_the_send() {
    let mut s = send();
    let run = tokio::spawn(run(s.or));
    introduced(&mut s.peer).await;
    advance(&mut s.peer, &s.nm, Stage::Join, 0).await;
    let start = Instant::now();
    drop(s.peer);
    let (or, e) = ended(run).await;
    assert!(ends_session(&e) && !is_not_an_error(&e));
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(or);
    s.radio.free().await;
    assert_eq!(s.nm.active().as_deref(), Some("Home"));
}
