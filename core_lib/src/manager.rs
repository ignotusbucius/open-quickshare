use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::broadcast::Sender;
use tokio::sync::mpsc::Receiver;
use tokio_util::sync::CancellationToken;

use crate::channel::{self, ChannelMessage, MessageClient, TransferKind};
use crate::errors::AppError;
#[cfg(all(feature = "experimental", target_os = "linux"))]
use crate::hdl::{BleTarget, MigratableStream, Radio};
use crate::hdl::{
    InboundRequest, OutboundPayload, OutboundRequest, TransferState, is_not_an_error,
};
use crate::listen::{Listeners, REFRESH_INTERVAL};
use crate::utils::RemoteDeviceInfo;

const INNER_NAME: &str = "TcpServer";

/// Payloads at or below this ride BLE without a Wi-Fi upgrade (matches the
/// send path's own pure-BLE size guard in `outbound.rs`).
#[cfg(all(feature = "experimental", target_os = "linux"))]
const SMALL_SEND_BYTES: u64 = 1024 * 1024;

/// How long a send over Bluetooth may take to get to the question the other
/// user answers. Sends run one after the other, so a device whose sharing
/// service hangs would block all of them.
#[cfg(all(feature = "experimental", target_os = "linux"))]
const BLE_HANDSHAKE_LIMIT: Duration = Duration::from_secs(30);

/// The Bluetooth side of finding and dialling a receiver.
#[cfg(all(feature = "experimental", target_os = "linux"))]
trait Dialler {
    /// What to dial to reach the device, best first.
    async fn scan(
        &self,
        name: &str,
        endpoint_id: Option<[u8; 4]>,
    ) -> Result<Vec<BleTarget>, anyhow::Error>;
    async fn dial(&self, target: &BleTarget) -> Result<MigratableStream, anyhow::Error>;
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
impl Dialler for bluer::Adapter {
    async fn scan(
        &self,
        name: &str,
        endpoint_id: Option<[u8; 4]>,
    ) -> Result<Vec<BleTarget>, anyhow::Error> {
        crate::hdl::scan_for(self, Duration::from_secs(20), name, endpoint_id).await
    }

    async fn dial(&self, target: &BleTarget) -> Result<MigratableStream, anyhow::Error> {
        crate::hdl::dial(self, target).await
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SendInfo {
    pub id: String,
    pub name: String,
    pub addr: String,
    pub ob: OutboundPayload,
    /// When set, send over BLE instead of Wi-Fi/TCP: the recipient is a phone
    /// discovered over BLE. The send path re-scans for it by `name` (its LE
    /// address and PSM rotate) and dials the fresh target. `addr`/`id` may be a
    /// placeholder in this case. Ignored on non-Linux / non-experimental builds.
    #[serde(default)]
    pub ble: bool,
    /// The endpoint id (hex) of the picked device, if discovery knew it. Over
    /// BLE, preferred to other devices with the same `name`.
    #[serde(default)]
    pub endpoint_id: Option<String>,
}

pub struct TcpServer {
    endpoint_id: [u8; 4],
    listeners: Listeners,
    sender: Sender<ChannelMessage>,
    connect_receiver: Receiver<SendInfo>,
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    radio: std::sync::Arc<Radio>,
}

impl TcpServer {
    pub fn new(
        endpoint_id: [u8; 4],
        listeners: Listeners,
        sender: Sender<ChannelMessage>,
        connect_receiver: Receiver<SendInfo>,
    ) -> Result<Self, anyhow::Error> {
        Ok(Self {
            endpoint_id,
            listeners,
            sender,
            connect_receiver,
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            radio: Radio::shared(),
        })
    }

    pub async fn run(&mut self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        info!("{INNER_NAME}: service starting");
        let mut refresh = tokio::time::interval(REFRESH_INTERVAL);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let cctk = ctk.clone();

            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                }
                Some(i) = self.connect_receiver.recv() => {
                    info!("{INNER_NAME}: connect_receiver: got {:?}", i);
                    let report_id = i.id.clone();
                    if let Err(e) = self.connect(cctk, i).await {
                        error!("{INNER_NAME}: error sending: {}", e);
                        // Surface the failure -- a click that only dies in the
                        // log looks like a dead button in the UI.
                        self.report_disconnected(report_id, false);
                    }
                }
                _ = refresh.tick() => self.listeners.refresh().await,
                (socket, remote_addr) = self.listeners.accept() => {
                    trace!("{INNER_NAME}: new client: {remote_addr}");
                    let esender = self.sender.clone();
                    let csender = self.sender.clone();

                    tokio::spawn(async move {
                        // Detect a Wi-Fi bandwidth-upgrade CLIENT_INTRODUCTION so it can be
                        // routed to its in-flight BLE session (Milestone A: observe only).
                        #[cfg(all(feature = "experimental", target_os = "linux"))]
                        {
                            let mut pbuf = [0u8; 512];
                            if let Ok(n) = socket.peek(&mut pbuf).await {
                                if let Some(eid) = crate::hdl::peek_client_introduction(&pbuf[..n]) {
                                    info!("{INNER_NAME}: BWU CLIENT_INTRODUCTION from {remote_addr} (endpoint_id={eid}) — routing TODO");
                                    return;
                                }
                            }
                        }
                        let mut ir = InboundRequest::new(socket, remote_addr.to_string(), csender);

                        loop {
                            match ir.handle().await {
                                Ok(_) => {},
                                Err(e) => match e.downcast_ref() {
                                    Some(AppError::NotAnError) => break,
                                    None => {
                                        if ir.state.state == TransferState::Initial {
                                            break;
                                        }

                                        if !ir.state.state.is_final() {
                                            let _ = esender.send(ChannelMessage {
                                                id: remote_addr.to_string(),
                                                msg: channel::Message::Client(MessageClient {
                                                    kind: TransferKind::Inbound,
                                                    state: Some(TransferState::Disconnected),
                                                    metadata: Default::default(),
                                                    over_bluetooth: false,
                                                }),
                                            });
                                        }
                                        if ir.state.state == TransferState::Finished {
                                            // The peer closing after a completed transfer is normal.
                                            debug!("{INNER_NAME}: connection closed after transfer: {e}");
                                        } else {
                                            error!("{INNER_NAME}: error while handling client: {e} ({:?})", ir.state.state);
                                        }
                                        break;
                                    }
                                },
                            }
                        }
                    });
                }
            }
        }

        Ok(())
    }

    /// To be called inside a separate task if we want to handle concurrency
    pub async fn connect(&self, ctk: CancellationToken, si: SendInfo) -> Result<(), anyhow::Error> {
        #[cfg(all(feature = "experimental", target_os = "linux"))]
        if si.ble {
            return self.connect_ble(ctk, si).await;
        }

        // Pause BLE recipient scanning while transferring over Wi-Fi so combo
        // Wi-Fi+BT adapters (e.g. Intel BE200/AX210) don't suffer BT/Wi-Fi
        // coexistence TX stalls every scan cycle.
        #[cfg(all(feature = "experimental", target_os = "linux"))]
        let _disc_suppressor = crate::hdl::BleDiscoverySuppressor::new();
        #[cfg(feature = "experimental")]
        let _scan_suppressor = crate::hdl::BleScanSuppressor::new();

        // A direct transfer just before this one took the machine off its
        // network, and it may not have an address again yet.
        #[cfg(all(feature = "experimental", target_os = "linux"))]
        tokio::select! {
            _ = ctk.cancelled() => return Ok(()),
            _ = self.radio.back_on_network() => {}
        }

        debug!("{INNER_NAME}: Connecting to: {}", si.addr);
        // A stale mDNS endpoint (device left the network) otherwise spins for
        // the OS's full connect timeout (~40s) with the UI stuck on it.
        let socket =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(si.addr.clone()))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "connect to {} timed out — the device may have left the network",
                        si.addr
                    )
                })??;
        let _ = socket.set_nodelay(true);

        // Wrap in the migratable stream so a bandwidth upgrade can swap the
        // transport even on a direct TCP send (Windows receivers demand the
        // payload over an upgraded channel).
        #[cfg(all(feature = "experimental", target_os = "linux"))]
        let socket = crate::hdl::MigratableStream::Tcp(socket);

        let report_id = si.id.clone();
        let or = OutboundRequest::new(
            self.endpoint_id,
            socket,
            si.id,
            self.sender.clone(),
            si.ob,
            RemoteDeviceInfo {
                device_type: crate::DeviceType::Unknown,
                name: si.name,
            },
        );

        self.drive_outbound(ctk, or, report_id, None).await;
        Ok(())
    }

    /// Send over BLE to a phone discovered on its receive screen. Re-scans for
    /// it by name (its LE address and PSM rotate), dials the fresh target, then
    /// drives the same outbound handshake over the L2CAP-backed stream.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn connect_ble(&self, ctk: CancellationToken, si: SendInfo) -> Result<(), anyhow::Error> {
        debug!("{INNER_NAME}: BLE send to {:?}", si.name);

        // Airtime for the scan/connect/transfer; stops both the receiver
        // scanner and the outbound BLE recipient discovery loop.
        let _disc_suppressor = crate::hdl::BleDiscoverySuppressor::new();
        let _suppressor = crate::hdl::BleScanSuppressor::new();

        let adapter = async {
            let session = bluer::Session::new().await?;
            let adapter = session.default_adapter().await?;
            adapter.set_powered(true).await?;
            Ok(adapter)
        };
        self.send_to_nearby(adapter, ctk, si).await
    }

    /// Reach the picked device, which can take minutes, and send to it.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn send_to_nearby<D: Dialler>(
        &self,
        ble: impl Future<Output = Result<D, anyhow::Error>>,
        ctk: CancellationToken,
        si: SendInfo,
    ) -> Result<(), anyhow::Error> {
        let dialled = async { Self::dial_patiently(&ble.await?, &si).await };
        let Some(dialled) = ctk.run_until_cancelled(dialled).await else {
            info!("{INNER_NAME}: tracker cancelled, no longer dialling");
            return Ok(());
        };
        let (stream, rdi) = dialled?;
        self.send_over_ble(ctk, si, stream, rdi).await;
        Ok(())
    }

    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn dial_patiently(
        ble: &impl Dialler,
        si: &SendInfo,
    ) -> Result<(MigratableStream, RemoteDeviceInfo), anyhow::Error> {
        let mut endpoint_id = [0u8; 4];
        let endpoint_id = si
            .endpoint_id
            .as_ref()
            .filter(|id| hex::decode_to_slice(id, &mut endpoint_id).is_ok())
            .map(|_| endpoint_id);

        // The phone rotates its LE address (and PSM) every few minutes, and a
        // scan can still surface the pre-rotation address from BlueZ's cache.
        // A failed dial goes on to the next candidate, then retries with a
        // fresh scan. An address that failed is NOT banned: a dial failure is
        // usually transient (BlueZ mid-wind-down after the scan), not proof
        // the address is dead -- the very same address often connects on the
        // next, settled attempt.
        let mut last_err: Option<anyhow::Error> = None;
        for round in 1..=3u8 {
            if round > 1 {
                // Give BlueZ time to wind the previous discovery/dial down --
                // starting a new scan immediately fails with "operation
                // already in progress".
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            let targets = match ble.scan(&si.name, endpoint_id).await {
                Ok(t) => t,
                Err(e) => {
                    warn!("{INNER_NAME}: scan round {round} failed ({e}); retrying");
                    last_err = Some(e);
                    continue;
                }
            };
            if targets.is_empty() {
                last_err = Some(anyhow::anyhow!(
                    "{} is no longer advertising over BLE",
                    si.name
                ));
            }
            for target in targets {
                match ble.dial(&target).await {
                    Ok(stream) => return Ok((stream, target.rdi)),
                    Err(e) => {
                        warn!(
                            "{INNER_NAME}: dial {} failed on round {round}: {e}",
                            target.addr
                        );
                        last_err = Some(e);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("BLE connect failed")))
    }

    /// Run a send over a Bluetooth link that is up.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn send_over_ble(
        &self,
        ctk: CancellationToken,
        si: SendInfo,
        stream: MigratableStream,
        rdi: RemoteDeviceInfo,
    ) {
        // A payload that fits comfortably over BLE never needs a Wi-Fi
        // upgrade: a few bytes of pasted text shouldn't cost a multi-second
        // Wi-Fi Direct join that also drops this machine off its own network.
        let OutboundPayload::Files(files) = &si.ob;
        let total_bytes: u64 = files
            .iter()
            .filter_map(|f| std::fs::metadata(f).ok().map(|m| m.len()))
            .sum();

        // The UI knows this transfer by `si.id` (the `ble://<name>` endpoint
        // id) -- a Disconnected report under any other id renders as a
        // detached "Unknown" card.
        let report_id = si.id.clone();
        let is_rfcomm = matches!(stream, crate::hdl::MigratableStream::Rfcomm(_));
        let mut or = OutboundRequest::new(
            self.endpoint_id,
            stream,
            si.id,
            self.sender.clone(),
            si.ob,
            rdi,
        );
        if total_bytes <= SMALL_SEND_BYTES {
            // Bluetooth/BLE_L2CAP only: the phone (advertiser) has no Wi-Fi
            // medium in common with us, so it never offers an upgrade.
            info!("{INNER_NAME}: {total_bytes}-byte payload; Bluetooth only, no Wi-Fi upgrade");
            or.set_mediums(if is_rfcomm { vec![2] } else { vec![10] });
        } else if is_rfcomm {
            // Connected over Classic Bluetooth RFCOMM (2): advertise WIFI_LAN (5),
            // WIFI_DIRECT (8), WIFI_HOTSPOT (3), and BLUETOOTH (2) so the phone
            // upgrades to 5 GHz Wi-Fi Hotspot / Direct or shared LAN.
            or.set_mediums(vec![5, 8, 3, 2]);
        } else {
            // Advertise WIFI_LAN (5) + WIFI_DIRECT (8) + WIFI_HOTSPOT (3) +
            // BLE_L2CAP (10). The phone (advertiser) picks the best and offers it:
            // same LAN → WIFI_LAN (we connect to its ip:port); no shared LAN →
            // WIFI_DIRECT (it hosts its own group, we join it). Either way the
            // payload leaves BLE for Wi-Fi speed.
            or.set_mediums(vec![5, 8, 3, 10]);
        }

        self.drive_outbound(ctk, or, report_id, Some(BLE_HANDSHAKE_LIMIT))
            .await;
    }

    /// Drives an outbound transfer to completion, reporting a Disconnected state
    /// on an unexpected error, or if the introduction isn't out within `limit`.
    /// Generic over the transport (`TcpStream` for Wi-Fi, the BLE-backed stream
    /// for L2CAP).
    async fn drive_outbound<S>(
        &self,
        ctk: CancellationToken,
        mut or: OutboundRequest<S>,
        report_id: String,
        limit: Option<Duration>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + crate::hdl::WifiUpgradable,
    {
        let start = tokio::time::Instant::now();
        let e = loop {
            // What follows the introduction can take as long as it likes: the
            // other user's answer, and the transfer.
            let limit = limit.filter(|_| {
                !matches!(
                    or.state.state,
                    TransferState::SentIntroduction | TransferState::SendingFiles
                )
            });
            let step = async {
                if or.state.state == TransferState::Initial {
                    // Send connection request
                    or.send_connection_request().await?;
                    // Send UKEY init
                    or.send_ukey2_client_init().await
                } else {
                    or.handle().await
                }
            };
            let r = tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    return;
                },
                _ = tokio::time::sleep_until(start + limit.unwrap_or_default()), if limit.is_some() => {
                    Err(anyhow::anyhow!("the receiver didn't get ready in time"))
                }
                r = step => r,
            };
            if let Err(e) = r {
                break e;
            }
        };
        if is_not_an_error(&e) {
            return;
        }
        if or.state.state.is_final() {
            // Already reported. The UI allows a retry under the same id from
            // then on, and would take a second report for the retry's.
            debug!("{INNER_NAME}: connection closed after transfer: {e:#}");
            return;
        }
        error!(
            "{INNER_NAME}: error while handling client: {e:#} ({:?})",
            or.state.state
        );
        self.report_disconnected(report_id, or.over_bluetooth);
    }

    fn report_disconnected(&self, id: String, over_bluetooth: bool) {
        let _ = self.sender.send(ChannelMessage {
            id,
            msg: channel::Message::Client(MessageClient {
                kind: TransferKind::Outbound,
                state: Some(TransferState::Disconnected),
                metadata: Default::default(),
                over_bluetooth,
            }),
        });
    }
}

#[cfg(all(test, feature = "experimental", target_os = "linux"))]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;

    use tokio::sync::{broadcast, mpsc};
    use tokio::time::{Instant, sleep, timeout};

    use super::*;
    use crate::channel::TransferAction;
    use crate::hdl::testing::*;
    use crate::hdl::{FakeNm, join_wifi};
    use crate::sharing_nearby::connection_response_frame::Status;

    const CARD: &str = "ble://phone";

    async fn server() -> (TcpServer, broadcast::Receiver<ChannelMessage>) {
        let listeners = Listeners::bind(0).await.unwrap();
        let (sender, ui) = broadcast::channel(256);
        let (_, connect) = mpsc::channel(1);
        let mut server = TcpServer::new(*b"TEST", listeners, sender, connect).unwrap();
        server.radio = FakeNm::new().1;
        (server, ui)
    }

    fn info(file: &TestFile) -> SendInfo {
        SendInfo {
            id: CARD.to_owned(),
            name: "phone".to_owned(),
            addr: String::new(),
            ob: OutboundPayload::Files(vec![file.path()]),
            ble: true,
            endpoint_id: Some(hex::encode(b"PHNE")),
        }
    }

    fn device() -> RemoteDeviceInfo {
        RemoteDeviceInfo {
            name: "phone".to_owned(),
            device_type: crate::DeviceType::Phone,
        }
    }

    fn finals(ui: &mut broadcast::Receiver<ChannelMessage>) -> Vec<TransferState> {
        let mut states = states(ui, CARD);
        states.retain(TransferState::is_final);
        states
    }

    /// Bluetooth without a radio: these are in reach, and dialling an address
    /// below 10 fails.
    struct FakeBle {
        in_reach: Vec<BleTarget>,
        scan: Duration,
        dialled: Mutex<Vec<u8>>,
        line: Mutex<Option<MigratableStream>>,
    }

    impl FakeBle {
        fn new(in_reach: &[u8]) -> (Self, tokio::io::DuplexStream) {
            let (ours, theirs) = tokio::io::duplex(4096);
            let target = |addr: &u8| BleTarget {
                addr: bluer::Address::new([*addr; 6]),
                addr_type: bluer::AddressType::LeRandom,
                psm: Some(0x80),
                bt_mac: None,
                endpoint_id: *b"PHNE",
                rdi: device(),
            };
            let ble = Self {
                in_reach: in_reach.iter().map(target).collect(),
                scan: Duration::from_secs(1),
                dialled: Mutex::default(),
                line: Mutex::new(Some(MigratableStream::Ble(ours))),
            };
            (ble, theirs)
        }
    }

    impl Dialler for &FakeBle {
        async fn scan(
            &self,
            name: &str,
            endpoint_id: Option<[u8; 4]>,
        ) -> Result<Vec<BleTarget>, anyhow::Error> {
            assert_eq!((name, endpoint_id), ("phone", Some(*b"PHNE")));
            sleep(self.scan).await;
            Ok(self.in_reach.clone())
        }

        async fn dial(&self, target: &BleTarget) -> Result<MigratableStream, anyhow::Error> {
            sleep(Duration::from_secs(5)).await;
            let addr = target.addr.0[0];
            self.dialled.lock().unwrap().push(addr);
            if addr < 10 {
                anyhow::bail!("no answer");
            }
            Ok(self.line.lock().unwrap().take().unwrap())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_next_candidate_is_dialled_when_one_fails() {
        let file = TestFile::new(10);
        let (ble, _far) = FakeBle::new(&[1, 11]);
        let dialled = TcpServer::dial_patiently(&&ble, &info(&file)).await;
        assert!(dialled.is_ok());
        assert_eq!(*ble.dialled.lock().unwrap(), [1, 11]);

        let (ble, _far) = FakeBle::new(&[1, 2]);
        let dialled = TcpServer::dial_patiently(&&ble, &info(&file)).await;
        assert!(dialled.is_err());
        assert_eq!(*ble.dialled.lock().unwrap(), [1, 2, 1, 2, 1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn quitting_ends_a_scan_or_a_dial() {
        let (server, mut ui) = server().await;
        let file = TestFile::new(10);
        for scan in [60, 0] {
            let (mut ble, _far) = FakeBle::new(&[11]);
            ble.scan = Duration::from_secs(scan);
            let ctk = CancellationToken::new();
            let start = Instant::now();
            let send = server.send_to_nearby(async { Ok(&ble) }, ctk.clone(), info(&file));
            let quit = async {
                sleep(Duration::from_secs(2)).await;
                ctk.cancel();
            };
            let (sent, ()) = tokio::join!(send, quit);
            assert!(sent.is_ok());
            assert_eq!(start.elapsed(), Duration::from_secs(2));
            assert!(finals(&mut ui).is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_receiver_that_does_not_get_ready_is_given_up_on() {
        // It never answers, or stops in the middle of the handshake.
        for steps in [0, 4] {
            let (server, mut ui) = server().await;
            let file = TestFile::new(10);
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let (other, _events) = broadcast::channel(50);
            let mut receiver = InboundRequest::new(theirs, "theirs".to_owned(), other);
            let start = Instant::now();
            let line = MigratableStream::Ble(ours);
            let send = server.send_over_ble(CancellationToken::new(), info(&file), line, device());
            let receive = async {
                for _ in 0..steps {
                    receiver.handle().await.unwrap();
                }
            };
            let both = async { tokio::join!(send, receive) };
            timeout(Duration::from_secs(300), both)
                .await
                .expect("the send never ends");
            assert_eq!(start.elapsed(), BLE_HANDSHAKE_LIMIT);
            assert_eq!(finals(&mut ui), [TransferState::Disconnected]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_other_user_can_take_their_time() {
        let (server, mut ui) = server().await;
        let file = TestFile::new(10);
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (other, _events) = broadcast::channel(50);
        let mut receiver = InboundRequest::new(theirs, "theirs".to_owned(), other.clone());
        let start = Instant::now();
        let line = MigratableStream::Ble(ours);
        let send = server.send_over_ble(CancellationToken::new(), info(&file), line, device());
        let receive = async { while receiver.handle().await.is_ok() {} };
        let user = async {
            sleep(Duration::from_secs(90)).await;
            command(&other, "theirs", TransferAction::ConsentDecline);
        };
        tokio::join!(send, receive, user);
        assert!(start.elapsed() >= Duration::from_secs(90));
        assert_eq!(finals(&mut ui), [TransferState::Rejected]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_send_reports_one_final_state() {
        let (server, mut ui) = server().await;
        let file = TestFile::new(10);
        let send = |line| {
            let or = OutboundRequest::keyed(line, CARD, &server.sender, vec![file.path()]);
            let limit = Some(BLE_HANDSHAKE_LIMIT);
            server.drive_outbound(CancellationToken::new(), or, CARD.to_owned(), limit)
        };

        // The other user cancels just before the limit and stops reading, so
        // that the limit passes during our goodbye.
        let (line, mut peer, control) = Line::new();
        let start = Instant::now();
        let cancelled = async {
            sleep(Duration::from_millis(29_500)).await;
            control.blocked.store(true, Ordering::Relaxed);
            peer.send_sharing(&cancel()).await;
        };
        tokio::join!(send(line), cancelled);
        assert_eq!(start.elapsed(), BLE_HANDSHAKE_LIMIT);
        assert_eq!(finals(&mut ui), [TransferState::Cancelled]);

        // The retry under the same id. This one is declined by a device that
        // hangs up at once, so that the goodbye fails.
        let (line, mut peer, _control) = Line::new();
        let declined = async {
            peer.send_sharing(&paired_key_result()).await;
            for _ in 0..4 {
                peer.recv().await.unwrap(); // the introduction
            }
            peer.send_sharing(&response(Status::Reject)).await;
            drop(peer);
        };
        tokio::join!(send(line), declined);
        assert_eq!(finals(&mut ui), [TransferState::Rejected]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lan_send_waits_for_the_way_back_to_the_network() {
        let (mut server, mut ui) = server().await;
        let (nm, radio) = FakeNm::new();
        server.radio = radio.clone();
        let file = TestFile::new(10);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut si = info(&file);
        si.ble = false;
        si.addr = listener.local_addr().unwrap().to_string();

        // Back after 4 s, or not at all, or the service stops meanwhile.
        for (back, stop, dials_after) in [
            (4, None, Some(4)),
            (3600, None, Some(15)),
            (3600, Some(2), None),
        ] {
            let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
                .await
                .unwrap();
            nm.set(|nm| nm.activation = Duration::from_secs(back));
            drop(guard);
            let start = Instant::now();
            let ctk = CancellationToken::new();
            let send = server.connect(ctk.clone(), si.clone());
            let receive = async {
                if let Some(stop) = stop {
                    sleep(Duration::from_secs(stop)).await;
                    ctk.cancel();
                }
                let Ok(Ok((tcp, _))) = timeout(Duration::from_secs(60), listener.accept()).await
                else {
                    return None;
                };
                let dialled = start.elapsed().as_secs();
                ctk.cancel();
                Some((dialled, tcp))
            };
            let (sent, dialled) = tokio::join!(send, receive);
            assert!(sent.is_ok());
            assert_eq!(dialled.map(|(after, _)| after), dials_after);
            nm.set(|nm| nm.activation = Duration::ZERO);
            radio.free().await;
            radio.back_on_network().await;
        }
        assert!(finals(&mut ui).is_empty());
    }
}
