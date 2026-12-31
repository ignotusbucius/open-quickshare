use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::broadcast::Sender;
use tokio::sync::mpsc::Receiver;
use tokio_util::sync::CancellationToken;

use crate::channel::{self, ChannelMessage, MessageClient, TransferKind};
use crate::errors::AppError;
#[cfg(all(feature = "experimental", target_os = "linux"))]
use crate::hdl::{BleReach, BleTarget, MigratableStream, Radio, Wanted, receiving_from};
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

/// How long one scan for a receiver may take.
#[cfg(all(feature = "experimental", target_os = "linux"))]
const SCAN_LIMIT: Duration = Duration::from_secs(20);
/// The same for a device that can also be reached over the LAN.
#[cfg(all(feature = "experimental", target_os = "linux"))]
const NEARBY_SCAN_LIMIT: Duration = Duration::from_secs(8);
/// How long finding and dialling such a device may take altogether. A scan can
/// return an outdated address, and dialling that alone can take 30 s.
#[cfg(all(feature = "experimental", target_os = "linux"))]
const NEARBY_DIAL_LIMIT: Duration = Duration::from_secs(25);

/// How hard to try to reach a device over Bluetooth.
#[cfg(all(feature = "experimental", target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq)]
enum Effort {
    /// There is no other way.
    Patient,
    /// Only if it is around; the LAN is the other way.
    IfNearby,
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
type Dialled = (MigratableStream, RemoteDeviceInfo);

/// The Bluetooth side of finding and dialling a receiver.
#[cfg(all(feature = "experimental", target_os = "linux"))]
trait Dialler {
    /// What to dial to reach the device, best first.
    async fn scan(
        &self,
        limit: Duration,
        wanted: Wanted<'_>,
    ) -> Result<Vec<BleTarget>, anyhow::Error>;
    /// With `spare_paired`, whatever else a paired device is connected for goes on.
    async fn dial(
        &self,
        target: &BleTarget,
        spare_paired: bool,
    ) -> Result<MigratableStream, anyhow::Error>;
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
impl Dialler for bluer::Adapter {
    async fn scan(
        &self,
        limit: Duration,
        wanted: Wanted<'_>,
    ) -> Result<Vec<BleTarget>, anyhow::Error> {
        crate::hdl::scan(self, limit, wanted).await
    }

    async fn dial(
        &self,
        target: &BleTarget,
        spare_paired: bool,
    ) -> Result<MigratableStream, anyhow::Error> {
        crate::hdl::dial(self, target, spare_paired).await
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
    /// Send files over 1 MB over a direct link, even on a shared network. That
    /// has to start over BLE, and only with the device of that `endpoint_id`. A
    /// device that isn't found there is sent to over the network if `ble` isn't
    /// set. Ignored on non-Linux / non-experimental builds.
    #[serde(default)]
    pub force_direct: bool,
    /// Over BLE, never send to a device with another `endpoint_id`, whatever the
    /// size. For the retry of a send with `force_direct`.
    #[serde(default)]
    pub endpoint_required: bool,
}

#[cfg(all(feature = "experimental", target_os = "linux"))]
impl SendInfo {
    fn payload_bytes(&self) -> u64 {
        let OutboundPayload::Files(files) = &self.ob;
        files
            .iter()
            .filter_map(|f| std::fs::metadata(f).ok().map(|m| m.len()))
            .sum()
    }

    /// Whether this has to go over a direct link.
    fn is_forced(&self) -> bool {
        self.force_direct && self.payload_bytes() > SMALL_SEND_BYTES
    }

    fn endpoint(&self) -> Option<[u8; 4]> {
        let mut id = [0u8; 4];
        hex::decode_to_slice(self.endpoint_id.as_ref()?, &mut id).ok()?;
        Some(id)
    }
}

pub struct TcpServer {
    endpoint_id: [u8; 4],
    listeners: Listeners,
    sender: Sender<ChannelMessage>,
    connect_receiver: Receiver<SendInfo>,
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    radio: std::sync::Arc<Radio>,
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    reach: std::sync::Arc<BleReach>,
}

impl TcpServer {
    pub fn new(
        endpoint_id: [u8; 4],
        listeners: Listeners,
        sender: Sender<ChannelMessage>,
        connect_receiver: Receiver<SendInfo>,
        #[cfg(all(feature = "experimental", target_os = "linux"))] reach: std::sync::Arc<BleReach>,
    ) -> Result<Self, anyhow::Error> {
        Ok(Self {
            endpoint_id,
            listeners,
            sender,
            connect_receiver,
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            radio: Radio::shared(),
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            reach,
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
        {
            let from_network_card = !si.ble;
            let adapter = async {
                // There are no Bluetooth cards then.
                if from_network_card && !crate::ble_send_enabled() {
                    anyhow::bail!("PACKET_BLE_SEND=off");
                }
                let session = bluer::Session::new().await?;
                let adapter = session.default_adapter().await?;
                adapter.set_powered(true).await?;
                Ok(adapter)
            };
            self.connect_with(adapter, ctk, si).await
        }
        #[cfg(not(all(feature = "experimental", target_os = "linux")))]
        self.connect_tcp(ctk, si).await
    }

    /// Pick the way to the device. `ble` is only opened if it is needed.
    ///
    /// Whole transfers are boxed: side by side in one future, they would take up
    /// a good part of a thread's stack.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn connect_with<D: Dialler>(
        &self,
        ble: impl Future<Output = Result<D, anyhow::Error>>,
        ctk: CancellationToken,
        si: SendInfo,
    ) -> Result<(), anyhow::Error> {
        // Decided once: which devices will do depends on it, and files that grow
        // or can't be read for a moment later on must not change that.
        let forced = si.is_forced();
        if si.ble {
            return Box::pin(self.connect_ble(ble, ctk, si, forced)).await;
        }
        if !forced {
            return Box::pin(self.connect_tcp(ctk, si)).await;
        }

        // A direct link has to start over Bluetooth: a session that starts on
        // the LAN can't leave it.
        let _disc_suppressor = crate::hdl::BleDiscoverySuppressor::new();
        let _suppressor = crate::hdl::BleScanSuppressor::new();
        let own_send = self.reach.own_send();
        match ctk
            .run_until_cancelled(Self::dial_if_nearby(ble, &si))
            .await
        {
            None => {
                info!("{INNER_NAME}: tracker cancelled, no longer dialling");
                Ok(())
            }
            Some(Ok((stream, rdi))) => {
                Box::pin(self.send_over_ble(ctk, si, forced, stream, rdi)).await;
                Ok(())
            }
            Some(Err(e)) => {
                warn!(
                    "{INNER_NAME}: no direct link to {:?}, sending over the LAN: {e:#}",
                    si.name
                );
                drop(own_send);
                Box::pin(self.connect_tcp(ctk, si)).await
            }
        }
    }

    async fn connect_tcp(&self, ctk: CancellationToken, si: SendInfo) -> Result<(), anyhow::Error> {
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
    async fn connect_ble<D: Dialler>(
        &self,
        ble: impl Future<Output = Result<D, anyhow::Error>>,
        ctk: CancellationToken,
        si: SendInfo,
        forced: bool,
    ) -> Result<(), anyhow::Error> {
        debug!("{INNER_NAME}: BLE send to {:?}", si.name);

        // Airtime for the scan/connect/transfer; stops both the receiver
        // scanner and the outbound BLE recipient discovery loop.
        let _disc_suppressor = crate::hdl::BleDiscoverySuppressor::new();
        let _suppressor = crate::hdl::BleScanSuppressor::new();
        let _own_send = self.reach.own_send();

        self.send_to_nearby(ble, ctk, si, forced).await
    }

    /// Reach the picked device, which can take minutes, and send to it.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn send_to_nearby<D: Dialler>(
        &self,
        ble: impl Future<Output = Result<D, anyhow::Error>>,
        ctk: CancellationToken,
        si: SendInfo,
        forced: bool,
    ) -> Result<(), anyhow::Error> {
        let dialled = async { Self::dial_patiently(&ble.await?, &si, forced).await };
        let Some(dialled) = ctk.run_until_cancelled(dialled).await else {
            info!("{INNER_NAME}: tracker cancelled, no longer dialling");
            return Ok(());
        };
        let (stream, rdi) = dialled?;
        self.send_over_ble(ctk, si, forced, stream, rdi).await;
        Ok(())
    }

    /// Reach the device of a Bluetooth card.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn dial_patiently(
        ble: &impl Dialler,
        si: &SendInfo,
        forced: bool,
    ) -> Result<Dialled, anyhow::Error> {
        let wanted = if si.endpoint_required || forced {
            let id = si.endpoint().ok_or_else(|| {
                anyhow::anyhow!("no way to tell {} from others of that name", si.name)
            })?;
            Wanted::Endpoint(id)
        } else {
            Wanted::Device(&si.name, si.endpoint())
        };
        Self::dial(ble, si, wanted, Effort::Patient).await
    }

    /// Reach the device of a network card, unless the LAN is the better way.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn dial_if_nearby<D: Dialler>(
        ble: impl Future<Output = Result<D, anyhow::Error>>,
        si: &SendInfo,
    ) -> Result<Dialled, anyhow::Error> {
        let Some(id) = si.endpoint() else {
            anyhow::bail!("another device could have the same name");
        };
        let dialled =
            async { Self::dial(&ble.await?, si, Wanted::Endpoint(id), Effort::IfNearby).await };
        tokio::time::timeout(NEARBY_DIAL_LIMIT, dialled)
            .await
            .map_err(|_| anyhow::anyhow!("not reached within {NEARBY_DIAL_LIMIT:?}"))?
    }

    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn dial(
        ble: &impl Dialler,
        si: &SendInfo,
        wanted: Wanted<'_>,
        effort: Effort,
    ) -> Result<Dialled, anyhow::Error> {
        let scan_limit = match effort {
            Effort::Patient => SCAN_LIMIT,
            Effort::IfNearby => NEARBY_SCAN_LIMIT,
        };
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
            let targets = match ble.scan(scan_limit, wanted).await {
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
                if effort == Effort::IfNearby {
                    break;
                }
            }
            for target in targets {
                if effort == Effort::IfNearby && receiving_from(target.addr) {
                    anyhow::bail!("{} is sending to us over BLE", si.name);
                }
                // Not everybody who sends over the network expects this to touch
                // their Bluetooth.
                match ble.dial(&target, effort == Effort::IfNearby).await {
                    Ok(stream) => {
                        // An advertisement picked by its id alone can lack the name.
                        let name = si.name.clone();
                        return Ok((stream, RemoteDeviceInfo { name, ..target.rdi }));
                    }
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

    /// Run a send over a Bluetooth link that is up. `forced` if it was dialled to
    /// get a direct link.
    #[cfg(all(feature = "experimental", target_os = "linux"))]
    async fn send_over_ble(
        &self,
        ctk: CancellationToken,
        si: SendInfo,
        forced: bool,
        stream: MigratableStream,
        rdi: RemoteDeviceInfo,
    ) {
        // A payload that fits comfortably over BLE never needs a Wi-Fi
        // upgrade: a few bytes of pasted text shouldn't cost a multi-second
        // Wi-Fi Direct join that also drops this machine off its own network.
        let total_bytes = si.payload_bytes();
        let small = !forced && total_bytes <= SMALL_SEND_BYTES;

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
        if small {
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
        // Takes WIFI_LAN out again.
        or.set_force_direct(forced);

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
        let reach = BleReach::new(tokio::sync::watch::channel(true).1);
        let mut server = TcpServer::new(*b"TEST", listeners, sender, connect, reach).unwrap();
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
            force_direct: false,
            endpoint_required: false,
        }
    }

    /// A large file for the network card of the phone, with direct links forced.
    /// Its address is `lan`.
    fn forced(file: &TestFile, lan: &tokio::net::TcpListener) -> SendInfo {
        SendInfo {
            addr: lan.local_addr().unwrap().to_string(),
            ble: false,
            force_direct: true,
            ..info(file)
        }
    }

    async fn lan() -> tokio::net::TcpListener {
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()
    }

    /// Whether somebody connects to `lan` during the next minutes.
    async fn is_dialled(lan: &tokio::net::TcpListener) -> bool {
        timeout(Duration::from_secs(300), lan.accept())
            .await
            .is_ok()
    }

    /// The mediums that a send lists over this link, its first word there.
    async fn mediums(far: tokio::io::DuplexStream) -> Vec<i32> {
        let mut peer = Peer::new(far);
        let request = read_plain(&mut peer.socket).await.v1.unwrap();
        request.connection_request.unwrap().mediums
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
        dial: Duration,
        dialled: Mutex<Vec<u8>>,
        spared_paired: Mutex<Vec<bool>>,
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
                dial: Duration::from_secs(5),
                dialled: Mutex::default(),
                spared_paired: Mutex::default(),
                line: Mutex::new(Some(MigratableStream::Ble(ours))),
            };
            (ble, theirs)
        }
    }

    impl Dialler for &FakeBle {
        async fn scan(
            &self,
            limit: Duration,
            wanted: Wanted<'_>,
        ) -> Result<Vec<BleTarget>, anyhow::Error> {
            let mut found = self.in_reach.clone();
            found.retain(|t| wanted.matches(t));
            // One that finds nothing takes all the time it has.
            sleep(if found.is_empty() { limit } else { self.scan }).await;
            Ok(found)
        }

        async fn dial(
            &self,
            target: &BleTarget,
            spare_paired: bool,
        ) -> Result<MigratableStream, anyhow::Error> {
            self.spared_paired.lock().unwrap().push(spare_paired);
            sleep(self.dial).await;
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
        let dialled = TcpServer::dial_patiently(&&ble, &info(&file), false).await;
        assert!(dialled.is_ok());
        assert_eq!(*ble.dialled.lock().unwrap(), [1, 11]);
        assert_eq!(*ble.spared_paired.lock().unwrap(), [false, false]);

        let (ble, _far) = FakeBle::new(&[1, 2]);
        let dialled = TcpServer::dial_patiently(&&ble, &info(&file), false).await;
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
            let send = server.send_to_nearby(async { Ok(&ble) }, ctk.clone(), info(&file), false);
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
            let ctk = CancellationToken::new();
            let send = server.send_over_ble(ctk, info(&file), false, line, device());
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
        let ctk = CancellationToken::new();
        let send = server.send_over_ble(ctk, info(&file), false, line, device());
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

    /// Fails the test if a send that has no use for Bluetooth opens it.
    async fn no_bluetooth() -> Result<&'static FakeBle, anyhow::Error> {
        panic!("Bluetooth is not needed here")
    }

    #[tokio::test(start_paused = true)]
    async fn a_forced_send_from_a_network_card_goes_over_bluetooth() {
        let (server, mut ui) = server().await;
        let (file, lan) = (TestFile::new(LARGE), lan().await);
        let (ble, far) = FakeBle::new(&[1, 11]);
        let start = Instant::now();
        let send = server.connect_with(
            async { Ok(&ble) },
            CancellationToken::new(),
            forced(&file, &lan),
        );
        // The phone never answers over that link.
        let receive = async {
            assert_eq!(mediums(far).await, [8, 3, 10]);
        };
        let (sent, ()) = patiently(async { tokio::join!(send, receive) }).await;
        assert!(sent.is_ok());
        assert_eq!(*ble.dialled.lock().unwrap(), [1, 11]);
        assert_eq!(*ble.spared_paired.lock().unwrap(), [true, true]);
        assert!(start.elapsed() < Duration::from_secs(60));
        assert!(!is_dialled(&lan).await, "a payload must not be sent twice");

        // The network card has not proved wrong.
        let msg = ui.recv().await.unwrap();
        let msg = msg.msg.as_client().unwrap();
        assert_eq!(msg.state, Some(TransferState::Disconnected));
        assert!(msg.over_bluetooth);
    }

    #[tokio::test(start_paused = true)]
    async fn a_forced_send_uses_the_lan_if_the_device_is_not_around() {
        let (server, mut ui) = server().await;
        let (file, lan) = (TestFile::new(LARGE), lan().await);
        let other = |ble: &mut FakeBle| ble.in_reach[0].endpoint_id = *b"OTHR";
        let slow = |ble: &mut FakeBle| ble.dial = Duration::from_secs(60);
        let absent = |ble: &mut FakeBle| ble.in_reach.clear();
        let nothing = |_: &mut FakeBle| {};
        let cases: [(u8, fn(&mut FakeBle), bool, u64); 6] = [
            (11, absent, false, 8),
            // The same name, but not the device that was picked.
            (11, other, false, 8),
            (11, slow, false, 25),
            // Every dial fails: 1 s to find it and 5 s to dial, 3 s in between.
            (1, nothing, false, 24),
            // It is sending to us, and dialling could break that link.
            (0x77, nothing, true, 1),
            // No Bluetooth at all.
            (0, nothing, false, 0),
        ];
        for (addr, prepare, receiving, after) in cases {
            let (mut ble, _far) = FakeBle::new(&[addr]);
            prepare(&mut ble);
            let _receive =
                receiving.then(|| crate::hdl::OpenReceive::from(bluer::Address::new([addr; 6])));
            let start = Instant::now();
            let adapter = async {
                if addr == 0 {
                    anyhow::bail!("no adapter");
                }
                Ok(&ble)
            };
            let send = server.connect_with(adapter, CancellationToken::new(), forced(&file, &lan));
            let receive = async {
                let accepted = timeout(Duration::from_secs(300), lan.accept()).await;
                drop(accepted.expect("not sent over the LAN").unwrap());
                start.elapsed().as_secs()
            };
            let (sent, dialled_after) = patiently(async { tokio::join!(send, receive) }).await;
            assert!(sent.is_ok());
            assert_eq!(dialled_after, after, "{addr}");
            assert!(ble.dialled.lock().unwrap().iter().all(|a| *a == 1));

            // The connection was reset: the network card is the one to go.
            let msg = ui.recv().await.unwrap();
            let msg = msg.msg.as_client().unwrap();
            assert_eq!(msg.state, Some(TransferState::Disconnected));
            assert!(!msg.over_bluetooth);
            assert!(ui.try_recv().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn other_sends_from_a_network_card_leave_bluetooth_alone() {
        let (server, _ui) = server().await;
        let (small, large, lan) = (
            TestFile::new(1024 * 1024),
            TestFile::new(LARGE),
            lan().await,
        );
        let not_forced = SendInfo {
            force_direct: false,
            endpoint_required: true, // as for a retry with the setting off
            ..forced(&large, &lan)
        };
        for si in [forced(&small, &lan), not_forced] {
            let start = Instant::now();
            let send = server.connect_with(no_bluetooth(), CancellationToken::new(), si);
            let both = async { tokio::join!(send, async { lan.accept().await.is_ok() }) };
            let (sent, dialled) = patiently(both).await;
            assert!(sent.is_ok() && dialled);
            assert!(start.elapsed() < Duration::from_secs(1));
        }
        // Without its id, the device can't be told from others over Bluetooth.
        let unknown = SendInfo {
            endpoint_id: None,
            ..forced(&large, &lan)
        };
        let send = server.connect_with(no_bluetooth(), CancellationToken::new(), unknown);
        let both = async { tokio::join!(send, async { lan.accept().await.is_ok() }) };
        let (sent, dialled) = patiently(both).await;
        assert!(sent.is_ok() && dialled);
    }

    #[tokio::test(start_paused = true)]
    async fn quitting_does_not_turn_a_forced_send_to_the_lan() {
        let (server, mut ui) = server().await;
        let (file, lan) = (TestFile::new(LARGE), lan().await);
        for scan in [6, 0] {
            let (mut ble, _far) = FakeBle::new(&[11]);
            ble.scan = Duration::from_secs(scan);
            let ctk = CancellationToken::new();
            let start = Instant::now();
            let send = server.connect_with(async { Ok(&ble) }, ctk.clone(), forced(&file, &lan));
            let quit = async {
                sleep(Duration::from_secs(2)).await;
                ctk.cancel();
            };
            let (sent, ()) = patiently(async { tokio::join!(send, quit) }).await;
            assert!(sent.is_ok());
            assert_eq!(start.elapsed(), Duration::from_secs(2));
            assert!(finals(&mut ui).is_empty());
            assert!(!is_dialled(&lan).await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_forced_send_from_a_bluetooth_card_only_goes_to_that_device() {
        let (server, _ui) = server().await;
        let (small, large) = (TestFile::new(10), TestFile::new(LARGE));
        let si = |file, force_direct, endpoint_required| SendInfo {
            force_direct,
            endpoint_required,
            ..info(file)
        };
        // The phone has a new id by now, or this is another one of that name.
        for (si, dialled) in [
            (si(&large, true, false), false),
            // The retry of that, whatever the setting and the size are now, and
            // the retry of the retry.
            (si(&large, false, true), false),
            (si(&small, false, true), false),
            (si(&small, true, true), false),
            // As without the setting.
            (si(&small, true, false), true),
            (si(&large, false, false), true),
        ] {
            let (mut ble, far) = FakeBle::new(&[11]);
            ble.in_reach[0].endpoint_id = *b"OTHR";
            drop(far);
            let send = server.connect_with(async { Ok(&ble) }, CancellationToken::new(), si);
            assert_eq!(send.await.is_ok(), dialled);
            assert_eq!(ble.dialled.lock().unwrap().is_empty(), !dialled);
        }
        // An id that is missing or garbled can't be checked.
        for endpoint_id in [None, Some("50".to_owned())] {
            let (ble, _far) = FakeBle::new(&[11]);
            let si = SendInfo {
                endpoint_id,
                ..si(&large, true, false)
            };
            let send = server.connect_with(async { Ok(&ble) }, CancellationToken::new(), si);
            assert!(send.await.is_err());
            assert!(ble.dialled.lock().unwrap().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn whether_a_send_is_forced_does_not_change_on_the_way() {
        let (server, _ui) = server().await;
        let lan = lan().await;
        for (ble_card, size, new_size, expected) in [
            (true, LARGE, 0, &[8, 3, 10][..]),
            (false, LARGE, 0, &[8, 3, 10]),
            // This may have reached another device of that name.
            (true, 10, LARGE, &[5, 8, 3, 10]),
        ] {
            let file = TestFile::new(size);
            let (ble, far) = FakeBle::new(&[11]);
            let si = SendInfo {
                ble: ble_card,
                ..forced(&file, &lan)
            };
            // Once the way is chosen.
            let adapter = async {
                std::fs::File::create(file.path())?.set_len(new_size)?;
                Ok(&ble)
            };
            let send = server.connect_with(adapter, CancellationToken::new(), si);
            let (sent, listed) = patiently(async { tokio::join!(send, mediums(far)) }).await;
            assert!(sent.is_ok());
            assert_eq!(listed, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_large_forced_sends_leave_out_the_lan() {
        let (server, _ui) = server().await;
        let (small, large) = (TestFile::new(10), TestFile::new(LARGE));
        for (file, force_direct, expected) in [
            (&large, false, &[5, 8, 3, 10][..]),
            (&large, true, &[8, 3, 10]),
            (&small, false, &[10]),
            (&small, true, &[10]),
        ] {
            let (ble, far) = FakeBle::new(&[11]);
            let si = SendInfo {
                force_direct,
                ..info(file)
            };
            let send = server.connect_with(async { Ok(&ble) }, CancellationToken::new(), si);
            let (_, listed) = patiently(async { tokio::join!(send, mediums(far)) }).await;
            assert_eq!(listed, expected);
        }
    }
}
