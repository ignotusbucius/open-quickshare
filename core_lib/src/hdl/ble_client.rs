//! BLE *initiator* for sending (PC -> phone), the mirror image of the receiver
//! stack in `blea`/`gatt`/`l2cap`.
//!
//! A phone on its Quick Share receive screen advertises itself as a Nearby
//! Connections endpoint on service 0xFEF3 (see `blea::receiver_service_data`
//! for the byte layout we emit; the phone's is the same shape). This module
//!
//!   1. scans for that advertisement and decodes the endpoint id, device
//!      name/type and the L2CAP PSM (`scan_once` / `decode_receiver_advert`),
//!   2. opens an LE CoC to that PSM and drives the *client* half of the GmsCore
//!      u32-framed dialect -- send `RequestDataConnection`, await
//!      `DataConnectionReady`, send our socket INTRODUCTION (`dial`),
//!   3. bridges that socket to an in-memory duplex so the transport-agnostic
//!      `OutboundRequest` can run its ConnectionRequest + Ukey2 + payload
//!      handshake over it, exactly as it does over TCP.
//!
//! Stage-0 ground truth (Pixel 9 Pro): the CoC connects in ~350-475ms, the
//! client must speak first (reading first is reset by the phone), and the
//! `03`->`17` handshake is symmetric with what the phone sent us as a client.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bluer::l2cap::{Security, SecurityLevel, Socket, SocketAddr, Stream};
use bluer::{
    Adapter, AdapterEvent, Address, AddressType, DiscoveryFilter, DiscoveryTransport, Uuid, UuidExt,
};
use futures::{Stream as Events, StreamExt};
use once_cell::sync::Lazy;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::Instant;

use tokio::sync::broadcast::Sender;
use tokio_util::sync::CancellationToken;

use crate::hdl::{
    CMD_REQUEST_DATA_CONNECTION, CMD_RESPONSE_DATA_CONNECTION_READY, EndpointInfo,
    MigratableStream, SOCKET_CTRL_DISCONNECTION, SVC_HASH, build_ack_frame, build_intro_frame,
    read_frame, send_frame,
};
use crate::utils::{DeviceType, RemoteDeviceInfo};

const INNER_NAME: &str = "BleClient";

const QS_SERVICE_UUID: u16 = 0xFEF3;
/// Android caps its L2CAP transmit at 1024 bytes; extra receive room is free.
const RECV_MTU: u16 = 4096;
/// Hard cap on the CoC connect itself (Stage 0 measured ~0.5s; a phone that
/// wandered out of range should fail fast, not hang the send).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
/// How much longer a scan keeps hoping for the live advert of the very device
/// that was asked for once another candidate is already in hand -- a cache entry
/// is usually still valid, so waiting out the whole window before trying it just
/// burns seconds.
const GHOST_WAIT: Duration = Duration::from_secs(6);
/// How long to wait for the phone's `DataConnectionReady` after we ask.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A phone discovered over BLE that we can send to (either via BLE L2CAP CoC
/// when `psm` is present, or via Classic Bluetooth RFCOMM when `bt_mac` is
/// advertised — Samsung phones advertise BR/EDR MAC without an L2CAP PSM).
#[derive(Debug, Clone)]
pub struct BleTarget {
    pub addr: Address,
    pub addr_type: AddressType,
    pub psm: Option<u16>,
    /// Classic Bluetooth (BR/EDR) MAC carried inside full `0xFEF3` adverts.
    pub bt_mac: Option<Address>,
    /// The 4-byte Nearby endpoint id from the advertisement.
    pub endpoint_id: [u8; 4],
    /// Device name + type parsed from the advertisement's endpoint_info.
    pub rdi: RemoteDeviceInfo,
}

/// The interesting fields of a decoded 0xFEF3 receiver advertisement.
#[derive(Debug, Clone)]
pub struct ReceiverAdvert {
    pub endpoint_id: [u8; 4],
    pub device_type: DeviceType,
    pub name: Option<String>,
    pub psm: Option<u16>,
    pub bt_mac: Option<Address>,
    /// endpoint_info visibility bit clear == visible to "Everyone".
    pub visible: bool,
}

/// Inverse of `blea::receiver_service_data` (and its fast/background form).
///
/// Two layouts appear on the air:
/// * **full** `[0x48][svc hash 3][u32 len][data][token 2][mask][psm 2]?` -- the
///   "Everyone" receive screen; carries the name and (bit 0 of the mask) a PSM.
/// * **fast** `[0x4a][u8 len][data][token 2]` -- the idle/contacts-only
///   background beacon; no name, no PSM.
///
/// `data` is `[0x23][svc hash 3]?[endpoint_id 4][einfo len][einfo][mac 6][extra 2]?`
/// (the service hash and MAC are present only in the full form).
pub fn decode_receiver_advert(sd: &[u8]) -> Option<ReceiverAdvert> {
    if sd.is_empty() || sd[0] >> 5 != 2 {
        return None;
    }
    // Bit 1 of the mediums header selects the fast (background) form.
    let fast = sd[0] & 0x02 != 0;
    let (data, trailer): (&[u8], &[u8]) = if fast {
        let len = *sd.get(1)? as usize;
        (sd.get(2..2 + len)?, sd.get(2 + len..)?)
    } else {
        if sd.len() < 8 || sd[1..4] != SVC_HASH {
            return None;
        }
        let len = u32::from_be_bytes([sd[4], sd[5], sd[6], sd[7]]) as usize;
        (sd.get(8..8 + len)?, sd.get(8 + len..)?)
    };

    let eid_at = if fast { 1 } else { 4 };
    if !fast && (data.len() < 4 || data[1..4] != SVC_HASH) {
        return None;
    }
    let endpoint_id: [u8; 4] = data.get(eid_at..eid_at + 4)?.try_into().ok()?;

    let elen = *data.get(eid_at + 4)? as usize;
    let einfo = data.get(eid_at + 5..eid_at + 5 + elen)?;
    // einfo: [ver 3b|visibility 1b|device_type 3b|reserved][identity 16][name len][name]
    let (device_type, visible) = match einfo.first() {
        Some(b) => (DeviceType::from_raw_value((b >> 1) & 0x7), b & 0x10 == 0),
        None => (DeviceType::Unknown, true),
    };
    let name = einfo.get(17).and_then(|nlen| {
        einfo
            .get(18..18 + *nlen as usize)
            .map(|n| String::from_utf8_lossy(n).into_owned())
    });

    // Classic Bluetooth (BR/EDR) MAC follows endpoint_info in full adverts:
    // `[0x23][svc hash 3][eid 4][elen][einfo][bt_mac 6][extra 2]?`.
    // Nearby writes all-zeros when Bluetooth Classic is unavailable.
    let bt_mac = if !fast {
        let mac_at = eid_at + 5 + elen;
        data.get(mac_at..mac_at + 6)
            .and_then(|b| <[u8; 6]>::try_from(b).ok())
            .filter(|b| b.iter().any(|&x| x != 0))
            .map(Address::new)
    } else {
        None
    };

    // PSM lives in the mediums trailer: [token 2][mask][fields...], mask bit 0.
    let psm = if !fast && trailer.len() >= 5 && trailer[2] & 0x01 != 0 {
        Some(u16::from_be_bytes([trailer[3], trailer[4]])).filter(|p| *p != 0)
    } else {
        None
    };

    Some(ReceiverAdvert {
        endpoint_id,
        device_type,
        name,
        psm,
        bt_mac,
        visible,
    })
}

impl ReceiverAdvert {
    fn into_target(self, addr: Address, addr_type: AddressType) -> Option<BleTarget> {
        if self.psm.is_none() && self.bt_mac.is_none() {
            return None;
        }
        Some(BleTarget {
            addr,
            addr_type,
            psm: self.psm,
            bt_mac: self.bt_mac,
            endpoint_id: self.endpoint_id,
            rdi: RemoteDeviceInfo {
                name: self.name.unwrap_or_else(|| addr.to_string()),
                device_type: self.device_type,
            },
        })
    }
}

/// Peers that are sending us something over Bluetooth right now. The same
/// device can have more than one connection.
static OPEN_RECEIVES: Lazy<Mutex<HashMap<Address, usize>>> = Lazy::new(Mutex::default);

/// Marks a peer as sending for as long as it is held.
#[derive(Debug)]
pub(crate) struct OpenReceive(Address);

impl From<Address> for OpenReceive {
    fn from(peer: Address) -> Self {
        *OPEN_RECEIVES.lock().unwrap().entry(peer).or_default() += 1;
        Self(peer)
    }
}

impl Drop for OpenReceive {
    fn drop(&mut self) {
        let mut open = OPEN_RECEIVES.lock().unwrap();
        if let Some(n) = open.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.0);
            }
        }
    }
}

/// Whether a peer is sending us something over Bluetooth.
pub(crate) fn receiving_from(peer: Address) -> bool {
    OPEN_RECEIVES.lock().unwrap().contains_key(&peer)
}

/// The receivers a scan is after.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Wanted<'a> {
    /// Any, or any whose name contains this: a distinctive fragment is enough
    /// to select among several phones on the command line.
    Like(Option<&'a str>),
    /// The device with this name, and preferably with this endpoint id. Two
    /// devices can share a name, but the id changes whenever the phone's
    /// receive screen is reopened.
    Device(&'a str, Option<[u8; 4]>),
    /// Only the device with this endpoint id, whatever its name.
    Endpoint([u8; 4]),
}

impl Wanted<'_> {
    pub(crate) fn matches(&self, t: &BleTarget) -> bool {
        match self {
            Self::Like(None) => true,
            Self::Like(Some(w)) => t.rdi.name.to_lowercase().contains(&w.to_lowercase()),
            Self::Device(name, _) => t.rdi.name == *name,
            Self::Endpoint(id) => t.endpoint_id == *id,
        }
    }

    /// Whether there is nothing better to wait for.
    fn is_exactly(&self, t: &BleTarget) -> bool {
        match self {
            Self::Device(_, Some(id)) => t.endpoint_id == *id,
            _ => true,
        }
    }
}

/// Scans (up to `timeout`) for visible receivers advertising a PSM.
///
/// Returns as soon as it has a usable target: the one whose device name
/// contains `want_name` if given (essential when several phones are in receive
/// mode at once — the phone's LE address rotates, so name is the stable
/// selector), else the first receiver seen. The caller owns the adapter, so
/// discovery is stopped (the event stream dropped) before it connects.
pub async fn scan_once(
    adapter: &Adapter,
    timeout: Duration,
    want_name: Option<&str>,
) -> Result<Vec<BleTarget>, anyhow::Error> {
    scan(adapter, timeout, Wanted::Like(want_name)).await
}

/// Scans (up to `timeout`) for the wanted receiver. Returns what to dial, best
/// first.
pub(crate) async fn scan(
    adapter: &Adapter,
    timeout: Duration,
    wanted: Wanted<'_>,
) -> Result<Vec<BleTarget>, anyhow::Error> {
    // Best-effort: BlueZ rejects a filter change while a previous discovery is
    // still winding down (rapid re-scans). The prior filter is already LE, so
    // proceeding is fine.
    if let Err(e) = adapter
        .set_discovery_filter(DiscoveryFilter {
            transport: DiscoveryTransport::Le,
            duplicate_data: true,
            ..Default::default()
        })
        .await
    {
        debug!("{INNER_NAME}: set_discovery_filter: {e} (proceeding)");
    }
    let events = adapter.discover_devices_with_changes().await?;
    let seen = events.filter_map(|ev| async move {
        let AdapterEvent::DeviceAdded(addr) = ev else {
            return None;
        };
        let dev = adapter.device(addr).ok()?;
        let sd = dev.service_data().await.ok()??;
        let advert = decode_receiver_advert(sd.get(&Uuid::from_u16(QS_SERVICE_UUID))?)?;
        if !advert.visible {
            return None;
        }
        let addr_type = dev.address_type().await.unwrap_or(AddressType::LeRandom);
        let target = advert.into_target(addr, addr_type)?;
        // A DeviceAdded served straight from BlueZ's cache can carry a
        // pre-rotation address/PSM the phone no longer answers on. A device
        // with a live RSSI is currently on the air.
        let live = dev.rssi().await.ok().flatten().is_some();
        Some((target, live))
    });
    Ok(pick_targets(std::pin::pin!(seen), timeout, wanted).await)
}

/// Picks what to dial from the receivers `seen`, each either live or from
/// BlueZ's cache: exactly the device we want if it is live, else a live one that
/// also fits and then a cached one, whichever came first.
///
/// Each address is logged once so the duplicate-data stream doesn't flood the
/// log.
async fn pick_targets(
    mut seen: impl Events<Item = (BleTarget, bool)> + Unpin,
    timeout: Duration,
    wanted: Wanted<'_>,
) -> Vec<BleTarget> {
    let mut wake = Instant::now() + timeout;
    let mut logged: std::collections::HashSet<Address> = std::collections::HashSet::new();
    let mut other: Option<BleTarget> = None;
    let mut ghost: Option<BleTarget> = None;

    loop {
        let (t, live) = tokio::select! {
            _ = tokio::time::sleep_until(wake) => break,
            t = seen.next() => match t { Some(t) => t, None => break },
        };
        if !wanted.matches(&t) {
            continue;
        }
        if logged.insert(t.addr) {
            info!(
                "{INNER_NAME}: receiver {} ({}) psm={:?} bt_mac={:?} name {:?}{}",
                t.addr,
                t.addr_type,
                t.psm,
                t.bt_mac,
                t.rdi.name,
                if live { "" } else { " (cached)" }
            );
        }
        if live && wanted.is_exactly(&t) {
            // Enough to connect; stop scanning so the CoC connect isn't racing
            // an active discovery (that returns a dead, ENOTCONN socket).
            return vec![t];
        }
        if other.is_none() && ghost.is_none() {
            wake = wake.min(Instant::now() + GHOST_WAIT);
        }
        if live {
            other.get_or_insert(t);
        } else if ghost.as_ref().is_none_or(|g| !wanted.is_exactly(g)) {
            ghost = Some(t);
        }
    }

    // Seen in the cache first and on the air later: one device.
    ghost = ghost.filter(|g| other.as_ref().is_none_or(|o| o.addr != g.addr));
    other.into_iter().chain(ghost).collect()
}

/// Number of active transfers pausing outbound BLE recipient discovery.
/// Unlike [`BleScanSuppressor`] (which `BleAdvertiser` itself holds during the
/// send-discovery phase), this guard specifically pauses [`ble_discovery`]
/// once a transfer actually begins so active BLE scanning does not contend with
/// `dial()` or trigger Wi-Fi/BT coexistence stalls on combo Wi-Fi+BT adapters.
static DISCOVERY_SUPPRESSORS: AtomicUsize = AtomicUsize::new(0);
static DISCOVERY_NOTIFY: Lazy<Notify> = Lazy::new(Notify::new);

/// Pauses [`ble_discovery`] for as long as it is held.
#[derive(Debug)]
pub struct BleDiscoverySuppressor(());

impl BleDiscoverySuppressor {
    pub fn new() -> Self {
        DISCOVERY_SUPPRESSORS.fetch_add(1, Ordering::SeqCst);
        DISCOVERY_NOTIFY.notify_waiters();
        Self(())
    }
}

impl Default for BleDiscoverySuppressor {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for BleDiscoverySuppressor {
    fn drop(&mut self) {
        if DISCOVERY_SUPPRESSORS.fetch_sub(1, Ordering::SeqCst) == 1 {
            DISCOVERY_NOTIFY.notify_waiters();
        }
    }
}

fn discovery_suppressed() -> bool {
    DISCOVERY_SUPPRESSORS.load(Ordering::SeqCst) > 0
}

/// Collects every live visible receiver seen during a full `window` (unlike
/// [`scan_once`], which stops at the first). Used by the discovery loop.
/// Stops early if [`BleDiscoverySuppressor`] becomes active so an outgoing
/// transfer gets clean radio airtime immediately.
async fn scan_all(adapter: &Adapter, window: Duration) -> Result<Vec<BleTarget>, anyhow::Error> {
    if discovery_suppressed() {
        return Ok(Vec::new());
    }
    if let Err(e) = adapter
        .set_discovery_filter(DiscoveryFilter {
            transport: DiscoveryTransport::Le,
            duplicate_data: true,
            ..Default::default()
        })
        .await
    {
        debug!("{INNER_NAME}: set_discovery_filter: {e} (proceeding)");
    }
    let mut events = adapter.discover_devices_with_changes().await?;
    let uuid = Uuid::from_u16(QS_SERVICE_UUID);
    let deadline = Instant::now() + window;
    // Keyed by device name so a phone rotating its random LE address doesn't
    // produce duplicate entries in one scan window.
    let mut targets: HashMap<String, BleTarget> = HashMap::new();

    loop {
        let notified = DISCOVERY_NOTIFY.notified();
        tokio::pin!(notified);
        if discovery_suppressed() {
            break;
        }
        let ev = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            _ = &mut notified => {
                if discovery_suppressed() {
                    break;
                }
                continue;
            }
            ev = events.next() => match ev { Some(e) => e, None => break },
        };
        let AdapterEvent::DeviceAdded(addr) = ev else {
            continue;
        };
        let Ok(dev) = adapter.device(addr) else {
            continue;
        };
        // Skip BlueZ cache ghosts (no live RSSI): otherwise a phone that left
        // its "Everyone" receive screen keeps reappearing indefinitely, and
        // rotated random addresses produce duplicate cards.
        if dev.rssi().await.ok().flatten().is_none() {
            continue;
        }
        let Ok(Some(sd)) = dev.service_data().await else {
            continue;
        };
        let Some(bytes) = sd.get(&uuid) else { continue };
        let Some(advert) = decode_receiver_advert(bytes) else {
            continue;
        };
        if !advert.visible {
            continue;
        }
        let addr_type = dev.address_type().await.unwrap_or(AddressType::LeRandom);
        if let Some(t) = advert.into_target(addr, addr_type) {
            targets.insert(t.rdi.name.clone(), t);
        }
    }
    Ok(targets.into_values().collect())
}

const DISCOVERY_WINDOW: Duration = Duration::from_secs(3);
const DISCOVERY_PAUSE: Duration = Duration::from_secs(4);

/// Long-running discovery of phones on their Quick Share receive screen, for
/// the *send* side. Duty-cycles a short scan (so the 0xFE2C "nudge" advert the
/// send flow also runs still gets airtime) and emits an [`EndpointInfo`] for
/// each visible receiver, keyed by `ble://<name>` so it stays stable across the
/// phone's rotating LE address. Emits only "present" entries; the recipient
/// list is cleared when the dialog reopens, so no removal flicker from a scan
/// window that happens to miss a phone.
pub async fn ble_discovery(sender: Sender<EndpointInfo>, ctk: CancellationToken) {
    let adapter = match async {
        let session = bluer::Session::new().await?;
        session.default_adapter().await
    }
    .await
    {
        Ok(a) => a,
        Err(e) => {
            warn!("{INNER_NAME}: discovery couldn't open the adapter: {e}");
            return;
        }
    };
    let _ = adapter.set_powered(true).await;
    info!("{INNER_NAME}: BLE recipient discovery starting");

    loop {
        if ctk.is_cancelled() {
            break;
        }
        if discovery_suppressed() {
            let notified = DISCOVERY_NOTIFY.notified();
            tokio::pin!(notified);
            if !discovery_suppressed() {
                continue;
            }
            tokio::select! {
                _ = ctk.cancelled() => break,
                _ = &mut notified => continue,
                _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
            }
        }
        match scan_all(&adapter, DISCOVERY_WINDOW).await {
            Ok(found) => {
                for t in found {
                    let _ = sender.send(EndpointInfo {
                        id: format!("ble://{}", t.rdi.name),
                        name: Some(t.rdi.name.clone()),
                        rtype: Some(t.rdi.device_type),
                        present: Some(true),
                        ble_addr: Some(t.bt_mac.unwrap_or(t.addr).to_string()),
                        ble_psm: t.psm,
                        endpoint_id: Some(hex::encode(t.endpoint_id)),
                        ..Default::default()
                    });
                }
            }
            Err(e) => debug!("{INNER_NAME}: discovery scan failed: {e}"),
        }
        tokio::select! {
            _ = ctk.cancelled() => break,
            _ = tokio::time::sleep(DISCOVERY_PAUSE) => {}
        }
    }
    info!("{INNER_NAME}: BLE recipient discovery stopped");
}

/// Disconnect a peer, unless it is sending us something: that link isn't stale.
/// The dial then goes ahead over it, with its checks of the new channel.
async fn drop_stale_link(peer: Address, disconnect: impl AsyncFnOnce()) {
    if receiving_from(peer) {
        info!("{INNER_NAME}: {peer} is sending to us; keeping its connection");
    } else {
        disconnect().await;
    }
}

/// Opens the LE CoC and runs the client half of the data-connection handshake,
/// returning a [`MigratableStream`] the outbound handshake can drive. A
/// background task bridges that stream to the raw socket (service-hash framing
/// + per-frame acknowledgements), mirroring the receiver's `serve_weave_messages`.
///
/// The caller MUST have stopped any discovery first: connecting while a scan is
/// live comes back as an instantly-"connected" but dead socket (ENOTCONN on
/// first I/O).
///
/// This disconnects the device first. With `spare_paired`, only if it surely
/// isn't paired: that would also end a call or a tether over Classic Bluetooth.
pub async fn dial(
    adapter: &Adapter,
    target: &BleTarget,
    spare_paired: bool,
) -> Result<MigratableStream, anyhow::Error> {
    let Some(psm) = target.psm else {
        if let Some(bt_mac) = target.bt_mac {
            return dial_rfcomm(bt_mac).await;
        }
        anyhow::bail!(
            "target {} has neither an L2CAP PSM nor a Classic BT MAC",
            target.addr
        );
    };

    let local = adapter.address().await?;

    // Drop any ACL link BlueZ still holds to the phone from discovery: while one
    // is up, the raw L2CAP `connect()` returns instant success on a channel that
    // isn't actually established. Best-effort -- the retry below is the backstop.
    if let Ok(dev) = adapter.device(target.addr) {
        if spare_paired && !matches!(dev.is_paired().await, Ok(false)) {
            debug!(
                "{INNER_NAME}: {} may be paired; not disconnecting it",
                target.addr
            );
        } else {
            drop_stale_link(target.addr, async || {
                let _ = dev.disconnect().await;
            })
            .await;
        }
    }
    // Let BlueZ finish winding the scan/disconnect down before we connect.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // `bluer`'s connect returns Ok without validating when the `connect()`
    // syscall succeeds *immediately* (SO_ERROR is only checked on the
    // EINPROGRESS path). Right after discovery, BlueZ often still holds a link
    // to the phone, so connect returns instantly but the CoC isn't really up --
    // the first write then fails ENOTCONN. So validate by sending the opening
    // RequestDataConnection frame, and retry the whole connect if it fails.
    let mut stream = None;
    for attempt in 1..=5 {
        let socket = Socket::<Stream>::new_stream()?;
        // The phone accepts an insecure (unbonded) channel; asking for more fails.
        socket.set_security(Security {
            level: SecurityLevel::Low,
            key_size: 0,
        })?;
        socket.set_recv_mtu(RECV_MTU)?;
        socket.bind(SocketAddr::new(local, AddressType::LePublic, 0))?;

        let t0 = Instant::now();
        let mut s = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            socket.connect(SocketAddr::new(target.addr, target.addr_type, psm)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!("{INNER_NAME}: connect attempt {attempt} failed: {e}");
                tokio::time::sleep(Duration::from_millis(700)).await;
                continue;
            }
            Err(_) => {
                debug!(
                    "{INNER_NAME}: connect attempt {attempt} to {} timed out",
                    target.addr
                );
                continue;
            }
        };
        debug!(
            "{INNER_NAME}: connect returned in {:?} (attempt {attempt}); validating",
            t0.elapsed()
        );
        // Validate by sending the opening frame. When `connect()` returned
        // instantly (0), the CoC is still establishing and the first write can
        // race it (ENOTCONN); the socket usually becomes writable within a
        // moment, so retry the write on the SAME socket before giving up on it.
        let mut sent = false;
        for w in 1..=12 {
            match send_frame(&mut s, &[CMD_REQUEST_DATA_CONNECTION]).await {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(e) => {
                    let enotconn = e
                        .downcast_ref::<std::io::Error>()
                        .and_then(|io| io.raw_os_error())
                        == Some(107);
                    if !enotconn {
                        debug!("{INNER_NAME}: opening frame errored (not ENOTCONN): {e}");
                        break;
                    }
                    trace!("{INNER_NAME}: channel not up yet (write {w}); waiting");
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }
        }
        if sent {
            info!(
                "{INNER_NAME}: connected to {} (psm {}) in {:?} (attempt {attempt})",
                target.addr,
                psm,
                t0.elapsed()
            );
            stream = Some(s);
            break;
        }
        debug!("{INNER_NAME}: attempt {attempt} never became writable; reconnecting");
        drop(s);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let mut stream = stream.ok_or_else(|| {
        anyhow::anyhow!("couldn't establish a live L2CAP channel to {}", target.addr)
    })?;

    // The opening RequestDataConnection is already sent; await DataConnectionReady.
    // (Stage 0: reading before speaking gets us reset.)
    let mut leftover: Vec<u8> = Vec::new();
    let ready_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        let msg = tokio::select! {
            _ = tokio::time::sleep_until(ready_deadline) => {
                anyhow::bail!("no DataConnectionReady from {} within {:?}", target.addr, HANDSHAKE_TIMEOUT);
            }
            frame = read_frame(&mut stream, &mut leftover) => match frame? {
                Some(m) => m,
                None => anyhow::bail!("{} closed during the data-connection handshake", target.addr),
            },
        };
        if msg == [CMD_RESPONSE_DATA_CONNECTION_READY] {
            break;
        }
        debug!(
            "{INNER_NAME}: pre-ready frame {}",
            hex::encode(&msg[..msg.len().min(16)])
        );
    }

    // Introduce our socket (both sides do this before data flows).
    stream.write_all(&build_intro_frame()).await?;

    let (outbound_side, local_dup) = tokio::io::duplex(64 * 1024);
    tokio::spawn(bridge(stream, local_dup, leftover));
    Ok(MigratableStream::Ble(outbound_side))
}

/// Bridges the L2CAP socket to the duplex the outbound handshake reads/writes:
/// outbound -> `[u32 len][OfflineFrame]` wrapped as `[u32][svc hash][entry]`;
/// phone -> service-hash entries unwrapped back to the duplex (and acked), the
/// client-role twin of `l2cap::serve_weave_messages`.
pub(super) async fn bridge<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    local: tokio::io::DuplexStream,
    mut leftover: Vec<u8>,
) {
    let (mut local_rd, mut local_wr) = tokio::io::split(local);
    let mut out_buf: Vec<u8> = Vec::new();
    let mut rbuf = [0u8; 2048];

    loop {
        tokio::select! {
            frame = read_frame(&mut stream, &mut leftover) => {
                let msg = match frame {
                    Ok(Some(m)) => m,
                    Ok(None) => break,
                    Err(e) => { debug!("{INNER_NAME}: read error: {e}"); break; }
                };
                if msg.len() < 3 {
                    continue;
                }
                if msg[..3] == [0, 0, 0] {
                    let ctrl = if msg.len() >= 5 && msg[3] == 0x08 { msg[4] } else { 0 };
                    if ctrl == SOCKET_CTRL_DISCONNECTION {
                        debug!("{INNER_NAME}: phone sent DISCONNECTION");
                        break;
                    }
                } else if msg[..3] == SVC_HASH {
                    // Payload is the [u32 len][OfflineFrame] the outbound handler reads.
                    if local_wr.write_all(&msg[3..]).await.is_err() {
                        break;
                    }
                    // Acknowledge or the phone's sender stalls.
                    if stream.write_all(&build_ack_frame(msg.len() - 3)).await.is_err() {
                        break;
                    }
                } else {
                    debug!("{INNER_NAME}: frame for foreign service {}", hex::encode(&msg[..3]));
                }
            }
            r = local_rd.read(&mut rbuf) => {
                match r {
                    Ok(0) => break,
                    Ok(n) => {
                        out_buf.extend_from_slice(&rbuf[..n]);
                        // Re-frame each complete [u32 len][entry] the outbound side wrote.
                        loop {
                            if out_buf.len() < 4 { break; }
                            let len = u32::from_be_bytes(out_buf[..4].try_into().unwrap()) as usize;
                            if out_buf.len() < 4 + len { break; }
                            let entry: Vec<u8> = out_buf.drain(0..4 + len).collect();
                            let mut frame = Vec::with_capacity(4 + 3 + entry.len());
                            frame.extend_from_slice(&((3 + entry.len()) as u32).to_be_bytes());
                            frame.extend_from_slice(&SVC_HASH);
                            frame.extend_from_slice(&entry);
                            if let Err(e) = stream.write_all(&frame).await {
                                warn!(
                                    "{INNER_NAME}: L2CAP write of {}-byte frame failed: {e}",
                                    frame.len()
                                );
                                return;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    info!("{INNER_NAME}: BLE send session ended");
}

// Type-3 (MD5) UUID of "NearbySharing" = a82efa21-ae5c-3dde-9bbc-f16da7b16c5a.
const NEARBY_SHARING_RFCOMM_UUID: [u8; 16] = [
    0xa8, 0x2e, 0xfa, 0x21, 0xae, 0x5c, 0x3d, 0xde, 0x9b, 0xbc, 0xf1, 0x6d, 0xa7, 0xb1, 0x6c, 0x5a,
];

/// Queries a peer's BR/EDR SDP server (L2CAP PSM 1) for the NearbySharing
/// RFCOMM channel without pairing or external tools.
async fn sdp_lookup_rfcomm_channel(bt_mac: Address) -> Result<u8, anyhow::Error> {
    // SDP ServiceSearchAttributeRequest (PDU 0x06):
    //   ServiceSearchPattern: Sequence(UUID128 NearbySharing) = 0x35 0x11 0x1c <16B>
    //   MaxAttributeByteCount: 512 (0x0200)
    //   AttributeIDList: Sequence(UINT16 0x0004 ProtocolDescriptorList) = 0x35 0x03 0x09 0x00 0x04
    //   ContinuationState: 0x00
    let mut pdu = Vec::with_capacity(32);
    pdu.extend_from_slice(&[0x06, 0x00, 0x01, 0x00, 0x1b]);
    pdu.extend_from_slice(&[0x35, 0x11, 0x1c]);
    pdu.extend_from_slice(&NEARBY_SHARING_RFCOMM_UUID);
    pdu.extend_from_slice(&[0x02, 0x00, 0x35, 0x03, 0x09, 0x00, 0x04, 0x00]);

    // Give BlueZ a moment to finish tearing down LE discovery before opening a
    // BR/EDR L2CAP socket (mirroring `dial`'s LE CoC settle + retry logic: an
    // immediate connect while discovery is winding down can return an
    // unestablished socket that fails ENOTCONN on the first send).
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut last_err = None;
    for attempt in 1..=3u8 {
        let sock = Socket::<bluer::l2cap::SeqPacket>::new_seq_packet()?;
        sock.bind(SocketAddr::new(Address::any(), AddressType::BrEdr, 0))?;
        let sdp = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            sock.connect(SocketAddr::new(bt_mac, AddressType::BrEdr, 1)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!("{INNER_NAME}: SDP connect attempt {attempt} to {bt_mac} failed: {e}");
                last_err = Some(anyhow::Error::from(e));
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                continue;
            }
            Err(_) => {
                debug!("{INNER_NAME}: SDP connect attempt {attempt} to {bt_mac} timed out");
                last_err = Some(anyhow::anyhow!("SDP connect to {bt_mac} timed out"));
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                continue;
            }
        };

        if let Err(e) = sdp.send(&pdu).await {
            debug!("{INNER_NAME}: SDP send attempt {attempt} to {bt_mac} failed: {e}");
            last_err = Some(anyhow::Error::from(e));
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            continue;
        }
        let mut resp = [0u8; 1024];
        let n = match tokio::time::timeout(Duration::from_secs(5), sdp.recv(&mut resp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                debug!("{INNER_NAME}: SDP recv attempt {attempt} from {bt_mac} failed: {e}");
                last_err = Some(anyhow::Error::from(e));
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                continue;
            }
            Err(_) => {
                debug!("{INNER_NAME}: SDP recv attempt {attempt} from {bt_mac} timed out");
                last_err = Some(anyhow::anyhow!("SDP response from {bt_mac} timed out"));
                continue;
            }
        };

        return parse_sdp_rfcomm_channel(&resp[..n]).ok_or_else(|| {
            anyhow::anyhow!(
                "NearbySharing RFCOMM service not advertised on {bt_mac} (is Everyone receive mode open?)"
            )
        });
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("SDP lookup on {bt_mac} failed")))
}

/// Extracts the RFCOMM channel from an SDP `ProtocolDescriptorList` response:
/// looks for UUID16 `0x0003` (RFCOMM: `0x19 0x00 0x03`) followed by UINT8 (`0x08 <ch>`).
fn parse_sdp_rfcomm_channel(resp: &[u8]) -> Option<u8> {
    resp.windows(5)
        .find(|w| w[0..4] == [0x19, 0x00, 0x03, 0x08])
        .map(|w| w[4])
        .filter(|&ch| (1..=30).contains(&ch))
}

/// Connects to a receiver's Classic Bluetooth RFCOMM channel (used by Samsung
/// and other Android devices whose `0xFEF3` advert carries `bt_mac` without an
/// L2CAP PSM). Nearby Connections over RFCOMM uses the exact same raw
/// `[u32 BE len][OfflineFrame]` stream as TCP.
async fn dial_rfcomm(bt_mac: Address) -> Result<MigratableStream, anyhow::Error> {
    let channel = sdp_lookup_rfcomm_channel(bt_mac).await?;
    // Brief pause so the SDP L2CAP channel finishes tearing down cleanly.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let t0 = Instant::now();
    let sock = bluer::rfcomm::Socket::new()?;
    sock.set_security(bluer::rfcomm::Security {
        level: bluer::rfcomm::SecurityLevel::Low,
        key_size: 0,
    })?;
    sock.bind(bluer::rfcomm::SocketAddr::new(Address::any(), 0))?;
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        sock.connect(bluer::rfcomm::SocketAddr::new(bt_mac, channel)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("RFCOMM connect to {bt_mac} ch {channel} timed out"))??;

    info!(
        "{INNER_NAME}: connected RFCOMM to {bt_mac} (ch {channel}) in {:?}",
        t0.elapsed()
    );
    Ok(MigratableStream::Rfcomm(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_samsung_bt_mac_without_psm() {
        // Real 130-byte 0xFEF3 beacon from a Samsung S24 Ultra in Everyone mode:
        // extra_mask=0x02 (RxInstantConnection), no L2CAP PSM, BR/EDR MAC present.
        let bytes = hex::decode(
            "48fc9f5e0000003723fc9f5e44534d4526227d2303dcb6a28548a064682187d1\
             ba93115175616e6727732053323420556c7472610201018007941efba200001b\
             20023fa017d1a5aed158b3ff5a90e3b07cd420717043648cdd8d4154c34450a3\
             d4e0f95262841505730000841506610000841504730000841507610000831501ffff",
        )
        .unwrap();
        let adv = decode_receiver_advert(&bytes).expect("should decode Samsung advert");
        assert!(adv.visible);
        assert_eq!(adv.name.as_deref(), Some("Quang's S24 Ultra"));
        assert_eq!(adv.endpoint_id, *b"DSME");
        assert_eq!(adv.psm, None);
        assert_eq!(
            adv.bt_mac,
            Some(Address::new([0x80, 0x07, 0x94, 0x1e, 0xfb, 0xa2]))
        );
        let target = adv
            .into_target(Address::new([1, 2, 3, 4, 5, 6]), AddressType::LeRandom)
            .expect("bt_mac without PSM should still yield a connectable target");
        assert_eq!(target.psm, None);
        assert!(target.bt_mac.is_some());
    }

    fn target(name: &str, addr: u8, id: &[u8; 4]) -> BleTarget {
        BleTarget {
            addr: Address::new([addr; 6]),
            addr_type: AddressType::LeRandom,
            psm: Some(0x80),
            bt_mac: None,
            endpoint_id: *id,
            rdi: RemoteDeviceInfo {
                name: name.to_owned(),
                device_type: DeviceType::Phone,
            },
        }
    }

    /// Runs a scan of 20 s in which these are seen, each at its second. Returns
    /// the addresses to dial, and the seconds it took.
    async fn pick(wanted: Wanted<'_>, seen: Vec<(u64, BleTarget, bool)>) -> (Vec<u8>, u64) {
        let start = Instant::now();
        let seen = futures::stream::iter(seen)
            .then(|(second, t, live)| async move {
                tokio::time::sleep_until(start + Duration::from_secs(second)).await;
                (t, live)
            })
            .chain(futures::stream::pending());
        let picked = pick_targets(std::pin::pin!(seen), Duration::from_secs(20), wanted).await;
        let addresses = picked.iter().map(|t| t.addr.0[0]).collect();
        (addresses, start.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn a_card_is_matched_by_its_whole_name() {
        let seen = || {
            vec![
                (1, target("Pixel 9", 1, b"NINE"), true),
                (2, target("Pixel", 2, b"PXL1"), true),
            ]
        };
        let card = Wanted::Device("Pixel", Some(*b"PXL1"));
        assert_eq!(pick(card, seen()).await, (vec![2], 2));
        // As before for a card without an id, and for the command line.
        assert_eq!(
            pick(Wanted::Device("Pixel", None), seen()).await,
            (vec![2], 2)
        );
        assert_eq!(
            pick(Wanted::Like(Some("pixel")), seen()).await,
            (vec![1], 1)
        );
        assert_eq!(pick(Wanted::Like(None), seen()).await, (vec![1], 1));
    }

    #[tokio::test(start_paused = true)]
    async fn the_picked_endpoint_id_is_preferred_but_not_required() {
        let card = Wanted::Device("Pixel", Some(*b"PXL1"));
        let ghost = || (1, target("Pixel", 1, b"PXL1"), false);
        let other = || (2, target("Pixel", 2, b"PXL2"), true);

        // The phone reopened its screen: live under a new id, while BlueZ still
        // reports the old one.
        assert_eq!(pick(card, vec![ghost(), other()]).await, (vec![2, 1], 7));
        let late_ghost = (3, target("Pixel", 1, b"PXL1"), false);
        assert_eq!(pick(card, vec![other(), late_ghost]).await, (vec![2, 1], 8));
        // The picked device itself ends the scan, and beats both.
        let picked = (5, target("Pixel", 3, b"PXL1"), true);
        assert_eq!(
            pick(card, vec![ghost(), other(), picked.clone()]).await,
            (vec![3], 5)
        );
        assert_eq!(pick(card, vec![picked]).await, (vec![3], 5));
        // Only a cached entry; the one with the picked id if there are more.
        let stranger = (0, target("Pixel", 4, b"PXL4"), false);
        assert_eq!(pick(card, vec![stranger, ghost()]).await, (vec![1], 6));
        // Cached first, then heard on the air: one device, not two.
        let same = (2, target("Pixel", 1, b"PXL2"), true);
        assert_eq!(pick(card, vec![ghost(), same]).await, (vec![1], 7));
    }

    #[tokio::test(start_paused = true)]
    async fn a_required_endpoint_id_rules_out_all_others() {
        let wanted = Wanted::Endpoint(*b"PXL1");
        let other = (1, target("Pixel", 1, b"PXL2"), true);
        assert_eq!(pick(wanted, vec![other.clone()]).await, (vec![], 20));
        // Its own cached entry is usually still valid.
        let ghost = (2, target("Pixel", 2, b"PXL1"), false);
        assert_eq!(
            pick(wanted, vec![other.clone(), ghost.clone()]).await,
            (vec![2], 8)
        );
        // Whatever it is called there.
        let picked = (3, target("Pixel 9", 3, b"PXL1"), true);
        assert_eq!(pick(wanted, vec![other, ghost, picked]).await, (vec![3], 3));
    }

    #[tokio::test]
    async fn a_peer_that_is_sending_to_us_is_not_disconnected() {
        let peer = Address::new([0x5a; 6]);
        let disconnected = std::cell::Cell::new(0);
        let dial =
            async || drop_stale_link(peer, async || disconnected.set(disconnected.get() + 1)).await;
        dial().await;
        assert_eq!(disconnected.get(), 1);
        // The same peer can have two connections open.
        let first = OpenReceive::from(peer);
        let second = OpenReceive::from(peer);
        dial().await;
        drop(first);
        dial().await;
        assert_eq!(disconnected.get(), 1);
        drop(second);
        dial().await;
        assert_eq!(disconnected.get(), 2);
    }

    #[test]
    fn parses_sdp_rfcomm_channel() {
        let resp =
            hex::decode("070001001900163514360011090004350c35031901003505190003080900").unwrap();
        assert_eq!(parse_sdp_rfcomm_channel(&resp), Some(9));
    }
}
