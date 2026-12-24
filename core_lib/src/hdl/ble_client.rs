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

use base64::Engine;
use bluer::l2cap::{Security, SecurityLevel, Socket, SocketAddr, Stream};
use bluer::{
    Adapter, AdapterEvent, Address, AddressType, DiscoveryFilter, DiscoveryTransport, Uuid, UuidExt,
};
use futures::StreamExt;
use once_cell::sync::Lazy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::Instant;

use tokio::sync::broadcast::Sender;
use tokio_util::sync::CancellationToken;

use crate::hdl::{
    CMD_REQUEST_DATA_CONNECTION, CMD_RESPONSE_DATA_CONNECTION_READY, EndpointInfo,
    MigratableStream, SOCKET_CTRL_DISCONNECTION, SVC_HASH, bloom_contains_nearby_sharing,
    build_ack_frame, build_intro_frame, read_frame, send_frame,
};
use crate::utils::{DeviceType, RemoteDeviceInfo};

const INNER_NAME: &str = "BleClient";

const QS_SERVICE_UUID: u16 = 0xFEF3;
/// Base UUID for Nearby Connections BLE v2 GATT advertisement slots:
/// slot `i` lives at `00000000-0000-3000-8000-000000000000 + i`.
const SLOT_UUID_BASE: u128 = 0x0000_0000_0000_3000_8000_0000_0000_0000;
/// Hard cap on one GATT advertisement-slot fetch (connect + resolve + read).
const GATT_FETCH_TIMEOUT: Duration = Duration::from_secs(4);
/// Maximum unresolved header candidates to probe over GATT in one scan window
/// (strongest RSSI first) so distant devices can't stall discovery.
const MAX_GATT_PROBES_PER_WINDOW: usize = 4;
/// How long a GATT-fetched receiver advert is cached by its 4-byte header
/// hash so subsequent discovery ticks don't repeatedly connect to the peer.
const HEADER_CACHE_TTL: Duration = Duration::from_secs(90);
/// Android caps its L2CAP transmit at 1024 bytes; extra receive room is free.
const RECV_MTU: u16 = 4096;
/// Hard cap on the CoC connect itself (Stage 0 measured ~0.5s; a phone that
/// wandered out of range should fail fast, not hang the send).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
/// How much longer a scan keeps hoping for a live advert once a cached
/// candidate is already in hand -- the cache entry is usually still valid,
/// so waiting out the whole window before trying it just burns seconds.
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

/// Decoded Nearby Connections BLE v2 advertisement header (15 or 17 bytes,
/// broadcast either raw or as unpadded Base64 in `0xFEF3` service data).
///
/// Devices such as the Samsung Galaxy Tab S9 FE and Galaxy A54 advertise this
/// compact header on the air and serve the full `0x48` Quick Share payload
/// (device name + Classic Bluetooth MAC) from GATT advertisement slots `0..N`
/// under service `0xFEF3`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AdvertHeader {
    num_slots: u8,
    hash: [u8; 4],
}

/// Parses a two-tier BLE v2 advertisement header if its Bloom filter matches
/// `"NearbySharing"`.
fn decode_advert_header(sd: &[u8]) -> Option<AdvertHeader> {
    let decoded_buf: Vec<u8>;
    let raw: &[u8] = if sd.len() == 15 || sd.len() == 17 {
        sd
    } else if (20..=24).contains(&sd.len())
        && sd
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        let trimmed = sd
            .strip_suffix(b"==")
            .or_else(|| sd.strip_suffix(b"="))
            .unwrap_or(sd);
        decoded_buf = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .ok()?;
        if decoded_buf.len() != 15 && decoded_buf.len() != 17 {
            return None;
        }
        &decoded_buf
    } else {
        return None;
    };

    // Byte 0: version(3b)=2 | extended(1b) | num_slots(4b)>=1.
    if raw[0] >> 5 != 2 {
        return None;
    }
    let num_slots = raw[0] & 0x0f;
    if num_slots == 0 {
        return None;
    }
    if !bloom_contains_nearby_sharing(&raw[1..11]) {
        return None;
    }
    let hash: [u8; 4] = raw[11..15].try_into().ok()?;
    Some(AdvertHeader { num_slots, hash })
}

type HeaderCacheMap = HashMap<[u8; 4], (Instant, Option<ReceiverAdvert>)>;

static HEADER_CACHE: Lazy<Mutex<HeaderCacheMap>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn cached_header_advert(hash: [u8; 4]) -> Option<Option<ReceiverAdvert>> {
    let guard = HEADER_CACHE.lock().ok()?;
    let (ts, val) = guard.get(&hash)?;
    if ts.elapsed() < HEADER_CACHE_TTL {
        Some(val.clone())
    } else {
        None
    }
}

fn cache_header_advert(hash: [u8; 4], advert: Option<ReceiverAdvert>) {
    if let Ok(mut guard) = HEADER_CACHE.lock() {
        if guard.len() > 64 {
            guard.retain(|_, (ts, _)| ts.elapsed() < HEADER_CACHE_TTL);
        }
        guard.insert(hash, (Instant::now(), advert));
    }
}

enum SlotFetch {
    Found(ReceiverAdvert),
    Empty,
    Failed,
}

struct HeaderCandidate {
    addr: Address,
    addr_type: AddressType,
    rssi: i16,
    hdr: AdvertHeader,
}

/// Waits for BlueZ to finish stopping LE discovery before opening a GATT
/// connection; connecting while `StopDiscovery` is still in flight can fail
/// with `le-connection-abort-by-local` or wedge BlueZ in `Error.InProgress`.
async fn wait_discovery_stopped(adapter: &Adapter) {
    for _ in 0..30 {
        if !adapter.is_discovering().await.unwrap_or(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// Connects to a peer advertising a two-tier BLE v2 header, reads its `0xFEF3`
/// GATT advertisement slots (`0..num_slots`), and disconnects.
async fn fetch_slot_advert(adapter: &Adapter, addr: Address, hdr: &AdvertHeader) -> SlotFetch {
    let Ok(dev) = adapter.device(addr) else {
        return SlotFetch::Failed;
    };
    let res = tokio::time::timeout(
        GATT_FETCH_TIMEOUT,
        fetch_slot_advert_inner(&dev, hdr.num_slots),
    )
    .await;
    let _ = dev.disconnect().await;
    match res {
        Ok(Ok(Some(adv))) => SlotFetch::Found(adv),
        Ok(Ok(None)) => SlotFetch::Empty,
        Ok(Err(e)) => {
            debug!("{INNER_NAME}: GATT slot fetch from {addr} failed: {e}");
            SlotFetch::Failed
        }
        Err(_) => {
            debug!("{INNER_NAME}: GATT slot fetch from {addr} timed out");
            SlotFetch::Failed
        }
    }
}

async fn fetch_slot_advert_inner(
    dev: &bluer::Device,
    num_slots: u8,
) -> Result<Option<ReceiverAdvert>, anyhow::Error> {
    dev.connect().await?;
    for _ in 0..50 {
        if dev.is_services_resolved().await.unwrap_or(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let qs_svc = Uuid::from_u16(QS_SERVICE_UUID);
    let slot_end = SLOT_UUID_BASE + u128::from(num_slots);
    for svc in dev.services().await? {
        if svc.uuid().await? != qs_svc {
            continue;
        }
        for ch in svc.characteristics().await? {
            let u = ch.uuid().await?.as_u128();
            if !(SLOT_UUID_BASE..slot_end).contains(&u) {
                continue;
            }
            if let Ok(val) = ch.read().await
                && let Some(adv) = decode_receiver_advert(&val)
                && adv.visible
                && (adv.psm.is_some() || adv.bt_mac.is_some())
            {
                return Ok(Some(adv));
            }
        }
    }
    Ok(None)
}

/// Scans (up to `timeout`) for visible receivers advertising a PSM.
///
/// Returns as soon as it has a usable target: the one whose device name equals
/// `want_name` if given (essential when several phones are in receive mode at
/// once — the phone's LE address rotates, so name is the stable selector), else
/// the first receiver seen. Each address is logged once so the duplicate-data
/// stream doesn't flood the log. The caller owns the adapter, so discovery is
/// stopped (the event stream dropped) before it connects.
pub async fn scan_once(
    adapter: &Adapter,
    timeout: Duration,
    want_name: Option<&str>,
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
    let mut events = adapter.discover_devices_with_changes().await?;
    let uuid = Uuid::from_u16(QS_SERVICE_UUID);
    let deadline = Instant::now() + timeout;
    // Pulled in when a cached candidate shows up: keep scanning for a live
    // advert only [`GHOST_WAIT`] longer, then settle for the cache entry.
    let mut wake = deadline;
    let mut targets: HashMap<Address, BleTarget> = HashMap::new();
    let mut logged: std::collections::HashSet<Address> = std::collections::HashSet::new();
    // A DeviceAdded served straight from BlueZ's cache can carry a
    // pre-rotation address/PSM the phone no longer answers on. A device with
    // a live RSSI is currently on the air; cache ghosts are kept only as a
    // deadline fallback when nothing live shows up.
    let mut ghost: Option<BleTarget> = None;
    // Live two-tier BLE v2 headers whose full advert must be read over GATT
    // once discovery stops (connecting mid-scan fails in BlueZ).
    let mut header_candidates: HashMap<[u8; 4], HeaderCandidate> = HashMap::new();

    loop {
        let ev = tokio::select! {
            _ = tokio::time::sleep_until(wake) => break,
            ev = events.next() => match ev { Some(e) => e, None => break },
        };
        let addr = match ev {
            AdapterEvent::DeviceAdded(a) => a,
            _ => continue,
        };
        let Ok(dev) = adapter.device(addr) else {
            continue;
        };
        let Ok(Some(sd)) = dev.service_data().await else {
            continue;
        };
        let Some(bytes) = sd.get(&uuid) else { continue };
        let rssi = dev.rssi().await.ok().flatten();
        let live = rssi.is_some();
        let addr_type = dev.address_type().await.unwrap_or(AddressType::LeRandom);

        let advert = if let Some(a) = decode_receiver_advert(bytes) {
            a
        } else if let Some(rssi) = rssi
            && let Some(hdr) = decode_advert_header(bytes)
        {
            match cached_header_advert(hdr.hash) {
                Some(Some(a)) => a,
                Some(None) => continue,
                None => {
                    header_candidates.entry(hdr.hash).or_insert(HeaderCandidate {
                        addr,
                        addr_type,
                        rssi,
                        hdr,
                    });
                    wake = wake.min(Instant::now() + Duration::from_millis(1200));
                    continue;
                }
            }
        } else {
            continue;
        };
        if !advert.visible {
            continue;
        }
        if let Some(t) = advert.into_target(addr, addr_type) {
            // Skip phones other than the one we're after (name is stable across
            // the LE address rotation; the address is not). Case-insensitive
            // substring so a distinctive fragment selects among several phones.
            if want_name.is_some_and(|w| !t.rdi.name.to_lowercase().contains(&w.to_lowercase())) {
                continue;
            }
            if logged.insert(addr) {
                info!(
                    "{INNER_NAME}: receiver {} ({}) psm={:?} bt_mac={:?} name {:?}{}",
                    addr,
                    addr_type,
                    t.psm,
                    t.bt_mac,
                    t.rdi.name,
                    if live { "" } else { " (cached)" }
                );
            }
            if !live {
                if ghost.is_none() {
                    wake = wake.min(Instant::now() + GHOST_WAIT);
                }
                ghost.get_or_insert(t);
                continue;
            }
            targets.insert(addr, t);
            // Enough to connect; stop scanning so the CoC connect isn't racing
            // an active discovery (that returns a dead, ENOTCONN socket).
            break;
        }
    }

    // Catch devices already in BlueZ's tree whose ServiceData updated in-place
    // without emitting a fresh DeviceAdded event.
    if targets.is_empty()
        && let Ok(addrs) = adapter.device_addresses().await
    {
        for addr in addrs {
            let Ok(dev) = adapter.device(addr) else {
                continue;
            };
            let Some(rssi) = dev.rssi().await.ok().flatten() else {
                continue;
            };
            let Ok(Some(sd)) = dev.service_data().await else {
                continue;
            };
            let Some(bytes) = sd.get(&uuid) else { continue };
            let addr_type = dev.address_type().await.unwrap_or(AddressType::LeRandom);
            if let Some(hdr) = decode_advert_header(bytes) {
                match cached_header_advert(hdr.hash) {
                    Some(Some(a)) if a.visible => {
                        if let Some(t) = a.into_target(addr, addr_type)
                            && want_name.is_none_or(|w| {
                                t.rdi.name.to_lowercase().contains(&w.to_lowercase())
                            })
                        {
                            targets.insert(addr, t);
                            break;
                        }
                    }
                    Some(None) => {}
                    _ => {
                        header_candidates.entry(hdr.hash).or_insert(HeaderCandidate {
                            addr,
                            addr_type,
                            rssi,
                            hdr,
                        });
                    }
                }
            }
        }
    }

    // Stop discovery before any GATT slot fetch.
    drop(events);

    if targets.is_empty() && !header_candidates.is_empty() {
        wait_discovery_stopped(adapter).await;
        let mut sorted: Vec<HeaderCandidate> = header_candidates.into_values().collect();
        sorted.sort_by(|a, b| b.rssi.cmp(&a.rssi));
        for cand in sorted.into_iter().take(MAX_GATT_PROBES_PER_WINDOW) {
            let adv = match cached_header_advert(cand.hdr.hash) {
                Some(cached) => cached,
                None => match fetch_slot_advert(adapter, cand.addr, &cand.hdr).await {
                    SlotFetch::Found(a) => {
                        cache_header_advert(cand.hdr.hash, Some(a.clone()));
                        Some(a)
                    }
                    SlotFetch::Empty => {
                        cache_header_advert(cand.hdr.hash, None);
                        None
                    }
                    SlotFetch::Failed => None,
                },
            };
            if let Some(a) = adv
                && a.visible
                && let Some(t) = a.into_target(cand.addr, cand.addr_type)
            {
                if want_name.is_some_and(|w| !t.rdi.name.to_lowercase().contains(&w.to_lowercase()))
                {
                    continue;
                }
                info!(
                    "{INNER_NAME}: receiver {} ({}) via GATT slot psm={:?} bt_mac={:?} name {:?}",
                    cand.addr, cand.addr_type, t.psm, t.bt_mac, t.rdi.name
                );
                targets.insert(cand.addr, t);
                break;
            }
        }
    }

    if targets.is_empty() {
        if let Some(g) = ghost {
            targets.insert(g.addr, g);
        }
    }
    Ok(targets.into_values().collect())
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
    let mut header_candidates: HashMap<[u8; 4], HeaderCandidate> = HashMap::new();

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
        let Some(rssi) = dev.rssi().await.ok().flatten() else {
            continue;
        };
        let Ok(Some(sd)) = dev.service_data().await else {
            continue;
        };
        let Some(bytes) = sd.get(&uuid) else { continue };
        let addr_type = dev.address_type().await.unwrap_or(AddressType::LeRandom);

        let advert = if let Some(a) = decode_receiver_advert(bytes) {
            a
        } else if let Some(hdr) = decode_advert_header(bytes) {
            match cached_header_advert(hdr.hash) {
                Some(Some(a)) => a,
                Some(None) => continue,
                None => {
                    header_candidates.entry(hdr.hash).or_insert(HeaderCandidate {
                        addr,
                        addr_type,
                        rssi,
                        hdr,
                    });
                    continue;
                }
            }
        } else {
            continue;
        };
        if !advert.visible {
            continue;
        }
        if let Some(t) = advert.into_target(addr, addr_type) {
            targets.insert(t.rdi.name.clone(), t);
        }
    }

    // Also inspect live devices already in BlueZ's tree whose ServiceData
    // updated in-place without triggering a fresh DeviceAdded event.
    if !discovery_suppressed()
        && let Ok(addrs) = adapter.device_addresses().await
    {
        for addr in addrs {
            let Ok(dev) = adapter.device(addr) else {
                continue;
            };
            let Some(rssi) = dev.rssi().await.ok().flatten() else {
                continue;
            };
            let Ok(Some(sd)) = dev.service_data().await else {
                continue;
            };
            let Some(bytes) = sd.get(&uuid) else { continue };
            let addr_type = dev.address_type().await.unwrap_or(AddressType::LeRandom);
            if let Some(a) = decode_receiver_advert(bytes)
                && a.visible
                && let Some(t) = a.into_target(addr, addr_type)
            {
                targets.insert(t.rdi.name.clone(), t);
            } else if let Some(hdr) = decode_advert_header(bytes) {
                match cached_header_advert(hdr.hash) {
                    Some(Some(a)) if a.visible => {
                        if let Some(t) = a.into_target(addr, addr_type) {
                            targets.insert(t.rdi.name.clone(), t);
                        }
                    }
                    Some(None) => {}
                    _ => {
                        header_candidates.entry(hdr.hash).or_insert(HeaderCandidate {
                            addr,
                            addr_type,
                            rssi,
                            hdr,
                        });
                    }
                }
            }
        }
    }

    // Stop discovery before connecting over GATT to read advertisement slots.
    drop(events);

    if !header_candidates.is_empty() && !discovery_suppressed() {
        wait_discovery_stopped(adapter).await;
        let mut sorted: Vec<HeaderCandidate> = header_candidates.into_values().collect();
        sorted.sort_by(|a, b| b.rssi.cmp(&a.rssi));
        for cand in sorted.into_iter().take(MAX_GATT_PROBES_PER_WINDOW) {
            if discovery_suppressed() {
                break;
            }
            let adv = match cached_header_advert(cand.hdr.hash) {
                Some(cached) => cached,
                None => match fetch_slot_advert(adapter, cand.addr, &cand.hdr).await {
                    SlotFetch::Found(a) => {
                        cache_header_advert(cand.hdr.hash, Some(a.clone()));
                        Some(a)
                    }
                    SlotFetch::Empty => {
                        cache_header_advert(cand.hdr.hash, None);
                        None
                    }
                    SlotFetch::Failed => None,
                },
            };
            if let Some(a) = adv
                && a.visible
                && let Some(t) = a.into_target(cand.addr, cand.addr_type)
            {
                info!(
                    "{INNER_NAME}: discovered {} via GATT slot (bt_mac={:?}, psm={:?})",
                    t.rdi.name, t.bt_mac, t.psm
                );
                targets.insert(t.rdi.name.clone(), t);
            }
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

/// Opens the LE CoC and runs the client half of the data-connection handshake,
/// returning a [`MigratableStream`] the outbound handshake can drive. A
/// background task bridges that stream to the raw socket (service-hash framing
/// + per-frame acknowledgements), mirroring the receiver's `serve_weave_messages`.
///
/// The caller MUST have stopped any discovery first: connecting while a scan is
/// live comes back as an instantly-"connected" but dead socket (ENOTCONN on
/// first I/O).
pub async fn dial(
    adapter: &Adapter,
    target: &BleTarget,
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
        let _ = dev.disconnect().await;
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
async fn bridge(mut stream: Stream, local: tokio::io::DuplexStream, mut leftover: Vec<u8>) {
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

    #[test]
    fn parses_sdp_rfcomm_channel() {
        let resp =
            hex::decode("070001001900163514360011090004350c35031901003505190003080900").unwrap();
        assert_eq!(parse_sdp_rfcomm_channel(&resp), Some(9));
    }

    #[test]
    fn decodes_base64_advert_header_from_samsung_tablet() {
        // Real 23-byte unpadded Base64 BLE v2 header broadcast on 0xFEF3 by a
        // Samsung Galaxy Tab S9 FE in Quick Share receive mode (17 decoded bytes:
        // ver=2, extended=1, num_slots=5, NearbySharing Bloom filter, hash, PSM=0).
        let hdr = decode_advert_header(b"VSIAARACCAAjABBknDnTAAA")
            .expect("should decode Base64 NearbySharing header");
        assert_eq!(hdr.num_slots, 5);
        assert_eq!(hdr.hash, [0x64, 0x9c, 0x39, 0xd3]);
    }

    #[test]
    fn decodes_raw_binary_advert_header() {
        // Same 17-byte header in raw binary form (as emitted by open-quickshare).
        let raw = hex::decode("5522000110020800230010649c39d30000").unwrap();
        let hdr = decode_advert_header(&raw).expect("should decode raw NearbySharing header");
        assert_eq!(hdr.num_slots, 5);
        assert_eq!(hdr.hash, [0x64, 0x9c, 0x39, 0xd3]);
    }

    #[test]
    fn ignores_fast_background_advert_as_header() {
        let fast = hex::decode("4a17235454374a11346d0cfff14c42de8e884b39104ba8f5f08177").unwrap();
        assert_eq!(decode_advert_header(&fast), None);
    }

    #[test]
    fn decodes_samsung_tablet_gatt_slot0_advert() {
        // Real 104-byte 0xFEF3 GATT slot-0 payload from a Samsung Galaxy Tab S9 FE
        // (name and BR/EDR MAC anonymized while preserving exact byte layout).
        let bytes = hex::decode(
            "48fc9f5e0000003523fc9f5e5454374a24248e2cfb09b8c17ca8bd3adc675274\
             86100f47616c617879205461622054657374020101aabbccddeeff000041d702\
             27a017140ce283f7e01e1f057d60e234fec3d876221eed8d461c42468cd2f4f9\
             2ec554831501ffff",
        )
        .unwrap();
        let adv = decode_receiver_advert(&bytes).expect("should decode GATT slot-0 advert");
        assert!(adv.visible);
        assert_eq!(adv.device_type, DeviceType::Tablet);
        assert_eq!(adv.name.as_deref(), Some("Galaxy Tab Test"));
        assert_eq!(adv.endpoint_id, *b"TT7J");
        assert_eq!(adv.psm, None);
        assert_eq!(
            adv.bt_mac,
            Some(Address::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]))
        );
    }
}
