//! Whether senders can find this machine over Bluetooth in every way they use.
//!
//! With direct links forced, mDNS is withdrawn for as long as they can: a phone
//! that sees us there connects over the LAN, and can't be moved off it. Without
//! that setting nothing here asks BlueZ for anything, except whether the adapter
//! is on, once, to follow it from then on.
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bluer::adv::{Advertisement, AdvertisementHandle};
use bluer::{Adapter, AdapterEvent, AdapterProperty, Address, AddressType};
use futures::{Stream, StreamExt};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zbus::address::Address as BusAddress;
use zbus::address::transport::{Transport, UnixSocket};
use zbus::connection::Builder;
use zbus::zvariant::{OwnedValue, Type};

use crate::hdl::{BleStatus, is_phone_address, receiving_from};

const INNER_NAME: &str = "BleReach";

/// How long a connection may last until it counts. Older phones connect for a
/// moment only to read our advertisement; announcing us over mDNS then would
/// lead them to the LAN.
const LINGER_LIMIT: Duration = Duration::from_secs(30);
/// How long whoever served a connection may take to renew the advertisements
/// after its end. They wait for that as well.
const RENEW_GRACE: Duration = Duration::from_secs(5);
/// How often a connection is checked.
const LINGER_POLL: Duration = Duration::from_millis(500);
/// Hard cap on listing the connected devices.
const LIST_LIMIT: Duration = Duration::from_secs(5);

/// Hard cap on what we ask over the bus ourselves.
const BUS_LIMIT: Duration = Duration::from_secs(2);

/// Connect to a bus. zbus would open the socket in a thread, which can't be
/// stopped while the bus accepts nobody and its queue is full.
async fn open_bus(address: BusAddress) -> zbus::Result<zbus::Connection> {
    let path = match address.transport() {
        Transport::Unix(unix) => match unix.path() {
            UnixSocket::File(path) => Some(path.clone().into_os_string()),
            UnixSocket::Abstract(name) => {
                let mut path = OsString::from("\0");
                path.push(name);
                Some(path)
            }
            _ => None,
        },
        _ => None,
    };
    let bus = match path {
        Some(path) => Builder::unix_stream(UnixStream::connect(path).await?),
        None => Builder::address(address)?,
    };
    bus.build().await
}

/// Call a method that takes a string, over a bus connection of our own: bluer
/// doesn't share its one. Nothing goes on after the limit, or once this is
/// dropped. With libdbus, opening the connection would hold up every other one,
/// and our exit, for 25 s or longer if the bus doesn't answer.
async fn ask_bus<T: serde::de::DeserializeOwned + Type>(
    service: &str,
    path: &str,
    interface: &str,
    method: &str,
    arg: &str,
) -> Result<T, anyhow::Error> {
    let asked = async {
        let bus = open_bus(BusAddress::system()?).await?;
        let reply = bus
            .call_method(Some(service), path, Some(interface), method, &(arg,))
            .await?;
        reply.body().deserialize()
    };
    Ok(tokio::time::timeout(BUS_LIMIT, asked).await??)
}

/// A device that BlueZ is connected to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Connection {
    pub peer: Address,
    /// Whether that is a random address.
    pub random: bool,
    /// Whether the device connected to us over LE, if BlueZ tells.
    pub came_in: Option<bool>,
}

/// What staying discoverable takes from BlueZ, or from a stand-in for it.
pub(crate) trait BleAdapter: Send + Sync + 'static {
    /// Keeps an advertisement registered.
    type Handle: Send;

    fn adapter_name(&self) -> &str;
    fn register(
        &self,
        advertisement: Advertisement,
    ) -> impl Future<Output = Result<Self::Handle, anyhow::Error>> + Send;
    /// How many advertisements are registered; none if BlueZ doesn't answer.
    fn registered(&self) -> impl Future<Output = usize> + Send;
    /// The bluetoothd that is running, by a name that no other one gets.
    fn daemon(&self) -> impl Future<Output = Option<String>> + Send;
    fn connections(&self) -> impl Future<Output = Vec<Connection>> + Send;
    /// Whether there is a connection over LE.
    fn is_connected(&self, peer: Address) -> impl Future<Output = bool> + Send;
}

/// The unique bus name of BlueZ.
async fn bluez_owner() -> Result<String, anyhow::Error> {
    let bus = "org.freedesktop.DBus";
    let path = "/org/freedesktop/DBus";
    ask_bus(bus, path, bus, "GetNameOwner", "org.bluez").await
}

/// The LE side of a connection. The device itself also counts as connected if
/// only Classic Bluetooth is, as with a paired phone that plays music.
#[derive(Debug, Clone, Copy, PartialEq)]
struct LeLink {
    connected: bool,
    /// Whether the peer set it up, if BlueZ tells.
    came_in: Option<bool>,
}

impl LeLink {
    /// Nothing if BlueZ is too old to tell. bluer doesn't know of this.
    async fn of(adapter: &str, peer: Address) -> Option<Self> {
        let device = peer.to_string().replace(':', "_");
        let path = format!("/org/bluez/{adapter}/dev_{device}");
        let properties = "org.freedesktop.DBus.Properties";
        let link: HashMap<String, OwnedValue> = ask_bus(
            "org.bluez",
            &path,
            properties,
            "GetAll",
            "org.bluez.Bearer.LE1",
        )
        .await
        .ok()?;
        Some(Self {
            connected: link.get("Connected")?.downcast_ref().ok()?,
            came_in: link
                .get("Role")
                .and_then(|role| role.downcast_ref::<&str>().ok())
                .map(|role| role == "central"),
        })
    }
}

impl BleAdapter for Adapter {
    type Handle = AdvertisementHandle;

    fn adapter_name(&self) -> &str {
        self.name()
    }

    async fn register(&self, advertisement: Advertisement) -> Result<Self::Handle, anyhow::Error> {
        Ok(self.advertise(advertisement).await?)
    }

    async fn registered(&self) -> usize {
        self.active_advertising_instances().await.unwrap_or(0) as usize
    }

    async fn daemon(&self) -> Option<String> {
        bluez_owner()
            .await
            .inspect_err(|e| warn!("{INNER_NAME}: can't tell which bluetoothd is running: {e}"))
            .ok()
    }

    async fn connections(&self) -> Vec<Connection> {
        let mut connected = Vec::new();
        for peer in self.device_addresses().await.unwrap_or_default() {
            let Ok(device) = self.device(peer) else {
                continue;
            };
            if matches!(device.is_connected().await, Ok(true))
                && let Ok(kind) = device.address_type().await
            {
                let link = LeLink::of(self.name(), peer).await;
                connected.push(Connection {
                    peer,
                    random: kind == AddressType::LeRandom,
                    came_in: link.and_then(|l| if l.connected { l.came_in } else { Some(false) }),
                });
            }
        }
        connected
    }

    async fn is_connected(&self, peer: Address) -> bool {
        // An Err means BlueZ no longer tracks the device at all.
        let Ok(device) = self.device(peer) else {
            return false;
        };
        if !device.is_connected().await.unwrap_or(false) {
            return false;
        }
        if !device.is_paired().await.unwrap_or(false) {
            return true;
        }
        // That can be Classic Bluetooth, for as long as the phone is around.
        match LeLink::of(self.name(), peer).await {
            Some(link) => link.connected,
            None => receiving_from(peer),
        }
    }
}

/// Keeps track of our Bluetooth services, and of what stands in their way.
#[derive(Debug)]
pub struct BleReach {
    forced: watch::Receiver<bool>,
    status: watch::Sender<BleStatus>,
    /// The connections that are being watched.
    watched: Mutex<HashSet<Address>>,
    own_sends: AtomicUsize,
}

/// A service that is up for as long as this is held.
#[derive(Debug)]
pub(crate) struct Offered {
    reach: Arc<BleReach>,
    service: fn(&mut BleStatus) -> &mut Option<String>,
}

impl Drop for Offered {
    fn drop(&mut self) {
        let service = self.service;
        self.reach.status.send_modify(|s| *service(s) = None);
    }
}

/// Marks a send of our own over Bluetooth for as long as it is held.
#[derive(Debug)]
pub(crate) struct OwnSend<'a>(&'a BleReach);

impl Drop for OwnSend<'_> {
    fn drop(&mut self) {
        self.0.own_sends.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BleReach {
    pub fn new(forced: watch::Receiver<bool>) -> Arc<Self> {
        Arc::new(Self {
            forced,
            status: watch::Sender::new(BleStatus::default()),
            watched: Mutex::default(),
            own_sends: AtomicUsize::new(0),
        })
    }

    pub fn status(&self) -> watch::Receiver<BleStatus> {
        self.status.subscribe()
    }

    /// Whether direct links are forced, and when that changes.
    pub(crate) fn forced(&self) -> watch::Receiver<bool> {
        self.forced.clone()
    }

    /// A service is up on the adapter of this name.
    pub(crate) fn offer(
        self: &Arc<Self>,
        service: fn(&mut BleStatus) -> &mut Option<String>,
        adapter: &str,
    ) -> Offered {
        self.status
            .send_modify(|s| *service(s) = Some(adapter.to_owned()));
        Offered {
            reach: self.clone(),
            service,
        }
    }

    /// The bluetoothd that is about to be asked to serve GATT.
    pub(crate) fn gatt_served_by(&self, daemon: Option<String>) {
        self.status.send_modify(|s| s.gatt_daemon = daemon);
    }

    /// To be called before registering advertisements, for [`Self::registered`].
    pub(crate) fn registering(&self) -> Option<u64> {
        self.status.send_modify(|s| {
            s.registrations += 1;
            s.renew = false;
        });
        let generation = self.status.borrow().generation;
        self.forced.borrow().then_some(generation)
    }

    /// Direct links are forced from now on, or no longer. What used up the
    /// advertisements while they were not is unknown.
    pub(crate) fn forced_changed(&self) {
        self.status.send_modify(|s| s.registered = None);
    }

    /// Advertisements were registered; `both` names the adapter if none failed,
    /// and `daemon` is the bluetoothd that runs since.
    pub(crate) fn registered(
        &self,
        generation: Option<u64>,
        both: Option<String>,
        daemon: Option<String>,
    ) {
        self.status.send_modify(|s| {
            s.registered = generation;
            s.advertised_daemon = daemon;
            s.advertised = both;
        });
    }

    /// None is registered any more.
    pub(crate) fn not_advertised(&self) {
        self.status.send_modify(|s| s.advertised = None);
    }

    /// Wait until the advertisements have to be registered again for senders to
    /// see them: the adapter was off, a connection that used them up is gone, or
    /// we can't tell.
    pub(crate) async fn advertisement_outdated(&self) {
        let (mut forced, mut status) = (self.forced(), self.status());
        loop {
            let outdated = {
                let s = status.borrow_and_update();
                (s.registered != Some(s.generation) || s.renew)
                    && s.lingering == 0
                    && s.powered != Some(false)
            };
            if *forced.borrow_and_update() && outdated {
                return;
            }
            tokio::select! {
                Ok(()) = forced.changed() => {}
                _ = status.changed() => {}
            }
        }
    }

    /// Follow whether the adapter is on. BlueZ keeps counting the advertisements
    /// of one that is off. One that is removed is never on again: our services
    /// went with it, even if it is plugged in again under the same name. So this
    /// has to start with them, not when direct links are forced. `bound` is the
    /// address that the listener has: another adapter may have taken the name
    /// even before this.
    pub(crate) async fn follow_power(&self, adapter: &Adapter, bound: Address) {
        // Subscribed first: a change right after the look would be missed.
        match adapter.events().await {
            Ok(events) => {
                self.track_power(events, adapter.address(), bound, adapter.is_powered())
                    .await;
            }
            Err(e) => warn!("{INNER_NAME}: can't follow the adapter: {e}"),
        }
        self.set_powered(false);
    }

    async fn track_power(
        &self,
        events: impl Stream<Item = AdapterEvent>,
        address: impl Future<Output = bluer::Result<Address>>,
        bound: Address,
        now: impl Future<Output = bluer::Result<bool>>,
    ) {
        if !address.await.is_ok_and(|a| a == bound) {
            warn!("{INNER_NAME}: the adapter was replaced");
            return;
        }
        self.set_powered(now.await.unwrap_or(false));
        let mut events = pin!(events);
        while let Some(event) = events.next().await {
            if let AdapterEvent::PropertyChanged(AdapterProperty::Powered(on)) = event {
                self.set_powered(on);
            }
        }
    }

    pub(super) fn set_powered(&self, on: bool) {
        self.status.send_modify(|s| {
            if on && s.powered == Some(false) {
                s.generation += 1;
            }
            s.powered = Some(on);
        });
    }

    /// Watch a connection to us. It uses up the advertisement it came in on, and
    /// a new one is only sure to be sent once the peer has disconnected. One that
    /// stays connected hides us from everybody else.
    pub(crate) fn connected<A: BleAdapter>(
        self: &Arc<Self>,
        adapter: &Arc<A>,
        peer: Address,
        ctk: &CancellationToken,
    ) {
        if !*self.forced.borrow() || !self.watched.lock().unwrap().insert(peer) {
            return;
        }
        let (reach, adapter, ctk) = (self.clone(), adapter.clone(), ctk.clone());
        let lasts_long = Instant::now() + LINGER_LIMIT;
        tokio::spawn(async move {
            let watch = async {
                let mut counted = false;
                loop {
                    tokio::time::sleep(LINGER_POLL).await;
                    if !adapter.is_connected(peer).await {
                        break;
                    }
                    if !counted && Instant::now() >= lasts_long {
                        info!("{INNER_NAME}: {peer} stays connected, which can hide us");
                        reach.status.send_modify(|s| s.lingering += 1);
                        counted = true;
                    }
                }
                if counted {
                    reach.status.send_modify(|s| {
                        s.lingering -= 1;
                        s.generation += 1;
                    });
                }
                counted
            };
            let counted = ctk.run_until_cancelled(watch).await;
            // Before the wait below: the peer may come back during it.
            reach.watched.lock().unwrap().remove(&peer);
            if counted == Some(false) {
                ctk.run_until_cancelled(reach.renew_unless_done()).await;
            }
        });
    }

    /// A short connection used up an advertisement as well. Usually it is renewed
    /// by whoever served the peer, but not if the peer never asked for anything,
    /// or if they gave up waiting for it to disconnect.
    async fn renew_unless_done(&self) {
        let before = self.status.borrow().registrations;
        tokio::time::sleep(RENEW_GRACE).await;
        self.status.send_if_modified(|s| {
            let missing = s.registrations == before;
            s.renew |= missing;
            missing
        });
    }

    /// Look for connections nobody told us about: a phone can connect and stall
    /// before it does anything, and BlueZ doesn't say that the advertisement is
    /// used up. Computers open a channel at once, so theirs are only missing if
    /// the setting was off then.
    pub(crate) async fn find_connections<A: BleAdapter>(
        self: &Arc<Self>,
        adapter: &Arc<A>,
        ctk: &CancellationToken,
    ) {
        if !*self.forced.borrow() {
            return;
        }
        let connected = tokio::time::timeout(LIST_LIMIT, adapter.connections());
        let Some(Ok(connected)) = ctk.run_until_cancelled(connected).await else {
            return;
        };
        // The peer of a send of our own looks like a phone that connected to us.
        let own_send = self.own_sends.load(Ordering::SeqCst) > 0;
        for c in connected {
            let came_in = c
                .came_in
                .unwrap_or_else(|| !own_send && is_phone_address(c.random, c.peer.0));
            if came_in || receiving_from(c.peer) {
                self.connected(adapter, c.peer, ctk);
            }
        }
    }

    /// Whether another bluetoothd is running than the one that we registered the
    /// advertisements with. They are gone then, whatever the count says: that
    /// includes those of other programs.
    pub(crate) fn is_other_daemon(&self, now: Option<String>) -> bool {
        self.status.borrow().advertised_daemon != now
    }

    pub(crate) fn own_send(&self) -> OwnSend<'_> {
        self.own_sends.fetch_add(1, Ordering::SeqCst);
        OwnSend(self)
    }
}

/// An adapter for tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    const fn connection(address: u8, random: bool, came_in: Option<bool>) -> Connection {
        Connection {
            peer: Address::new([address; 6]),
            random,
            came_in,
        }
    }

    pub(crate) const PHONE: Connection = connection(0x5b, true, None);
    pub(crate) const MOUSE: Connection = connection(0xdb, true, None);
    pub(crate) const KEYBOARD: Connection = connection(0x5c, false, None);
    /// These with a BlueZ that tells who connected to whom. The first one is
    /// known by its public address.
    pub(crate) const PAIRED_PHONE: Connection = connection(0x5d, false, Some(true));
    pub(crate) const PHONE_WE_CALLED: Connection = connection(0x5e, true, Some(false));

    #[derive(Default)]
    pub(crate) struct State {
        pub connected: Vec<Connection>,
        /// Advertisements with that much data are refused.
        pub refused: Vec<usize>,
        /// BlueZ no longer knows of any advertisement.
        pub vanished: bool,
        /// How often bluetoothd was restarted.
        pub restarts: usize,
        /// The question that is never answered.
        pub stalled: &'static str,
        registrations: usize,
        /// How often it was asked for connections.
        questions: usize,
    }

    #[derive(Default)]
    pub(crate) struct FakeAdapter {
        state: Mutex<State>,
        /// Shared with each registration.
        held: Arc<()>,
    }

    impl FakeAdapter {
        pub fn set(&self, change: impl FnOnce(&mut State)) {
            change(&mut self.state.lock().unwrap());
        }

        async fn answer(&self, question: &str) {
            let stalled = self.state.lock().unwrap().stalled == question;
            if stalled {
                std::future::pending().await
            }
        }

        pub fn registrations(&self) -> usize {
            self.state.lock().unwrap().registrations
        }

        pub fn questions(&self) -> usize {
            self.state.lock().unwrap().questions
        }
    }

    impl BleAdapter for FakeAdapter {
        type Handle = Arc<()>;

        fn adapter_name(&self) -> &str {
            "hci0"
        }

        async fn register(&self, adv: Advertisement) -> Result<Arc<()>, anyhow::Error> {
            let mut state = self.state.lock().unwrap();
            let size = adv.service_data.values().map(Vec::len).sum();
            if state.refused.contains(&size) {
                anyhow::bail!("refused");
            }
            state.registrations += 1;
            Ok(self.held.clone())
        }

        async fn registered(&self) -> usize {
            let vanished = self.state.lock().unwrap().vanished;
            if vanished {
                0
            } else {
                Arc::strong_count(&self.held) - 1
            }
        }

        async fn daemon(&self) -> Option<String> {
            self.answer("daemon").await;
            let mut state = self.state.lock().unwrap();
            state.questions += 1;
            Some(format!(":1.{}", state.restarts))
        }

        async fn connections(&self) -> Vec<Connection> {
            self.answer("connections").await;
            let mut state = self.state.lock().unwrap();
            state.questions += 1;
            state.connected.clone()
        }

        async fn is_connected(&self, peer: Address) -> bool {
            let mut state = self.state.lock().unwrap();
            state.questions += 1;
            state.connected.iter().any(|c| c.peer == peer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::hdl::OpenReceive;

    #[tokio::test]
    async fn a_bus_with_a_full_queue_does_not_block() {
        let name = format!("oqs-full-bus-{}", std::process::id());
        let path = format!("\0{name}");
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        socket.bind(&path).unwrap();
        let _bus = socket.listen(0).unwrap();
        let mut queue = Vec::new();
        while let Ok(stream) = UnixStream::connect(&path).await {
            queue.push(stream);
        }
        assert!(!queue.is_empty());
        let address = format!("unix:abstract={name}").parse().unwrap();
        let opened = tokio::time::timeout(Duration::from_secs(5), open_bus(address)).await;
        assert!(opened.expect("blocked").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn power_counts_from_the_first_look_to_the_end_of_the_events() {
        let reach = BleReach::new(watch::channel(true).1);
        let status = reach.status();
        let powered = |on| AdapterEvent::PropertyChanged(AdapterProperty::Powered(on));
        let seen = Mutex::new(Vec::new());
        let events = futures::stream::iter([
            AdapterEvent::DeviceAdded(PHONE.peer),
            powered(false),
            powered(true),
        ])
        .inspect(|_| {
            let s = status.borrow();
            seen.lock().unwrap().push((s.powered, s.generation));
        });
        let address = async || Ok(MOUSE.peer);
        reach
            .track_power(events, address(), MOUSE.peer, async { Ok(true) })
            .await;
        // Up from the start is no reason to advertise again, coming back is.
        let seen = seen.into_inner().unwrap();
        assert_eq!(seen, [(Some(true), 0), (Some(true), 0), (Some(false), 0)]);
        assert_eq!(status.borrow().powered, Some(true));
        assert_eq!(status.borrow().generation, 1);

        let unknown = async { Err(std::io::Error::from(std::io::ErrorKind::NotFound).into()) };
        reach
            .track_power(futures::stream::empty(), address(), MOUSE.peer, unknown)
            .await;
        assert_eq!(status.borrow().powered, Some(false));

        // An adapter that the listener isn't bound to doesn't count at all.
        let reach = BleReach::new(watch::channel(true).1);
        let events = futures::stream::iter([powered(true)]);
        reach
            .track_power(events, address(), PHONE.peer, async { Ok(true) })
            .await;
        assert_eq!(reach.status().borrow().powered, None);
    }

    #[test]
    fn a_service_is_up_for_as_long_as_it_runs() {
        let reach = BleReach::new(watch::channel(true).1);
        let running = reach.offer(|s| &mut s.l2cap, "hci1");
        assert_eq!(reach.status().borrow().l2cap.as_deref(), Some("hci1"));
        drop(running);
        assert_eq!(reach.status().borrow().l2cap, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_computer_that_was_connected_already_is_watched() {
        let forced = watch::Sender::new(false);
        let reach = BleReach::new(forced.subscribe());
        let adapter = Arc::new(FakeAdapter::default());
        let ctk = CancellationToken::new();
        let peer = KEYBOARD.peer;
        adapter.set(|s| s.connected = vec![KEYBOARD]);
        let _receive = OpenReceive::from(peer);
        // That we are sending to another device doesn't matter.
        let _own_send = reach.own_send();
        reach.connected(&adapter, peer, &ctk);
        forced.send_replace(true);
        reach.find_connections(&adapter, &ctk).await;
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert_eq!(reach.status().borrow().lingering, 1);
        // One watcher per connection.
        reach.connected(&adapter, peer, &ctk);
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert_eq!(reach.status().borrow().lingering, 1);
        adapter.set(|s| s.connected.clear());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(reach.status().borrow().lingering, 0);
    }
}
