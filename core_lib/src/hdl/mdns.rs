use std::sync::{Arc, Mutex};
use std::time::Duration;

use mdns_sd::{AddrType, IfKind, ServiceDaemon, ServiceInfo, UnregisterStatus};
use tokio::sync::broadcast::Receiver;
use tokio::sync::watch;
use tokio::time::{Instant, interval_at};
use tokio_util::sync::CancellationToken;

use crate::DEVICE_NAME;
use crate::listen::{BindTarget, bind_targets};
use crate::utils::{DeviceType, gen_mdns_endpoint_info, gen_mdns_name};

const INNER_NAME: &str = "MDnsServer";
const TICK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Visibility {
    Visible = 0,
    Invisible = 1,
    Temporarily = 2,
}

#[allow(dead_code)]
impl Visibility {
    pub fn from_raw_value(value: u64) -> Self {
        match value {
            0 => Visibility::Visible,
            1 => Visibility::Invisible,
            2 => Visibility::Temporarily,
            _ => unreachable!(),
        }
    }
}

/// Our side of the routes over which senders reach us by Bluetooth. Each service
/// looks up the default adapter when it starts, so these can be different ones.
#[derive(Debug, Clone, Default)]
pub struct BleStatus {
    /// The adapter whose L2CAP listener accepts connections. Another computer
    /// has no other way to connect.
    pub l2cap: Option<String>,
    /// Whether that adapter is on, once we know.
    pub powered: Option<bool>,
    /// The adapter that serves GATT, for phones without L2CAP.
    pub gatt: Option<String>,
    /// The bluetoothd that was asked to. It doesn't tell us when it is replaced
    /// by another one, which knows nothing of that service.
    pub gatt_daemon: Option<String>,
    /// The adapter that both advertisements were registered on.
    pub advertised: Option<String>,
    /// The bluetoothd that was running right after that.
    pub advertised_daemon: Option<String>,
    /// How many connections have used up our advertisements for a while now.
    pub lingering: usize,
    /// Counts what makes earlier registrations unreliable.
    pub generation: u64,
    /// The generation of the latest registration, if we have kept an eye on what
    /// can use it up ever since. We only do while direct links are forced.
    pub registered: Option<u64>,
    /// How often we have begun to register advertisements.
    pub registrations: u64,
    /// Whether to register them again, though not in enough doubt to need mDNS.
    pub renew: bool,
}

impl BleStatus {
    /// Whether senders with Bluetooth find us there, whichever way they look.
    pub(crate) fn is_complete(&self) -> bool {
        self.l2cap.is_some()
            && self.powered == Some(true)
            && self.gatt == self.l2cap
            && self.advertised == self.l2cap
            && self.gatt_daemon.is_some()
            && self.gatt_daemon == self.advertised_daemon
            && self.lingering == 0
            && self.registered == Some(self.generation)
    }
}

/// Whether mDNS has to go although we are visible: with direct links forced,
/// since a sender that finds us there uses the LAN. Never if it would hide us.
fn is_withdrawn(visibility: Visibility, forced: bool, ble: &BleStatus) -> bool {
    visibility != Visibility::Invisible && forced && ble.is_complete()
}

/// The part of the mDNS daemon we use, or a stand-in for it.
trait Daemon {
    fn register(&self, service: ServiceInfo) -> Result<(), anyhow::Error>;
    fn register_resend(&self, fullname: &str) -> Result<(), anyhow::Error>;
    /// Returns once it is done.
    fn unregister(&self, fullname: &str) -> Result<Option<UnregisterStatus>, anyhow::Error>;
    /// Returns when the daemon is gone.
    async fn failed(&self) -> anyhow::Error;
}

impl Daemon for ServiceDaemon {
    fn register(&self, service: ServiceInfo) -> Result<(), anyhow::Error> {
        Ok(self.register(service)?)
    }

    fn register_resend(&self, fullname: &str) -> Result<(), anyhow::Error> {
        Ok(self.register_resend(fullname)?)
    }

    fn unregister(&self, fullname: &str) -> Result<Option<UnregisterStatus>, anyhow::Error> {
        Ok(self.unregister(fullname)?.recv().ok())
    }

    async fn failed(&self) -> anyhow::Error {
        let monitor = match self.monitor() {
            Ok(monitor) => monitor,
            Err(e) => return e.into(),
        };
        loop {
            if let Err(e) = monitor.recv_async().await {
                return e.into();
            }
        }
    }
}

pub struct MDnsServer<D = ServiceDaemon> {
    daemon: D,
    service_info: ServiceInfo,
    ble_receiver: Receiver<()>,
    visibility_sender: Arc<Mutex<watch::Sender<Visibility>>>,
    visibility_receiver: watch::Receiver<Visibility>,
    forced_receiver: watch::Receiver<bool>,
    ble_status_receiver: watch::Receiver<BleStatus>,
}

impl MDnsServer {
    pub fn new(
        endpoint_id: [u8; 4],
        service_port: u16,
        ble_receiver: Receiver<()>,
        visibility_sender: Arc<Mutex<watch::Sender<Visibility>>>,
        visibility_receiver: watch::Receiver<Visibility>,
        forced_receiver: watch::Receiver<bool>,
        ble_status_receiver: watch::Receiver<BleStatus>,
    ) -> Result<Self, anyhow::Error> {
        let service_info = Self::build_service(endpoint_id, service_port, DeviceType::Laptop)?;

        let daemon = ServiceDaemon::new()?;
        // Advertise only the addresses the TCP listener is bound to; the
        // daemon tracks interface changes itself.
        if let Some(targets) = bind_targets() {
            daemon.disable_interface(IfKind::All)?;
            let kinds: Vec<IfKind> = targets
                .into_iter()
                .map(|t| match t {
                    BindTarget::Addr(ip) => IfKind::Addr(ip.into()),
                    BindTarget::Iface(name) => IfKind::Name(name),
                })
                .collect();
            if !kinds.is_empty() {
                daemon.enable_interface(kinds)?;
            }
        }

        Ok(Self {
            daemon,
            service_info,
            ble_receiver,
            visibility_sender,
            visibility_receiver,
            forced_receiver,
            ble_status_receiver,
        })
    }
}

#[allow(private_bounds)]
impl<D: Daemon> MDnsServer<D> {
    pub async fn run(&mut self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        info!("{INNER_NAME}: service starting");
        let mut failed = std::pin::pin!(self.daemon.failed());
        let ble_receiver = &mut self.ble_receiver;
        let mut visibility = *self.visibility_receiver.borrow();
        let mut withdrawn = false;
        let mut interval = interval_at(Instant::now() + TICK_INTERVAL, TICK_INTERVAL);

        loop {
            tokio::select! {
                // When we quit or get hidden, Bluetooth goes down as well. That
                // must not have us announced once more before.
                biased;
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                }
                e = &mut failed => return Err(e),
                _ = self.visibility_receiver.changed() => {
                    visibility = *self.visibility_receiver.borrow_and_update();

                    debug!("{INNER_NAME}: visibility changed: {visibility:?}");
                    withdrawn = is_withdrawn(
                        visibility,
                        *self.forced_receiver.borrow(),
                        &self.ble_status_receiver.borrow(),
                    );
                    if ctk.is_cancelled() || self.visibility_receiver.has_changed().unwrap_or(false) {
                        continue;
                    }
                    if visibility == Visibility::Invisible || withdrawn {
                        self.daemon.unregister(self.service_info.get_fullname())?;
                    } else {
                        self.daemon.register(self.service_info.clone())?;
                    }
                    if visibility == Visibility::Temporarily {
                        interval.reset();
                    }
                }
                _ = either_changed(&mut self.forced_receiver, &mut self.ble_status_receiver) => {
                    let withdraw = is_withdrawn(
                        visibility,
                        *self.forced_receiver.borrow(),
                        &self.ble_status_receiver.borrow(),
                    );
                    // Bluetooth can be down because we quit or got hidden just
                    // now, after this branch was picked.
                    if ctk.is_cancelled() || self.visibility_receiver.has_changed().unwrap_or(false) {
                        continue;
                    }
                    if withdraw == withdrawn {
                        continue;
                    }
                    withdrawn = withdraw;
                    if withdrawn {
                        info!("{INNER_NAME}: senders find us over Bluetooth, no longer announcing us");
                        self.daemon.unregister(self.service_info.get_fullname())?;
                    } else {
                        info!("{INNER_NAME}: announcing us again");
                        self.daemon.register(self.service_info.clone())?;
                    }
                }
                _ = ble_receiver.recv() => {
                    if visibility == Visibility::Invisible || withdrawn {
                        continue;
                    }

                    debug!("{INNER_NAME}: ble_receiver: got event");
                    if visibility == Visibility::Visible || visibility == Visibility::Temporarily {
                        // Android can sometime not see the mDNS service if the service
                        // was running BEFORE Android started the Discovery phase for QuickShare.
                        // So resend a broadcast if there's a android device sending.
                        self.daemon.register_resend(self.service_info.get_fullname())?;
                    } else {
                        self.daemon.register(self.service_info.clone())?;
                    }
                },
                _ = interval.tick() => {
                    if visibility != Visibility::Temporarily {
                        continue;
                    }

                    self.daemon.unregister(self.service_info.get_fullname())?;
                    let _ = self.visibility_sender.lock().unwrap().send(Visibility::Invisible);
                }
            }
        }

        // Unregister the mDNS service - we're shutting down
        if let Some(event) = self.daemon.unregister(self.service_info.get_fullname())? {
            info!("MDnsServer: service unregistered: {:?}", event);
        }

        Ok(())
    }
}

/// Wait for the setting or our Bluetooth services to change.
async fn either_changed(
    forced: &mut watch::Receiver<bool>,
    ble_status: &mut watch::Receiver<BleStatus>,
) {
    tokio::select! {
        Ok(()) = forced.changed() => {}
        Ok(()) = ble_status.changed() => {}
        // Without Bluetooth nobody reports on it.
        else => std::future::pending().await,
    }
}

impl MDnsServer {
    fn build_service(
        endpoint_id: [u8; 4],
        service_port: u16,
        device_type: DeviceType,
    ) -> Result<ServiceInfo, anyhow::Error> {
        // Keep the protocol's instance name intact and use a DNS hostname for its SRV target.
        let name = gen_mdns_name(endpoint_id);
        let host_name = format!("{}.local.", name.to_ascii_lowercase().replace('_', "-"));
        let device_name = DEVICE_NAME.read().unwrap().clone();
        info!(
            "Broadcasting with: device_name={device_name}, instance={name}, host_name={host_name}"
        );
        let endpoint_info = gen_mdns_endpoint_info(device_type as u8, &device_name);

        let properties = [("n", endpoint_info)];
        let si = ServiceInfo::new(
            "_FC9F5ED42C8A._tcp.local.",
            &name,
            &host_name,
            "",
            service_port,
            &properties[..],
        )?
        .enable_addr_auto(AddrType::V4);

        Ok(si)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_advertises_a_dns_hostname_under_local() {
        let service = MDnsServer::build_service(*b"HFMo", 4242, DeviceType::Laptop).unwrap();

        assert_eq!(service.get_hostname(), "i0hgtw-8n14aaa.local.");
        assert_eq!(
            service.get_fullname(),
            "I0hGTW_8n14AAA._FC9F5ED42C8A._tcp.local."
        );
    }

    /// Everything up, on one adapter.
    fn complete() -> BleStatus {
        let adapter = Some("hci0".to_owned());
        let daemon = Some(":1.5".to_owned());
        BleStatus {
            l2cap: adapter.clone(),
            powered: Some(true),
            gatt: adapter.clone(),
            gatt_daemon: daemon.clone(),
            advertised: adapter,
            advertised_daemon: daemon,
            registered: Some(0),
            ..Default::default()
        }
    }

    #[test]
    fn is_only_withdrawn_if_senders_find_us_over_bluetooth() {
        use Visibility::{Invisible, Temporarily, Visible};

        for (visibility, forced, withdrawn) in [
            (Visible, true, true),
            (Temporarily, true, true),
            (Invisible, true, false),
            (Visible, false, false),
            (Temporarily, false, false),
        ] {
            assert_eq!(is_withdrawn(visibility, forced, &complete()), withdrawn);
        }

        let missing: [fn(&mut BleStatus); 16] = [
            |s| *s = BleStatus::default(),
            |s| s.l2cap = None,
            |s| s.gatt = None,
            |s| s.powered = None,
            |s| s.powered = Some(false),
            // One of the two failed.
            |s| s.advertised = None,
            // A connection has used them up, or had until they were renewed.
            |s| s.lingering = 1,
            |s| s.generation = 1,
            |s| s.registered = None,
            // bluetoothd was restarted, or we can't tell.
            |s| s.advertised_daemon = Some(":1.9".to_owned()),
            |s| (s.gatt_daemon, s.advertised_daemon) = (None, None),
            // Each on another adapter.
            |s| s.l2cap = Some("hci1".to_owned()),
            |s| s.gatt = Some("hci1".to_owned()),
            |s| s.advertised = Some("hci1".to_owned()),
            |s| (s.l2cap, s.gatt) = (None, None),
            |s| (s.l2cap, s.gatt, s.advertised) = (None, None, None),
        ];
        for (i, remove) in missing.iter().enumerate() {
            let mut ble = complete();
            remove(&mut ble);
            assert!(!is_withdrawn(Visible, true, &ble), "{i}: {ble:?}");
        }
    }

    /// Notes what it is told instead of talking to the network.
    #[derive(Clone, Default)]
    struct FakeDaemon(Arc<Mutex<Vec<&'static str>>>);

    impl FakeDaemon {
        fn told(&self, what: &'static str) {
            self.0.lock().unwrap().push(what);
        }

        /// What it was told since the last look, once everything has settled.
        async fn log(&self) -> Vec<&'static str> {
            tokio::time::sleep(Duration::from_millis(1)).await;
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl Daemon for FakeDaemon {
        fn register(&self, _service: ServiceInfo) -> Result<(), anyhow::Error> {
            self.told("register");
            Ok(())
        }

        fn register_resend(&self, _fullname: &str) -> Result<(), anyhow::Error> {
            self.told("resend");
            Ok(())
        }

        fn unregister(&self, _fullname: &str) -> Result<Option<UnregisterStatus>, anyhow::Error> {
            self.told("unregister");
            Ok(None)
        }

        async fn failed(&self) -> anyhow::Error {
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn follows_the_setting_and_bluetooth() {
        let daemon = FakeDaemon::default();
        let (nudge, ble_receiver) = tokio::sync::broadcast::channel(5);
        let visibility = Arc::new(Mutex::new(watch::channel(Visibility::Invisible).0));
        let visibility_receiver = visibility.lock().unwrap().subscribe();
        let show = |v| visibility.lock().unwrap().send_replace(v);
        let forced = watch::Sender::new(false);
        let ble = watch::Sender::new(BleStatus::default());
        let mut server = MDnsServer {
            daemon: daemon.clone(),
            service_info: MDnsServer::build_service(*b"HFMo", 1, DeviceType::Laptop).unwrap(),
            ble_receiver,
            visibility_sender: visibility.clone(),
            visibility_receiver,
            forced_receiver: forced.subscribe(),
            ble_status_receiver: ble.subscribe(),
        };
        show(Visibility::Visible);
        let ctk = CancellationToken::new();
        let stop = ctk.clone();
        let run = tokio::spawn(async move { server.run(stop).await });
        assert_eq!(daemon.log().await, ["register"]);

        // With the setting off, nothing depends on Bluetooth.
        ble.send_replace(complete());
        ble.send_replace(BleStatus::default());
        ble.send_replace(complete());
        assert!(daemon.log().await.is_empty());
        nudge.send(()).unwrap();
        assert_eq!(daemon.log().await, ["resend"]);

        // Withdrawn once, and a device that is sharing doesn't change that.
        forced.send_replace(true);
        assert_eq!(daemon.log().await, ["unregister"]);
        nudge.send(()).unwrap();
        ble.send_modify(|_| {});
        assert!(daemon.log().await.is_empty());
        ble.send_modify(|s| s.powered = Some(false));
        assert_eq!(daemon.log().await, ["register"]);
        ble.send_modify(|s| s.powered = Some(true));
        assert_eq!(daemon.log().await, ["unregister"]);

        // Never announced when it becomes visible, nor when that ends.
        show(Visibility::Invisible);
        assert_eq!(daemon.log().await, ["unregister"]);
        ble.send_modify(|s| s.gatt = None);
        assert!(daemon.log().await.is_empty());
        ble.send_replace(complete());
        show(Visibility::Temporarily);
        assert_eq!(daemon.log().await, ["unregister"]);
        tokio::time::sleep(TICK_INTERVAL).await;
        assert_eq!(*visibility.lock().unwrap().borrow(), Visibility::Invisible);
        assert!(!daemon.log().await.contains(&"register"));

        show(Visibility::Visible);
        assert_eq!(daemon.log().await, ["unregister"]);
        forced.send_replace(false);
        assert_eq!(daemon.log().await, ["register"]);
        forced.send_replace(true);
        assert_eq!(daemon.log().await, ["unregister"]);

        // Nor if Bluetooth goes down when it is hidden, or when we quit.
        for _ in 0..20 {
            ble.send_modify(|s| s.gatt = None);
            show(Visibility::Invisible);
            assert_eq!(daemon.log().await, ["unregister"]);
            ble.send_replace(complete());
            show(Visibility::Visible);
            assert_eq!(daemon.log().await, ["unregister"]);
        }
        ble.send_modify(|s| s.gatt = None);
        ctk.cancel();
        run.await.unwrap().unwrap();
        assert_eq!(daemon.log().await, ["unregister"]);
    }

    /// The same with the other tasks on other threads, at any moment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn is_not_announced_while_everything_stops() {
        let service_info = MDnsServer::build_service(*b"HFMo", 1, DeviceType::Laptop).unwrap();
        for i in 0..4000 {
            let daemon = FakeDaemon::default();
            let (_nudge, ble_receiver) = tokio::sync::broadcast::channel(5);
            let visibility = watch::Sender::new(Visibility::Invisible);
            let forced = watch::Sender::new(true);
            let ble = watch::Sender::new(complete());
            let mut server = MDnsServer {
                daemon: daemon.clone(),
                service_info: service_info.clone(),
                ble_receiver,
                visibility_receiver: visibility.subscribe(),
                visibility_sender: Arc::new(Mutex::new(watch::Sender::new(Visibility::Visible))),
                forced_receiver: forced.subscribe(),
                ble_status_receiver: ble.subscribe(),
            };
            visibility.send_replace(Visibility::Visible);
            let ctk = CancellationToken::new();
            let stop = ctk.clone();
            let run = tokio::spawn(async move { server.run(stop).await });
            while daemon.0.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
            // Something ordinary wakes it up.
            ble.send_modify(|s| s.registrations += 1);
            for _ in 0..i % 200 {
                std::hint::spin_loop();
            }
            if i % 2 == 0 {
                visibility.send_replace(Visibility::Invisible);
            } else {
                ctk.cancel();
            }
            ble.send_modify(|s| s.gatt = None);
            ctk.cancel();
            run.await.unwrap().unwrap();
            assert!(!daemon.0.lock().unwrap().contains(&"register"), "{i}");
        }
    }
}
