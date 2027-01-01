//! Hosting a Wi-Fi network for the send-side bandwidth upgrade (dynamic role
//! switch): when the phone and PC share no LAN, the phone asks the *sender* to
//! host the upgraded medium — exactly what Quick Share for Windows does. We
//! bring up a NetworkManager hotspot (`shared` mode gives us DHCP/NAT at the
//! gateway address), hand its credentials to the phone over the BLE channel,
//! and tear it down when the transfer ends.
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rand::RngExt;
use tokio::process::Command;

const CON_NAME: &str = "packet-qs-hotspot";
/// Fixed listener port on the hotspot, so a firewall rule can be added once:
/// `sudo firewall-cmd --zone=nm-shared --add-port=61812/tcp`
pub const HOTSPOT_TCP_PORT: u16 = 61812;

/// The temporary network, until it is undone. Only one at a time: a second one
/// would take the interface from the first, and take that for the user's own.
/// Quitting has to wait for it: the session holding the guard may run detached
/// from the service, and exiting would cut its cleanup short.
static CHANGES: Mutex<Changes> = Mutex::new(Changes {
    stopping: false,
    current: None,
});

struct Changes {
    stopping: bool,
    current: Option<Arc<Change>>,
}

fn changes() -> MutexGuard<'static, Changes> {
    CHANGES.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Change {
    /// The NetworkManager profile to delete, which also deactivates it.
    con_name: &'static str,
    /// Set before the first setup command.
    origin: OnceLock<Origin>,
    /// To be undone: no further setup command may start.
    ended: AtomicBool,
    /// Held while a setup command runs.
    setup: tokio::sync::Mutex<()>,
    /// Held while undoing; true once that is done.
    undone: tokio::sync::Mutex<bool>,
}

struct Origin {
    ifname: String,
    /// UUID of the connection to bring back up afterwards. NetworkManager only
    /// does that by itself for profiles that autoconnect.
    prior: Option<String>,
}

impl Origin {
    /// Whether the interface is on the temporary network, or on none. If not,
    /// the setup didn't get far enough to leave the prior one, or the user has
    /// picked another: activating the prior one would only interrupt it.
    async fn is_lost(&self, con_name: &str) -> bool {
        match active_connection(&self.ifname).await {
            Ok(active) => active.is_none_or(|(_, name)| name == con_name),
            Err(e) => {
                warn!("Network: can't tell what {} is on: {e}", self.ifname);
                false
            }
        }
    }

    async fn restore(&self) {
        let Some(prior) = &self.prior else { return };
        // Without the interface NetworkManager may pick another adapter.
        let up = ["connection", "up", "uuid", prior, "ifname", &self.ifname];
        if let Err(e) = nmcli_despite_signals(&up).await {
            warn!("Network: couldn't go back to '{prior}': {e}");
        }
    }
}

impl Change {
    /// Best-effort. Can be called any number of times.
    async fn undo(self: Arc<Self>) {
        let mut undone = self.undone.lock().await;
        if *undone {
            return;
        }
        let delete = ["connection", "delete", self.con_name];
        let mut to_restore = None;
        // A setup command may be under way. Deleting the profile makes it give
        // up, but if it hadn't created the profile yet that achieved nothing:
        // repeat until a deletion came after its end. Not forever, as the
        // command's task may belong to a runtime nobody drives any more.
        for _ in 0..50 {
            let idle = tokio::time::timeout(Duration::from_millis(200), self.setup.lock()).await;
            if let Some(origin) = self.origin.get() {
                to_restore = origin.is_lost(self.con_name).await.then_some(origin);
            }
            if let Err(e) = nmcli_despite_signals(&delete).await {
                debug!("Network: {e}");
            }
            if idle.is_ok() {
                break;
            }
        }
        if let Some(origin) = to_restore {
            origin.restore().await;
        }
        *undone = true;
        changes().current = None;
        info!("Network: '{}' undone", self.con_name);
    }
}

/// A temporary network; dropping it undoes the change, in the background if
/// done on a runtime.
struct NetworkChange(Arc<Change>);

impl NetworkChange {
    /// To be called before touching the network; also returns the Wi-Fi
    /// interface to use. Waits for the cleanup after an ended transfer, but
    /// fails while another one is using a temporary network, or when stopping.
    async fn begin(con_name: &'static str) -> Result<(Self, String), anyhow::Error> {
        let previous = changes().current.clone();
        if let Some(previous) = previous.filter(|c| c.ended.load(Ordering::SeqCst)) {
            previous.undo().await;
        }

        let change = Self(reserve(con_name)?);
        // Drop any stale instance first, so that it isn't what gets restored.
        for stale in [CON_NAME, JOIN_CON_NAME] {
            let _ = change.setup(&["connection", "delete", stale]).await;
        }
        let ifname = wifi_interface().await?;
        let prior = active_connection(&ifname).await?.map(|(uuid, _)| uuid);
        let _ = change.0.origin.set(Origin {
            ifname: ifname.clone(),
            prior,
        });
        Ok((change, ifname))
    }

    /// Runs an nmcli command that changes something. On a task of its own:
    /// if the caller is cancelled the command still runs, and undoing has to
    /// know.
    async fn setup(&self, args: &[&str]) -> Result<(), anyhow::Error> {
        let change = self.0.clone();
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        tokio::spawn(async move {
            let _setup = change.setup.lock().await;
            if change.ended.load(Ordering::SeqCst) {
                anyhow::bail!("the service is stopping");
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            nmcli(&args).await.map(drop)
        })
        .await?
    }
}

impl Drop for NetworkChange {
    fn drop(&mut self) {
        self.0.ended.store(true, Ordering::SeqCst);
        // Not on the current runtime: it may stop being driven right after.
        let change = self.0.clone();
        let undoing =
            std::thread::spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(change.undo()),
                    Err(e) => warn!("Network: couldn't undo '{}': {e}", change.con_name),
                }
            });
        if tokio::runtime::Handle::try_current().is_err() {
            let _ = undoing.join();
        }
    }
}

fn reserve(con_name: &'static str) -> Result<Arc<Change>, anyhow::Error> {
    let mut changes = changes();
    if changes.stopping {
        anyhow::bail!("the service is stopping");
    }
    if changes.current.is_some() {
        anyhow::bail!("another transfer is using a temporary network");
    }
    let change = Arc::new(Change {
        con_name,
        origin: OnceLock::new(),
        ended: AtomicBool::new(false),
        setup: Default::default(),
        undone: Default::default(),
    });
    changes.current = Some(change.clone());
    Ok(change)
}

/// Allows temporary networks again after [`undo_network_changes`].
pub fn allow_network_changes() {
    changes().stopping = false;
}

/// Refuses new temporary networks from this call on. The returned future takes
/// down the existing one, or waits for that if already under way. To be awaited
/// before the process exits.
pub fn undo_network_changes() -> impl Future<Output = ()> + use<> {
    let current = {
        let mut changes = changes();
        changes.stopping = true;
        changes.current.clone()
    };
    if let Some(change) = &current {
        change.ended.store(true, Ordering::SeqCst);
    }
    async move {
        if let Some(change) = current {
            change.undo().await;
        }
    }
}

/// A live hotspot; dropping it tears the network down and restores the previous
/// Wi-Fi connection.
pub struct HotspotGuard {
    pub ssid: String,
    pub password: String,
    pub gateway: Ipv4Addr,
    pub frequency: i32,
    _change: NetworkChange,
}

impl std::fmt::Debug for HotspotGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the password.
        f.debug_struct("HotspotGuard")
            .field("ssid", &self.ssid)
            .field("gateway", &self.gateway)
            .field("frequency", &self.frequency)
            .finish_non_exhaustive()
    }
}

const JOIN_CON_NAME: &str = "packet-qs-join";

/// A temporary membership of a peer-hosted network (the phone's Wi-Fi Direct
/// group / hotspot); dropping it leaves that network and restores the previous
/// Wi-Fi connection.
pub struct JoinGuard {
    ssid: String,
    change: NetworkChange,
}

impl std::fmt::Debug for JoinGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinGuard")
            .field("ssid", &self.ssid)
            .finish_non_exhaustive()
    }
}

/// UUID and name of the connection active on an interface. To refer to it use
/// the UUID: names needn't be unique, and nmcli escapes some characters in them.
///
/// Asks for the device, as the list of active connections also has the VPNs
/// running over it.
async fn active_connection(ifname: &str) -> Result<Option<(String, String)>, anyhow::Error> {
    let fields = "GENERAL.CON-UUID,GENERAL.CONNECTION";
    let active = nmcli_despite_signals(&["-g", fields, "device", "show", ifname]).await?;
    let mut lines = active.lines();
    let uuid = lines.next().filter(|uuid| !uuid.is_empty());
    Ok(uuid.map(|uuid| (uuid.to_owned(), lines.next().unwrap_or_default().to_owned())))
}

async fn wifi_interface() -> Result<String, anyhow::Error> {
    let devs = nmcli(&["-t", "-f", "DEVICE,TYPE", "device"]).await?;
    devs.lines()
        .find_map(|l| l.strip_suffix(":wifi").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("no Wi-Fi interface"))
}

/// Joins a peer-hosted Wi-Fi network (the phone's Wi-Fi Direct group appears
/// as a WPA2 AP) and waits for an address. Takes the Wi-Fi interface off its
/// current network for the duration; the guard restores it on drop.
pub async fn join_wifi(ssid: &str, password: &str) -> Result<JoinGuard, anyhow::Error> {
    let (change, ifname) = NetworkChange::begin(JOIN_CON_NAME).await?;
    let guard = JoinGuard {
        ssid: ssid.to_string(),
        change,
    };

    // Create a profile directly instead of `device wifi connect`: the latter
    // checks NetworkManager's cached scan list and fails with "No network with
    // SSID ... found" even with `hidden yes` when a freshly spawned phone AP
    // hasn't landed in a scan yet (and rapid `rescan` calls get rejected by
    // wpa_supplicant). Adding a hidden=yes profile hands `scan_ssid=1` straight
    // to wpa_supplicant so it actively probes and associates immediately.
    guard
        .change
        .setup(&[
            "connection",
            "add",
            "type",
            "wifi",
            "con-name",
            JOIN_CON_NAME,
            "ifname",
            &ifname,
            "ssid",
            ssid,
            "wifi-sec.key-mgmt",
            "wpa-psk",
            "wifi-sec.psk",
            password,
            "802-11-wireless.hidden",
            "yes",
            "802-11-wireless.powersave",
            "2",
            "connection.autoconnect",
            "no",
            "ipv6.method",
            "disabled",
        ])
        .await?;

    // The phone's AP beacon can lag the BLE offer by a fraction of a second;
    // retry activation once if the first attempt misses it.
    let mut last_err = None;
    for attempt in 1..=2u8 {
        let up = ["--wait", "12", "connection", "up", JOIN_CON_NAME];
        match guard.change.setup(&up).await {
            Ok(_) => {
                last_err = None;
                break;
            }
            Err(e) => {
                debug!("Join: attempt {attempt} to activate '{ssid}' failed: {e}");
                last_err = Some(e);
                if attempt < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                }
            }
        }
    }
    if let Some(e) = last_err {
        drop(guard); // deletes profile and restores the prior connection
        anyhow::bail!("couldn't join '{ssid}': {e}");
    }

    // Confirm an IPv4 address (DHCP from the phone) and log the Wi-Fi link rate.
    for _ in 0..25 {
        if let Ok(out) = nmcli(&["-g", "IP4.ADDRESS", "device", "show", &ifname]).await {
            if out
                .split('/')
                .next()
                .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
                .is_some()
            {
                let link = Command::new("iw")
                    .args(["dev", &ifname, "link"])
                    .output()
                    .await
                    .ok()
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .filter(|l| {
                                l.contains("freq:")
                                    || l.contains("signal:")
                                    || l.contains("bitrate:")
                            })
                            .map(str::trim)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                if link.is_empty() {
                    info!("Join: on '{ssid}'");
                } else {
                    info!("Join: on '{ssid}' ({link})");
                }
                return Ok(guard);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    drop(guard);
    anyhow::bail!("joined '{ssid}' but got no address")
}

async fn nmcli(args: &[&str]) -> Result<String, anyhow::Error> {
    nmcli_result(args, Command::new("nmcli").args(args).output().await?)
}

/// For commands that quitting depends on: Ctrl-C and `systemctl stop` signal
/// our child processes too, so one may end before it did anything.
async fn nmcli_despite_signals(args: &[&str]) -> Result<String, anyhow::Error> {
    let mut attempts = 5;
    loop {
        let out = Command::new("nmcli").args(args).output().await?;
        attempts -= 1;
        // nmcli catches signals: it exits with 130 on SIGINT, but on SIGTERM
        // with 1, which otherwise stands for an unspecified error.
        let interrupted = matches!(out.status.code(), None | Some(1 | 129..));
        if !interrupted || attempts == 0 {
            return nmcli_result(args, out);
        }
    }
}

fn nmcli_result(args: &[&str], out: std::process::Output) -> Result<String, anyhow::Error> {
    if !out.status.success() {
        anyhow::bail!(
            "nmcli {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Brings up a WPA2 hotspot on the Wi-Fi interface and returns its live
/// credentials. Single-channel radios are taken off their current network for
/// the duration; the guard restores it on drop.
pub async fn start_hotspot() -> Result<HotspotGuard, anyhow::Error> {
    let (change, ifname) = NetworkChange::begin(CON_NAME).await?;

    // Scoped: ThreadRng is !Send and must not live across an await.
    let (ssid, password) = {
        let mut rng = rand::rng();
        let suffix: String = (0..2)
            .map(|_| rng.sample(rand::distr::Alphanumeric) as char)
            .collect();
        let password: String = (0..12)
            .map(|_| rng.sample(rand::distr::Alphanumeric) as char)
            .collect();
        // P2P-style name; the phone treats it as the group to join.
        (format!("DIRECT-{suffix}-packet"), password)
    };

    // 2.4GHz for reach and because every client supports it.
    change
        .setup(&[
            "device", "wifi", "hotspot", "ifname", &ifname, "con-name", CON_NAME, "ssid", &ssid,
            "band", "bg", "password", &password,
        ])
        .await?;

    // Our address on the hotspot (the DHCP gateway) appears once activation
    // completes.
    let mut gateway = None;
    for _ in 0..20 {
        if let Ok(out) = nmcli(&["-g", "IP4.ADDRESS", "device", "show", &ifname]).await {
            if let Some(ip) = out
                .split('/')
                .next()
                .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            {
                gateway = Some(ip);
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let Some(gateway) = gateway else {
        anyhow::bail!("hotspot came up without an IPv4 gateway");
    };

    // Operating frequency (MHz) for the credentials; best-effort.
    let mut frequency = 2437;
    if let Ok(o) = Command::new("iw")
        .args(["dev", &ifname, "info"])
        .output()
        .await
    {
        let s = String::from_utf8_lossy(&o.stdout).into_owned();
        if let Some(pos) = s.find(" MHz") {
            let head = &s[..pos];
            if let Some(start) = head.rfind(|c: char| !c.is_ascii_digit()) {
                if let Ok(f) = head[start + 1..].parse::<i32>() {
                    frequency = f;
                }
            }
        }
    }

    info!(
        "Hotspot: '{ssid}' up on {ifname}, gateway {gateway}, freq {frequency} MHz. If the phone \
         joins but can't connect, allow the port once: sudo firewall-cmd --zone=nm-shared \
         --add-port={HOTSPOT_TCP_PORT}/tcp"
    );

    Ok(HotspotGuard {
        ssid,
        password,
        gateway,
        frequency,
        _change: change,
    })
}
