//! Hosting a Wi-Fi network for the send-side bandwidth upgrade (dynamic role
//! switch): when the phone and PC share no LAN, the phone asks the *sender* to
//! host the upgraded medium — exactly what Quick Share for Windows does. We
//! bring up a NetworkManager hotspot (`shared` mode gives us DHCP/NAT at the
//! gateway address), hand its credentials to the phone over the BLE channel,
//! and tear it down when the transfer ends.
use std::net::Ipv4Addr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rand::RngExt;
use tokio::process::Command;

const CON_NAME: &str = "packet-qs-hotspot";
/// Fixed listener port on the hotspot, so a firewall rule can be added once:
/// `sudo firewall-cmd --zone=nm-shared --add-port=61812/tcp`
pub const HOTSPOT_TCP_PORT: u16 = 61812;

/// The temporary networks currently up, so that quitting can undo them: the
/// sessions holding the guards may run detached from the service, and exiting
/// skips their destructors.
static CHANGES: Mutex<Changes> = Mutex::new(Changes {
    stopping: false,
    next_id: 0,
    live: Vec::new(),
});

struct Changes {
    stopping: bool,
    next_id: u64,
    live: Vec<Change>,
}

struct Change {
    id: u64,
    /// The NetworkManager profile to delete, which also deactivates it.
    con_name: &'static str,
    /// The connection to bring back up afterwards.
    prior: Option<String>,
}

impl Change {
    /// The nmcli calls that undo it. Best-effort.
    fn undo_args(&self) -> impl Iterator<Item = [&str; 3]> {
        std::iter::once(["connection", "delete", self.con_name])
            .chain(self.prior.iter().map(|p| ["connection", "up", p.as_str()]))
    }
}

fn changes() -> MutexGuard<'static, Changes> {
    CHANGES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A temporary network; dropping it undoes the change, unless
/// [`undo_network_changes`] already took care of that.
struct NetworkChange(u64);

impl NetworkChange {
    /// To be called before touching the network. Fails while stopping.
    fn begin(con_name: &'static str, prior: Option<String>) -> Result<Self, anyhow::Error> {
        let mut changes = changes();
        if changes.stopping {
            anyhow::bail!("the service is stopping");
        }
        let id = changes.next_id;
        changes.next_id += 1;
        changes.live.push(Change {
            id,
            con_name,
            prior,
        });
        Ok(Self(id))
    }

    fn is_live(&self) -> bool {
        changes().live.iter().any(|c| c.id == self.0)
    }
}

impl Drop for NetworkChange {
    fn drop(&mut self) {
        let change = {
            let mut changes = changes();
            let Some(at) = changes.live.iter().position(|c| c.id == self.0) else {
                return;
            };
            changes.live.swap_remove(at)
        };
        for args in change.undo_args() {
            let _ = std::process::Command::new("nmcli").args(args).output();
        }
        info!("Network: '{}' undone", change.con_name);
    }
}

/// Allows temporary networks again after [`undo_network_changes`].
pub(crate) fn allow_network_changes() {
    changes().stopping = false;
}

/// Takes down every temporary network and refuses new ones. From this call on
/// the guards do nothing; the returned future does the work.
pub(crate) fn undo_network_changes() -> impl Future<Output = ()> + use<> {
    let live = {
        let mut changes = changes();
        changes.stopping = true;
        std::mem::take(&mut changes.live)
    };
    async move {
        for change in live {
            for args in change.undo_args() {
                if let Err(e) = nmcli(&args).await {
                    debug!("Network: {e}");
                }
            }
            info!("Network: '{}' undone", change.con_name);
        }
    }
}

/// A live hotspot; dropping it tears the network down (and NetworkManager
/// then reconnects the interface to its previous network).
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

/// Joins a peer-hosted Wi-Fi network (the phone's Wi-Fi Direct group appears
/// as a WPA2 AP) and waits for an address. Takes the Wi-Fi interface off its
/// current network for the duration; the guard restores it on drop.
pub async fn join_wifi(ssid: &str, password: &str) -> Result<JoinGuard, anyhow::Error> {
    let devs = nmcli(&["-t", "-f", "DEVICE,TYPE", "device"]).await?;
    let ifname = devs
        .lines()
        .find_map(|l| l.strip_suffix(":wifi").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("no Wi-Fi interface"))?;

    // Remember the current Wi-Fi connection so it can be restored afterwards.
    let suffix = format!(":{ifname}");
    let prior = nmcli(&["-t", "-f", "NAME,DEVICE", "connection", "show", "--active"])
        .await
        .ok()
        .and_then(|out| {
            out.lines()
                .find_map(|l| l.strip_suffix(suffix.as_str()).map(str::to_owned))
        });

    let _ = nmcli(&["connection", "delete", JOIN_CON_NAME]).await;

    let guard = JoinGuard {
        ssid: ssid.to_string(),
        change: NetworkChange::begin(JOIN_CON_NAME, prior)?,
    };

    // Create a profile directly instead of `device wifi connect`: the latter
    // checks NetworkManager's cached scan list and fails with "No network with
    // SSID ... found" even with `hidden yes` when a freshly spawned phone AP
    // hasn't landed in a scan yet (and rapid `rescan` calls get rejected by
    // wpa_supplicant). Adding a hidden=yes profile hands `scan_ssid=1` straight
    // to wpa_supplicant so it actively probes and associates immediately.
    nmcli(&[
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
        if !guard.change.is_live() {
            anyhow::bail!("the service is stopping");
        }
        match nmcli(&["--wait", "12", "connection", "up", JOIN_CON_NAME]).await {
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
    let out = Command::new("nmcli").args(args).output().await?;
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
/// the duration; NetworkManager reconnects them after teardown.
pub async fn start_hotspot() -> Result<HotspotGuard, anyhow::Error> {
    let devs = nmcli(&["-t", "-f", "DEVICE,TYPE", "device"]).await?;
    let ifname = devs
        .lines()
        .find_map(|l| l.strip_suffix(":wifi").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("no Wi-Fi interface"))?;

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

    // Drop any stale instance, then bring the hotspot up. 2.4GHz for reach and
    // because every client supports it.
    let _ = nmcli(&["connection", "delete", CON_NAME]).await;
    let change = NetworkChange::begin(CON_NAME, None)?;
    nmcli(&[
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
