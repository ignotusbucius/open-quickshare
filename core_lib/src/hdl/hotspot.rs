//! Hosting a Wi-Fi network for the send-side bandwidth upgrade (dynamic role
//! switch): when the phone and PC share no LAN, the phone asks the *sender* to
//! host the upgraded medium — exactly what Quick Share for Windows does. We
//! bring up a NetworkManager hotspot (`shared` mode gives us DHCP/NAT at the
//! gateway address), hand its credentials to the phone over the BLE channel,
//! and tear it down when the transfer ends.
use std::net::Ipv4Addr;

use rand::RngExt;
use tokio::process::Command;

const CON_NAME: &str = "packet-qs-hotspot";
/// Fixed listener port on the hotspot, so a firewall rule can be added once:
/// `sudo firewall-cmd --zone=nm-shared --add-port=61812/tcp`
pub const HOTSPOT_TCP_PORT: u16 = 61812;

/// A live hotspot; dropping it tears the network down (and NetworkManager
/// then reconnects the interface to its previous network).
pub struct HotspotGuard {
    pub ssid: String,
    pub password: String,
    pub gateway: Ipv4Addr,
    pub frequency: i32,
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

impl Drop for HotspotGuard {
    fn drop(&mut self) {
        // Best-effort: `delete` also deactivates an active connection.
        let _ = std::process::Command::new("nmcli")
            .args(["connection", "delete", CON_NAME])
            .output();
        info!("Hotspot: '{}' torn down", self.ssid);
    }
}

const JOIN_CON_NAME: &str = "packet-qs-join";

/// A temporary membership of a peer-hosted network (the phone's Wi-Fi Direct
/// group / hotspot); dropping it leaves that network and restores the previous
/// Wi-Fi connection.
pub struct JoinGuard {
    ssid: String,
    /// The connection to bring back afterwards. `None` when the join ran on
    /// the second interface and the computer's own Wi-Fi was never touched.
    prior: Option<String>,
}

impl std::fmt::Debug for JoinGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinGuard")
            .field("ssid", &self.ssid)
            .finish_non_exhaustive()
    }
}

impl Drop for JoinGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("nmcli")
            .args(["connection", "delete", JOIN_CON_NAME])
            .output();
        if let Some(prior) = &self.prior {
            let _ = std::process::Command::new("nmcli")
                .args(["connection", "up", prior])
                .output();
        }
        info!("Join: left '{}'", self.ssid);
    }
}

/// Joins a peer-hosted Wi-Fi network (the phone's Wi-Fi Direct group appears
/// as a WPA2 AP) and waits for an address. Takes the Wi-Fi interface off its
/// current network for the duration; the guard restores it on drop. With the
/// "keep Wi-Fi connected" option on, a card that can run two connections
/// joins on a second interface instead and the current network stays up.
pub async fn join_wifi(ssid: &str, password: &str) -> Result<JoinGuard, anyhow::Error> {
    let primary = wifi_ifname().await?;
    let second = if keep_wifi() {
        match ensure_second_iface().await {
            Ok(name) => Some(name),
            Err(e) => {
                warn!("Join: second Wi-Fi interface unavailable ({e}); using {primary}");
                None
            }
        }
    } else {
        None
    };
    let on_second = second.is_some();
    let ifname = second.unwrap_or(primary);

    // Remember the current Wi-Fi connection so it can be restored afterwards.
    let suffix = format!(":{ifname}");
    let prior = if on_second {
        None
    } else {
        nmcli(&["-t", "-f", "NAME,DEVICE", "connection", "show", "--active"])
            .await
            .ok()
            .and_then(|out| {
                out.lines()
                    .find_map(|l| l.strip_suffix(suffix.as_str()).map(str::to_owned))
            })
    };

    let _ = nmcli(&["connection", "delete", JOIN_CON_NAME]).await;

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
        // On the second interface the phone's network must not become the
        // route to the internet; the computer's own Wi-Fi keeps that job.
        "ipv4.never-default",
        if on_second { "yes" } else { "no" },
    ])
    .await?;

    let guard = JoinGuard {
        ssid: ssid.to_string(),
        prior,
    };

    // The phone's AP beacon can lag the BLE offer by a fraction of a second;
    // retry activation once if the first attempt misses it.
    let mut last_err = None;
    for attempt in 1..=2u8 {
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

/// The computer's own Wi-Fi interface (never the second one made here).
async fn wifi_ifname() -> Result<String, anyhow::Error> {
    let devs = nmcli(&["-t", "-f", "DEVICE,TYPE", "device"]).await?;
    devs.lines()
        .filter_map(|l| l.strip_suffix(":wifi"))
        .find(|name| *name != SECOND_IFNAME)
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("no Wi-Fi interface"))
}

// ---------------------------------------------------------------------------
// Experimental: a second interface, so the computer's Wi-Fi stays connected.
//
// Joining the phone's network on the only Wi-Fi interface drops the current
// connection for the length of the transfer. Many cards can run two client
// connections at once (`iw list`: "#{ managed ... } <= 2"). Making the second
// interface needs administrator rights, so it is done by a small helper run
// through `pkexec` (the desktop asks for the password). The helper stays
// alive holding the interface and removes it when this program lets go of it
// or dies. NetworkManager then treats the new interface like any Wi-Fi
// device, and the join itself needs no extra rights.
// ---------------------------------------------------------------------------

const SECOND_IFNAME: &str = "oqs-wifi1";

static KEEP_WIFI: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SECOND_IFACE: once_cell::sync::Lazy<tokio::sync::Mutex<Option<SecondIface>>> =
    once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(None));

/// Why the option cannot be used here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepWifiError {
    /// No Wi-Fi interface.
    NoWifi,
    /// The card cannot run two client connections at once.
    CardCannot,
    /// `pkexec` or `iw` is missing (as inside a Flatpak).
    NoHelper,
    /// The password prompt was dismissed or refused.
    Refused,
    /// The interface could not be made.
    Failed,
}

impl KeepWifiError {
    /// A stable code for the user interface to translate.
    pub fn code(self) -> &'static str {
        match self {
            Self::NoWifi => "no_wifi",
            Self::CardCannot => "card",
            Self::NoHelper => "helper",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

impl std::fmt::Display for KeepWifiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for KeepWifiError {}

fn keep_wifi() -> bool {
    KEEP_WIFI.load(std::sync::atomic::Ordering::Relaxed)
}

/// Remembers the option without touching the network: the interface is made
/// the first time it is needed. Used at start-up, so that logging in never
/// brings up a password prompt.
pub fn set_keep_wifi_lazy(enabled: bool) {
    KEEP_WIFI.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Switches the option. Turning it on makes the second interface right away
/// (asking for the administrator password), so the wait for the prompt does
/// not fall in the middle of a transfer; turning it off removes it.
pub async fn set_keep_wifi(enabled: bool) -> Result<(), KeepWifiError> {
    if !enabled {
        KEEP_WIFI.store(false, std::sync::atomic::Ordering::Relaxed);
        SECOND_IFACE.lock().await.take();
        return Ok(());
    }
    ensure_second_iface().await?;
    KEEP_WIFI.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// The second interface's name, making it first if needed.
async fn ensure_second_iface() -> Result<String, KeepWifiError> {
    let mut slot = SECOND_IFACE.lock().await;
    if let Some(iface) = slot.as_mut() {
        if iface.alive() {
            return Ok(SECOND_IFNAME.to_string());
        }
        *slot = None;
    }
    *slot = Some(SecondIface::create().await?);
    Ok(SECOND_IFNAME.to_string())
}

/// Whether `iw phy … info` lists a combination with two or more client
/// ("managed") interfaces on at least two channels. Two channels matter: the
/// phone picks its own, and it is rarely the one the router uses.
fn allows_two_stations(phy_info: &str) -> bool {
    // A combination is one "*" bullet, wrapped over several lines.
    let Some(start) = phy_info.find("valid interface combinations:") else {
        return false;
    };
    let mut combos: Vec<String> = Vec::new();
    for line in phy_info[start..].lines().skip(1) {
        let line = line.trim();
        if let Some(first) = line.strip_prefix('*') {
            combos.push(first.to_string());
        } else if line.starts_with("#{") || line.starts_with("total") {
            match combos.last_mut() {
                Some(combo) => {
                    combo.push(' ');
                    combo.push_str(line);
                }
                None => break,
            }
        } else {
            break;
        }
    }
    combos.iter().any(|combo| {
        let stations = combo.split("#{").skip(1).any(|group| {
            let Some((types, rest)) = group.split_once('}') else {
                return false;
            };
            types.split(',').any(|t| t.trim() == "managed") && limit_after(rest) >= 2
        });
        let channels = combo
            .split_once("#channels")
            .map(|(_, rest)| limit_after(rest))
            .unwrap_or(1);
        stations && channels >= 2
    })
}

/// The number in a leading "<= N".
fn limit_after(text: &str) -> u32 {
    text.trim_start()
        .strip_prefix("<=")
        .map(|rest| {
            rest.trim_start()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0)
}

/// A locally administered address for the new interface; some drivers refuse
/// a second interface with the card's own address.
fn random_mac() -> String {
    let mut bytes = [0u8; 6];
    rand::rng().fill(&mut bytes);
    bytes[0] = (bytes[0] | 0x02) & 0xfe;
    bytes.map(|b| format!("{b:02x}")).join(":")
}

struct SecondIface {
    helper: tokio::process::Child,
    /// Closing this is what tells the helper to remove the interface.
    _hold: tokio::process::ChildStdin,
}

impl SecondIface {
    fn alive(&mut self) -> bool {
        matches!(self.helper.try_wait(), Ok(None))
    }

    async fn create() -> Result<Self, KeepWifiError> {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let primary = wifi_ifname().await.map_err(|_| KeepWifiError::NoWifi)?;
        let info = Command::new("iw")
            .args(["dev", &primary, "info"])
            .output()
            .await
            .map_err(|_| KeepWifiError::NoHelper)?;
        let info = String::from_utf8_lossy(&info.stdout).into_owned();
        let phy = info
            .lines()
            .find_map(|l| l.trim().strip_prefix("wiphy "))
            .ok_or(KeepWifiError::Failed)?
            .trim()
            .to_string();
        let phy_info = Command::new("iw")
            .args(["phy", &format!("phy{phy}"), "info"])
            .output()
            .await
            .map_err(|_| KeepWifiError::NoHelper)?;
        if !allows_two_stations(&String::from_utf8_lossy(&phy_info.stdout)) {
            return Err(KeepWifiError::CardCannot);
        }

        // Root does two things only: add the interface, and remove it once
        // its standard input closes (this program let go of it, or is gone).
        const SCRIPT: &str = r#"iw dev "$1" interface add "$2" type managed addr "$3" || exit 1
echo ready
cat >/dev/null
iw dev "$2" del"#;
        let mut helper = Command::new("pkexec")
            .args(["/bin/sh", "-c", SCRIPT, "open-quickshare", &primary])
            .args([SECOND_IFNAME, &random_mac()])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(false)
            .spawn()
            .map_err(|_| KeepWifiError::NoHelper)?;
        let hold = helper.stdin.take().ok_or(KeepWifiError::Failed)?;
        let stdout = helper.stdout.take().ok_or(KeepWifiError::Failed)?;

        // Waits for as long as the password prompt is open.
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line).await;
        if line.trim() != "ready" {
            // pkexec: 126 = dismissed, 127 = not authorised or not found.
            let status = helper.wait().await.ok().and_then(|s| s.code());
            return Err(match status {
                Some(126) | Some(127) => KeepWifiError::Refused,
                _ => KeepWifiError::Failed,
            });
        }
        let iface = Self {
            helper,
            _hold: hold,
        };

        // NetworkManager needs a moment to adopt the interface. It must not
        // connect it to the known networks on its own.
        for _ in 0..20 {
            let listed = nmcli(&["-t", "-f", "DEVICE", "device"])
                .await
                .map(|out| out.lines().any(|l| l == SECOND_IFNAME))
                .unwrap_or(false);
            if listed {
                let _ = nmcli(&["device", "set", SECOND_IFNAME, "autoconnect", "no"]).await;
                let _ = nmcli(&["device", "disconnect", SECOND_IFNAME]).await;
                info!("Join: second Wi-Fi interface {SECOND_IFNAME} is ready (next to {primary})");
                return Ok(iface);
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        warn!("Join: NetworkManager did not pick up {SECOND_IFNAME}");
        Err(KeepWifiError::Failed)
    }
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
    let ifname = wifi_ifname().await?;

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
        let _ = nmcli(&["connection", "delete", CON_NAME]).await;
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_interface_combinations() {
        // MediaTek MT7921: two clients on two channels.
        let two = "\tvalid interface combinations:
\t\t * #{ managed, P2P-client } <= 2, #{ P2P-GO } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 2
\t\t * #{ managed, P2P-client } <= 2, #{ AP } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 1
\tHT Capability overrides:";
        assert!(allows_two_stations(two));

        // One client only; the second slot is for Wi-Fi Direct.
        let one = "\tvalid interface combinations:
\t\t * #{ managed } <= 1, #{ P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 2
\tHT Capability overrides:";
        assert!(!allows_two_stations(one));

        // Two clients, but only on the router's channel.
        let same_channel = "\tvalid interface combinations:
\t\t * #{ managed } <= 2, #{ AP } <= 1,
\t\t   total <= 3, #channels <= 1
";
        assert!(!allows_two_stations(same_channel));
        assert!(!allows_two_stations(
            "\tinterface combinations are not supported"
        ));
    }

    #[test]
    fn random_mac_is_local_and_unicast() {
        let mac = random_mac();
        let first = u8::from_str_radix(&mac[..2], 16).unwrap();
        assert_eq!(first & 0x03, 0x02);
        assert_eq!(mac.len(), 17);
    }
}
