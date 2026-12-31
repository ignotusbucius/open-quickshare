//! Hosting a Wi-Fi network for the send-side bandwidth upgrade (dynamic role
//! switch): when the phone and PC share no LAN, the phone asks the *sender* to
//! host the upgraded medium — exactly what Quick Share for Windows does. We
//! bring up a NetworkManager hotspot (`shared` mode gives us DHCP/NAT at the
//! gateway address), hand its credentials to the phone over the BLE channel,
//! and tear it down when the transfer ends.
use std::net::Ipv4Addr;
use std::time::Duration;

use rand::RngExt;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

use crate::hdl::{Link, Owner, RadioLease};

const CON_NAME: &str = "packet-qs-hotspot";
/// Fixed listener port on the hotspot, so a firewall rule can be added once:
/// `sudo firewall-cmd --zone=nm-shared --add-port=61812/tcp`
pub const HOTSPOT_TCP_PORT: u16 = 61812;

/// A live hotspot; dropping it tears the network down and returns to the
/// previous one.
pub struct HotspotGuard {
    pub ssid: String,
    pub password: String,
    pub gateway: Ipv4Addr,
    pub frequency: i32,
    _link: Link,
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
/// Never what to go back to after a transfer.
const OWN_PROFILES: [&str; 2] = [CON_NAME, JOIN_CON_NAME];

/// A temporary membership of a peer-hosted network (the phone's Wi-Fi Direct
/// group / hotspot); dropping it leaves that network and restores the previous
/// Wi-Fi connection.
#[derive(Debug)]
pub struct JoinGuard {
    /// The interface that is on the peer's network.
    pub ifname: String,
    _link: Link,
}

/// Joins a peer-hosted Wi-Fi network (the phone's Wi-Fi Direct group appears
/// as a WPA2 AP) and waits for an address. Takes the Wi-Fi interface off its
/// current network for the duration; the guard restores it on drop.
pub async fn join_wifi(
    lease: RadioLease,
    ssid: &str,
    password: &str,
) -> Result<JoinGuard, anyhow::Error> {
    let (mut owner, link, ready) = lease.split();
    let (ssid, password) = (ssid.to_owned(), password.to_owned());
    tokio::spawn(async move {
        let joined = join(&mut owner, &ssid, &password).await;
        owner.hold(joined).await;
        info!("Join: left '{ssid}'");
    });
    Ok(JoinGuard {
        ifname: ready.await??,
        _link: link,
    })
}

async fn join(
    owner: &mut Owner<String>,
    ssid: &str,
    password: &str,
) -> Result<String, anyhow::Error> {
    owner.prepare(JOIN_CON_NAME, &OWN_PROFILES).await?;
    let ifname = owner.ifname.clone();

    // Create a profile directly instead of `device wifi connect`: the latter
    // checks NetworkManager's cached scan list and fails with "No network with
    // SSID ... found" even with `hidden yes` when a freshly spawned phone AP
    // hasn't landed in a scan yet (and rapid `rescan` calls get rejected by
    // wpa_supplicant). Adding a hidden=yes profile hands `scan_ssid=1` straight
    // to wpa_supplicant so it actively probes and associates immediately.
    owner
        .change(&[
            "nmcli",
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
            // The phone just gave us the address; asking the network whether
            // somebody else has it costs up to 200 ms.
            "ipv4.dad-timeout",
            "0",
        ])
        .await?;

    // The phone's AP beacon can lag the BLE offer by a fraction of a second;
    // retry activation once if the first attempt misses it.
    let up = ["nmcli", "--wait", "0", "connection", "up", JOIN_CON_NAME];
    if let Err(e) = owner.activate(&up).await {
        debug!("Join: attempt 1 to activate '{ssid}' failed: {e}");
        owner
            .unless_let_go(tokio::time::sleep(Duration::from_millis(600)))
            .await?;
        owner
            .activate(&up)
            .await
            .map_err(|e| anyhow::anyhow!("couldn't join '{ssid}': {e}"))?;
    }

    // Log the Wi-Fi link rate, without holding the transfer up for it.
    let link = owner.command(&["iw", "dev", &ifname, "link"]);
    let ssid = ssid.to_owned();
    tokio::spawn(async move {
        let link = link.await.unwrap_or_default();
        let link: Vec<_> = link
            .lines()
            .filter(|l| l.contains("freq:") || l.contains("signal:") || l.contains("bitrate:"))
            .map(str::trim)
            .collect();
        info!("Join: on '{ssid}' ({})", link.join(", "));
    });
    Ok(ifname)
}

/// How long the peer's listener gets to answer: it may lag DHCP by a moment.
const HOST_CONNECT_LIMIT: Duration = Duration::from_secs(15);

/// Connect to the peer over the network it hosts, which `ifname` has joined.
pub(crate) async fn connect_to_host(
    gateway: Ipv4Addr,
    port: u16,
    ifname: &str,
) -> Result<TcpStream, anyhow::Error> {
    connect_within(HOST_CONNECT_LIMIT, gateway, port, ifname).await
}

async fn connect_within(
    limit: Duration,
    gateway: Ipv4Addr,
    port: u16,
    ifname: &str,
) -> Result<TcpStream, anyhow::Error> {
    let deadline = Instant::now() + limit;
    let mut bind = true;
    loop {
        let socket = TcpSocket::new_v4()?;
        // A wired network or a VPN with an overlapping subnet must not take
        // the connection.
        if bind && let Err(e) = socket.bind_device(Some(ifname.as_bytes())) {
            // Anything else means that the interface is gone, and the peer's
            // network with it.
            if e.raw_os_error() != Some(libc::EPERM) {
                anyhow::bail!("can't connect over {ifname}: {e}");
            }
            // Kernels before 5.7 want root for this.
            warn!("Join: can't bind the connection to {ifname}: {e}");
            bind = false;
        }
        let attempt = Instant::now() + Duration::from_secs(1);
        let connect = socket.connect((gateway, port).into());
        let error = match tokio::time::timeout_at(attempt.min(deadline), connect).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "no answer".to_owned(),
        };
        if Instant::now() + Duration::from_millis(100) >= deadline {
            anyhow::bail!("couldn't reach {gateway}:{port}: {error}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// What a peer needs to join our hotspot.
struct Hotspot {
    ssid: String,
    password: String,
    gateway: Ipv4Addr,
    frequency: i32,
}

/// Brings up a WPA2 hotspot on the Wi-Fi interface and returns its live
/// credentials. Single-channel radios are taken off their current network for
/// the duration.
pub async fn start_hotspot(lease: RadioLease) -> Result<HotspotGuard, anyhow::Error> {
    let (mut owner, link, ready) = lease.split();
    tokio::spawn(async move {
        let hotspot = host(&mut owner).await;
        owner.hold(hotspot).await;
        info!("Hotspot: torn down");
    });
    let Hotspot {
        ssid,
        password,
        gateway,
        frequency,
    } = ready.await??;
    Ok(HotspotGuard {
        ssid,
        password,
        gateway,
        frequency,
        _link: link,
    })
}

fn random_alphanumeric(len: usize) -> String {
    let mut rng = rand::rng();
    (0..len)
        .map(|_| rng.sample(rand::distr::Alphanumeric) as char)
        .collect()
}

/// P2P-style name; the phone treats it as the group to join. Never the same
/// twice: nmcli would take a saved hotspot with that SSID, whatever its name,
/// instead of creating our profile.
fn hotspot_ssid() -> String {
    format!(
        "DIRECT-{}-packet-{}",
        random_alphanumeric(2),
        random_alphanumeric(10)
    )
}

async fn host(owner: &mut Owner<Hotspot>) -> Result<Hotspot, anyhow::Error> {
    owner.prepare(CON_NAME, &OWN_PROFILES).await?;
    let ifname = owner.ifname.clone();

    let ssid = hotspot_ssid();
    let password = random_alphanumeric(12);

    // 2.4GHz for reach and because every client supports it. Our address on
    // the hotspot is the DHCP gateway.
    let gateway = owner
        .activate(&[
            "nmcli", "--wait", "0", "device", "wifi", "hotspot", "ifname", &ifname, "con-name",
            CON_NAME, "ssid", &ssid, "band", "bg", "password", &password,
        ])
        .await?;

    // Operating frequency (MHz) for the credentials; best-effort.
    let mut frequency = 2437;
    let info = owner.command(&["iw", "dev", &ifname, "info"]);
    if let Ok(s) = owner.unless_let_go(info).await? {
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

    Ok(Hotspot {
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
    fn hotspot_names_are_valid_and_never_repeat() {
        let names: std::collections::HashSet<_> = (0..2000).map(|_| hotspot_ssid()).collect();
        assert_eq!(names.len(), 2000);
        for name in names {
            // What Android takes for a Wi-Fi Direct group: `DIRECT-xy…`.
            let id = name.strip_prefix("DIRECT-").unwrap();
            assert!(id.bytes().take(2).all(|b| b.is_ascii_alphanumeric()));
            assert!(name.len() <= 32, "{name}");
        }
    }

    #[tokio::test]
    async fn connects_to_a_listener_that_appears_late() {
        let ip = Ipv4Addr::LOCALHOST;
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let late = async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            tokio::net::TcpListener::bind((ip, port)).await.unwrap()
        };
        let (tcp, _listener) = tokio::join!(connect_to_host(ip, port, "lo"), late);
        assert_eq!(tcp.unwrap().peer_addr().unwrap(), (ip, port).into());
    }

    #[tokio::test]
    async fn does_not_connect_over_another_interface() {
        let ip = Ipv4Addr::LOCALHOST;
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(connect_to_host(ip, port, "oqs-gone0").await.is_err());
        let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept());
        assert!(accepted.await.is_err());
    }

    #[tokio::test]
    async fn gives_up_at_the_deadline() {
        let ip = Ipv4Addr::LOCALHOST;
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let start = Instant::now();
        let limit = Duration::from_millis(500);
        assert!(connect_within(limit, ip, port, "lo").await.is_err());
        assert!(start.elapsed() >= limit - Duration::from_millis(100));
        assert!(start.elapsed() < limit * 4);
    }
}
