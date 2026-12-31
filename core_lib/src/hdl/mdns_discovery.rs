use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use futures::future::select_ok;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use super::mdns::shut_down;
use crate::DeviceType;
use crate::utils::{is_not_self_ip, parse_mdns_endpoint_info};

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct EndpointInfo {
    pub fullname: String,
    pub id: String,
    pub name: Option<String>,
    pub ip: Option<String>,
    pub port: Option<String>,
    pub rtype: Option<DeviceType>,
    pub present: Option<bool>,
    /// Set for a recipient discovered over BLE (a phone on its receive screen).
    /// `ble_addr` is the peer's current LE address; `ble_psm` its L2CAP PSM.
    /// Both rotate, so the send path re-scans by name before dialing — these are
    /// a hint and the marker that this endpoint is reachable over BLE.
    pub ble_addr: Option<String>,
    pub ble_psm: Option<u16>,
}

pub struct MDnsDiscovery {
    daemon: ServiceDaemon,
    sender: broadcast::Sender<EndpointInfo>,
}

impl MDnsDiscovery {
    pub fn new(sender: broadcast::Sender<EndpointInfo>) -> Result<Self, anyhow::Error> {
        let daemon = ServiceDaemon::new()?;

        Ok(Self { daemon, sender })
    }

    pub async fn run(self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        let result = self.browse(ctk).await;
        shut_down(&self.daemon).await;
        result
    }

    async fn browse(&self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        info!("MDnsDiscovery: service starting");

        let service_type = "_FC9F5ED42C8A._tcp.local.";
        let receiver = self.daemon.browse(service_type)?;

        // Map with fullname as key and EndpointInfo as value
        let mut cache: HashMap<String, EndpointInfo> = HashMap::new();

        loop {
            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("MDnsDiscovery: tracker cancelled, breaking");
                    break;
                }
                r = receiver.recv_async() => {
                    match r {
                        Ok(event) => {
                            match event {
                                ServiceEvent::ServiceResolved(info) => {
                                    let port = info.get_port();

                                    // Decode the "n" text properties
                                    let n = match info.get_property("n") {
                                        Some(_n) => _n,
                                        None => continue,
                                    };

                                    // Parse the endpoint info
                                    let (dt, dn) = match parse_mdns_endpoint_info(n.val_str()) {
                                        Ok(r) => r,
                                        Err(_) => continue
                                    };

                                    let fullname = info.get_fullname().to_string();
                                    if let Some(ei) = withdraw_moved(&mut cache, &fullname, port) {
                                        let _ = self.sender.send(ei);
                                    }
                                    let ips = info
                                        .get_addresses_v4()
                                        .into_iter()
                                        .filter(|ip| is_not_self_ip(ip))
                                        .copied();
                                    let probe = ctk.run_until_cancelled(reachable(ips, port));
                                    if let Some(ip) = probe.await.flatten() {
                                        let ei = EndpointInfo {
                                            fullname,
                                            id: format!("{ip}:{port}"),
                                            name: Some(dn),
                                            ip: Some(ip.to_string()),
                                            port: Some(port.to_string()),
                                            rtype: Some(dt),
                                            present: Some(true),
                                            ble_addr: None,
                                            ble_psm: None,
                                        };
                                        info!("ServiceResolved: Resolved a new service: {:?}", ei);
                                        for ei in announce(&mut cache, ei) {
                                            let _ = self.sender.send(ei);
                                        }
                                    }
                                }
                                ServiceEvent::ServiceRemoved(_, fullname) => {
                                    trace!("ServiceRemoved: checking if should remove {}", fullname);
                                    if let Some(ei) = cache.remove(&fullname) {
                                        info!("ServiceRemoved: Remove a previous service: {}", fullname);
                                        let _ = self.sender.send(removal(ei));
                                    }
                                }
                                ServiceEvent::SearchStarted(_) | ServiceEvent::SearchStopped(_) => {}
                                _ => {}
                            }
                        },
                        Err(err) => error!("MDnsDiscovery: error: {}", err),
                    }
                }
            }
        }

        Ok(())
    }
}

/// The first of a device's addresses to accept a connection. Some may be stale:
/// after a device moved to another network without a goodbye, its old address
/// is still listed for a while.
async fn reachable(ips: impl Iterator<Item = Ipv4Addr>, port: u16) -> Option<Ipv4Addr> {
    let probes: Vec<_> = ips
        .map(|ip| Box::pin(async move { TcpStream::connect((ip, port)).await.map(|_| ip) }))
        .collect();
    if probes.is_empty() {
        return None;
    }
    let first = tokio::time::timeout(Duration::from_secs(5), select_ok(probes)).await;
    Some(first.ok()?.ok()?.0)
}

/// A device that restarted without a goodbye (a crash) comes back under the same
/// name but on another port. What to send then: nobody listens on the old one
/// any more, whether or not the new one can be reached, and no `ServiceRemoved`
/// will follow for it.
fn withdraw_moved(
    cache: &mut HashMap<String, EndpointInfo>,
    fullname: &str,
    port: u16,
) -> Option<EndpointInfo> {
    let known = cache.get(fullname)?.port.as_ref()?;
    if *known == port.to_string() {
        return None;
    }
    cache.remove(fullname).map(removal)
}

/// What to send for a reachable service: if it was known under another IP
/// address, that one goes first. The address is no longer that of a device that
/// had it before, whose removal would otherwise take this one off the list.
fn announce(
    cache: &mut HashMap<String, EndpointInfo>,
    ei: EndpointInfo,
) -> impl Iterator<Item = EndpointInfo> + use<> {
    cache.retain(|name, old| old.id != ei.id || *name == ei.fullname);
    let replaced = cache
        .insert(ei.fullname.clone(), ei.clone())
        .filter(|old| old.id != ei.id)
        .map(removal);
    replaced.into_iter().chain([ei])
}

fn removal(ei: EndpointInfo) -> EndpointInfo {
    EndpointInfo {
        id: ei.id,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_stale_address_does_not_hide_the_live_one() {
        let live = Ipv4Addr::LOCALHOST;
        let stale = Ipv4Addr::new(127, 0, 0, 2);
        let listener = tokio::net::TcpListener::bind((live, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        assert_eq!(reachable([stale, live].into_iter(), port).await, Some(live));
        assert_eq!(reachable([stale].into_iter(), port).await, None);
        assert_eq!(reachable([].into_iter(), port).await, None);
    }

    #[test]
    fn a_device_back_elsewhere_replaces_its_old_address() {
        let mut cache = HashMap::new();
        let mut resolve_named = |name: &str, ip: &str, port: u16, reachable: bool| -> Vec<_> {
            let ei = EndpointInfo {
                fullname: name.into(),
                id: format!("{ip}:{port}"),
                port: Some(port.to_string()),
                present: Some(true),
                ..Default::default()
            };
            let mut sent: Vec<_> = withdraw_moved(&mut cache, name, port).into_iter().collect();
            if reachable {
                sent.extend(announce(&mut cache, ei));
            }
            let sent = sent.into_iter();
            sent.map(|ei| (ei.id, ei.present.is_some())).collect()
        };
        let sent = |id: &str, present| (id.to_string(), present);

        // Another device takes over the address of one that vanished, which
        // then comes back elsewhere.
        assert_eq!(
            resolve_named("a", "10.0.0.5", 7, true),
            [sent("10.0.0.5:7", true)]
        );
        assert_eq!(
            resolve_named("b", "10.0.0.5", 7, true),
            [sent("10.0.0.5:7", true)]
        );
        assert_eq!(
            resolve_named("a", "10.0.0.6", 8, true),
            [sent("10.0.0.6:8", true)]
        );

        let mut resolve = |ip, port, reachable| resolve_named("pc", ip, port, reachable);

        assert_eq!(resolve("10.0.0.1", 1, true), [sent("10.0.0.1:1", true)]);
        // Unchanged, or just not answering for a moment.
        assert_eq!(resolve("10.0.0.1", 1, true), [sent("10.0.0.1:1", true)]);
        assert_eq!(resolve("10.0.0.1", 1, false), []);
        // Another port, which only answers later.
        assert_eq!(resolve("10.0.0.1", 2, false), [sent("10.0.0.1:1", false)]);
        assert_eq!(resolve("10.0.0.1", 2, true), [sent("10.0.0.1:2", true)]);
        // Another IP address.
        assert_eq!(
            resolve("10.0.0.9", 2, true),
            [sent("10.0.0.1:2", false), sent("10.0.0.9:2", true)]
        );
        let mut left: Vec<_> = cache.into_values().map(|ei| ei.id).collect();
        left.sort();
        assert_eq!(left, ["10.0.0.5:7", "10.0.0.6:8", "10.0.0.9:2"]);
    }
}
