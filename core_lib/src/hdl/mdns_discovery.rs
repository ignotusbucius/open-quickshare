use std::collections::HashMap;

use mdns_sd::{ServiceDaemon, ServiceEvent};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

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

                                    let ip_hash = info.get_addresses_v4();
                                    if ip_hash.is_empty() {
                                        continue;
                                    }

                                    let ip = match ip_hash.iter().next() {
                                        Some(i) => i,
                                        None => continue,
                                    };

                                    // Check that the IP is not a "self IP"
                                    if !is_not_self_ip(ip) {
                                        continue;
                                    }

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

                                    let ip_port = format!("{ip}:{port}");
                                    let fullname = info.get_fullname().to_string();
                                    if TcpStream::connect(&ip_port).await.is_ok() {
                                        let ei = EndpointInfo {
                                            fullname,
                                            id: ip_port,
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

/// What to send for a resolved service. A device that restarted without a
/// goodbye (a crash) comes back under the same name but on another port: its
/// old address has to go first, as no `ServiceRemoved` will follow for it.
fn announce(
    cache: &mut HashMap<String, EndpointInfo>,
    ei: EndpointInfo,
) -> impl Iterator<Item = EndpointInfo> + use<> {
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

    #[test]
    fn a_device_back_on_another_port_replaces_its_old_address() {
        let mut cache = HashMap::new();
        let mut resolve = |id: &str| -> Vec<_> {
            let ei = EndpointInfo {
                fullname: "pc._FC9F5ED42C8A._tcp.local.".into(),
                id: id.into(),
                present: Some(true),
                ..Default::default()
            };
            announce(&mut cache, ei)
                .map(|ei| (ei.id, ei.present.is_some()))
                .collect()
        };
        let old = || "192.168.1.2:1000".to_string();
        let new = || "192.168.1.2:2000".to_string();

        assert_eq!(resolve(&old()), [(old(), true)]);
        assert_eq!(resolve(&old()), [(old(), true)]);
        assert_eq!(resolve(&new()), [(old(), false), (new(), true)]);
        let left: Vec<_> = cache.into_values().map(|ei| removal(ei).id).collect();
        assert_eq!(left, [new()]);
    }
}
