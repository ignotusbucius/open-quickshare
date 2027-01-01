//! Where the Wi-Fi-LAN receiver listens.
//!
//! By default the TCP listener binds the wildcard address. A bind list
//! (interface names and/or IPv4 addresses) scopes it: one listener per
//! selected address, re-resolved periodically so an interface that comes up
//! late, or changes address, is picked up without a restart.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::RwLock;
use std::time::Duration;

use get_if_addrs::{IfAddr, Interface, get_if_addrs};
use once_cell::sync::Lazy;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const INNER_NAME: &str = "Listeners";

/// How often the bind list is re-resolved against the live interfaces.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindTarget {
    /// A literal IPv4 address; listened on only while an interface holds it.
    Addr(Ipv4Addr),
    /// Every IPv4 address of the named interface.
    Iface(String),
}

/// `None` = wildcard (the default). `Some(list)` = listen only on what the
/// list resolves to -- possibly nothing, never the wildcard.
static BIND_TARGETS: Lazy<RwLock<Option<Vec<BindTarget>>>> = Lazy::new(|| RwLock::new(None));

/// Parse a user-supplied bind list. Empty, or containing `0.0.0.0` / `*`,
/// means wildcard. Anything that isn't an IP address is an interface name.
/// IPv6 entries are dropped (the receiver is IPv4-only) -- and a list left
/// with nothing valid stays scoped to nothing rather than widening to all.
pub fn parse_bind_spec<S: AsRef<str>>(spec: &[S]) -> Option<Vec<BindTarget>> {
    let mut targets = Vec::new();
    let mut any = false;
    for raw in spec {
        let entry = raw.as_ref().trim();
        if entry.is_empty() {
            continue;
        }
        any = true;
        if entry == "*" {
            return None;
        }
        let target = match entry.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) if ip.is_unspecified() => return None,
            Ok(std::net::IpAddr::V4(ip)) => BindTarget::Addr(ip),
            Ok(std::net::IpAddr::V6(_)) => {
                warn!(
                    "{INNER_NAME}: ignoring IPv6 bind entry {entry:?} (the receiver is IPv4-only)"
                );
                continue;
            }
            Err(_) => BindTarget::Iface(entry.to_string()),
        };
        if !targets.contains(&target) {
            targets.push(target);
        }
    }

    any.then_some(targets)
}

pub fn set_bind_spec<S: AsRef<str>>(spec: &[S]) {
    let targets = parse_bind_spec(spec);
    match &targets {
        None => debug!("{INNER_NAME}: listening on all interfaces"),
        Some(t) if t.is_empty() => {
            error!("{INNER_NAME}: the bind list has no usable entry; not listening anywhere")
        }
        Some(t) => info!("{INNER_NAME}: listening only on {t:?}"),
    }
    *BIND_TARGETS.write().unwrap() = targets;
}

pub fn bind_targets() -> Option<Vec<BindTarget>> {
    BIND_TARGETS.read().unwrap().clone()
}

fn resolve(targets: &[BindTarget], interfaces: &[Interface]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for ia in interfaces {
        let IfAddr::V4(v4) = &ia.addr else { continue };
        let wanted = targets.iter().any(|t| match t {
            BindTarget::Addr(ip) => *ip == v4.ip,
            BindTarget::Iface(name) => *name == ia.name,
        });
        if wanted && !out.contains(&v4.ip) {
            out.push(v4.ip);
        }
    }
    out
}

/// The addresses the receiver should be listening on right now.
/// `None` = wildcard.
pub fn listen_addrs() -> Option<Vec<Ipv4Addr>> {
    let targets = bind_targets()?;
    Some(resolve(&targets, &get_if_addrs().unwrap_or_default()))
}

/// Whether `ip` (one of our own addresses) accepts incoming transfers.
pub fn listens_on(ip: Ipv4Addr) -> bool {
    listen_addrs().is_none_or(|addrs| addrs.contains(&ip))
}

/// The set of bound TCP listeners, funnelled into a single `accept()`.
pub struct Listeners {
    port: u16,
    tx: mpsc::Sender<(TcpStream, SocketAddr)>,
    rx: mpsc::Receiver<(TcpStream, SocketAddr)>,
    active: HashMap<Ipv4Addr, CancellationToken>,
    // Addresses whose bind failed, so the periodic retry logs it only once.
    failed: HashSet<Ipv4Addr>,
}

impl Listeners {
    /// `port` 0 picks a free one. In wildcard mode the bind must succeed (as it
    /// always had to); in scoped mode addresses that can't be bound yet are
    /// retried by `refresh`.
    pub async fn bind(port: u16) -> Result<Self, anyhow::Error> {
        let (tx, rx) = mpsc::channel(16);
        let mut this = Self {
            port,
            tx,
            rx,
            active: HashMap::new(),
            failed: HashSet::new(),
        };

        match listen_addrs() {
            None => {
                let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await?;
                this.port = listener.local_addr()?.port();
                this.spawn(Ipv4Addr::UNSPECIFIED, listener);
            }
            Some(addrs) => {
                if this.port == 0 {
                    // Every selected address shares one port (mDNS advertises
                    // a single one), so settle it before binding any of them.
                    let first = addrs.first().copied().unwrap_or(Ipv4Addr::LOCALHOST);
                    let probe = match TcpListener::bind((first, 0)).await {
                        Ok(l) => l,
                        Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?,
                    };
                    this.port = probe.local_addr()?.port();
                }
                this.refresh().await;
                if this.active.is_empty() {
                    warn!(
                        "{INNER_NAME}: nothing in the bind list is available yet; \
                         will listen as soon as it is"
                    );
                }
            }
        }

        Ok(this)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Reconcile the bound listeners with what the bind list resolves to now:
    /// drop the ones whose address went away, bind the new ones, and rebind
    /// any whose accept loop died.
    pub async fn refresh(&mut self) {
        let wanted = listen_addrs().unwrap_or_else(|| vec![Ipv4Addr::UNSPECIFIED]);

        self.active.retain(|ip, ctk| {
            if ctk.is_cancelled() {
                return false;
            }
            if !wanted.contains(ip) {
                info!("{INNER_NAME}: no longer listening on {ip}:{}", self.port);
                ctk.cancel();
                return false;
            }
            true
        });
        self.failed.retain(|ip| wanted.contains(ip));

        for ip in wanted {
            if self.active.contains_key(&ip) {
                continue;
            }
            match TcpListener::bind((ip, self.port)).await {
                Ok(listener) => {
                    self.failed.remove(&ip);
                    self.spawn(ip, listener);
                }
                Err(e) => {
                    if self.failed.insert(ip) {
                        error!("{INNER_NAME}: can't listen on {ip}:{}: {e}", self.port);
                    }
                }
            }
        }
    }

    fn spawn(&mut self, ip: Ipv4Addr, listener: TcpListener) {
        info!("{INNER_NAME}: listening on {ip}:{}", self.port);
        let ctk = CancellationToken::new();
        self.active.insert(ip, ctk.clone());
        let tx = self.tx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctk.cancelled() => break,
                    r = listener.accept() => match r {
                        Ok(conn) => {
                            if tx.send(conn).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            // Marks this listener dead; `refresh` rebinds it.
                            error!("{INNER_NAME}: error accepting on {ip}: {e}");
                            ctk.cancel();
                            break;
                        }
                    }
                }
            }
        });
    }

    pub async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        // `self.tx` keeps the channel open, so this never yields `None`.
        match self.rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        for ctk in self.active.values() {
            ctk.cancel();
        }
    }
}

/// For tests that change the bind list, which is process-global, or that need it
/// to stay as it is.
#[cfg(test)]
pub(crate) static BIND_LIST: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_spec() {
        assert_eq!(parse_bind_spec::<&str>(&[]), None);
        assert_eq!(parse_bind_spec(&["", "  "]), None);
        assert_eq!(parse_bind_spec(&["0.0.0.0"]), None);
        assert_eq!(parse_bind_spec(&["wlan0", "*"]), None);
        assert_eq!(
            parse_bind_spec(&["wlan0", " 192.168.1.5 ", "wlan0"]),
            Some(vec![
                BindTarget::Iface("wlan0".into()),
                BindTarget::Addr(Ipv4Addr::new(192, 168, 1, 5)),
            ])
        );
        // An unusable list must not widen to every interface.
        assert_eq!(parse_bind_spec(&["::1"]), Some(vec![]));
    }

    #[test]
    fn resolve_targets() {
        let interfaces = get_if_addrs().unwrap();
        let Some(lo) = interfaces
            .iter()
            .find(|i| i.ip() == std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
        else {
            return;
        };

        let by_name = resolve(&[BindTarget::Iface(lo.name.clone())], &interfaces);
        assert!(by_name.contains(&Ipv4Addr::LOCALHOST));
        let by_addr = resolve(&[BindTarget::Addr(Ipv4Addr::LOCALHOST)], &interfaces);
        assert_eq!(by_addr, vec![Ipv4Addr::LOCALHOST]);
        // An address no interface holds resolves to nothing.
        let absent = resolve(
            &[BindTarget::Addr(Ipv4Addr::new(203, 0, 113, 7))],
            &interfaces,
        );
        assert!(absent.is_empty());
    }

    // The bind list is process-global, so both modes run in one test.
    #[tokio::test]
    async fn scoped_listeners_bind_only_selected_addresses() {
        let _alone = BIND_LIST.write().await;
        set_bind_spec(&["127.0.0.1"]);
        let mut listeners = Listeners::bind(0).await.unwrap();
        let port = listeners.port();
        assert_ne!(port, 0);
        assert_eq!(
            listeners.active.keys().copied().collect::<Vec<_>>(),
            vec![Ipv4Addr::LOCALHOST]
        );

        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let (_, remote) = listeners.accept().await;
        assert_eq!(remote, client.local_addr().unwrap());

        // Dropping the address from the list closes its listener.
        set_bind_spec(&["203.0.113.7"]);
        listeners.refresh().await;
        assert!(listeners.active.is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err()
        );

        // ...and it comes back when the address does.
        set_bind_spec(&["127.0.0.1"]);
        listeners.refresh().await;
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
        );

        set_bind_spec::<&str>(&[]);
    }
}
