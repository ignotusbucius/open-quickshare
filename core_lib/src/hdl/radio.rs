//! One transfer at a time on the Wi-Fi radio.
//!
//! Joining a phone's network, or hosting our own, takes the Wi-Fi interface
//! off its network under a fixed NetworkManager profile name. A second
//! transfer doing the same would delete the first one's link while it carries
//! data. So whoever changes NetworkManager holds the lease, from before the
//! first change until everything is undone again.
//!
//! Each link has a task of its own, the [`Owner`]. The transfer only holds a
//! [`Link`]; dropping that, at any point, tells the owner to clean up.
use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail};
use futures::future::BoxFuture;
use once_cell::sync::Lazy;
use tokio::process::Command;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// How long a transfer waits for a single NetworkManager command.
const COMMAND_LIMIT: Duration = Duration::from_secs(10);
/// How long an activation may take, from the request to an address.
const ACTIVATION_LIMIT: Duration = Duration::from_secs(20);
const ACTIVATION_POLL: Duration = Duration::from_millis(200);
/// How long the previous network gets to come back.
const RETURN_LIMIT: Duration = Duration::from_secs(15);
/// How long a transfer waits for the clean-up of its own failed link.
const CLEAN_UP_LIMIT: Duration = Duration::from_secs(10);
/// How long quitting waits for the clean-up.
const FREE_LIMIT: Duration = Duration::from_secs(30);

type Reply = BoxFuture<'static, Result<String, anyhow::Error>>;

#[derive(Debug, Clone, Copy, Default)]
struct Status {
    /// The service is stopping: no new lease.
    closed: bool,
    held: bool,
    /// Counts the leases, so that a late clean-up can't touch a newer one.
    turn: u64,
    /// The latest one that asked for another network. Until it does, a lease
    /// changes nothing about what the one before left to be done.
    changed: u64,
    /// Since when this machine is on its way back to its own network, and
    /// after which lease.
    returning: Option<(Instant, u64)>,
}

/// A network this machine was told to go back to, after the lease of `turn`.
struct Restore {
    turn: u64,
    since: Instant,
    ifname: String,
    uuid: String,
}

pub struct Radio {
    status: watch::Sender<Status>,
    /// The latest one, until it is done. NetworkManager only gets to it once
    /// the interface is off the network before, and shows no sign of it until
    /// then.
    restore: Mutex<Option<Restore>>,
    run: Box<dyn Fn(Vec<String>) -> Reply + Send + Sync>,
}

impl std::fmt::Debug for Radio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.status.borrow().fmt(f)
    }
}

static SHARED: Lazy<Arc<Radio>> = Lazy::new(|| Radio::new(run_command));

/// Run a command line and return what it printed.
fn run_command(line: Vec<String>) -> Reply {
    Box::pin(async move {
        let out = Command::new(&line[0]).args(&line[1..]).output().await?;
        if !out.status.success() {
            // Not the whole line: it can hold a password.
            bail!(
                "{} failed: {}",
                line[..line.len().min(5)].join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    })
}

impl Radio {
    /// The radio of this machine.
    pub fn shared() -> Arc<Self> {
        SHARED.clone()
    }

    fn new(run: impl Fn(Vec<String>) -> Reply + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            status: watch::Sender::new(Status::default()),
            restore: Mutex::new(None),
            run: Box::new(run),
        })
    }

    pub(crate) fn command(&self, line: &[&str]) -> Reply {
        (self.run)(line.iter().map(|s| s.to_string()).collect())
    }

    /// Take the radio, unless another transfer has it or the service stops.
    pub fn lease(self: &Arc<Self>) -> Option<RadioLease> {
        let mut turn = None;
        self.status.send_if_modified(|s| {
            if s.closed || s.held {
                return false;
            }
            s.held = true;
            s.turn += 1;
            turn = Some(s.turn);
            true
        });
        turn.map(|turn| RadioLease {
            radio: self.clone(),
            turn,
        })
    }

    /// Allow new leases. One that is still held keeps the radio until its
    /// clean-up is done.
    pub fn open(&self) {
        self.status.send_modify(|s| s.closed = false);
    }

    /// Refuse new leases.
    pub fn close(&self) {
        self.status.send_modify(|s| s.closed = true);
    }

    /// Wait until nobody holds the lease.
    pub async fn free(&self) {
        let _ = self.status.subscribe().wait_for(|s| !s.held).await;
    }

    /// Wait for the clean-up of a link of ours that failed. Without that, the
    /// next one of the same transfer would find the radio taken.
    pub(crate) async fn clean_up_done(&self) {
        let _ = tokio::time::timeout(CLEAN_UP_LIMIT, self.free()).await;
    }

    /// Like [`Self::free`], but gives up on a NetworkManager that hangs.
    pub async fn free_or_give_up(&self) {
        if tokio::time::timeout(FREE_LIMIT, self.free()).await.is_err() {
            warn!("Radio: NetworkManager doesn't answer; a temporary profile may be left behind");
        }
    }

    /// Wait while this machine is on its way back to its own network.
    pub async fn back_on_network(&self) {
        let mut status = self.status.subscribe();
        let Some((since, _)) = status.borrow().returning else {
            return;
        };
        let back = status.wait_for(|s| s.returning.is_none());
        let _ = tokio::time::timeout_at(since + RETURN_LIMIT, back).await;
    }

    /// The lease of `turn` is about to take the machine to another network.
    fn start_change(&self, turn: u64) {
        self.status.send_modify(|s| {
            s.changed = turn;
            s.returning = None;
        });
    }

    fn start_return(&self, turn: u64) {
        self.status.send_if_modified(|s| {
            let start = s.held && s.changed == turn && s.returning.is_none();
            if start {
                s.returning = Some((Instant::now(), turn));
            }
            start
        });
    }

    fn end_return(&self, turn: u64) {
        self.status.send_if_modified(|s| {
            let end = s.returning.is_some_and(|(_, of)| of == turn);
            if end {
                s.returning = None;
            }
            end
        });
    }

    /// The machine got back after the lease of `turn`. If it is on no network
    /// from now on, that is the user's choice.
    fn restored(&self, turn: u64) {
        let mut restore = self.restore.lock().unwrap();
        if restore.as_ref().is_some_and(|r| r.turn == turn) {
            *restore = None;
        }
    }

    /// The interface that may still be on its way back to a network, and the
    /// UUID of that.
    fn restoring(&self) -> Option<(String, String)> {
        let restore = self.restore.lock().unwrap();
        let restore = restore.as_ref()?;
        (restore.since.elapsed() < RETURN_LIMIT)
            .then(|| (restore.ifname.clone(), restore.uuid.clone()))
    }

    /// What `ifname` is connected with.
    async fn connection(&self, ifname: &str) -> Result<Option<Connection>, anyhow::Error> {
        let out = self
            .command(&[
                "nmcli",
                "-t",
                "-f",
                "GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS",
                "device",
                "show",
                ifname,
            ])
            .await?;
        Ok(parse_connection(&out))
    }
}

/// The Wi-Fi interface.
struct WifiDevice {
    ifname: String,
    /// The name and the UUID of its connection; empty without one.
    connection: String,
    uuid: String,
}

/// Finds it in what `nmcli -t -f GENERAL.DEVICE,... device show` lists for all
/// interfaces. The list of active connections wouldn't do: a VPN over Wi-Fi is
/// listed there with the same interface, and names are not unique.
fn parse_wifi_device(out: &str) -> Option<WifiDevice> {
    out.split("GENERAL.DEVICE:").skip(1).find_map(|device| {
        let value = |field: &str| {
            let value = device.lines().find_map(|l| l.strip_prefix(field));
            value.unwrap_or_default().to_owned()
        };
        (value("GENERAL.TYPE:") == "wifi").then(|| WifiDevice {
            ifname: device.lines().next().unwrap_or_default().to_owned(),
            connection: value("GENERAL.CONNECTION:"),
            uuid: value("GENERAL.CON-UUID:"),
        })
    })
}

/// A connection that is up.
struct Connection {
    name: String,
    /// Our address there; there may be an IPv6 one only.
    address: Option<Ipv4Addr>,
}

/// Reads `nmcli -t -f GENERAL.STATE,... device show` for one interface.
fn parse_connection(out: &str) -> Option<Connection> {
    let value = |field: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(field)?.split_once(':').map(|(_, v)| v))
    };
    // 100 is NM_DEVICE_STATE_ACTIVATED; the text behind it is translated.
    if value("GENERAL.STATE")?.split(' ').next() != Some("100") {
        return None;
    }
    Some(Connection {
        name: value("GENERAL.CONNECTION")?.to_owned(),
        address: value("IP4.ADDRESS")
            .and_then(|a| a.split('/').next())
            .and_then(|a| a.parse().ok()),
    })
}

/// The right to change what the Wi-Fi interface is connected to.
#[derive(Debug)]
pub struct RadioLease {
    radio: Arc<Radio>,
    turn: u64,
}

impl Drop for RadioLease {
    fn drop(&mut self) {
        self.radio.status.send_modify(|s| s.held = false);
    }
}

impl RadioLease {
    /// Split the lease into its owner, for a task of its own, and the
    /// transfer's end of it.
    #[allow(clippy::type_complexity)]
    pub(crate) fn split<T>(self) -> (Owner<T>, Link, oneshot::Receiver<Result<T, anyhow::Error>>) {
        let let_go = CancellationToken::new();
        let link = Link {
            radio: self.radio.clone(),
            turn: self.turn,
            let_go: let_go.clone(),
        };
        let (report, ready) = oneshot::channel();
        let owner = Owner {
            lease: self,
            let_go,
            report: Some(report),
            ifname: String::new(),
            prior: None,
            profile: None,
            activated: false,
        };
        (owner, link, ready)
    }
}

/// A transfer's end of a direct link. Dropping it takes the link down.
pub struct Link {
    radio: Arc<Radio>,
    turn: u64,
    let_go: CancellationToken,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Link").field(&self.turn).finish()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // Right away, so that a LAN send started next already waits.
        self.radio.start_return(self.turn);
        self.let_go.cancel();
    }
}

/// Everything that is done to NetworkManager for one link, and its undoing.
pub(crate) struct Owner<T> {
    lease: RadioLease,
    let_go: CancellationToken,
    /// Tells the transfer how it went; gone once that is done.
    report: Option<oneshot::Sender<Result<T, anyhow::Error>>>,
    pub(crate) ifname: String,
    /// The UUID of the connection to bring back afterwards.
    prior: Option<String>,
    /// The profile to delete afterwards, once it may exist.
    profile: Option<&'static str>,
    /// Whether NetworkManager was asked to take the interface off its network.
    activated: bool,
}

impl<T> Owner<T> {
    pub(crate) fn command(&self, line: &[&str]) -> Reply {
        self.lease.radio.command(line)
    }

    /// Wait for NetworkManager, however long it takes. A command is never
    /// killed: that would not withdraw the request, and the daemon could still
    /// create or activate the profile when nobody is left to remove it. Past
    /// the limit the transfer is told that the link failed, and the outcome no
    /// longer counts.
    async fn finish<R>(&mut self, work: impl Future<Output = R>) -> Result<R, anyhow::Error> {
        self.still_wanted()?;
        let mut work = pin!(work);
        if let Ok(done) = tokio::time::timeout(COMMAND_LIMIT, &mut work).await {
            return Ok(done);
        }
        self.report(Err(anyhow!(
            "NetworkManager took longer than {COMMAND_LIMIT:?}"
        )));
        work.await;
        bail!("NetworkManager answered too late")
    }

    fn still_wanted(&self) -> Result<(), anyhow::Error> {
        if self.let_go.is_cancelled() {
            bail!("the transfer is gone");
        }
        Ok(())
    }

    /// Wait for something that may be given up at any time.
    pub(crate) async fn unless_let_go<R>(
        &self,
        work: impl Future<Output = R>,
    ) -> Result<R, anyhow::Error> {
        tokio::select! {
            _ = self.let_go.cancelled() => bail!("the transfer is gone"),
            r = work => Ok(r),
        }
    }

    /// Find the Wi-Fi interface and what it is connected to, and delete what a
    /// crash may have left of `profile`.
    pub(crate) async fn prepare(
        &mut self,
        profile: &'static str,
        own_profiles: &[&str],
    ) -> Result<(), anyhow::Error> {
        // Asked first: it is forgotten once the interface is back, which can
        // happen right after the look at the interface.
        let restoring = self.lease.radio.restoring();
        let look_up = futures::future::join(
            self.command(&[
                "nmcli",
                "-t",
                "-f",
                "GENERAL.DEVICE,GENERAL.TYPE,GENERAL.CONNECTION,GENERAL.CON-UUID",
                "device",
                "show",
            ]),
            self.command(&["nmcli", "connection", "delete", profile]),
        );
        let (devices, _) = self.finish(look_up).await?;
        let wifi = parse_wifi_device(&devices?).ok_or_else(|| anyhow!("no Wi-Fi interface"))?;
        self.ifname = wifi.ifname;
        self.prior = Some(wifi.uuid)
            .filter(|uuid| !uuid.is_empty() && !own_profiles.contains(&wifi.connection.as_str()))
            // The link before this one may be on its way down still.
            .or_else(|| {
                let (_, uuid) = restoring.filter(|(ifname, _)| *ifname == self.ifname)?;
                Some(uuid)
            });
        self.profile = Some(profile);
        Ok(())
    }

    fn active_connections(&self) -> Reply {
        self.command(&[
            "nmcli",
            "-t",
            "-f",
            "NAME,DEVICE",
            "connection",
            "show",
            "--active",
        ])
    }

    /// Run a command that sets the link up.
    pub(crate) async fn change(&mut self, line: &[&str]) -> Result<(), anyhow::Error> {
        let reply = self.command(line);
        self.finish(reply).await?.map(drop)
    }

    /// Run a command that takes the interface off its network, and wait until
    /// it is connected with our profile. Returns our address there.
    pub(crate) async fn activate(&mut self, line: &[&str]) -> Result<Ipv4Addr, anyhow::Error> {
        self.still_wanted()?;
        self.activated = true;
        self.lease.radio.start_change(self.lease.turn);
        self.change(line).await?;
        let up = tokio::time::timeout(ACTIVATION_LIMIT, self.wait_connected());
        self.unless_let_go(up)
            .await?
            .map_err(|_| anyhow!("no connection within {ACTIVATION_LIMIT:?}"))?
    }

    async fn wait_connected(&self) -> Result<Ipv4Addr, anyhow::Error> {
        let profile = self.profile.unwrap_or_default();
        let ours = format!("{profile}:");
        loop {
            // The address alone would do for the network we are leaving, too.
            if let Ok(Some(c)) = self.lease.radio.connection(&self.ifname).await
                && c.name == profile
                && let Some(address) = c.address
            {
                return Ok(address);
            }
            // NetworkManager lists an activation from the moment it accepts
            // it; one that is no longer listed has failed.
            if let Ok(active) = self.active_connections().await
                && !active.lines().any(|l| l.starts_with(&ours))
            {
                bail!("NetworkManager gave up on the connection");
            }
            tokio::time::sleep(ACTIVATION_POLL).await;
        }
    }

    fn report(&mut self, result: Result<T, anyhow::Error>) {
        if let Some(report) = self.report.take() {
            let _ = report.send(result);
        }
    }

    /// Hand the link to the transfer, keep it up until the transfer lets go of
    /// it, and undo everything.
    pub(crate) async fn hold(mut self, link: Result<T, anyhow::Error>) {
        let up = link.is_ok();
        self.report(link);
        if up {
            self.let_go.cancelled().await;
        }

        let (radio, turn) = (self.lease.radio.clone(), self.lease.turn);
        radio.start_return(turn);
        let mut prior = self.prior.take().filter(|_| self.activated);
        let ifname = std::mem::take(&mut self.ifname);
        if let Some(profile) = self.profile {
            // Also deactivates it.
            let _ = self
                .command(&["nmcli", "connection", "delete", profile])
                .await;
        }
        // Connected with another network, the interface stays there: the user
        // picked it since, or the activation was refused and it never left.
        // One it is about to leave no longer counts as connected. Asked last,
        // as deleting can take a while.
        if prior.is_some()
            && let Ok(Some(c)) = radio.connection(&ifname).await
            && self.profile != Some(c.name.as_str())
        {
            prior = None;
        }
        if let Some(prior) = &prior {
            let up = [
                "nmcli",
                "--wait",
                "0",
                "connection",
                "up",
                "uuid",
                prior,
                "ifname",
                &ifname,
            ];
            if let Err(e) = self.command(&up).await {
                warn!("Radio: couldn't go back to the previous network: {e}");
            }
            *radio.restore.lock().unwrap() = Some(Restore {
                turn,
                since: Instant::now(),
                ifname: ifname.clone(),
                uuid: prior.clone(),
            });
        }
        let profile = self.profile;
        drop(self); // the lease: what follows only watches

        if prior.is_some() {
            // Back means that a send can go out, which takes an address.
            let back = async || match radio.connection(&ifname).await {
                Ok(Some(c)) if profile != Some(c.name.as_str()) => {
                    radio.restored(turn);
                    c.address.is_some()
                }
                _ => false,
            };
            // For as long as the next link may still go by `restore`. A send
            // that waits has a limit of its own.
            let _ = tokio::time::timeout(RETURN_LIMIT, async {
                while !back().await {
                    tokio::time::sleep(ACTIVATION_POLL).await;
                }
            })
            .await;
        }
        radio.end_return(turn);
    }
}

/// A NetworkManager for tests, on the loopback interface.
#[cfg(test)]
pub(crate) mod testing {
    use std::collections::HashSet;

    use super::*;

    pub(crate) struct State {
        pub calls: Vec<String>,
        pub profiles: HashSet<String>,
        /// The connection the interface has, or is getting.
        pub active: Option<String>,
        /// When it is connected.
        pub connected_at: Instant,
        /// The connection before, which the interface has until then.
        leaving: Option<(String, Instant)>,
        /// How long the interface stays on a network whose profile is deleted.
        pub deactivation: Duration,
        /// How long an activation takes.
        pub activation: Duration,
        /// How many activations of our own fail before one works.
        pub failed_activations: u8,
        /// Commands with this text in them take that long.
        pub slow: Vec<(&'static str, Duration)>,
        /// Commands with this text in them fail.
        pub failing: Vec<&'static str>,
        pub address: String,
    }

    #[derive(Clone)]
    pub(crate) struct FakeNm(pub Arc<Mutex<State>>);

    impl FakeNm {
        pub fn new() -> (Self, Arc<Radio>) {
            let nm = Self(Arc::new(Mutex::new(State {
                calls: Vec::new(),
                profiles: HashSet::from(["Home".to_owned()]),
                active: Some("Home".to_owned()),
                connected_at: Instant::now(),
                leaving: None,
                deactivation: Duration::ZERO,
                activation: Duration::ZERO,
                failed_activations: 0,
                slow: Vec::new(),
                failing: Vec::new(),
                address: "127.0.0.1".to_owned(),
            })));
            let fake = nm.clone();
            let radio = Radio::new(move |line| {
                let fake = fake.clone();
                Box::pin(async move { fake.run(line).await })
            });
            (nm, radio)
        }

        pub fn set(&self, change: impl FnOnce(&mut State)) {
            change(&mut self.0.lock().unwrap());
        }

        /// How many commands had this text in them.
        pub fn count(&self, text: &str) -> usize {
            let state = self.0.lock().unwrap();
            state.calls.iter().filter(|c| c.contains(text)).count()
        }

        pub fn active(&self) -> Option<String> {
            self.0.lock().unwrap().active.clone()
        }

        pub fn has_profile(&self, name: &str) -> bool {
            self.0.lock().unwrap().profiles.contains(name)
        }

        async fn run(&self, line: Vec<String>) -> Result<String, anyhow::Error> {
            let text = line.join(" ");
            let (delay, fails) = {
                let mut s = self.0.lock().unwrap();
                s.calls.push(text.clone());
                let slow = s.slow.iter().find(|(part, _)| text.contains(part));
                (
                    slow.map(|(_, d)| *d),
                    s.failing.iter().any(|part| text.contains(part)),
                )
            };
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            if fails {
                bail!("the test wants this to fail");
            }

            let s = &mut *self.0.lock().unwrap();
            let last = line.last().cloned().unwrap_or_default();
            let named = |flag: &str| {
                let at = line.iter().position(|a| a == flag).unwrap();
                line[at + 1].clone()
            };
            let activate = |s: &mut State, name: String| {
                let now = Instant::now();
                let start = if let Some(old) = s.active.take() {
                    // NetworkManager takes a while to let go of the old one, if
                    // it got as far as that.
                    if now >= s.connected_at {
                        s.leaving = Some((old, now + s.activation / 2));
                    }
                    now
                } else {
                    // Waits until the deleted one is down.
                    s.leaving.as_ref().map_or(now, |(_, at)| now.max(*at))
                };
                s.connected_at = start + s.activation;
                if name != "Home" && s.failed_activations > 0 {
                    s.failed_activations -= 1;
                    s.active = None;
                } else {
                    s.active = Some(name);
                }
            };
            let left = s.leaving.as_ref().filter(|(_, at)| Instant::now() < *at);
            let left = left.map(|(old, _)| old.clone());
            Ok(if text.ends_with("device show") {
                // Not what it is told to connect to next.
                let name = left.or(s.active.clone());
                let uuid = name.as_ref().map(|a| format!("{a}-uuid"));
                let name = name.unwrap_or_default();
                format!(
                    "GENERAL.DEVICE:eth0\nGENERAL.TYPE:ethernet\nGENERAL.CONNECTION:Wired\n\
                     GENERAL.CON-UUID:Wired-uuid\n\nGENERAL.DEVICE:lo\nGENERAL.TYPE:wifi\n\
                     GENERAL.CONNECTION:{name}\nGENERAL.CON-UUID:{}\n",
                    uuid.unwrap_or_default()
                )
            } else if text.ends_with("connection show --active") {
                let ours = s.active.as_ref().map(|a| format!("{a}:lo\n"));
                format!("Wired:eth0\n{}", ours.unwrap_or_default())
            } else if text.contains("connection delete") {
                if s.active.as_ref() == Some(&last) {
                    s.active = None;
                    // It may not even have got to it yet.
                    if left.is_none() {
                        s.leaving = Some((last.clone(), Instant::now() + s.deactivation));
                    }
                }
                if !s.profiles.remove(&last) {
                    bail!("unknown connection");
                }
                String::new()
            } else if text.contains("connection add") {
                s.profiles.insert(named("con-name"));
                String::new()
            } else if text.contains("connection up") {
                let name = if text.contains("connection up uuid") {
                    named("uuid").trim_end_matches("-uuid").to_owned()
                } else {
                    last
                };
                if !s.profiles.contains(&name) {
                    bail!("unknown connection");
                }
                activate(s, name);
                String::new()
            } else if text.contains("device wifi hotspot") {
                let name = named("con-name");
                s.profiles.insert(name.clone());
                activate(s, name);
                String::new()
            } else if text.contains("device show") {
                match left.as_ref().or(s.active.as_ref()) {
                    // From the moment it is told to, with all it had.
                    Some(name) if left.is_some() => format!(
                        "GENERAL.STATE:110 (deactivating)\nGENERAL.CONNECTION:{name}\n\
                         IP4.ADDRESS[1]:192.168.1.5/24\n"
                    ),
                    Some(name) if Instant::now() >= s.connected_at => format!(
                        "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{name}\n\
                         IP4.ADDRESS[1]:{}/8\n",
                        s.address
                    ),
                    Some(name) => {
                        format!("GENERAL.STATE:70 (connecting)\nGENERAL.CONNECTION:{name}\n")
                    }
                    None => "GENERAL.STATE:30 (disconnected)\nGENERAL.CONNECTION:\n".to_owned(),
                }
            } else {
                String::new() // iw
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeNm;
    use super::*;
    use crate::hdl::{join_wifi, start_hotspot};

    const JOIN: &str = "packet-qs-join";
    const HOTSPOT: &str = "packet-qs-hotspot";

    #[test]
    fn reads_the_state_of_an_interface() {
        let show = "GENERAL.STATE:100 (verbunden)\nGENERAL.CONNECTION:my:net\n\
                    IP4.ADDRESS[1]:10.42.0.1/24\nIP4.ADDRESS[2]:10.43.0.1/24\n";
        let c = parse_connection(show).unwrap();
        assert_eq!(c.name, "my:net");
        assert_eq!(c.address, Some(Ipv4Addr::new(10, 42, 0, 1)));
        let c = parse_connection(&show.replace("IP4", "IP6")).unwrap();
        assert_eq!((&*c.name, c.address), ("my:net", None));
        let connecting = show.replace("100", "70");
        assert!(parse_connection(&connecting).is_none());
    }

    #[test]
    fn finds_the_wifi_connection_itself() {
        // A VPN runs over the Wi-Fi, whose name has the separator in it.
        let show = "GENERAL.DEVICE:tun0\nGENERAL.TYPE:tun\nGENERAL.CONNECTION:Work\n\
                    GENERAL.CON-UUID:1111\n\nGENERAL.DEVICE:wlp2s0\nGENERAL.TYPE:wifi\n\
                    GENERAL.CONNECTION:Lab:5G\nGENERAL.CON-UUID:2222\n\n\
                    GENERAL.DEVICE:p2p-dev-wlp2s0\nGENERAL.TYPE:wifi-p2p\n\
                    GENERAL.CONNECTION:\nGENERAL.CON-UUID:\n";
        let wifi = parse_wifi_device(show).unwrap();
        assert_eq!(wifi.ifname, "wlp2s0");
        assert_eq!((&*wifi.connection, &*wifi.uuid), ("Lab:5G", "2222"));

        let idle = show.replace("Lab:5G", "").replace("2222", "");
        assert_eq!(parse_wifi_device(&idle).unwrap().uuid, "");
        assert!(parse_wifi_device(&show.replace(":wifi\n", ":ethernet\n")).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn goes_back_to_the_same_profile_on_the_same_interface() {
        let (nm, radio) = FakeNm::new();
        drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
        radio.free().await;
        assert_eq!(nm.count("connection up uuid Home-uuid ifname lo"), 1);
        assert_eq!(nm.active().as_deref(), Some("Home"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_picked_during_the_link_stays() {
        // The one from before, or another, with or without an IPv4 address.
        for (picked, address) in [("Home", "127.0.0.1"), ("Cafe", "127.0.0.1"), ("Cafe", "")] {
            let (nm, radio) = FakeNm::new();
            let guard = start_hotspot(radio.lease().unwrap()).await.unwrap();
            nm.set(|s| {
                s.profiles.insert(picked.to_owned());
                s.active = Some(picked.to_owned());
                s.address = address.to_owned();
            });
            drop(guard);
            radio.free().await;
            assert_eq!(nm.count("connection up"), 0);
            assert_eq!(nm.active().as_deref(), Some(picked));
            assert!(!nm.has_profile(HOTSPOT));

            // Nothing holds up the next send, and the next link returns here.
            let start = Instant::now();
            radio.back_on_network().await;
            assert_eq!(start.elapsed(), Duration::ZERO);
            nm.set(|s| s.address = "127.0.0.1".to_owned());
            drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
            radio.free().await;
            assert_eq!(nm.active().as_deref(), Some(picked));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_given_up_while_leaving_the_network_goes_back() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.activation = Duration::from_secs(6));
        // The interface is on its way off Home, but not there yet.
        let host = start_hotspot(radio.lease().unwrap());
        let limit = Duration::from_secs(1);
        assert!(tokio::time::timeout(limit, host).await.is_err());
        radio.free().await;
        assert_eq!(nm.count("connection up uuid Home-uuid"), 1);
        assert_eq!(nm.active().as_deref(), Some("Home"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_link_does_not_interrupt_a_network_that_is_back() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| {
            s.failed_activations = 1;
            s.slow = vec![("connection delete", Duration::from_secs(4))];
        });
        assert!(start_hotspot(radio.lease().unwrap()).await.is_err());
        assert!(nm.has_profile(HOTSPOT));
        nm.set(|s| s.active = Some("Home".to_owned()));
        radio.free().await;
        assert!(!nm.has_profile(HOTSPOT));
        assert_eq!(nm.count("connection up"), 0);
        assert_eq!(nm.active().as_deref(), Some("Home"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_picked_during_the_clean_up_stays() {
        let (nm, radio) = FakeNm::new();
        let guard = start_hotspot(radio.lease().unwrap()).await.unwrap();
        nm.set(|s| s.slow = vec![("connection delete", Duration::from_secs(4))]);
        drop(guard);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(nm.has_profile(HOTSPOT));
        nm.set(|s| {
            s.profiles.insert("Cafe".to_owned());
            s.active = Some("Cafe".to_owned());
        });
        radio.free().await;
        assert!(!nm.has_profile(HOTSPOT));
        assert_eq!(nm.active().as_deref(), Some("Cafe"));
        assert_eq!(nm.count("connection up"), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_hotspot_leaves_the_network_alone() {
        // The second one has no IPv4 address.
        for address in ["127.0.0.1", ""] {
            let (nm, radio) = FakeNm::new();
            nm.set(|s| {
                s.failing = vec!["device wifi hotspot"];
                s.address = address.to_owned();
            });
            assert!(start_hotspot(radio.lease().unwrap()).await.is_err());
            radio.free().await;
            assert_eq!(nm.count("connection up"), 0);
            assert_eq!(nm.active().as_deref(), Some("Home"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lease_that_changes_nothing_does_not_end_the_return() {
        let (nm, radio) = FakeNm::new();
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret");
        let guard = guard.await.unwrap();
        nm.set(|s| {
            s.activation = Duration::from_secs(4);
            s.slow = vec![("GENERAL.TYPE", Duration::from_secs(1))];
        });
        let start = Instant::now();
        drop(guard);
        radio.free().await;
        // Taken to ask the peer to host, and for a link given up at once.
        drop(radio.lease().unwrap());
        let join = join_wifi(radio.lease().unwrap(), "phone", "secret");
        let limit = Duration::from_millis(500);
        assert!(tokio::time::timeout(limit, join).await.is_err());
        radio.free().await;
        radio.back_on_network().await;
        assert!(start.elapsed() >= Duration::from_secs(4));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_right_after_another_still_goes_back() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.deactivation = Duration::from_secs(3));
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret");
        drop(guard.await.unwrap());
        radio.free().await;
        // The interface is still on the phone's network.
        drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
        radio.free().await;
        assert_eq!(nm.active().as_deref(), Some("Home"));

        // Long after that it is the user's choice to be on none.
        tokio::time::sleep(RETURN_LIMIT).await;
        nm.set(|s| s.active = None);
        drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
        radio.free().await;
        assert_eq!(nm.active(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_return_that_ends_during_the_next_look_up_is_not_lost() {
        let (nm, radio) = FakeNm::new();
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret");
        let guard = guard.await.unwrap();
        nm.set(|s| {
            s.deactivation = Duration::from_secs(3);
            s.slow = vec![(
                "connection delete packet-qs-hotspot",
                Duration::from_secs(4),
            )];
        });
        drop(guard);
        radio.free().await;
        // Sees the phone's network, and Home is back before it goes on.
        drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
        radio.free().await;
        assert_eq!(nm.count("connection up uuid Home-uuid"), 2);
        assert_eq!(nm.active().as_deref(), Some("Home"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_return_is_noticed_as_well() {
        let (nm, radio) = FakeNm::new();
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret");
        let guard = guard.await.unwrap();
        nm.set(|s| {
            s.activation = Duration::from_secs(3);
            s.slow = vec![("connection up uuid", Duration::from_secs(14))];
        });
        let start = Instant::now();
        drop(guard);
        // A send doesn't wait any longer for that.
        radio.back_on_network().await;
        assert_eq!(start.elapsed(), RETURN_LIMIT);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(nm.active().as_deref(), Some("Home"));

        // The user disconnects, and the next link follows soon after.
        nm.set(|s| {
            s.active = None;
            s.activation = Duration::ZERO;
            s.slow.clear();
        });
        drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
        radio.free().await;
        assert_eq!(nm.active(), None);
        assert_eq!(nm.count("connection up uuid"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_left_after_the_return_stays_left() {
        // The second one has no IPv4 address.
        for address in ["127.0.0.1", ""] {
            let (nm, radio) = FakeNm::new();
            let guard = join_wifi(radio.lease().unwrap(), "phone", "secret");
            let guard = guard.await.unwrap();
            nm.set(|s| s.address = address.to_owned());
            drop(guard);
            radio.free().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(nm.active().as_deref(), Some("Home"));

            // The user disconnects, and the next link follows soon after.
            nm.set(|s| {
                s.active = None;
                s.address = "127.0.0.1".to_owned();
            });
            drop(start_hotspot(radio.lease().unwrap()).await.unwrap());
            radio.free().await;
            assert_eq!(nm.active(), None);
            assert_eq!(nm.count("connection up uuid"), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_taker_is_refused_until_the_clean_up_is_done() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.slow = vec![("connection up uuid", Duration::from_secs(3))]);
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        assert_eq!(nm.active().as_deref(), Some(JOIN));
        assert!(radio.lease().is_none());

        drop(guard);
        tokio::time::sleep(Duration::from_secs(2)).await;
        // The profile is gone, the way back has not begun yet.
        assert!(!nm.has_profile(JOIN));
        assert!(radio.lease().is_none());
        radio.free().await;
        assert_eq!(nm.active().as_deref(), Some("Home"));
        assert!(radio.lease().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn our_own_profile_is_never_the_one_to_go_back_to() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| {
            s.profiles.insert(JOIN.to_owned());
            s.active = Some(JOIN.to_owned());
        });
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        drop(guard);
        radio.free().await;
        assert_eq!(nm.count("connection up packet-qs-join"), 1);
        assert_eq!(nm.active(), None);
        assert!(!nm.has_profile(JOIN));
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_radio_is_refused_until_it_opens_again() {
        let (_nm, radio) = FakeNm::new();
        let held = radio.lease().unwrap();
        radio.close();
        radio.open();
        assert!(radio.lease().is_none(), "still held");
        radio.close();
        drop(held);
        assert!(radio.lease().is_none(), "closed");
        radio.open();
        assert!(radio.lease().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn an_abandoned_join_cleans_up_before_the_lease_is_free() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.slow = vec![("connection add", Duration::from_secs(5))]);
        let join = join_wifi(radio.lease().unwrap(), "phone", "secret");
        // The transfer goes away in the middle of the command.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), join)
                .await
                .is_err()
        );
        assert!(radio.lease().is_none());
        // Quitting now waits for the command and for the clean-up.
        radio.close();
        let start = Instant::now();
        radio.free_or_give_up().await;
        assert_eq!(start.elapsed(), Duration::from_secs(4));
        assert!(!nm.has_profile(JOIN));
        assert_eq!(nm.active().as_deref(), Some("Home"));
        // The interface was never taken off its network.
        assert_eq!(nm.count("connection up"), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_create_command_fails_the_link_but_is_not_abandoned() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.slow = vec![("device wifi hotspot", Duration::from_secs(25))]);
        let start = Instant::now();
        assert!(start_hotspot(radio.lease().unwrap()).await.is_err());
        assert_eq!(start.elapsed(), COMMAND_LIMIT);
        assert!(radio.lease().is_none());
        radio.free().await;
        assert_eq!(start.elapsed(), Duration::from_secs(25));
        // The command did create the profile, and it was deleted after that.
        assert!(!nm.has_profile(HOTSPOT));
        assert_eq!(nm.active().as_deref(), Some("Home"));
    }

    #[tokio::test(start_paused = true)]
    async fn quitting_gives_up_on_a_command_that_never_returns() {
        let (nm, radio) = FakeNm::new();
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        nm.set(|s| s.slow = vec![("connection up uuid", Duration::from_secs(3600))]);
        drop(guard);
        let start = Instant::now();
        radio.free_or_give_up().await;
        assert_eq!(start.elapsed(), FREE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn an_activation_that_dies_is_tried_once_more() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.failed_activations = 1);
        let start = Instant::now();
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret").await;
        assert!(guard.is_ok());
        // Noticed at once, not at the end of the activation limit.
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(guard);
        radio.free().await;

        nm.set(|s| s.failed_activations = 2);
        assert!(
            join_wifi(radio.lease().unwrap(), "phone", "secret")
                .await
                .is_err()
        );
        assert_eq!(nm.count("connection up packet-qs-join"), 4);
        // What failed does not stand in the way of the next one.
        radio.free().await;
        assert!(start_hotspot(radio.lease().unwrap()).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn the_network_we_leave_does_not_count_as_connected() {
        let (nm, radio) = FakeNm::new();
        nm.set(|s| s.activation = Duration::from_secs(7));
        let start = Instant::now();
        let hotspot = start_hotspot(radio.lease().unwrap()).await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(7));
        assert_eq!(hotspot.gateway, Ipv4Addr::LOCALHOST);
    }

    #[tokio::test(start_paused = true)]
    async fn returning_lasts_until_the_old_network_is_back() {
        let (nm, radio) = FakeNm::new();
        // Nothing to wait for: idle, or in use by another transfer.
        radio.back_on_network().await;
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        let start = Instant::now();
        radio.back_on_network().await;
        assert_eq!(start.elapsed(), Duration::ZERO);

        nm.set(|s| s.activation = Duration::from_secs(4));
        drop(guard);
        radio.back_on_network().await;
        assert!(start.elapsed() >= Duration::from_secs(4));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(nm.active().as_deref(), Some("Home"));

        // A network that doesn't come back holds a send up for 15 s only.
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        nm.set(|s| s.activation = Duration::from_secs(3600));
        drop(guard);
        let start = Instant::now();
        radio.back_on_network().await;
        assert_eq!(start.elapsed(), RETURN_LIMIT);
        nm.set(|s| s.activation = Duration::ZERO);

        // Nor does a NetworkManager that doesn't answer.
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        nm.set(|s| s.slow = vec![("connection up uuid", Duration::from_secs(20))]);
        drop(guard);
        let start = Instant::now();
        radio.back_on_network().await;
        assert_eq!(start.elapsed(), RETURN_LIMIT);
        radio.free().await;

        // A new link may start on the way back, and ends the waiting.
        nm.set(|s| {
            s.slow = Vec::new();
            s.activation = Duration::from_secs(4);
        });
        let guard = join_wifi(radio.lease().unwrap(), "phone", "secret")
            .await
            .unwrap();
        drop(guard);
        radio.free().await;
        let mut hotspot = pin!(start_hotspot(radio.lease().unwrap()));
        let limit = Duration::from_secs(1);
        assert!(tokio::time::timeout(limit, &mut hotspot).await.is_err());
        let start = Instant::now();
        radio.back_on_network().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
