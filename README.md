<div align="center">
  <img src=".github/icon.png" alt="Open QuickShare icon" width="128">
  <h1>open-quickshare</h1>

  <p>
    <strong>Complete Quick Share for Linux — send & receive over Bluetooth LE, Wi‑Fi LAN and Wi‑Fi Direct. No shared network required.</strong>
  </p>

  <p>
    <a href="https://github.com/ignotusbucius/open-quickshare/releases"><img src="https://img.shields.io/github/v/release/ignotusbucius/open-quickshare?color=2ea44f" alt="Latest release"></a>
    <a href="https://github.com/ignotusbucius/open-quickshare/releases"><img src="https://img.shields.io/github/downloads/ignotusbucius/open-quickshare/total?color=2ea44f" alt="Downloads"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/ignotusbucius/open-quickshare" alt="License GPL-3.0"></a>
  </p>
</div>

> A complete implementation of the Quick Share
> protocol, based on [rquickshare](https://github.com/Martichou/rquickshare) by Martichou
> and the `ble-receiver` work of [martinalderson](https://github.com/martinalderson/rquickshare).
> The full git history (and therefore authorship) of both is preserved in this repository.
> Licensed GPL‑3, like the projects it builds on.

Looking for **Quick Share on Linux**, **Nearby Share for Linux**, or a way to **send files
between an Android phone and a Linux PC over Bluetooth** — no cable, no cloud, no shared
Wi‑Fi? This is that: a native Linux client for the Quick Share protocol built into every
Android phone (and Quick Share for Windows). Nothing to install on the phone — unlike
LocalSend or KDE Connect, which need their own app on both ends, open‑quickshare speaks
the phone's **built‑in** sharing. Think AirDrop, for the Android + Linux world.

<div align="center">
  <img src=".github/screenshot.png" alt="Open QuickShare for Linux — receiving files from Android over Bluetooth and Wi-Fi" width="720">
</div>

Why "complete"
--------------------------

Quick Share (Google's AirDrop equivalent) doesn't run over a single transport. Google's own
clients negotiate across a *stack* of mediums: discovery and handshake over **Bluetooth LE**,
transfers over **L2CAP**, an automatic upgrade to **Wi‑Fi LAN** when both devices share a
network — and when they don't, one device **hosts a Wi‑Fi Direct group / hotspot** that the
other joins, so large files move at Wi‑Fi speed with no router and no internet anywhere in
sight.

Most other open implementations support exactly one rung of that ladder: Wi‑Fi LAN via mDNS,
meaning both devices must already be on the same network. A few go further — see the
comparison below. This project implements the entire ladder, in **both directions**, switched
on by default, matching the behavior of Google's own clients:

```
Same network?      ──yes→  transfer over Wi‑Fi LAN (fast, as always)
      │no
      └→  connect over BLE, handshake + PIN over BLE, then:
            ├─ peer offers Wi‑Fi LAN         → take it (it knew better)
            ├─ no shared network             → one side hosts a Wi‑Fi Direct
            │                                  group / hotspot, the other joins;
            │                                  transfer at Wi‑Fi speed
            └─ Wi‑Fi radio unavailable       → small payloads over BLE;
                                               large ones fail fast with guidance
```

Failures at any rung flip to the next automatically (with retries); pure BLE is the floor, so
a transfer degrades rather than dies. Mid‑transfer channel switches are lossless: the prior
channel is fully drained (`LAST_WRITE` / `SAFE_TO_CLOSE` in both directions) before the swap.

How it compares to other implementations
--------------------------

The two Quick Share apps most Linux users know, next to this one:

| | [rquickshare](https://github.com/Martichou/rquickshare) | [Packet](https://github.com/nozwock/packet) | **open‑quickshare** |
|---|:-:|:-:|:-:|
| Send and receive on the same Wi‑Fi | ✅ | ✅ | ✅ |
| Send and receive over Bluetooth alone | ❌ | ❌ | ✅ |
| Starts on Bluetooth, moves to Wi‑Fi by itself | ❌ | ❌ | ✅ |
| Send with no shared network | ❌ | ❌ | ✅¹ |
| Receive with no shared network | ❌ | ❌ | ✅ |
| Switches channel mid‑transfer without loss | ❌ | ❌ | ✅ |
| Packages | deb, rpm, AppImage, Snap | Flatpak | deb, rpm, AppImage, Flatpak² |

¹ A phone that is connected to a *different* Wi‑Fi network is verified on Samsung only — see
Limitations.<br>
² For x86_64 and aarch64; the aarch64 packages are built and checked in CI, not yet tried on
ARM hardware.

**Other projects that go beyond Wi‑Fi.** Two other projects also transfer without a shared
network, and are worth knowing about:

- [nearby (Linux port)](https://github.com/kidfromjupiter/nearby) builds Google's own
  open‑source Nearby library for Linux and adds a Qt app, so it follows the protocol the way
  Google's clients do. It is older than this project (first builds in February 2026). Its
  README describes it as under construction ("things are buggy, builds may fail"), and it
  ships as an x86_64 AppImage with Fedora 43 and Ubuntu 24.04 as the supported
  distributions.
- [KuickShare](https://github.com/the-beper/KuickShare) is a KDE Plasma app, first released
  in October 2026 — after this project (August 2026). Its transfers without a shared
  network are marked experimental and are switched off by default.

Neither was tested here; both descriptions are taken from the projects' own READMEs as of
December 2026. open‑quickshare is one program in Rust with no Google library underneath: the
Bluetooth and no‑shared‑network transfers are on by default in every release, and the
packages run across distributions.

Compared to Google's official Quick Share
--------------------------

| Capability | Official (Windows / Android) | **open‑quickshare** |
|---|:-:|:-:|
| Runs on Linux | ❌ *(no official client exists)* | ✅ |
| Same‑network transfers (fast) | ✅ | ✅ |
| BLE discovery, handshake and PIN verification | ✅ | ✅ |
| Large files with **no shared network** (Wi‑Fi Direct / hotspot) | ✅ | ✅ |
| Small transfers over pure Bluetooth | ✅ | ✅ |
| Automatic network setup and teardown | ✅ | ✅ |
| Interop with Quick Share for **Windows** | ✅ | ✅ *(send and receive, verified)* |
| "Contacts" / "Your devices" visibility | ✅ | ❌ *(bound to Google accounts; not possible for third parties — "Everyone" mode only)* |
| Auto‑enabling the phone's Wi‑Fi radio | ✅ *(the OS does it)* | ❌ *(the phone's radio must already be on; see Limitations)* |

The protocol details were reverse‑engineered against live captures and validated against
[google/nearby](https://github.com/google/nearby) (bloom filters, advertisement layouts,
bandwidth‑upgrade frames — including the dynamic role negotiation that Quick Share for
Windows uses).

The app
--------------------------

Beyond the transport stack, the desktop app covers the everyday details:

- **Paste to share** — press <kbd>Ctrl</kbd>+<kbd>V</kbd> on the window: copied files are
  shared as‑is, copied text is written to a `.txt` and shared (same behavior as Quick Share
  for Windows). Drag‑and‑drop works too.
- **Received things are one click away** — files get an *Open folder* button and a desktop
  notification if the window isn't focused; received links render as clickable URLs; text
  has a *Copy* button.
- **Trusted devices** — tick *"Always accept from this device"* on an incoming request and
  future transfers from it are accepted automatically (manage the list in Settings).
- **Always use Wi‑Fi Direct** — a switch in Settings (Linux only, off by default) that sends
  and receives files over 1 MB over a direct link even when both devices share a network, for
  example because the router is slow or keeps devices apart. See Limitations for what it costs.
- **Transfer history** — the clock button lists past transfers with *Open folder*, *Copy*
  and *Open* for what was received; one entry or all of it can be removed, and Settings
  can turn it off.
- **Live progress** — transfer speed and time remaining on every card, a *Retry* button on
  failures, and error messages that say what actually went wrong and what to do.
- **Tray-first** — runs in the system tray, with a *Visible to nearby devices* toggle right
  in the tray menu; start on boot / start minimized / keep running on close are all
  configurable.
- **Looks right everywhere** — full dark‑mode support following the system theme, and a
  custom device name so your phone sees something nicer than a hostname.
- **In your language** — English, German, Spanish, French, Lithuanian, Polish and Brazilian
  Portuguese, following the system language or picked in Settings. The translations were
  drafted by machine and are waiting for native speakers: corrections and new languages
  are one JSON file each in `app/main/src/i18n/locales`. Error details that come from the
  protocol library are still in English.
- **Scriptable** — a small [D‑Bus interface](docs/DBUS_API.md) to read and change the
  visibility, queue files for sending and follow transfers from scripts and desktop widgets.

Requirements
--------------------------

- Linux with **BlueZ 5.x** (Bluetooth LE, L2CAP CoC) — the new capabilities are Linux‑only;
  macOS remains as upstream (Wi‑Fi LAN).
- **NetworkManager** — used to host/join Wi‑Fi Direct groups and hotspots for the
  no‑shared‑network paths (`nmcli`).
- If **firewalld** is active, add one permanent rule for receiving large files with no
  shared network. The phone normally hosts the hotspot and the PC joins it, which needs no
  rule; when the phone declines, the PC hosts instead and the sender must be able to reach it:
  `sudo firewall-cmd --zone=nm-shared --add-port=61812/tcp --permanent && sudo firewall-cmd --reload`
  (Quick Share for Windows registers the equivalent firewall exception in its installer.)

Limitations
--------------------------

- **Tested against Pixel phones** (Pixel 9 Pro, GmsCore as of Dec 2026) **and Quick Share
  for Windows** (send and receive, Windows 11). Other Android devices speak the same
  protocol and should work, but are unverified. Samsung devices ship a modified Quick Share:
  sending to one with no shared network goes over Classic Bluetooth (RFCOMM), contributed
  and tested on a Galaxy S24 Ultra — not yet verified by the maintainer.
- **Sending a large file to a phone that is on a *different* Wi‑Fi network works on Samsung
  only so far.** The phone first offers its own network's address, which the PC can't reach;
  the PC reports that and the phone falls back to its own 5 GHz hotspot. Tested on a Galaxy
  S24 Ultra. On a Pixel 9 Pro the Bluetooth link drops while the phone brings its hotspot
  up and the transfer is still refused; other phones are untested. If it fails, put both on
  the same network, or disconnect the phone from its Wi‑Fi (leave the radio on). Receiving
  from such a phone works.
- **Large no‑network transfers need the phone's Wi‑Fi radio on** (it does *not* need to be
  connected to anything). Android normally turns the radio on by itself when the Quick Share
  receive screen opens, so this takes care of itself — but in cases where it doesn't (older
  Android versions, or the radio toggled off mid‑session), Android refuses all Wi‑Fi upgrades
  and only small payloads (≈1 MB) go through over pure BLE.
- **"Everyone" visibility only.** Contacts / Your‑devices modes require Google‑account
  certificate exchange that a third‑party client cannot perform.
- **A no‑shared‑network transfer takes the PC's Wi‑Fi off its network for its duration**
  (the PC joins the phone's hotspot, or hosts one); NetworkManager restores the previous
  connection when the transfer ends. Payloads of 1 MB or less stay on Bluetooth and leave
  Wi‑Fi alone. Wired machines are unaffected throughout.
- ***Always use Wi‑Fi Direct*** has a price. Every direct transfer takes the PC off its
  Wi‑Fi while it lasts, and there is no fallback to the shared network once a transfer has
  started over Bluetooth: if no direct link comes about, a send is refused, and a receive goes
  on over Bluetooth. To keep phones from connecting over the network, the PC is no longer
  announced there while its own Bluetooth is fully up. Devices without Bluetooth, and other
  Open QuickShare computers whose Bluetooth can't scan extended advertisements (mostly
  4.x), then can't find it. If the PC's own Bluetooth is off or can't send those
  advertisements, it stays announced, and a sender on the same network may use that. A
  device that isn't found over Bluetooth within a few seconds is sent to over the network.
  The setting is new and has not been tried on real devices yet: reports are welcome.
- Environment toggles: `PACKET_BLE_SEND=off` disables BLE sending, `PACKET_PREFER_BLE=on`
  forces BLE‑only discovery (testing), `PACKET_BLE_L2CAP=off` disables the L2CAP listener.
  `PACKET_FORCE_DIRECT=on` is *Always use Wi‑Fi Direct* for the diagnostic tools below.
- Diagnostic tools live in `core_lib/examples/`: `app_send` (drives the full app engine —
  discovery, dial ladder, upgrades — from the command line), `rx_service` (headless
  auto‑accepting receiver), `tx_probe` (scan/decode/dial a receiver) and `tx_send`
  (low‑level protocol send). `scripts/interop-test.sh` walks a guided interop matrix —
  four payload sizes × send/receive × same‑LAN / Wi‑Fi Direct / pure BLE — against a real
  phone and prints a PASS/FAIL report.

Installation
--------------------------

Download the latest **deb**, **rpm**, **AppImage** or **Flatpak** from the
[Releases](https://github.com/ignotusbucius/open-quickshare/releases) page. Every package
comes for **x86_64** and for **aarch64** (64‑bit ARM).

```bash
# Debian / Ubuntu
sudo dpkg -i open-quickshare_*.deb
# Fedora / RHEL
sudo rpm -i open-quickshare-*.rpm
# AppImage (no install)
chmod +x open-quickshare_*.AppImage && ./open-quickshare_*.AppImage
# Flatpak (any distribution; needs the Flathub remote for the GNOME runtime)
flatpak install --user open-quickshare_*.flatpak
```

The Flatpak is a single file from the release page, not a Flathub app: Flatpak fetches the
runtime it needs from Flathub but does not update the app by itself. The app tells you when
a new release is out; install the new file over the old one. Its sandbox is opened for what
Quick Share needs: Bluetooth, the network, NetworkManager (to join or host the temporary
Wi‑Fi link) and your files (to send any file and save where you choose).

The aarch64 packages are built and checked on GitHub's ARM runners. Nobody has yet reported
running them on ARM hardware, so Bluetooth and Wi‑Fi Direct are untried there — reports are
welcome.

On **Arch Linux** and derivatives, install from the AUR (community‑maintained):
[`open-quickshare-bin`](https://aur.archlinux.org/packages/open-quickshare-bin) repackages
the release binary, [`open-quickshare`](https://aur.archlinux.org/packages/open-quickshare)
builds from source.

```bash
yay -S open-quickshare-bin    # or: paru -S open-quickshare-bin
```

Requires the GTK/WebKit runtime (`libwebkit2gtk-4.1`, `libayatana-appindicator3`); the
packages pull these in, or install them from your distro if the AppImage complains.

To send large files with no shared network, allow the hosted‑hotspot port once (see the
firewalld note under Requirements).

**Send from your file manager:** right‑click files in Dolphin (or Nautilus → Scripts) and
choose **Send via Quick Share**. The app adds this entry for your user on start and keeps
it pointed at the installed binary or AppImage; turn it off in Settings. From a terminal:
`open-quickshare --send <file>…` for the deb/rpm, or `open-quickshare_*.AppImage --send /absolute/path…`.

<details>
<summary>Build from source</summary>

```bash
git clone https://github.com/ignotusbucius/open-quickshare
cd open-quickshare/app/main
pnpm install
pnpm build          # produces deb / rpm / AppImage under src-tauri/target/release/bundle/
```

`scripts/build-flatpak.sh <the .deb> <output.flatpak>` then repackages the deb as a Flatpak
bundle (on Debian/Ubuntu, with `flatpak` installed).

The library that implements the whole protocol stack is `core_lib` (crate `rqs_lib`);
`cargo build --release` inside it builds just the library.
</details>

### Frontends

Two frontends drive the same `rqs_lib`, so both get every capability above:

- **Open QuickShare** — the desktop app in this repository (`app/main`, Tauri + Vue), what the
  releases ship and the screenshot shows.
- **[Packet](https://github.com/nozwock/packet)** — a GTK app that integrates `rqs_lib` via a
  Cargo `[patch]`.

<details>
<summary>Upstream rquickshare releases (Wi‑Fi LAN only)</summary>

The original installation channels for the upstream app: `.deb`, `.rpm`, AppImage, Snap from
[rquickshare releases](https://github.com/Martichou/rquickshare/releases), AUR
(`r-quick-share`), and [NixOS](https://search.nixos.org/packages?query=rquickshare). These do
not include the BLE / Wi‑Fi Direct stack.
</details>

FAQ
--------------------------

### My Android device doesn't see my laptop

With this implementation it should appear even with no shared network — make sure Bluetooth
is enabled on both sides. On a shared network, mDNS must be allowed (public networks often
block it); the BLE path doesn't care.

### My laptop doesn't see my Android device (when sending)

Put the phone on its Quick Share receive screen ("Everyone" visibility). The phone is then
discovered over BLE even without mDNS. Android also sometimes hides its mDNS service; this
project's Bluetooth advertisement nudges it awake — with Bluetooth off on the laptop you're
limited to mDNS and the same-network requirement.

### Sending fails with "The phone dropped the connection mid‑handshake"

Happens when the phone's Wi‑Fi radio is on but **not connected to any network** (the
Quick Share receive screen forces the radio on). An unassociated Android phone keeps
scanning for networks, and Wi‑Fi scanning starves Bluetooth on the phone — the secure
handshake slows to a crawl and the phone abandons it after ~7 seconds, before it even
shows a prompt. This hits *any* sender, not just this app — though how aggressively a
phone scans varies by device and state, so some phones never show the problem. Fixes,
best first: connect the phone to the same Wi‑Fi as the PC; or leave the phone sitting
on the receive screen for a minute (scanning backs off), then retry. Receiving **on**
the PC is unaffected — the phone drives that direction and it works even mid‑scan.

### A large transfer cancels itself right after the handshake

No Wi‑Fi upgrade was possible (typically the phone's Wi‑Fi radio is off — see Limitations),
and payloads above ~1 MB aren't attempted over pure Bluetooth: the transfer is refused up
front rather than left to stall. Enable Wi‑Fi on the phone — it does *not* need to join any
network — and retry. On non‑Samsung phones the same can happen when the phone is connected
to a different Wi‑Fi network than the PC (see Limitations): join the PC's network, or
disconnect the phone from its own.

### Sending to a Windows PC

Works (send and receive) against Quick Share for Windows. One Windows quirk to know:
its accept prompt silently expires after about a minute — if the receiver waits too
long, Windows shows "Can't complete transfer" for its own timeout. Send again and
accept promptly.

### My firewall is blocking the connection

For same‑network transfers you can pin the app's port in
`~/.local/share/io.github.ignotusbucius.openquickshare/.settings.json` (`"port": 12345`)
and allow it. For hosted‑hotspot receiving, see the firewalld rule under Requirements.

### Can I keep it off my VPN / VM / container interfaces?

Yes. By default the receiver listens on every interface. Add a `"bind"` list to the same
`.settings.json` to restrict it to chosen interfaces and/or IPv4 addresses, then restart
the app:

```json
{ "port": 12345, "bind": ["wlp3s0", "192.168.1.5"] }
```

Only those addresses are listened on and advertised over mDNS. Interface names are
followed live, so an interface that comes up later (or changes address) is picked up
without a restart. Leave `"bind"` out — or set it to `"0.0.0.0"` — for the default.

Credits
--------------------------

This project exists because of:

- [Martichou/rquickshare](https://github.com/Martichou/rquickshare) — the base implementation (Wi‑Fi LAN, Ukey2, the whole foundation)
- [martinalderson/rquickshare `ble-receiver`](https://github.com/martinalderson/rquickshare) — the first connect‑over‑BLE receiver
- [nozwock/packet](https://github.com/nozwock/packet) — the GTK app this stack is exercised in
- [google/nearby](https://github.com/google/nearby) — protocol ground truth
- [grishka/NearDrop](https://github.com/grishka/NearDrop) and [vicr123/QNearbyShare](https://github.com/vicr123/QNearbyShare) — upstream's original protocol references

Contributing
--------------------------

Pull requests are welcome. For major changes, please open an issue first to discuss what you
would like to change. Reports from non‑Pixel devices are especially valuable (see
Limitations) — `scripts/interop-test.sh` walks the full send/receive × transport matrix
against your device and produces a report worth attaching to an issue.
