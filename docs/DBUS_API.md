# D-Bus API

While it runs, the app answers on the **session bus**, so scripts, desktop widgets and
shell extensions can talk to it.

| | |
|---|---|
| Service | `io.github.ignotusbucius.openquickshare` |
| Object path | `/io/github/ignotusbucius/openquickshare` |
| Interface | `io.github.ignotusbucius.OpenQuickShare1` |

The interface can read the device name, read and change the visibility, hand files to the
window for sending, and follow transfers. It cannot accept or decline a transfer and it
cannot pick the receiving device: both stay with the person at the screen.

## Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `DeviceName` | `s` | read | The name other devices see |
| `Version` | `s` | read | The app's version |
| `Visibility` | `s` | read / write | `Visible`, `Invisible`, or `Temporarily` (visible for one minute, then hidden again). Any other value is refused with `InvalidArgs`. Changes are announced with the standard `PropertiesChanged` signal, whoever made them (the window, the tray, a notification or this interface) |

## Methods

| Name | In | Out | What it does |
|---|---|---|---|
| `ShowWindow` | | | Brings the window to the front |
| `SendFiles` | `as` paths | `u` taken | Opens the window with these files ready to send; the device is chosen there. Paths must be absolute (or `file://` URIs) and regular files. Returns how many were taken; fails with `InvalidArgs` if none was |

## Signals

| Name | Arguments | When |
|---|---|---|
| `TransferChanged` | `s` id, `s` device, `s` direction, `s` state, `as` files | A transfer changed state. `direction` is `Inbound` or `Outbound`. `device` is empty until the other side has introduced itself. `files` holds the file names and is empty for text and links. For an inbound transfer the names can change after acceptance and are final at `Finished`. The states worth acting on are `WaitingForUserConsent`, `ReceivingFiles`, `SendingFiles`, `Finished`, `Cancelled`, `Rejected` and `Disconnected`; the handshake steps in between are reported too |

## Examples

```bash
N=io.github.ignotusbucius.openquickshare
P=/io/github/ignotusbucius/openquickshare
I=io.github.ignotusbucius.OpenQuickShare1

busctl --user introspect $N $P $I                         # everything above
busctl --user get-property $N $P $I Visibility            # s "Visible"
busctl --user set-property $N $P $I Visibility s Invisible
busctl --user call $N $P $I SendFiles as 1 "$HOME/photo.jpg"

# Follow transfers
busctl --user monitor $N
```

In the Flatpak the service name is the application id, so the sandbox may own it without
extra permissions. Another sandboxed app needs `--talk-name=io.github.ignotusbucius.openquickshare`
to reach it.
