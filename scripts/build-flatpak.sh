#!/usr/bin/env bash
# Repackage the built .deb as a single-file Flatpak bundle.
#
#   scripts/build-flatpak.sh <open-quickshare.deb> <output.flatpak>
#
# Runs on Debian/Ubuntu (it takes the few libraries the GNOME runtime lacks
# from the distribution's packages, so build on the same release the .deb was
# built on). Needs: flatpak, dpkg-deb, apt-get. No flatpak-builder, no SDK.
#
# The runtime has WebKitGTK and GTK. Added on top:
#   * libayatana-appindicator and friends  - the tray icon
#   * nmcli + libnm                        - joining / hosting the Wi-Fi link
#   * iw + libnl                           - reading the link's frequency
set -euo pipefail

APP_ID=com.github.ignotusbucius.openquickshare
RUNTIME=org.gnome.Platform
SDK=org.gnome.Sdk
RUNTIME_VERSION=51

deb=$(realpath "$1")
out=$(realpath -m "$2")
here=$(cd "$(dirname "$0")" && pwd)
meta="$here/../app/main/src-tauri/flatpak"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

dpkg-deb -x "$deb" deb

mkdir pkgs && (
	cd pkgs
	apt-get download \
		libayatana-appindicator3-1 libayatana-indicator3-7 libayatana-ido3-0.4-0 \
		libdbusmenu-glib4 libdbusmenu-gtk3-4 \
		network-manager libnm0 \
		iw libnl-3-200 libnl-genl-3-200
	for p in *.deb; do dpkg-deb -x "$p" ../extra; done
)

# What `flatpak build-init` would write, by hand: it insists on the SDK being
# installed, and nothing here is compiled.
arch=$(flatpak --default-arch)
mkdir -p app/files app/var/tmp
ln -s /run app/var/run
printf '[Application]\nname=%s\nruntime=%s\nsdk=%s\n' \
	"$APP_ID" "$RUNTIME/$arch/$RUNTIME_VERSION" "$SDK/$arch/$RUNTIME_VERSION" >app/metadata
f=app/files
mkdir -p "$f/bin" "$f/lib" "$f/share/applications" "$f/share/metainfo" "$f/share/licenses/$APP_ID"

install -m755 deb/usr/bin/open-quickshare "$f/bin/open-quickshare"
install -m755 extra/usr/bin/nmcli "$f/bin/nmcli"
install -m755 "$(find extra -type f -name iw | head -n1)" "$f/bin/iw"

# Only the shared objects themselves (and their soname links), not the
# NetworkManager daemon's plugins or anything else in those packages.
for lib in libayatana-appindicator3 libayatana-indicator3 libayatana-ido3-0.4 \
	libdbusmenu-glib libdbusmenu-gtk3 libnm libnl-3 libnl-genl-3; do
	found=0
	while IFS= read -r so; do
		cp -a "$so" "$f/lib/"
		found=1
	done < <(find extra \( -type f -o -type l \) -name "$lib.so.*")
	[ "$found" = 1 ] || { echo "missing $lib" >&2; exit 1; }
done

# Copyright files of everything bundled.
for d in extra/usr/share/doc/*/; do
	[ -f "$d/copyright" ] && install -Dm644 "$d/copyright" "$f/share/licenses/$APP_ID/$(basename "$d").copyright"
done
install -m644 "$here/../LICENSE" "$f/share/licenses/$APP_ID/LICENSE"

sed -e "s|^Icon=.*|Icon=$APP_ID|" -e 's|^Name=.*|Name=Open QuickShare|' \
	deb/usr/share/applications/open-quickshare.desktop >"$f/share/applications/$APP_ID.desktop"
install -m644 "$meta/$APP_ID.metainfo.xml" "$f/share/metainfo/"

icons=deb/usr/share/icons/hicolor
install -Dm644 "$icons/32x32/apps/open-quickshare.png" "$f/share/icons/hicolor/32x32/apps/$APP_ID.png"
install -Dm644 "$icons/128x128/apps/open-quickshare.png" "$f/share/icons/hicolor/128x128/apps/$APP_ID.png"
install -Dm644 "$icons/256x256@2/apps/open-quickshare.png" "$f/share/icons/hicolor/256x256/apps/$APP_ID.png"

# Why each permission is there:
#   network            mDNS discovery and the transfers themselves
#   bluetooth + bluez  L2CAP/RFCOMM sockets; advertising, scanning and GATT
#   NetworkManager     joining the phone's hotspot or hosting one (nmcli)
#   host filesystem    send any file, save where the user chooses, and keep
#                      the file-manager menu entry and autostart file in place
#   StatusNotifier, tray-icon dir   the tray icon
#   SingleInstance     a second launch (--send from the file manager) hands
#                      its files to the running app
flatpak build-finish app \
	--command=open-quickshare \
	--share=network --share=ipc \
	--socket=wayland --socket=fallback-x11 --device=dri \
	--allow=bluetooth \
	--system-talk-name=org.bluez \
	--system-talk-name=org.freedesktop.NetworkManager \
	--talk-name=org.freedesktop.Notifications \
	--talk-name=org.kde.StatusNotifierWatcher \
	--own-name=org.com_github_ignotusbucius_openquickshare.SingleInstance \
	--own-name=com.github.ignotusbucius.openquickshare \
	--filesystem=host \
	--filesystem=xdg-run/tray-icon:create

flatpak build-export repo app
flatpak build-bundle repo "$out" "$APP_ID" \
	--runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo
ls -la "$out"
