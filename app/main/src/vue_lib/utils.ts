import { Visibility } from '@martichou/core_lib/bindings/Visibility';
import { TauriVM } from './helper/ParamsHelper';
import { autostartKey, deviceNameKey, finalStates, trustedKey, DisplayedItem, downloadPathKey, numberToVisibility, realcloseKey, startminimizedKey, filemanagerMenuKey, stateToDisplay, visibilityKey, visibilityToNumber } from './types';
import { SendInfo } from '@martichou/core_lib/bindings/SendInfo';
import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';
import { EndpointInfo } from '@martichou/core_lib/bindings/EndpointInfo';
import { ChannelAction } from '@martichou/core_lib';
import { gt } from 'semver';
import { setLanguage as applyLanguage } from '../i18n';
import { addHistory, clearHistory, entryFor, historyEnabledKey } from './history';

function _displayedItems(vm: TauriVM): Array<DisplayedItem> {
	const ndisplayed = new Array<DisplayedItem>();

	vm.endpointsInfo.forEach((el) => {
		const idx = ndisplayed.findIndex((nel) => el.id == nel.id);
		if (idx !== -1) return;

		const card: DisplayedItem = {
			id: el.id,
			name: el.name ?? 'Unknown',
			deviceType: el.rtype ?? 'Unknown',
			endpoint: true,
			connecting: vm.connectingId === el.id,
		};

		// One device, one card: the same phone is often discovered over both
		// mDNS (ip:port) and BLE (ble://name). Prefer the Wi-Fi entry — direct
		// TCP beats a BLE handshake plus upgrade dance — and if the Wi-Fi one
		// goes stale (device left the network) its failed connect removes it,
		// revealing the BLE card again.
		const dupIdx = ndisplayed.findIndex((nel) => nel.endpoint && nel.name === card.name);
		if (dupIdx !== -1) {
			// Never swap the card's identity while a connection to it is in
			// flight: the user's next click would fire a SECOND, parallel send
			// over the other transport, and two simultaneous sessions wedge
			// the phone's Nearby stack.
			if (vm.connectingId === ndisplayed[dupIdx].id) return;
			const existing = vm.endpointsInfo.find((e) => e.id === ndisplayed[dupIdx].id);
			const existingIsBle = !!existing?.ble_addr;
			const thisIsBle = !!el.ble_addr;
			if (existingIsBle && !thisIsBle) {
				ndisplayed.splice(dupIdx, 1, card); // Wi-Fi replaces BLE
			}
			return; // never show the same device twice
		}

		ndisplayed.push(card);
	});

	vm.requests.filter((el) => stateToDisplay.includes(el.state ?? 'Initial')).forEach((el) => {
		const idx = ndisplayed.findIndex((nel) => el.id == nel.id);
		const elem: DisplayedItem = {
			id: el.id,
			// A failure before the handshake carries no metadata, but we know
			// who was clicked.
			name: el.meta?.source?.name
				?? vm.sends[el.id]?.name
				?? vm.endpointsInfo.find((e) => e.id === el.id)?.name
				?? 'Unknown',
			deviceType: el.meta?.source?.device_type ?? 'Unknown',
			endpoint: false,
			outbound: el.rtype === 'Outbound',

			state: el.state ?? undefined,
			pin_code: el.meta?.pin_code ?? undefined,
			destination: el.meta?.destination ?? undefined,
			saved_paths: el.meta?.saved_paths ?? undefined,
			files: el.meta?.files ?? undefined,
			text_description: el.meta?.text_description ?? undefined,
			text_payload: el.meta?.text_payload ?? undefined,
			text_type: el.meta?.text_type ?? undefined,
			ack_bytes: (el.meta?.ack_bytes as number | undefined) ?? undefined,
			total_bytes: (el.meta?.total_bytes as number | undefined) ?? undefined,
		};

		if (idx !== -1) {
			ndisplayed.splice(idx, 1, elem);
		} else {
			ndisplayed.push(elem)
		}
	});

	return ndisplayed;
}

async function setAutoStart(vm: TauriVM, autostart: boolean) {
	if (autostart) {
		await vm.enable();
	} else {
		await vm.disable();
	}

	await vm.store.set(autostartKey, autostart);
	await vm.store.save();
	vm.autostart = autostart;
}

async function applyAutoStart(vm: TauriVM) {
	vm.autostart = await vm.store.get(autostartKey) ?? false;

	if (vm.autostart) {
		await vm.enable();
	} else {
		await vm.disable();
	}
}

async function setRealClose(vm: TauriVM, realclose: boolean) {
	await vm.store.set(realcloseKey, realclose);
	await vm.store.save();
	vm.realclose = realclose;
}

async function getRealclose(vm: TauriVM) {
	vm.realclose = await vm.store.get(realcloseKey) ?? false;
}

async function setStartMinimized(vm: TauriVM, startminimized: boolean) {
	await vm.store.set(startminimizedKey, startminimized);
	await vm.store.save();
	vm.startminimized = startminimized;
}

async function getStartMinimized(vm: TauriVM) {
	vm.startminimized = await vm.store.get(startminimizedKey) ?? false;
}

/** "Send via Quick Share" in Dolphin / Nautilus context menus. */
async function setFileManagerMenu(vm: TauriVM, enabled: boolean) {
	await vm.invoke('set_file_manager_menu', { enabled });
	vm.filemanagerMenu = enabled;
}

async function getFileManagerMenu(vm: TauriVM) {
	vm.filemanagerMenu = await vm.store.get(filemanagerMenuKey) ?? true;
}

/** Large files over a direct link, even if both devices share a network. */
async function setForceWifiDirect(vm: TauriVM, enabled: boolean) {
	await vm.invoke('set_force_wifi_direct', { enabled });
	vm.forceWifiDirect = enabled;
}

async function getForceWifiDirect(vm: TauriVM) {
	vm.forceWifiDirect = await vm.invoke('get_force_wifi_direct') as boolean | null;
}

async function setVisibility(vm: TauriVM, visibility: Visibility) {
	await vm.invoke('change_visibility', { message: visibility });
	await vm.store.set(visibilityKey, visibilityToNumber[visibility]);
	await vm.store.save();
	vm.visibility = visibility;
}

async function getVisibility(vm: TauriVM) {
	vm.visibility = numberToVisibility[(await vm.store.get(visibilityKey) ?? 0) as number];
}

async function invertVisibility(vm: TauriVM) {
	if (vm.visibility === 'Temporarily') {
		return;
	}

	if (vm.visibility === 'Visible') {
		return await vm.setVisibility(vm, 'Invisible');
	}

	return await vm.setVisibility(vm, 'Visible');
}

async function clearSending(vm: TauriVM, ) {
	await vm.invoke('stop_discovery');
	vm.outboundPayload = undefined;
	vm.discoveryRunning = false;
	vm.endpointsInfo = [];
	// Not connectingId: that send is still queued or connecting, and its first
	// event clears it.
}

function removeRequest(vm: TauriVM, id: string) {
	const idx = vm.requests.findIndex((el) => el.id === id);

	if (idx !== -1) {
		vm.requests.splice(idx, 1);
	}
	delete vm.sends[id];
}

/** Whether a send to this card can start now. */
function canSendTo(vm: TauriVM, id: string): boolean {
	// One outbound at a time: a second click while a connect/handshake is in
	// flight launches a parallel session that wedges the phone's Nearby stack
	// (drops right after paired-key until it recovers). connectingId clears
	// on the transfer's first state event or its failure.
	if (vm.connectingId !== null) return false;

	// Events carry the id of the card only, so those of an unfinished send
	// would be taken for the new one's.
	const request = vm.requests.find((el) => el.id === id);
	return !request || finalStates.includes(request.state ?? 'Initial');
}

async function sendInfo(vm: TauriVM, eid: string, payload = vm.outboundPayload, endpointRequired = false) {
	if (payload === undefined || !canSendTo(vm, eid)) return;

	const ei = vm.endpointsInfo.find((el) => el.id === eid);
	if (!ei) return;

	// A recipient discovered over Bluetooth carries a `ble_addr` instead of an
	// ip/port; send it over BLE (the library dials and upgrades from there).
	const isBle = !!(ei as any).ble_addr;
	if (!isBle && (!ei.ip || !ei.port)) return;

	const msg = {
		id: ei.id,
		name: ei.name ?? 'Unknown',
		addr: (ei.ip && ei.port) ? (ei.ip + ":" + ei.port) : "",
		ob: payload,
		ble: isBle,
		endpoint_id: ei.endpoint_id ?? null,
		// As it is now: the send may have to wait for an earlier one.
		force_direct: vm.forceWifiDirect ?? false,
		endpoint_required: endpointRequired,
	} as SendInfo;

	// An earlier transfer's result would hide the new one, and clearing it
	// would take what the new one needs for a retry.
	removeRequest(vm, ei.id);

	// Immediate feedback: a BLE connect can take seconds (scan + dial), and a
	// click with no visible reaction reads as a dead button.
	vm.connectingId = ei.id;
	vm.sends[ei.id] = {
		name: ei.name,
		payload,
		endpointId: msg.endpoint_id,
		endpointRequired: msg.force_direct || endpointRequired,
	};

	try {
		await vm.invoke('send_payload', { message: msg });
	} catch (e) {
		// It never started, so no event will say that it ended.
		vm.connectingId = null;
		throw e;
	}
}

/** The card a failed send can go to again: its own, or one of the same name. */
function retryTarget(vm: TauriVM, item: DisplayedItem): EndpointInfo | undefined {
	// A receive has nothing to send again.
	const send = item.outbound ? vm.sends[item.id] : undefined;
	if (!send) return undefined;
	if (send.endpointRequired) {
		// Not the same name, nor an address that another device may have by now.
		const same = vm.endpointsInfo.filter((e) => !!e.endpoint_id && e.endpoint_id === send.endpointId);
		return same.find((e) => e.id === item.id) ?? same[0];
	}
	return vm.endpointsInfo.find((e) => e.id === item.id)
		?? vm.endpointsInfo.find((e) => !!send.name && e.name === send.name);
}

/** Send what the failed send carried, whatever has been selected since. */
async function retrySend(vm: TauriVM, item: DisplayedItem) {
	const target = retryTarget(vm, item);
	if (!target || !canSendTo(vm, target.id)) return;

	const { payload, endpointRequired } = vm.sends[item.id];
	removeRequest(vm, item.id);
	await sendInfo(vm, target.id, payload, endpointRequired);
}

/** Take an event of a transfer into the list. Never waits for anything: a
 *  later event of the same transfer would overtake this one. */
function storeMessage(vm: TauriVM, cm: ChannelMessage) {
	// The transfer now has a real state; the endpoint's
	// "Connecting…" placeholder is done.
	if (vm.connectingId === cm.id) vm.connectingId = null;
	const idx = vm.requests.findIndex((el) => el.id === cm.id);

	if (cm.state === "Disconnected") {
		// A drop before SendingFiles on an outbound BLE transfer is the
		// phone abandoning the handshake — typically because its
		// unassociated Wi-Fi radio is scanning and starving Bluetooth
		// (it never even shows a consent prompt). Tag it so the card
		// can explain instead of shrugging "unexpected". A non-BLE id
		// is a network endpoint; unless Bluetooth was used all the same,
		// its failures are reachability, not handshake, so it gets no
		// such tag.
		const prevState = idx !== -1 ? vm.requests.at(idx)?.state : undefined;
		if (cm.rtype === 'Outbound' && (cm.id.startsWith('ble://') || cm.over_bluetooth)
			&& prevState !== 'SendingFiles' && prevState !== 'Finished') {
			vm.handshakeDrops.add(cm.id);
		}
		// A Wi-Fi endpoint that failed to connect is a stale mDNS
		// card (the device left the network) — remove it so it can't
		// be clicked again; the live BLE card stays. A failure over
		// Bluetooth says nothing about the network, and a retry needs
		// the card.
		const eidx = vm.endpointsInfo.findIndex((e) => e.id === cm.id && !e.ble_addr && !cm.over_bluetooth);
		if (eidx !== -1) vm.endpointsInfo.splice(eidx, 1);
		vm.toDelete.push({
			id: cm.id,
			triggered: new Date().getTime()
		});
	} else {
		vm.handshakeDrops.delete(cm.id);
	}

	// Transfer-speed bookkeeping (EMA) for the progress card.
	const ack = cm.meta?.ack_bytes as number | undefined;
	if (ack !== undefined && ['SendingFiles', 'ReceivingFiles'].includes(cm.state ?? '')) {
		const now = Date.now();
		const r = vm.rates[cm.id];
		if (!r) {
			vm.rates[cm.id] = { t: now, bytes: ack, speed: 0 };
		} else if (now - r.t >= 250 && ack >= r.bytes) {
			const inst = (ack - r.bytes) / ((now - r.t) / 1000);
			vm.rates[cm.id] = { t: now, bytes: ack, speed: r.speed > 0 ? r.speed * 0.7 + inst * 0.3 : inst };
		}
	} else if (['Finished', 'Cancelled', 'Rejected'].includes(cm.state ?? '')) {
		delete vm.rates[cm.id];
	}

	if (idx !== -1) {
		const prev = vm.requests.at(idx);
		const merged = {
			...cm,
			state: cm.state ?? prev!.state,
			meta: cm.meta ?? prev!.meta,
		};
		// Update the existing message at index 'idx'
		vm.requests.splice(idx, 1, merged);
		// Remember it once, when it reaches its final state.
		if (vm.keepHistory && cm.state && !finalStates.includes(prev!.state ?? 'Initial')) {
			const device = merged.meta?.source?.name
				?? vm.endpointsInfo.find((e) => e.id === cm.id)?.name
				?? 'Unknown';
			const entry = entryFor(merged, device);
			if (entry) addHistory(entry).catch((e) => console.error('history: could not save', e));
		}
	} else {
		// Push the new message if not found
		vm.requests.push(cm);
	}
}

/** Accept a transfer from a trusted device. Returns whether it did. */
async function acceptIfTrusted(vm: TauriVM, id: string, from: string): Promise<boolean> {
	const trusted = (await getTrusted(vm)).includes(from);
	// It may have ended while the list was read.
	const state = vm.requests.find((el) => el.id === id)?.state;
	if (!trusted || state !== 'WaitingForUserConsent') return false;
	await sendCmd(vm, id, 'AcceptTransfer');
	return true;
}

// Devices whose incoming transfers are accepted without asking. Stored as a
// plain list of device names — the only stable identity Quick Share exposes.
async function getTrusted(vm: TauriVM): Promise<string[]> {
	return ((await vm.store.get(trustedKey)) as string[] | undefined) ?? [];
}

async function addTrusted(vm: TauriVM, name: string): Promise<string[]> {
	const list = await getTrusted(vm);
	if (!list.includes(name)) list.push(name);
	await vm.store.set(trustedKey, list);
	await vm.store.save();
	return list;
}

async function removeTrusted(vm: TauriVM, name: string): Promise<string[]> {
	const list = (await getTrusted(vm)).filter((n) => n !== name);
	await vm.store.set(trustedKey, list);
	await vm.store.save();
	return list;
}

async function sendCmd(vm: TauriVM, id: string, action: ChannelAction) {
	const cm: ChannelMessage = {
		id: id,
		direction: 'FrontToLib',
		action: action,
		meta: null,
		state: null,
		rtype: null,
	};
	console.log("js2rs:", cm);

	await vm.invoke('send_to_rs', { message: cm });
}

function blured() {
	(document.activeElement as any).blur();
}

function fmtBytes(n: number): string {
	if (!Number.isFinite(n) || n < 0) return '';
	const units = ['B', 'KB', 'MB', 'GB', 'TB'];
	let v = n, i = 0;
	while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
	return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

/** Transfer progress as 0–100 (for the ring's stroke-dasharray). */
function getProgress(item: DisplayedItem): number {
	if (!item.ack_bytes || !item.total_bytes) return 0;
	return Math.min(100, Math.max(0, item.ack_bytes / item.total_bytes * 100));
}

async function setDownloadPath(vm: TauriVM, dest: string) {
	await vm.invoke('change_download_path', { message: dest });
	await vm.store.set(downloadPathKey, dest);
	await vm.store.save();
	vm.downloadPath = dest;
}

async function getDownloadPath(vm: TauriVM) {
	vm.downloadPath = await vm.store.get(downloadPathKey) ?? undefined;
}

async function setDeviceName(vm: TauriVM, name: string) {
	const trimmed = name.trim();
	// An empty name resets to the OS hostname.
	const finalName = trimmed.length ? trimmed : (await vm.invoke('get_hostname') as string);

	await vm.invoke('set_device_name', { name: finalName });
	await vm.store.set(deviceNameKey, trimmed.length ? trimmed : null);
	await vm.store.save();
	vm.hostname = finalName;
}

async function getDeviceName(vm: TauriVM) {
	// The lib holds the effective name: the custom one applied at startup, or
	// the OS hostname when none was set.
	vm.hostname = await vm.invoke('get_device_name') as string;
}

const languageKey = 'language';

// Kept in the settings store rather than localStorage: the Rust side reads it
// too, for the tray menu and notifications.
async function setLanguage(vm: TauriVM, language: string) {
	applyLanguage(language);
	await vm.store.set(languageKey, language);
	await vm.store.save();
}

async function getLanguage(vm: TauriVM) {
	applyLanguage(((await vm.store.get(languageKey)) as string | undefined) ?? 'system');
}

async function setKeepHistory(vm: TauriVM, keep: boolean) {
	await vm.store.set(historyEnabledKey, keep);
	await vm.store.save();
	vm.keepHistory = keep;
	// Turning it off means "don't remember": drop what is there too.
	if (!keep) await clearHistory();
}

async function getKeepHistory(vm: TauriVM) {
	vm.keepHistory = ((await vm.store.get(historyEnabledKey)) as boolean | undefined) ?? true;
}

export type Theme = 'light' | 'dark' | 'system';

function applyTheme(theme: Theme) {
	let dark = theme === 'dark';
	if (theme === 'system') {
		try {
			dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
		} catch { /* default light */ }
	}
	document.documentElement.classList.toggle('dark', dark);
}

async function setTheme(vm: TauriVM, theme: Theme) {
	try {
		localStorage.setItem('theme', theme);
	} catch { /* ignore */ }
	applyTheme(theme);
	vm.theme = theme;
}

function getTheme(vm: TauriVM) {
	let theme: Theme = 'system';
	try {
		theme = (localStorage.getItem('theme') as Theme | null) ?? 'system';
	} catch { /* ignore */ }
	vm.theme = theme;
	applyTheme(theme);
}

async function getLatestVersion(vm: TauriVM) {
	try {
		const response = await fetch('https://api.github.com/repos/ignotusbucius/open-quickshare/releases/latest');
		if (!response.ok) {
			throw new Error(`Error: ${response.status} ${response.statusText}`);
		}
		const data = await response.json();
		const new_version = data.tag_name.substring(1);
		console.log(`Latest version: ${vm.version} vs ${new_version}`);

		if (vm.version && gt(new_version, vm.version)) {
			vm.new_version = new_version;
		}
	} catch (err) {
		console.error(err);
	}
}

// Default export
export const utils = {
	_displayedItems,
	setAutoStart,
	applyAutoStart,
	setRealClose,
	getRealclose,
	setVisibility,
	getVisibility,
	invertVisibility,
	clearSending,
	removeRequest,
	sendInfo,
	retryTarget,
	retrySend,
	storeMessage,
	acceptIfTrusted,
	sendCmd,
	blured,
	getProgress,
	setDownloadPath,
	getDownloadPath,
	getLatestVersion,
	setStartMinimized,
	getStartMinimized,
	setFileManagerMenu,
	getFileManagerMenu,
	setForceWifiDirect,
	getForceWifiDirect,
	setDeviceName,
	getDeviceName,
	getTrusted,
	addTrusted,
	removeTrusted,
	setLanguage,
	getLanguage,
	setKeepHistory,
	getKeepHistory,
	setTheme,
	getTheme,
	applyTheme,
	fmtBytes
};
export type UtilsType = typeof utils;