<template>
	<div class="flex flex-col w-full h-full bg-green-50 dark:bg-neutral-900 text-neutral-900 dark:text-neutral-100 max-w-full max-h-full overflow-hidden">
		<ToastNotification />
		<SettingsModal :vm="vm" @close="settingsOpen = false" />
		<HistoryModal
			v-if="historyOpen" :enabled="keepHistory" :open-url="openUrl" :copy-text="writeToClipboard"
			@close="historyOpen = false" />

		<Heading :vm="vm" :open-url="openUrl" @open-settings="settingsOpen = true" @open-history="historyOpen = true" />

		<div class="flex-1 flex flex-row">
			<SideMenu :vm="vm" @invert-visibility="invertVisibility(vm)" @clear-sending="clearSending(vm)" />

			<div class="flex-1 flex flex-col bg-white dark:bg-neutral-800 w-full max-w-full min-w-0 min-h-full rounded-tl-[3rem] p-6 md:p-12 h-1 overflow-y-scroll">
				<ContentStatus :vm="vm" @outbound-payload="(el: OutboundPayload) => outboundPayload = el" @discovery-running="discoveryRunning = true;" />

				<div
					v-for="item in displayedItems" :key="item.id" class="w-full rounded-3xl flex flex-row gap-6 p-4 mb-4 bg-green-100 dark:bg-neutral-700"
					:class="{'cursor-pointer': item.endpoint}" @click="item.endpoint && sendInfo(vm, item.id)">
					<!-- Loader and image of the device type & pin_code -->
					<ItemSide :item="item" />

					<!-- Content and state of the transfer -->
					<div class="flex-1 flex flex-col text-sm min-w-0" :class="{'justify-center': item.state === undefined}">
						<h4 class="text-base font-medium">
							{{ item.name === 'Unknown' ? t('unknown_device') : item.name }}
						</h4>

						<p v-if="item.connecting && !item.state" class="mt-1 text-sm opacity-60">
							{{ t('connecting') }}
						</p>

						<div v-if="item.state === 'WaitingForUserConsent'" class="flex-1 flex flex-col justify-between">
							<p class="mt-4">
								{{ t('wants_to_share', { what: item.files?.join(', ') ?? item.text_description ?? t('some_files') }) }}
							</p>
							<label class="flex items-center gap-2 mt-2 text-xs opacity-70 cursor-pointer select-none" @click.stop>
								<input v-model="alwaysAccept[item.id]" type="checkbox" class="accent-green-500">
								{{ t('always_accept') }}
							</label>
							<div class="flex flex-row justify-end gap-4 mt-1">
								<p
									@click.stop="acceptTransfer(item)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('accept') }}
								</p>
								<p
									@click.stop="sendCmd(vm, item.id, 'RejectTransfer')" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('decline') }}
								</p>
							</div>
						</div>

						<div v-else-if="['SentIntroduction', 'SendingFiles', 'ReceivingFiles'].includes(item.state ?? 'Initial')">
							<p class="mt-2" v-if="['SentIntroduction', 'SendingFiles'].includes(item.state ?? 'Initial')">
								{{ t('sending') }}
							</p>
							<p class="mt-2" v-else>
								{{ t('receiving') }}
							</p>
							<p v-for="f in item.files ?? []" :key="f" class="overflow-hidden whitespace-nowrap text-ellipsis">
								{{ f }}
							</p>
							<p v-if="item.total_bytes" class="text-xs opacity-60 mt-1">
								{{ t('progress_of', { done: fmtBytes(item.ack_bytes ?? 0), total: fmtBytes(item.total_bytes) }) }}<span
									v-if="rates[item.id] && rates[item.id].speed > 1024"> · {{ t('progress_speed', {
									speed: fmtBytes(rates[item.id].speed),
									seconds: Math.max(1, Math.round((item.total_bytes - (item.ack_bytes ?? 0)) / rates[item.id].speed)) }) }}</span>
							</p>
							<div class="flex flex-row justify-end gap-4 mt-1">
								<p
									@click.stop="sendCmd(vm, item.id, 'CancelTransfer')" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('cancel') }}
								</p>
							</div>
						</div>

						<div v-else-if="item.state === 'Finished'">
							<p class="mt-2">
								{{ t((item.outbound ? 'sent' : 'received') + (item.text_type ? '_text' : '')) }}
							</p>

							<!-- If files -->
							<p v-for="f in item.files ?? []" :key="f" class="overflow-hidden whitespace-nowrap text-ellipsis">
								{{ f }}
							</p>
							<p v-if="item.files && !item.outbound && item.destination" class="mt-2 overflow-hidden whitespace-nowrap text-ellipsis">
								{{ t('saved_to', { path: item.destination }) }}
							</p>

							<!-- If text: a URL becomes a real hyperlink -->
							<p v-if="item.text_type === 'Url' && item.text_payload" class="overflow-hidden whitespace-nowrap text-ellipsis">
								<a
									class="underline text-green-700 dark:text-green-400 cursor-pointer"
									@click.stop="openUrl(item.text_payload!)">{{ item.text_payload }}</a>
							</p>
							<p v-else-if="item.text_type" class="!select-text cursor-text overflow-hidden whitespace-nowrap text-ellipsis">
								{{ item.text_payload }}
							</p>

							<div class="flex flex-row justify-end gap-4 mt-1">
								<p
									v-if="item.text_type === 'Url' && item.text_payload"
									@click.stop="openUrl(item.text_payload!)"
									class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('open') }}
								</p>
								<p
									v-if="item.saved_paths?.length === 1"
									@click.stop="openUrl(item.saved_paths![0])"
									class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('open') }}
								</p>
								<p
									v-if="item.files && item.destination"
									@click.stop="openUrl(item.destination!)"
									class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('open_folder') }}
								</p>
								<p
									v-if="item.text_type && item.text_payload" @click.stop="writeToClipboard(item.text_payload)"
									class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('copy') }}
								</p>
								<p
									@click.stop="removeRequest(vm, item.id)"
									class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('clear') }}
								</p>
							</div>
						</div>

						<div v-else-if="item.state === 'Cancelled'">
							<p class="mt-2">
								{{ t('transfer_cancelled') }}
							</p>
							<div class="flex flex-row justify-end gap-4 mt-1">
								<p
									v-if="canRetry(item)" @click.stop="retrySend(item)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('retry') }}
								</p>
								<p
									@click.stop="removeRequest(vm, item.id)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('clear') }}
								</p>
							</div>
						</div>

						<div v-else-if="item.state === 'Rejected'">
							<p class="mt-2">
								{{ t('transfer_declined') }}
							</p>
							<p class="text-xs text-gray-500 dark:text-neutral-400 mt-1">
								{{ t('declined_hint') }}
							</p>
							<div class="flex flex-row justify-end gap-4 mt-1">
								<p
									v-if="canRetry(item)" @click.stop="retrySend(item)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('retry') }}
								</p>
								<p
									@click.stop="removeRequest(vm, item.id)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('clear') }}
								</p>
							</div>
						</div>

						<div v-else-if="item.state === 'Disconnected'">
							<p class="mt-2">
								{{ t(handshakeDrops.has(item.id) ? 'handshake_drop' : 'unexpected_disconnection') }}
							</p>
							<p v-if="handshakeDrops.has(item.id)" class="text-xs text-gray-500 dark:text-neutral-400 mt-1">
								{{ t('handshake_drop_hint') }}
							</p>
							<div class="flex flex-row justify-end gap-4 mt-1">
								<p
									v-if="canRetry(item)" @click.stop="retrySend(item)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('retry') }}
								</p>
								<p
									@click.stop="removeRequest(vm, item.id)" class="btn px-3
									rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
									{{ t('clear') }}
								</p>
							</div>
						</div>
					</div>
				</div>
			</div>
		</div>
	</div>
</template>

<script lang="ts">
import { ref, nextTick } from 'vue'
import { UnlistenFn, listen } from '@tauri-apps/api/event'
import { invoke } from '@tauri-apps/api/core'
import { getVersion } from '@tauri-apps/api/app';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { getStore } from "@tauri-apps/plugin-store";
import { isPermissionGranted, requestPermission } from '@tauri-apps/plugin-notification';
import { open as tauriDialog } from '@tauri-apps/plugin-dialog';

import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';
import { EndpointInfo } from '@martichou/core_lib/bindings/EndpointInfo';
import { OutboundPayload } from '@martichou/core_lib/bindings/OutboundPayload';
import { Visibility } from '@martichou/core_lib/bindings/Visibility';

import { t } from '../i18n';
import { addHistory, entryFor, loadHistory } from '../vue_lib/history';
import { ToastNotification, ToDelete, stateToDisplay, autostartKey, receiveSubfoldersKey, numberToVisibility, DisplayedItem, useToastStore, opt, ToastType, utils } from '../vue_lib';

import SettingsModal from '../composables/SettingsModal.vue';
import Heading from '../composables/Heading.vue';
import SideMenu from '../composables/SideMenu.vue';
import ContentStatus from '../composables/ContentStatus.vue';
import ItemSide from '../composables/ItemSide.vue';
import HistoryModal from '../composables/HistoryModal.vue';

export default {
	name: "HomePage",

	components: {
		ToastNotification,
		SettingsModal,
		Heading,
		SideMenu,
		ContentStatus,
		ItemSide,
		HistoryModal
	},

	async setup() {
		const store = (await getStore(".settings.json"))!;
		const toastStore = useToastStore();

		const dialogOpen = tauriDialog;

		// Read before the first render, so that it can't undo a click in the settings.
		const receiveSubfolders = ref<boolean>(await store.get(receiveSubfoldersKey) === true);

		return {
			stateToDisplay,
			t,
			store,
			toastStore,
			invoke,
			getVersion,
			// Through Rust: inside a Flatpak the autostart plugin would write an
			// entry that points into the sandbox.
			enable: () => invoke('set_autostart', { enabled: true }) as Promise<void>,
			disable: () => invoke('set_autostart', { enabled: false }) as Promise<void>,
			dialogOpen,
			receiveSubfolders,
			...utils
		};
	},

	data() {
		return {
			isAppInForeground: false,
			discoveryRunning: ref(false),
			isDragHovering: ref(false),
			pasteInFlight: ref(false),

			requests: ref<ChannelMessage[]>([]),
			endpointsInfo: ref<EndpointInfo[]>([]),
			toDelete: ref<ToDelete[]>([]),
			handshakeDrops: new Set<string>(),
			alwaysAccept: {} as Record<string, boolean>,
			rates: {} as Record<string, { t: number; bytes: number; speed: number }>,
			outboundPayload: ref<OutboundPayload | undefined>(),

			// eslint-disable-next-line no-undef
			unlisten: Array<UnlistenFn>(),

			version: opt<string>(),

			autostart: ref<boolean>(true),
			realclose: ref<boolean>(false),
			startminimized: ref<boolean>(false),
			filemanagerMenu: ref<boolean>(true),
			visibility: ref<Visibility>('Visible'),
			downloadPath: ref<string | undefined>(),

			hostname: ref<string>(),
			theme: ref<'light' | 'dark' | 'system'>('system'),
			connectingId: opt<string>(),

			settingsOpen: ref<boolean>(false),
			historyOpen: ref<boolean>(false),
			keepHistory: ref<boolean>(true),

			new_version: opt<string>(),
		};
	},

	mounted: function () {
		nextTick(async () => {
			this.getTheme(this);
			await this.getLanguage(this);
			await this.getDeviceName(this);
			this.version = await getVersion();

			await this.getVisibility(this);

			if (!await this.store.has(autostartKey)) {
				await this.setAutoStart(this, true);
			} else {
				await this.applyAutoStart(this);
			}

			await this.getRealclose(this);
			await this.getStartMinimized(this);
			await this.getFileManagerMenu(this);
			await this.getDownloadPath(this);
			await this.getKeepHistory(this);
			await loadHistory();

			// Check permission for notification
			if (!await isPermissionGranted()) {
				await requestPermission();
			}

			this.unlisten.push(
				await listen('rs2js_visibility', (event) => {
					// The tray toggle changed visibility; keep the UI in sync.
					const v = numberToVisibility[event.payload as number];
					if (v) this.visibility = v;
				})
			);

			this.unlisten.push(
				await listen('rs2js_channelmessage', async (event) => {
					const cm = event.payload as ChannelMessage;
					// The transfer now has a real state; the endpoint's
					// "Connecting…" placeholder is done.
					if (this.connectingId === cm.id) this.connectingId = null;
					const idx = this.requests.findIndex((el) => el.id === cm.id);

					if (cm.state === "Disconnected") {
						// A drop before SendingFiles on an outbound BLE transfer is the
						// phone abandoning the handshake — typically because its
						// unassociated Wi-Fi radio is scanning and starving Bluetooth
						// (it never even shows a consent prompt). Tag it so the card
						// can explain instead of shrugging "unexpected". A non-BLE id
						// is a network endpoint; its failures are reachability, not
						// handshake, so it gets no such tag.
						const prevState = idx !== -1 ? this.requests.at(idx)?.state : undefined;
						if (cm.rtype === 'Outbound' && cm.id.startsWith('ble://')
							&& prevState !== 'SendingFiles' && prevState !== 'Finished') {
							this.handshakeDrops.add(cm.id);
						}
						// A Wi-Fi endpoint that failed to connect is a stale mDNS
						// card (the device left the network) — remove it so it can't
						// be clicked again; the live BLE card stays.
						const eidx = this.endpointsInfo.findIndex((e) => e.id === cm.id && !e.ble_addr);
						if (eidx !== -1) this.endpointsInfo.splice(eidx, 1);
						this.toDelete.push({
							id: cm.id,
							triggered: new Date().getTime()
						});
					} else {
						this.handshakeDrops.delete(cm.id);
					}

					// Transfer-speed bookkeeping (EMA) for the progress card.
					const ack = cm.meta?.ack_bytes as number | undefined;
					if (ack !== undefined && ['SendingFiles', 'ReceivingFiles'].includes(cm.state ?? '')) {
						const now = Date.now();
						const r = this.rates[cm.id];
						if (!r) {
							this.rates[cm.id] = { t: now, bytes: ack, speed: 0 };
						} else if (now - r.t >= 250 && ack >= r.bytes) {
							const inst = (ack - r.bytes) / ((now - r.t) / 1000);
							this.rates[cm.id] = { t: now, bytes: ack, speed: r.speed > 0 ? r.speed * 0.7 + inst * 0.3 : inst };
						}
					} else if (['Finished', 'Cancelled', 'Rejected'].includes(cm.state ?? '')) {
						delete this.rates[cm.id];
					}

					// Auto-accept transfers from trusted devices.
					if (cm.state === 'WaitingForUserConsent') {
						const from = cm.meta?.source?.name;
						if (from && (await utils.getTrusted(this.vm)).includes(from)) {
							utils.sendCmd(this.vm, cm.id, 'AcceptTransfer');
							this.toastStore.addToast(t('auto_accepted', { name: from }), ToastType.Info);
						}
					}

					// Desktop notification when a transfer lands and the window
					// isn't focused (tray / background use).
					if (cm.state === 'Finished' && cm.rtype === 'Inbound' && !document.hasFocus()) {
						if (await isPermissionGranted()) {
							const from = cm.meta?.source?.name ?? t('nearby_device');
							// Via Rust so it carries our app name and icon (the
							// plugin's would show up as "open-quickshare").
							await invoke('notify', {
								title: 'Open QuickShare',
								body: cm.meta?.files?.length
									? t('notif_received_files', { count: cm.meta.files.length, name: from })
									: t('notif_received_text', { name: from }),
							});
						}
					}

					// TODO - Automatically open || copy to clipboard + toast

					if (idx !== -1) {
						const prev = this.requests.at(idx);
						const merged = {
							...cm,
							state: cm.state ?? prev!.state,
							meta: cm.meta ?? prev!.meta,
						};
						// Update the existing message at index 'idx'
						this.requests.splice(idx, 1, merged);
						// Remember it once, when it reaches its final state.
						const ended = ['Finished', 'Cancelled', 'Rejected', 'Disconnected'];
						if (this.keepHistory && cm.state && !ended.includes(prev!.state ?? '')) {
							const device = merged.meta?.source?.name
								?? this.endpointsInfo.find((e) => e.id === cm.id)?.name
								?? 'Unknown';
							const entry = entryFor(merged, device);
							if (entry) addHistory(entry).catch((e) => console.error('history: could not save', e));
						}
					} else {
						// Push the new message if not found
						this.requests.push(cm);
					}

					return;
				})
			);

			this.unlisten.push(
				await listen('rs2js_endpointinfo', (event) => {
					const ei = event.payload as EndpointInfo;
					const idx = this.endpointsInfo.findIndex((el) => el.id === ei.id);

					if (!ei.present) {
						if (idx !== -1) {
							this.endpointsInfo.splice(idx, 1);
						}

						return;
					}

					if (idx !== -1) {
						this.endpointsInfo.splice(idx, 1, ei);
					} else {
						this.endpointsInfo.push(ei);
					}
				})
			);

			this.unlisten.push(
				await listen('visibility_updated', async () => {
					console.log("Visibility changed");
					await this.getVisibility(this);
				})
			);

			// "Send via Quick Share" from the file manager (`--send <files>`):
			// collect files queued before the UI was up, and later requests.
			this.unlisten.push(await listen('rs2js_send_files', () => this.collectPendingSend()));
			await this.collectPendingSend();

			this.unlisten.push(
				await getCurrentWindow().onDragDropEvent(async (event) => {
					if (event.payload.type === 'over') {
						this.isDragHovering = true;
					} else if (event.payload.type === 'drop') {
						console.log("Dropped");
						this.isDragHovering = false;
						this.outboundPayload = {
							Files: event.payload.paths
						} as OutboundPayload;
						if (!this.discoveryRunning) await invoke('start_discovery');
						this.discoveryRunning = true;
					} else {
						this.isDragHovering = false;
					}
				})
			);

			// Paste-to-share: Ctrl/Cmd+V and Ctrl+Shift+V share the clipboard
			// (files as-is, text as a generated .txt). WebKitGTK never fires a
			// 'paste' event outside editable elements, so listen for the key.
			const onPasteKey = (e: KeyboardEvent) => {
				if (!(e.ctrlKey || e.metaKey) || e.altKey || (e.key !== 'v' && e.key !== 'V') || e.repeat) return;
				const el = document.activeElement;
				if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || (el as HTMLElement).isContentEditable)) return;
				e.preventDefault();
				this.pasteFromClipboard();
			};
			window.addEventListener('keydown', onPasteKey);
			this.unlisten.push(() => window.removeEventListener('keydown', onPasteKey));

			await this.getLatestVersion(this);
			// The app lives in the tray for days at a time; look again now and
			// then so a release published meanwhile still gets announced.
			const updateCheck = setInterval(() => this.getLatestVersion(this), 6 * 60 * 60 * 1000);
			this.unlisten.push(() => clearInterval(updateCheck));
		});
	},

	unmounted: function() {
		this.unlisten.forEach((el) => el());
	},

	computed: {
		vm() {
			return this;
		},
		displayedIsEmpty(): boolean {
			return this.displayedItems.length == 0
		},
		displayedItems(): Array<DisplayedItem> {
			return this._displayedItems(this);
		}
	},

	methods: {
		collectPendingSend: async function() {
			const files = await invoke('take_pending_send') as string[] | null;
			if (files === null) return;
			if (files.length === 0) {
				this.toastStore.addToast(t('only_files'), ToastType.Error);
				return;
			}
			this.outboundPayload = {
				Files: files
			} as OutboundPayload;
			if (!this.discoveryRunning) await invoke('start_discovery');
			this.discoveryRunning = true;
			this.toastStore.addToast(t('choose_device', { count: files.length }), ToastType.Info);
		},
		pasteFromClipboard: async function() {
			if (this.pasteInFlight) return;
			this.pasteInFlight = true;
			try {
				const res = await invoke('resolve_paste') as { paths: string[], is_text: boolean };
				this.outboundPayload = {
					Files: res.paths
				} as OutboundPayload;
				if (!this.discoveryRunning) await invoke('start_discovery');
				this.discoveryRunning = true;
				this.toastStore.addToast(
					res.is_text ? t('sharing_clipboard_text') : t('sharing_clipboard_files', { count: res.paths.length }),
					ToastType.Success);
			} catch (e) {
				this.toastStore.addToast(typeof e === 'string' ? e : t('nothing_shareable'), ToastType.Error);
				console.error("Paste failed", e);
			} finally {
				this.pasteInFlight = false;
			}
		},
		writeToClipboard: async function(text: string) {
			try {
				// Rust side: GTK clipboard first so it works on Wayland without XWayland.
				await invoke('copy_text', { text });
				this.toastStore.addToast(t('copied'), ToastType.Success);
			} catch (e) {
				this.toastStore.addToast(typeof e === 'string' ? e : t('copy_error'), ToastType.Error);
				console.error("Error copying text", e);
			}
		},
		openUrl: async function(url: string) {
			// The toast doubles as proof the click handler fired — a launch
			// problem after this point shows up in the backend log.
			this.toastStore.addToast(t('opening'), ToastType.Info);
			try {
				// Direct xdg-open via a Rust command — the shell plugin's open()
				// silently rejects without a configured scope.
				await invoke('open_path', { path: url });
			} catch (e) {
				this.toastStore.addToast(typeof e === 'string' ? e : t('open_error'), ToastType.Error);
				console.error("Error opening URL", e);
			}
		},
		dirOf: function(p: string): string {
			const i = p.lastIndexOf('/');
			return i > 0 ? p.substring(0, i) : p;
		},
		acceptTransfer: async function(item: DisplayedItem) {
			if (this.alwaysAccept[item.id] && item.name && item.name !== 'Unknown') {
				await utils.addTrusted(this.vm, item.name);
				this.toastStore.addToast(t('will_auto_accept', { name: item.name }), ToastType.Info);
			}
			utils.sendCmd(this.vm, item.id, 'AcceptTransfer');
		},
		canRetry: function(item: DisplayedItem): boolean {
			return !!this.outboundPayload
				&& this.endpointsInfo.some((e) => e.id === item.id || (e.name ?? '') === item.name);
		},
		retrySend: async function(item: DisplayedItem) {
			const ei = this.endpointsInfo.find((e) => e.id === item.id)
				?? this.endpointsInfo.find((e) => (e.name ?? '') === item.name);
			if (!ei || !this.outboundPayload) {
				this.toastStore.addToast(t('nothing_to_retry'), ToastType.Error);
				return;
			}
			utils.removeRequest(this.vm, item.id);
			await utils.sendInfo(this.vm, ei.id);
		},
	},
}
</script>