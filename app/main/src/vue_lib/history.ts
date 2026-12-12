// Finished transfers, kept in their own store file next to the settings.
import { load, Store } from '@tauri-apps/plugin-store';
import { ref } from 'vue';

import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';

export interface HistoryEntry {
	/** Unique per entry (a device can appear many times). */
	key: string,
	time: number,
	outbound: boolean,
	device: string,
	/** How it ended. */
	state: 'Finished' | 'Cancelled' | 'Rejected' | 'Disconnected',
	files?: string[],
	text_type?: string,
	text_payload?: string,
	destination?: string,
	saved_paths?: string[],
	total_bytes?: number,
}

const FILE = '.history.json';
const KEY = 'entries';
const MAX_ENTRIES = 200;
export const historyEnabledKey = 'keep_history';

/** Newest first. */
export const history = ref<HistoryEntry[]>([]);

let store: Store | undefined;
async function getStore(): Promise<Store> {
	store ??= await load(FILE, { autoSave: false });
	return store;
}

async function persist() {
	const s = await getStore();
	await s.set(KEY, history.value);
	await s.save();
}

export async function loadHistory() {
	try {
		history.value = (await (await getStore()).get<HistoryEntry[]>(KEY)) ?? [];
	} catch (e) {
		console.error('history: could not load', e);
	}
}

/** The entry for a transfer that just ended, or undefined if there is
 *  nothing worth remembering (a connection that failed before any content
 *  was known). */
export function entryFor(cm: ChannelMessage, device: string): HistoryEntry | undefined {
	const state = cm.state;
	if (state !== 'Finished' && state !== 'Cancelled' && state !== 'Rejected' && state !== 'Disconnected') return undefined;
	const meta = cm.meta;
	const hasContent = !!meta?.files?.length || !!meta?.text_type;
	if (!hasContent) return undefined;
	const total = Number(meta?.total_bytes ?? 0);
	return {
		key: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
		time: Date.now(),
		outbound: cm.rtype === 'Outbound',
		device,
		state,
		files: meta?.files ?? undefined,
		text_type: meta?.text_type ?? undefined,
		// Only what arrived: a cancelled or declined text was never received.
		text_payload: state === 'Finished' ? (meta?.text_payload ?? undefined) : undefined,
		destination: state === 'Finished' ? (meta?.destination ?? undefined) : undefined,
		saved_paths: state === 'Finished' ? (meta?.saved_paths ?? undefined) : undefined,
		total_bytes: total > 0 ? total : undefined,
	};
}

export async function addHistory(entry: HistoryEntry) {
	history.value = [entry, ...history.value].slice(0, MAX_ENTRIES);
	await persist();
}

export async function removeHistory(key: string) {
	history.value = history.value.filter((e) => e.key !== key);
	await persist();
}

export async function clearHistory() {
	history.value = [];
	await persist();
}
