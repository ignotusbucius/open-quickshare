import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';
import { utils } from '../../src/vue_lib';
import { TauriVM } from '../../src/vue_lib/helper/ParamsHelper';

vi.mock('@tauri-apps/plugin-store', () => ({ load: vi.fn() }));

let vm: TauriVM;
let invoke: ReturnType<typeof vi.fn>;

beforeEach(() => {
	invoke = vi.fn(async () => {});
	vm = {
		store: { get: vi.fn(async () => ['Pixel']) },
		requests: [],
		endpointsInfo: [],
		toDelete: [],
		handshakeDrops: new Set(),
		rates: {},
		connectingId: null,
		keepHistory: false,
		invoke,
	} as unknown as TauriVM;
});

const event = (id: string, state: string, rtype = 'Outbound', name = 'Pixel') => utils.storeMessage(vm, {
	id, state, rtype, direction: 'LibToFront', action: null, meta: { source: { name, device_type: 'Phone' } },
} as unknown as ChannelMessage);

describe('events', () => {
	it('stay in order while the trusted list is read', async () => {
		let answer: (list: string[]) => void = () => {};
		vm.store.get = vi.fn(() => new Promise((resolve) => { answer = resolve; })) as never;
		event('ble-l2cap-1', 'WaitingForUserConsent', 'Inbound');
		const accepted = utils.acceptIfTrusted(vm, 'ble-l2cap-1', 'Pixel');
		event('ble-l2cap-1', 'Disconnected', 'Inbound');
		answer(['Pixel']);
		expect(await accepted).toBe(false);
		expect(vm.requests.map((el) => el.state)).toEqual(['Disconnected']);
		expect(invoke).not.toHaveBeenCalled();
	});

	it('accept a trusted device that still waits', async () => {
		event('ble-l2cap-2', 'WaitingForUserConsent', 'Inbound');
		expect(await utils.acceptIfTrusted(vm, 'ble-l2cap-2', 'Stranger')).toBe(false);
		expect(await utils.acceptIfTrusted(vm, 'ble-l2cap-2', 'Pixel')).toBe(true);
		expect(invoke).toHaveBeenCalledOnce();
	});
});
