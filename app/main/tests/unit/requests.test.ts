import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';
import { EndpointInfo } from '@martichou/core_lib/bindings/EndpointInfo';
import { OutboundPayload } from '@martichou/core_lib/bindings/OutboundPayload';
import { DisplayedItem, utils } from '../../src/vue_lib';
import { TauriVM } from '../../src/vue_lib/helper/ParamsHelper';

vi.mock('@tauri-apps/plugin-store', () => ({ load: vi.fn() }));

const LAN = '192.168.1.7:4000';
const BLE = 'ble://Pixel';

const lanCard = { id: LAN, name: 'Pixel', ip: '192.168.1.7', port: '4000', present: true } as EndpointInfo;
const bleCard = { id: BLE, name: 'Pixel', ble_addr: '11:22:33:44:55:66', endpoint_id: '50584c31', present: true } as EndpointInfo;
const files = (...names: string[]): OutboundPayload => ({ Files: names });

let vm: TauriVM;
let invoke: ReturnType<typeof vi.fn>;

beforeEach(() => {
	invoke = vi.fn(async () => {});
	vm = {
		store: { get: vi.fn(async () => ['Pixel']) },
		requests: [],
		endpointsInfo: [bleCard],
		toDelete: [],
		outboundPayload: files('a.jpg'),
		sends: {},
		handshakeDrops: new Set(),
		rates: {},
		connectingId: null,
		keepHistory: false,
		discoveryRunning: true,
		invoke,
	} as unknown as TauriVM;
});

const event = (id: string, state: string, rtype = 'Outbound', name = 'Pixel') => utils.storeMessage(vm, {
	id, state, rtype, direction: 'LibToFront', action: null, meta: { source: { name, device_type: 'Phone' } },
} as unknown as ChannelMessage);

const item = (id: string): DisplayedItem => utils._displayedItems(vm).find((el) => el.id === id)!;

/** What was handed to the library, in order. */
const sent = () => invoke.mock.calls
	.filter(([cmd]) => cmd === 'send_payload')
	.map(([, args]) => ({ id: args.message.id, ob: args.message.ob }));

describe('sending', () => {
	it('names the endpoint that was picked', async () => {
		await utils.sendInfo(vm, BLE);
		expect(invoke.mock.calls[0][1].message).toMatchObject({ id: BLE, ble: true, endpoint_id: '50584c31' });
	});

	it('starts no second send to a card whose first one has not ended', async () => {
		await utils.sendInfo(vm, BLE);
		// Still queued or connecting, whatever is selected meanwhile.
		await utils.clearSending(vm);
		vm.outboundPayload = files('b.jpg');
		vm.endpointsInfo = [bleCard];
		await utils.sendInfo(vm, BLE);
		expect(sent()).toHaveLength(1);

		// Under way: the handshake, the other user's answer, the transfer.
		for (const state of ['SentUkeyClientInit', 'SentIntroduction', 'SendingFiles']) {
			event(BLE, state);
			expect(vm.connectingId).toBeNull();
			await utils.sendInfo(vm, BLE);
			expect(sent()).toHaveLength(1);
			expect(vm.sends[BLE].payload).toEqual(files('a.jpg'));
		}

		event(BLE, 'Finished');
		await utils.sendInfo(vm, BLE);
		expect(sent()).toEqual([{ id: BLE, ob: files('a.jpg') }, { id: BLE, ob: files('b.jpg') }]);
	});

	it('is possible again after the library refused one', async () => {
		invoke.mockRejectedValueOnce('stopped');
		await expect(utils.sendInfo(vm, BLE)).rejects.toBe('stopped');
		await utils.sendInfo(vm, BLE);
		expect(sent()).toHaveLength(2);
	});
});

describe('retry', () => {
	it('sends the files of the failed send', async () => {
		await utils.sendInfo(vm, BLE);
		event(BLE, 'Disconnected');
		vm.outboundPayload = files('b.jpg');
		await utils.retrySend(vm, item(BLE));
		// And again, from the record of the retry.
		event(BLE, 'Cancelled');
		await utils.clearSending(vm);
		vm.endpointsInfo = [bleCard];
		await utils.retrySend(vm, item(BLE));
		expect(sent()).toEqual(Array(3).fill({ id: BLE, ob: files('a.jpg') }));
	});

	it('is not offered for a receive', async () => {
		event('ble-l2cap-1', 'Disconnected', 'Inbound');
		expect(utils.retryTarget(vm, item('ble-l2cap-1'))).toBeUndefined();
		await utils.retrySend(vm, item('ble-l2cap-1'));
		expect(sent()).toHaveLength(0);
		expect(vm.requests).toHaveLength(1);
	});

	it('goes to the Bluetooth card once the network card is gone', async () => {
		vm.endpointsInfo = [lanCard, bleCard];
		expect(utils._displayedItems(vm).map((el) => el.id)).toEqual([LAN]);
		// The connect fails, or the handshake, or the transfer.
		for (const before of [[], ['SentUkeyClientInit'], ['SentIntroduction', 'SendingFiles']]) {
			vm.endpointsInfo = [lanCard, bleCard];
			vm.requests = [];
			invoke.mockClear();
			await utils.sendInfo(vm, LAN);
			for (const state of before) event(LAN, state);
			event(LAN, 'Disconnected');
			expect(vm.endpointsInfo).toEqual([bleCard]);
			expect(utils._displayedItems(vm).map((el) => el.id)).toEqual([BLE, LAN]);
			await utils.retrySend(vm, item(LAN));
			expect(sent().map((s) => s.id)).toEqual([LAN, BLE]);
			event(BLE, 'Disconnected');
		}
	});

	it('takes the place of an earlier result on the Bluetooth card', async () => {
		await utils.sendInfo(vm, BLE);
		event(BLE, 'Finished');

		vm.endpointsInfo = [lanCard, bleCard];
		vm.outboundPayload = files('b.jpg');
		await utils.sendInfo(vm, LAN);
		event(LAN, 'Disconnected');
		await utils.retrySend(vm, item(LAN));
		// Nothing of the first send is left to be cleared.
		expect(utils._displayedItems(vm)).toEqual([expect.objectContaining({ id: BLE, endpoint: true, connecting: true })]);

		utils.storeMessage(vm, {
			id: BLE, state: 'Disconnected', rtype: 'Outbound', direction: 'LibToFront', action: null, meta: null,
		} as unknown as ChannelMessage);
		await utils.retrySend(vm, item(BLE));
		expect(sent().slice(2)).toEqual(Array(2).fill({ id: BLE, ob: files('b.jpg') }));
	});

	it('knows the device although the connect failed before any other event', async () => {
		const failed = { id: LAN, state: 'Disconnected', rtype: 'Outbound', direction: 'LibToFront', action: null, meta: null };
		const unnamed = { ...bleCard, id: 'ble://other', name: 'Unknown' };
		vm.endpointsInfo = [lanCard, unnamed];
		await utils.sendInfo(vm, LAN);
		utils.storeMessage(vm, failed as unknown as ChannelMessage);
		expect(item(LAN).name).toBe('Pixel');
		expect(utils.retryTarget(vm, item(LAN))).toBeUndefined();
		vm.endpointsInfo.push(bleCard);
		expect(utils.retryTarget(vm, item(LAN))?.id).toBe(BLE);

		// Nor does a device without a name match another one.
		vm.requests = [];
		vm.endpointsInfo = [{ ...lanCard, name: null } as EndpointInfo, unnamed];
		await utils.sendInfo(vm, LAN);
		utils.storeMessage(vm, failed as unknown as ChannelMessage);
		expect(utils.retryTarget(vm, item(LAN))).toBeUndefined();
	});

	it('leaves the failed card alone while another send is connecting', async () => {
		const other = { ...bleCard, id: 'ble://Tab', name: 'Tab' };
		vm.endpointsInfo = [bleCard, other];
		await utils.sendInfo(vm, BLE);
		event(BLE, 'Rejected');
		vm.outboundPayload = files('b.jpg');
		await utils.sendInfo(vm, other.id);
		await utils.clearSending(vm);
		vm.endpointsInfo = [bleCard, other];

		await utils.retrySend(vm, item(BLE));
		expect(sent()).toHaveLength(2);
		expect(item(BLE).state).toBe('Rejected');
		expect(vm.sends[BLE].payload).toEqual(files('a.jpg'));

		event(other.id, 'Finished', 'Outbound', 'Tab');
		await utils.retrySend(vm, item(BLE));
		expect(sent()[2]).toEqual({ id: BLE, ob: files('a.jpg') });
	});
});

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
