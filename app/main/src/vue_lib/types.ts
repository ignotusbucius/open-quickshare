import { State } from '@martichou/core_lib/bindings/State';
import { DeviceType } from '@martichou/core_lib/bindings/DeviceType';
import { Visibility } from '@martichou/core_lib/bindings/Visibility';

export interface ToDelete {
	id: string,
	triggered: number
}

export interface DisplayedItem {
	id: string,
	name: string,
	deviceType: DeviceType,
	endpoint: boolean,
	connecting?: boolean,
	/** A transfer we are sending (vs. receiving). */
	outbound?: boolean,

	state?: State,
	pin_code?: string,
	files?: string[],
	text_description?: string,
	text_payload?: string,
	text_type?: string,
	destination?: string,
	saved_paths?: string[],
	total_bytes?: number,
	ack_bytes?: number,
}

export const visibilityToNumber: { [key in Visibility]: number } = {
	'Visible': 0,
	'Invisible': 1,
	'Temporarily': 2,
};

export const numberToVisibility: { [key: number]: Visibility } = {
	0: "Visible",
	1: "Invisible",
	2: "Temporarily",
};

export const autostartKey = "autostart";
export const realcloseKey = "realclose";
export const startminimizedKey = "startminimized";
export const filemanagerMenuKey = 'filemanager_menu';
export const forceWifiDirectKey = 'force_wifi_direct';
export const visibilityKey = "visibility";
export const downloadPathKey = "download_path";
export const deviceNameKey = "device_name";
export const trustedKey = "trusted_devices";
export const stateToDisplay: Array<Partial<State>> = ["SentUkeyClientInit", "ReceivedPairedKeyResult", "WaitingForUserConsent", "ReceivingFiles", "Disconnected",
	"Finished", "SentIntroduction", "SendingFiles", "Cancelled", "Rejected"]

/** The states a transfer ends in. */
export const finalStates: Array<Partial<State>> = ['Finished', 'Cancelled', 'Rejected', 'Disconnected'];

export interface Toast {
	id: number;
	type: ToastType;
	message: string;
}

export enum ToastType {
	Success = "SUCCESS",
	Error = "ERROR",
	Info = "INFO",
}