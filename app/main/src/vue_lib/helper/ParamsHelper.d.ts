import { Store } from '@tauri-apps/plugin-store';
import { UnlistenFn } from '@tauri-apps/api/event';

import { ToDelete } from '../types';

import { EndpointInfo } from '@martichou/core_lib/bindings/EndpointInfo';
import { Visibility } from '@martichou/core_lib/bindings/Visibility';
import { OutboundPayload } from '@martichou/core_lib/bindings/OutboundPayload';
import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';

/** What a retry goes by. */
export interface SentRecord {
    name: string | null;
    payload: OutboundPayload;
    endpointId: string | null;
    /** Only the device with that endpoint id will do: direct links were forced
     *  for this send, or for the one it is a retry of. */
    endpointRequired: boolean;
}

export interface TauriVM {
	store: Store;
    isAppInForeground: boolean;
    discoveryRunning: boolean;
    isDragHovering: boolean;
    requests: ChannelMessage[];
    endpointsInfo: EndpointInfo[];
    toDelete: ToDelete[];
    outboundPayload: OutboundPayload | undefined;
    /** Each send, by the id of its card. That card may be gone by the time the
     *  send fails, and a failure to connect says nothing about the device. */
    sends: Record<string, SentRecord>;
    /** Sends the phone dropped before it asked its user. */
    handshakeDrops: Set<string>;
    rates: Record<string, { t: number; bytes: number; speed: number }>;
    unlisten: Array<UnlistenFn>;
    version: string | null;
    autostart: boolean;
    realclose: boolean;
    startminimized: boolean;
    filemanagerMenu: boolean;
    /** Null where there are no direct links. */
    forceWifiDirect: boolean | null;
    visibility: Visibility;
    downloadPath: string | undefined;
    hostname: string | undefined;
    theme: 'light' | 'dark' | 'system';
    connectingId: string | null;
    settingsOpen: boolean;
    historyOpen: boolean;
    keepHistory: boolean;
    new_version: string | null;
    enable: () => Promise<void>;
    disable: () => Promise<void>;
    invoke: (cmd: string, args?: InvokeArgs) => Promise<unknown>
    setVisibility: (vm: TauriVM, visibility: Visibility) => Promise<void>;

    displayedIsEmpty: boolean;
    displayedItems: DisplayedItem[];

    // Remapped function for compatibility with Tauri v1 and v2
    dialogOpen: (options?: {
        title: string,
        directory: boolean,
        multiple: boolean,
    }) => Promise<unknown>;
}