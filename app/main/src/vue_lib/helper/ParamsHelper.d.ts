import { Store } from '@tauri-apps/plugin-store';
import { UnlistenFn } from '@tauri-apps/api/event';

import { ToDelete } from '../types';

import { EndpointInfo } from '@martichou/core_lib/bindings/EndpointInfo';
import { Visibility } from '@martichou/core_lib/bindings/Visibility';
import { OutboundPayload } from '@martichou/core_lib/bindings/OutboundPayload';
import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';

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
    sends: Record<string, { name: string | null; payload: OutboundPayload }>;
    /** Sends the phone dropped before it asked its user. */
    handshakeDrops: Set<string>;
    rates: Record<string, { t: number; bytes: number; speed: number }>;
    unlisten: Array<UnlistenFn>;
    version: string | null;
    autostart: boolean;
    realclose: boolean;
    startminimized: boolean;
    filemanagerMenu: boolean;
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