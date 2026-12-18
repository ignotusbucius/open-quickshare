<script setup lang="ts">
import { utils, useToastStore, ToastType } from '../vue_lib';
import { t, languages, languageSetting } from '../i18n';
import { PropType, ref, watchEffect } from 'vue';
import { TauriVM } from '../vue_lib/helper/ParamsHelper';

const props = defineProps({
	vm: {
		type: Object as PropType<TauriVM>,
		required: true
	}
});

const trusted = ref<string[]>([]);
watchEffect(async () => {
	if (props.vm.settingsOpen) trusted.value = await utils.getTrusted(props.vm);
});
async function dropTrusted(name: string) {
	trusted.value = await utils.removeTrusted(props.vm, name);
}

/** The reason the keep-Wi-Fi switch would not turn on, for a code from the backend. */
function keepWifiMessage(code: string) {
	const known = ['card', 'helper', 'refused', 'failed', 'no_wifi'];
	return t('keep_wifi_err_' + (known.includes(code) ? code : 'failed'));
}

const emit = defineEmits(['close']);

const toastStore = useToastStore();
async function toggleFileManagerMenu() {
	const enable = !props.vm.filemanagerMenu;
	try {
		await utils.setFileManagerMenu(props.vm, enable);
		toastStore.addToast(t(enable ? 'fm_added' : 'fm_removed'), ToastType.Success);
	} catch (e) {
		toastStore.addToast(typeof e === 'string' ? e : t('fm_error'), ToastType.Error);
	}
}

function openDownloadPicker() {
	props.vm.dialogOpen({
		title: t('pick_download_title'),
		directory: true,
		multiple: false,
	}).then(async (el) => {
		if (el === null) {
			return;
		}

		await utils.setDownloadPath(props.vm, el as string);
	});
}
</script>

<template>
	<div v-if="vm.settingsOpen" class="absolute z-10 w-full h-full flex justify-center items-center bg-black bg-opacity-25">
		<div class="bg-white dark:bg-neutral-800 rounded-xl shadow-xl p-4 w-[24rem] max-h-[85%] flex flex-col">
			<div class="flex flex-row justify-between items-center shrink-0">
				<h3 class="font-medium text-xl">
					{{ t('settings') }}
				</h3>
				<div class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out" @click="emit('close')">
					{{ t('close') }}
				</div>
			</div>
			<div class="py-4 flex flex-col flex-1 min-h-0 overflow-y-auto">
				<div class="form-control rounded-xl p-3">
					<label class="flex flex-col items-start gap-1">
						<span class="label-text">{{ t('device_name') }}</span>
						<input
							type="text" :value="vm.hostname" :placeholder="t('device_name')"
							@change="(e) => utils.setDeviceName(vm, (e.target as HTMLInputElement).value)"
							class="w-full bg-transparent border border-gray-500 border-opacity-20 rounded-lg px-2 py-1 text-sm focus:outline-none focus:border-green-400">
						<span class="text-xs opacity-60">{{ t('device_name_hint') }}</span>
					</label>
				</div>
				<div class="form-control rounded-xl p-3">
					<label class="flex flex-col items-start gap-1">
						<span class="label-text">{{ t('language') }}</span>
						<select
							:value="languageSetting"
							@change="(e) => utils.setLanguage(vm, (e.target as HTMLSelectElement).value)"
							class="w-full bg-transparent border border-gray-500 border-opacity-20 rounded-lg px-2 py-1 text-sm focus:outline-none focus:border-green-400">
							<option value="system" class="text-black">
								{{ t('language_system') }}
							</option>
							<option v-for="(name, tag) in languages" :key="tag" :value="tag" class="text-black">
								{{ name }}
							</option>
						</select>
						<span class="text-xs opacity-60">{{ t('language_hint') }}</span>
					</label>
				</div>
				<div class="form-control rounded-xl p-3">
					<span class="label-text block">{{ t('appearance') }}</span>
					<span class="text-xs opacity-60 block mb-2">{{ t('appearance_hint') }}</span>
					<div class="flex flex-row gap-1 bg-gray-500 bg-opacity-10 rounded-lg p-1">
						<button
							v-for="opt in (['system', 'light', 'dark'] as const)" :key="opt"
							@click="utils.setTheme(vm, opt)"
							class="flex-1 text-sm rounded-md py-1 transition duration-150 ease-in-out active:scale-95"
							:class="vm.theme === opt ? 'bg-green-200 text-black' : 'hover:bg-gray-500 hover:bg-opacity-10'">
							{{ t(`theme_${opt}`) }}
						</button>
					</div>
				</div>
				<div class="form-control rounded-xl p-3">
					<span class="label-text block">{{ t('trusted_devices') }}</span>
					<span class="text-xs opacity-60 block mb-2">
						{{ t('trusted_hint') }}
					</span>
					<p v-if="trusted.length === 0" class="text-xs opacity-40">
						{{ t('trusted_none') }}
					</p>
					<div v-for="device in trusted" :key="device" class="flex flex-row items-center justify-between text-sm py-1">
						<span class="overflow-hidden text-ellipsis whitespace-nowrap">{{ device }}</span>
						<button
							class="px-2 rounded-md hover:bg-gray-500 hover:bg-opacity-10 active:scale-95 transition duration-150 ease-in-out"
							@click="dropTrusted(device)">
							✕
						</button>
					</div>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-row justify-between items-center gap-3" @click="utils.setAutoStart(vm, !vm.autostart)">
						<span class="flex flex-col">
							<span class="label-text">{{ t('start_on_boot') }}</span>
							<span class="text-xs opacity-60">{{ t('start_on_boot_hint') }}</span>
						</span>
						<input type="checkbox" :checked="vm.autostart" class="checkbox focus:outline-none">
					</label>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-row justify-between items-center gap-3" @click="utils.setRealClose(vm, !vm.realclose)">
						<span class="flex flex-col">
							<span class="label-text">{{ t('keep_running') }}</span>
							<span class="text-xs opacity-60">{{ t('keep_running_hint') }}</span>
						</span>
						<input type="checkbox" :checked="!vm.realclose" class="checkbox focus:outline-none">
					</label>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-row justify-between items-center gap-3" @click="utils.setStartMinimized(vm, !vm.startminimized)">
						<span class="flex flex-col">
							<span class="label-text">{{ t('start_minimized') }}</span>
							<span class="text-xs opacity-60">{{ t('start_minimized_hint') }}</span>
						</span>
						<input type="checkbox" :checked="vm.startminimized" class="checkbox focus:outline-none">
					</label>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-row justify-between items-center gap-3" @click="toggleFileManagerMenu()">
						<span class="flex flex-col">
							<span class="label-text">{{ t('fm_menu') }}</span>
							<span class="text-xs opacity-60">{{ t('fm_menu_hint') }}</span>
						</span>
						<input type="checkbox" :checked="vm.filemanagerMenu" class="checkbox focus:outline-none">
					</label>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-row justify-between items-center gap-3" @click="utils.setKeepHistory(vm, !vm.keepHistory)">
						<span class="flex flex-col">
							<span class="label-text">{{ t('keep_history') }}</span>
							<span class="text-xs opacity-60">{{ t('keep_history_hint') }}</span>
						</span>
						<input type="checkbox" :checked="vm.keepHistory" class="checkbox focus:outline-none">
					</label>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-row justify-between items-center gap-3" @click.prevent="utils.setKeepWifi(vm, !vm.keepWifi)">
						<span class="flex flex-col">
							<span class="label-text">{{ t('keep_wifi') }}</span>
							<span class="text-xs opacity-60">{{ t('keep_wifi_hint') }}</span>
							<span v-if="vm.keepWifiError" class="text-xs text-error mt-1">{{ keepWifiMessage(vm.keepWifiError) }}</span>
						</span>
						<span v-if="vm.keepWifiBusy" class="loading loading-spinner loading-sm" />
						<input v-else type="checkbox" :checked="vm.keepWifi" class="checkbox focus:outline-none">
					</label>
				</div>
				<div class="form-control hover:bg-gray-500 hover:bg-opacity-10 rounded-xl p-3">
					<label class="cursor-pointer flex flex-col items-start" @click="openDownloadPicker()">
						<span class="label-text">{{ t('download_folder') }}</span>
						<span class="text-xs opacity-60">{{ t('download_folder_hint') }}</span>
						<span class="overflow-hidden whitespace-nowrap text-ellipsis text-xs opacity-60 max-w-80">
							> {{ vm.downloadPath ?? t('download_folder_default') }}
						</span>
					</label>
				</div>
			</div>
		</div>
	</div>
</template>