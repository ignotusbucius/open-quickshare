<script setup lang="ts">
import { PropType } from 'vue';
import { utils } from '../vue_lib';
import { history, removeHistory, clearHistory, HistoryEntry } from '../vue_lib/history';
import { t, locale } from '../i18n';

defineProps({
	enabled: {
		type: Boolean,
		required: true
	},
	openUrl: {
		type: Function as PropType<(url: string) => void>,
		required: true
	},
	copyText: {
		type: Function as PropType<(text: string) => void>,
		required: true
	}
});

const emit = defineEmits(['close']);

function when(time: number): string {
	return new Date(time).toLocaleString(locale.value, { dateStyle: 'medium', timeStyle: 'short' });
}

function title(e: HistoryEntry): string {
	const name = e.device === 'Unknown' ? t('unknown_device') : e.device;
	return t(e.outbound ? 'sent_to' : 'received_from', { name });
}

function failure(e: HistoryEntry): string {
	if (e.state === 'Cancelled') return t('transfer_cancelled');
	if (e.state === 'Rejected') return t('transfer_declined');
	return t('history_failed');
}
</script>

<template>
	<div class="absolute z-10 w-full h-full flex justify-center items-center bg-black bg-opacity-25" @click.self="emit('close')">
		<div class="bg-white dark:bg-neutral-800 rounded-xl shadow-xl p-4 w-[32rem] max-w-[92%] max-h-[85%] flex flex-col">
			<div class="flex flex-row justify-between items-center shrink-0 gap-2">
				<h3 class="font-medium text-xl flex-1">
					{{ t('history') }}
				</h3>
				<div
					v-if="history.length" class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out"
					@click="clearHistory()">
					{{ t('history_clear_all') }}
				</div>
				<div class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out" @click="emit('close')">
					{{ t('close') }}
				</div>
			</div>

			<div class="py-4 flex flex-col flex-1 min-h-0 overflow-y-auto">
				<p v-if="history.length === 0" class="text-sm opacity-60 text-center py-8">
					{{ t(enabled ? 'history_empty' : 'history_off') }}
				</p>

				<div
					v-for="e in history" :key="e.key"
					class="rounded-xl p-3 mb-2 bg-green-100 dark:bg-neutral-700 text-sm flex flex-col shrink-0 min-w-0">
					<div class="flex flex-row justify-between items-baseline gap-3">
						<span class="font-medium overflow-hidden whitespace-nowrap text-ellipsis">{{ title(e) }}</span>
						<span class="text-xs opacity-60 shrink-0">{{ when(e.time) }}</span>
					</div>

					<p v-if="e.state !== 'Finished'" class="text-xs text-red-600 dark:text-red-400">
						{{ failure(e) }}
					</p>

					<div v-if="e.files?.length" class="max-h-32 overflow-y-auto">
						<p v-for="f in e.files" :key="f" class="overflow-hidden whitespace-nowrap text-ellipsis">
							{{ f.split('/').pop() }}
						</p>
					</div>
					<p v-if="e.files && e.total_bytes" class="text-xs opacity-60">
						{{ utils.fmtBytes(e.total_bytes) }}
					</p>

					<p v-if="e.text_type === 'Url' && e.text_payload" class="overflow-hidden whitespace-nowrap text-ellipsis">
						<a class="underline text-green-700 dark:text-green-400 cursor-pointer" @click="openUrl(e.text_payload!)">{{ e.text_payload }}</a>
					</p>
					<p v-else-if="e.text_payload" class="!select-text cursor-text whitespace-pre-wrap break-words max-h-24 overflow-y-auto">
						{{ e.text_payload }}
					</p>
					<p v-else-if="e.text_type" class="opacity-60">
						{{ t('history_text') }}
					</p>

					<div class="flex flex-row justify-end gap-2 mt-1">
						<p
							v-if="e.text_type === 'Url' && e.text_payload" @click="openUrl(e.text_payload!)"
							class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
							{{ t('open') }}
						</p>
						<p
							v-if="e.saved_paths?.length === 1" @click="openUrl(e.saved_paths![0])"
							class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
							{{ t('open') }}
						</p>
						<p
							v-if="e.files && e.destination" @click="openUrl(e.destination!)"
							class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
							{{ t('open_folder') }}
						</p>
						<p
							v-if="e.text_payload" @click="copyText(e.text_payload!)"
							class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
							{{ t('copy') }}
						</p>
						<p
							@click="removeHistory(e.key)"
							class="btn px-3 rounded-xl active:scale-95 transition duration-150 ease-in-out shadow-none">
							{{ t('remove') }}
						</p>
					</div>
				</div>
			</div>
		</div>
	</div>
</template>
