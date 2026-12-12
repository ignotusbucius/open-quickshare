// Translations. One JSON file per language in ./locales, named by its
// language tag; "_name" is the language's own name for the settings list.
// A key missing from a language falls back to English.
//
// Counted strings use the plural categories of Intl.PluralRules as suffixes
// ("files_one", "files_few", "files_many", "files_other") and are looked up
// with t('files', { count }).
import { ref } from 'vue';

type Messages = Record<string, string>;

const files = import.meta.glob<Messages>('./locales/*.json', { eager: true, import: 'default' });
const messages: Record<string, Messages> = {};
for (const [path, dict] of Object.entries(files)) {
	messages[path.replace(/^.*\/(.+)\.json$/, '$1')] = dict;
}

const FALLBACK = 'en';

/** Language tag → the language's own name, for the picker. */
export const languages: Record<string, string> = Object.fromEntries(
	Object.entries(messages)
		.map(([tag, dict]) => [tag, dict._name ?? tag] as [string, string])
		.sort((a, b) => a[1].localeCompare(b[1])));

/** What the user chose: a language tag, or 'system'. */
export const languageSetting = ref<string>('system');
/** The language actually shown. */
export const locale = ref<string>(FALLBACK);

/** The best available language for a list of wanted tags (most wanted first). */
export function matchLanguage(wanted: readonly string[]): string {
	const tags = Object.keys(messages);
	for (const want of wanted) {
		const w = want.toLowerCase().replace('_', '-');
		const exact = tags.find((tag) => tag.toLowerCase() === w);
		if (exact) return exact;
		const primary = w.split('-')[0];
		const close = tags.find((tag) => tag.toLowerCase().split('-')[0] === primary);
		if (close) return close;
	}
	return FALLBACK;
}

export function setLanguage(setting: string) {
	languageSetting.value = setting in messages ? setting : 'system';
	locale.value = languageSetting.value === 'system'
		? matchLanguage(navigator.languages?.length ? navigator.languages : [navigator.language])
		: languageSetting.value;
	document.documentElement.lang = locale.value;
}

function lookup(lang: string, key: string, count?: number): string | undefined {
	const dict = messages[lang];
	if (!dict) return undefined;
	if (count !== undefined) {
		const counted = dict[`${key}_${new Intl.PluralRules(lang).select(count)}`] ?? dict[`${key}_other`];
		if (counted !== undefined) return counted;
	}
	return dict[key];
}

export function t(key: string, params?: Record<string, string | number>): string {
	const count = typeof params?.count === 'number' ? params.count : undefined;
	const text = lookup(locale.value, key, count) ?? lookup(FALLBACK, key, count) ?? key;
	if (!params) return text;
	return text.replace(/\{(\w+)\}/g, (whole, name) => name in params ? String(params[name]) : whole);
}
