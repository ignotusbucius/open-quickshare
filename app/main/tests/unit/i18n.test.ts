import { describe, expect, it } from 'vitest';

import { languages, locale, matchLanguage, t } from '../../src/i18n';
import { entryFor } from '../../src/vue_lib/history';
import { ChannelMessage } from '@martichou/core_lib/bindings/ChannelMessage';

describe('i18n', () => {
	it('lists every language by its own name', () => {
		expect(languages.en).toBe('English');
		expect(languages.lt).toBe('Lietuvių');
		expect(languages['zh-CN']).toBe('简体中文');
		expect(Object.keys(languages)).toContain('pt-BR');
	});

	it('matches the exact tag, then the primary language, then English', () => {
		expect(matchLanguage(['de-AT', 'fr'])).toBe('de');
		expect(matchLanguage(['pt_PT'])).toBe('pt-BR');
		expect(matchLanguage(['zh-Hans'])).toBe('zh-CN');
		expect(matchLanguage(['ja'])).toBe('en');
	});

	it('fills placeholders and falls back to English and then the key', () => {
		locale.value = 'de';
		expect(t('saved_to', { path: '/tmp' })).toBe('Gespeichert in /tmp');
		expect(t('no_such_key')).toBe('no_such_key');
		locale.value = 'xx';
		expect(t('accept')).toBe('Accept');
	});

	it('picks the plural form of the language', () => {
		locale.value = 'en';
		expect(t('sharing_files', { count: 1 })).toBe('Sharing 1 file');
		expect(t('sharing_files', { count: 3 })).toBe('Sharing 3 files');
		locale.value = 'pl';
		expect(t('notif_received_files', { count: 1, name: 'Pixel' })).toBe('Odebrano 1 plik z urządzenia Pixel');
		expect(t('notif_received_files', { count: 3, name: 'Pixel' })).toBe('Odebrano 3 pliki z urządzenia Pixel');
		expect(t('notif_received_files', { count: 5, name: 'Pixel' })).toBe('Odebrano 5 plików z urządzenia Pixel');
		locale.value = 'lt';
		expect(t('sharing_files', { count: 21 })).toBe('Bendrinamas 21 failas');
		expect(t('sharing_files', { count: 10 })).toBe('Bendrinama 10 failų');
	});
});

describe('locale files', () => {
	const files = import.meta.glob<Record<string, string>>('../../src/i18n/locales/*.json', { eager: true, import: 'default' });
	const en = Object.entries(files).find(([path]) => path.endsWith('/en.json'))![1];
	const placeholders = (text: string) => (text.match(/\{\w+\}/g) ?? []).sort().join(' ');

	for (const [path, dict] of Object.entries(files)) {
		it(`${path.split('/').pop()} has the keys and placeholders of English`, () => {
			for (const key of Object.keys(en)) {
				expect(dict[key], `missing ${key}`).toBeTypeOf('string');
			}
			for (const [key, text] of Object.entries(dict)) {
				// A language may have plural forms English lacks ("_few", "_many").
				const base = en[key] ?? en[key.replace(/_[a-z]+$/, '_other')];
				expect(base, `unknown key ${key}`).toBeTypeOf('string');
				expect(placeholders(text), key).toBe(placeholders(base));
			}
		});
	}
});

describe('history', () => {
	const message = (state: string, meta: object | null): ChannelMessage => ({
		id: 'x', direction: 'LibToFront', action: null, rtype: 'Inbound', state, meta,
	} as unknown as ChannelMessage);

	it('remembers a finished transfer with what arrived', () => {
		const e = entryFor(message('Finished', {
			files: ['a.jpg'], destination: '/home/u/Downloads', saved_paths: ['/home/u/Downloads/a.jpg'], total_bytes: 10,
		}), 'Pixel')!;
		expect(e.outbound).toBe(false);
		expect(e.device).toBe('Pixel');
		expect(e.files).toEqual(['a.jpg']);
		expect(e.destination).toBe('/home/u/Downloads');
		expect(e.total_bytes).toBe(10);
	});

	it('keeps no text of a transfer that did not complete', () => {
		const e = entryFor(message('Cancelled', { text_type: 'Text', text_payload: 'secret' }), 'Pixel')!;
		expect(e.state).toBe('Cancelled');
		expect(e.text_payload).toBeUndefined();
	});

	it('ignores states that are not final and failures without content', () => {
		expect(entryFor(message('ReceivingFiles', { files: ['a'] }), 'Pixel')).toBeUndefined();
		expect(entryFor(message('Disconnected', null), 'Pixel')).toBeUndefined();
	});
});
