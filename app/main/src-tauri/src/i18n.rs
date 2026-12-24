//! Translations for what the Rust side shows itself: the tray menu and the
//! notifications. The strings are the frontend's (`src/i18n/locales`), so a
//! language is translated in one place.

use std::collections::HashMap;
use std::sync::OnceLock;

use tauri::AppHandle;

const FALLBACK: &str = "en";

/// Every file in `src/i18n/locales` (a test checks none is forgotten).
const LOCALES: &[(&str, &str)] = &[
    ("de", include_str!("../../src/i18n/locales/de.json")),
    ("en", include_str!("../../src/i18n/locales/en.json")),
    ("es", include_str!("../../src/i18n/locales/es.json")),
    ("fr", include_str!("../../src/i18n/locales/fr.json")),
    ("lt", include_str!("../../src/i18n/locales/lt.json")),
    ("pl", include_str!("../../src/i18n/locales/pl.json")),
    ("pt-BR", include_str!("../../src/i18n/locales/pt-BR.json")),
    ("zh-CN", include_str!("../../src/i18n/locales/zh-CN.json")),
];

fn messages() -> &'static HashMap<&'static str, HashMap<String, String>> {
    static MESSAGES: OnceLock<HashMap<&'static str, HashMap<String, String>>> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        LOCALES
            .iter()
            .map(|(tag, json)| (*tag, serde_json::from_str(json).unwrap_or_default()))
            .collect()
    })
}

/// The best available language for a list of wanted tags, most wanted first.
/// Same rule as the frontend: the exact tag, else one with the same primary
/// language, else English.
fn match_language<S: AsRef<str>>(wanted: &[S]) -> &'static str {
    for want in wanted {
        let want = want.as_ref().to_lowercase().replace('_', "-");
        if let Some((tag, _)) = LOCALES.iter().find(|(tag, _)| tag.to_lowercase() == want) {
            return tag;
        }
        let primary = want.split('-').next().unwrap_or_default();
        if let Some((tag, _)) = LOCALES
            .iter()
            .find(|(tag, _)| tag.to_lowercase().split('-').next() == Some(primary))
        {
            return tag;
        }
    }
    FALLBACK
}

/// The session's languages from the environment, most wanted first:
/// `LANGUAGE` is a colon-separated list, the others one locale such as
/// `lt_LT.UTF-8`.
fn system_languages() -> Vec<String> {
    let mut tags = Vec::new();
    if let Ok(list) = std::env::var("LANGUAGE") {
        tags.extend(list.split(':').map(String::from));
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(var) {
            tags.push(value);
        }
    }
    tags.into_iter()
        .map(|t| t.split(['.', '@']).next().unwrap_or_default().to_string())
        .filter(|t| !t.is_empty() && t != "C" && t != "POSIX")
        .collect()
}

fn language(app: &AppHandle) -> &'static str {
    match crate::store::get_language(app) {
        Some(tag) if tag != "system" => match_language(&[tag]),
        _ => match_language(&system_languages()),
    }
}

fn lookup(lang: &str, key: &str) -> Option<&'static str> {
    messages().get(lang)?.get(key).map(String::as_str)
}

/// `key` in the user's language, with `{name}` placeholders filled in.
pub fn tr(app: &AppHandle, key: &str, params: &[(&str, &str)]) -> String {
    let mut text = lookup(language(app), key)
        .or_else(|| lookup(FALLBACK, key))
        .unwrap_or(key)
        .to_string();
    for (name, value) in params {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_locale_file_is_listed_and_parses() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../src/i18n/locales");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter_map(|f| f.strip_suffix(".json").map(String::from))
            .collect();
        on_disk.sort();
        let mut listed: Vec<String> = LOCALES.iter().map(|(t, _)| t.to_string()).collect();
        listed.sort();
        assert_eq!(on_disk, listed);

        let english = &messages()["en"];
        for (tag, _) in LOCALES {
            let dict = &messages()[tag];
            assert!(!dict.is_empty(), "{tag} did not parse");
            for (key, text) in dict {
                // A translation must keep the placeholders of the original.
                // Counted strings may add plural forms English lacks.
                let base = english.get(key).or_else(|| {
                    let stem = key.rsplit_once('_')?.0;
                    english.get(&format!("{stem}_other"))
                });
                let Some(base) = base else {
                    panic!("{tag}: unknown key {key}");
                };
                for placeholder in ["{name}", "{count}", "{what}", "{path}"] {
                    assert_eq!(
                        base.contains(placeholder),
                        text.contains(placeholder),
                        "{tag}: {key}: {placeholder}"
                    );
                }
            }
        }
    }

    #[test]
    fn matches_languages() {
        assert_eq!(match_language(&["pt_PT", "de"]), "pt-BR");
        assert_eq!(match_language(&["lt-LT"]), "lt");
        assert_eq!(match_language(&["ja", "zh"]), "zh-CN");
        assert_eq!(match_language(&["zh-CN"]), "zh-CN");
        assert_eq!(match_language::<&str>(&[]), "en");
    }
}
