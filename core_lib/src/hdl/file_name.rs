//! Names for received files. The sender may give one in the introduction and one
//! in the header of the file's frames; both are untrusted.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The longest file name Linux file systems store.
const MAX_NAME_BYTES: usize = 255;

const FALLBACK_NAME: &str = "unnamed";

/// The name published with the consent request and used at accept: the one from
/// the introduction, with a missing or `.tmp` extension completed from the MIME
/// type.
pub(super) fn provisional(intro: &str, mime_type: &str) -> String {
    let sent = sanitize(intro);
    let name = sent.as_deref().unwrap_or(FALLBACK_NAME);
    let (stem, tail) = split(name);

    let completed = if tail.is_empty() || is_tmp(tail) {
        usual_extension(mime_type)
            // `README`, `Makefile` and `.bashrc` are complete names.
            .filter(|_| sent.is_none() || is_opaque(name) || !is_text(mime_type))
            .map(|extension| format!("{stem}.{extension}"))
    } else {
        None
    };

    fit(completed.as_deref().unwrap_or(name), "")
}

/// The header name, if it should replace the provisional one.
pub(super) fn better(intro: &str, provisional: &str, header: &str) -> Option<String> {
    if sanitize(intro).is_some_and(|name| !is_opaque(&name)) {
        return None;
    }

    let name = fit(&sanitize(header)?, "");
    // The user accepted the type and the visibility of the provisional name.
    let hides = name.starts_with('.') && !provisional.starts_with('.');
    (!is_opaque(&name) && !hides && is_same_type(&name, provisional)).then_some(name)
}

/// Create `name` in `dir`, or "name (1)", "name (2)", ... Never opens an existing path.
/// Starts at number `next` (0 is the plain name) and leaves it one past the number used.
/// None if a candidate is `own`, the file this payload already has.
pub(super) fn create_unique(
    dir: &Path,
    name: &str,
    next: &mut u32,
    own: Option<&File>,
) -> Result<Option<(File, PathBuf)>> {
    loop {
        let path = match *next {
            0 => dir.join(name),
            n => dir.join(fit(name, &format!(" ({n})"))),
        };

        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                *next += 1;
                return Ok(Some((file, path)));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                // Compared by inode, since the paths can differ in case only.
                if let Some(own) = own
                    && metadata_if_same(&path, own)?.is_some()
                {
                    return Ok(None);
                }
                *next += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Remove `path` if it is still the empty file open as `file`.
pub(super) fn remove_if_unused(path: &Path, file: &File) -> Result<()> {
    match metadata_if_same(path, file)? {
        Some(metadata) if metadata.len() == 0 => std::fs::remove_file(path),
        _ => Ok(()),
    }
}

/// The metadata of what is at `path`, if that is the file open as `file`.
fn metadata_if_same(path: &Path, file: &File) -> Result<Option<Metadata>> {
    let at_path = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let open = file.metadata()?;
    let same = at_path.dev() == open.dev() && at_path.ino() == open.ino();
    Ok(same.then_some(at_path))
}

/// Last component after `/` or `\`, without control characters and trailing dots.
/// None if nothing is left.
fn sanitize(name: &str) -> Option<String> {
    let mut name: String = name
        .rsplit(['/', '\\'])
        .next()?
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    // exFAT and FAT drop trailing dots silently.
    name.truncate(name.trim_end_matches('.').len());
    (!name.is_empty()).then_some(name)
}

/// Split into stem and tail. The tail is the extension with its dot; it is empty
/// if there is no dot after the first character.
fn split(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    }
}

/// `stem` + `suffix` + `tail`, cut at character boundaries to fit 255 bytes:
/// first the stem, down to one character, then the end of the tail.
fn fit(name: &str, suffix: &str) -> String {
    let (stem, tail) = split(name);
    let room = MAX_NAME_BYTES - suffix.len();
    let first_char = stem.chars().next().map_or(0, char::len_utf8);
    let stem = cut(stem, room.saturating_sub(tail.len()).max(first_char));
    let tail = cut(tail, room - stem.len());
    format!("{stem}{suffix}{tail}")
}

/// The longest start of `s` that fits `max` bytes.
fn cut(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Whether the name is a cache file's or an id (MediaStore, payload) rather than
/// one the user would recognize.
fn is_opaque(name: &str) -> bool {
    let (stem, tail) = split(name);
    let digits = stem.strip_prefix('-').unwrap_or(stem);
    is_tmp(tail) || (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_tmp(tail: &str) -> bool {
    tail.eq_ignore_ascii_case(".tmp")
}

fn is_same_type(a: &str, b: &str) -> bool {
    let (a, b) = (split(a).1, split(b).1);
    a.eq_ignore_ascii_case(b) || media_type(a).is_some_and(|m| Some(m) == media_type(b))
}

/// The `image/*`, `audio/*` or `video/*` type of an extension. Other types are
/// left out: one of them can cover both documents and programs (`xls`, `xll`).
fn media_type(tail: &str) -> Option<&'static str> {
    mime_guess::from_ext(tail.strip_prefix('.')?)
        .first_raw()
        .filter(|m| {
            ["image/", "audio/", "video/"]
                .iter()
                .any(|p| m.starts_with(p))
        })
}

/// The MIME type in lower case, without parameters.
fn essence(mime_type: &str) -> String {
    let end = mime_type.find(';').unwrap_or(mime_type.len());
    mime_type[..end].trim().to_ascii_lowercase()
}

fn is_text(mime_type: &str) -> bool {
    essence(mime_type).starts_with("text/")
}

/// The extension to add for a MIME type. None if the type says nothing about it.
fn usual_extension(mime_type: &str) -> Option<&'static str> {
    let essence = essence(mime_type);
    Some(match essence.as_str() {
        "application/octet-stream" => return None,
        // `mime_guess` lists extensions alphabetically, and for these types the
        // first one is not in common use.
        "image/jpeg" => "jpg",
        "audio/mpeg" => "mp3",
        "audio/mp4" => "m4a",
        "audio/ogg" => "ogg",
        "video/mpeg" => "mpg",
        "video/x-matroska" => "mkv",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/xml" | "application/xml" => "xml",
        "text/javascript" => "js",
        "text/vcard" => "vcf",
        "application/font-sfnt" => "ttf",
        "application/java-archive" => "jar",
        "application/mathematica" => "nb",
        "application/postscript" => "ps",
        "application/vnd.framemaker" => "fm",
        "application/vnd.ms-excel" => "xls",
        "application/vnd.ms-powerpoint" => "ppt",
        "application/x-bzip2" => "bz2",
        "application/x-cbr" => "cbr",
        "application/x-msdownload" => "exe",
        "application/x-msmetafile" => "wmf",
        "application/x-shockwave-flash" => "swf",
        "application/x-x509-ca-cert" => "crt",
        // A wildcard would match every extension of the group.
        other if other.contains('*') => return None,
        other => mime_guess::get_mime_extensions_str(other)?.first()?,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A folder of its own for each test, removed at the end.
    pub(in crate::hdl) struct TempDir(PathBuf);

    impl TempDir {
        pub(in crate::hdl) fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "oqs-file-name-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        pub(in crate::hdl) fn path(&self) -> &Path {
            &self.0
        }

        /// The names in the folder, sorted.
        pub(in crate::hdl) fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const UNKNOWN: &str = "application/octet-stream";
    const PDF: &str = "application/pdf";

    /// The name a file ends up with if nothing else is in the folder.
    fn resolve(intro: &str, mime_type: &str, header: &str) -> String {
        let provisional = provisional(intro, mime_type);
        better(intro, &provisional, header).unwrap_or(provisional)
    }

    /// Create the same name `times` times and return the names used.
    fn create(dir: &TempDir, name: &str, times: usize) -> Vec<String> {
        (0..times)
            .map(|_| {
                let (_, path) = create_unique(dir.path(), name, &mut 0, None)
                    .unwrap()
                    .unwrap();
                path.file_name().unwrap().to_str().unwrap().to_owned()
            })
            .collect()
    }

    #[test]
    fn usable_names_are_kept() {
        for (name, mime_type) in [
            ("Foto ñandú 🦊.v2.JPG", "image/jpeg"),
            ("README", "text/plain"),
            ("firmware.bin", "text/plain"),
        ] {
            assert_eq!(provisional(name, mime_type), name);
        }
        assert_eq!(resolve("report.pdf", PDF, "cache1.tmp"), "report.pdf");
        assert_eq!(resolve("report.pdf", PDF, "other.pdf"), "report.pdf");
    }

    #[test]
    fn header_name_replaces_an_opaque_or_absent_one() {
        for (intro, mime_type, header) in [
            ("1000012345.jpg", "image/jpeg", "IMG_2026.jpg"),
            ("1000012345.jpg", "image/jpeg", "IMG_2026.jpeg"),
            ("cache1.tmp", PDF, "Invoice.pdf"),
            ("", PDF, "Invoice.pdf"),
            ("", "text/plain", "notes.txt"),
            ("1000012345", "text/plain", "notes.txt"),
            ("-423456789", "text/html", "index.html"),
            ("cache.tmp", "audio/mp4", "Interview.m4a"),
            ("cache.tmp", "application/vnd.ms-excel", "Budget.xls"),
            ("cache.tmp", "application/x-bzip2", "backup.tar.bz2"),
        ] {
            assert_eq!(resolve(intro, mime_type, header), header);
        }
    }

    #[test]
    fn header_name_cannot_change_the_accepted_type() {
        for (intro, mime_type, header, expected) in [
            (
                "1000012345.jpg",
                "image/jpeg",
                "run.desktop",
                "1000012345.jpg",
            ),
            ("cache1.tmp", PDF, "run.desktop", "cache1.pdf"),
            ("", PDF, "notes.html", "unnamed.pdf"),
            ("123.bin", UNKNOWN, "setup.exe", "123.bin"),
            (
                "cache.tmp",
                "application/vnd.ms-excel",
                "Budget.xll",
                "cache.xls",
            ),
            ("123", UNKNOWN, "Report.pdf.", "123"),
        ] {
            assert_eq!(resolve(intro, mime_type, header), expected);
        }
    }

    #[test]
    fn header_name_cannot_hide_the_file() {
        assert_eq!(resolve("123", UNKNOWN, ".bash_profile"), "123");
    }

    #[test]
    fn tmp_extension_is_completed_from_the_mime_type() {
        for (mime_type, extension) in [
            ("image/jpeg", "jpg"),
            ("audio/mpeg", "mp3"),
            ("audio/mp4", "m4a"),
            ("audio/ogg", "ogg"),
            ("video/mpeg", "mpg"),
            ("video/x-matroska", "mkv"),
            ("application/vnd.ms-excel", "xls"),
            ("application/vnd.ms-powerpoint", "ppt"),
            ("application/x-bzip2", "bz2"),
            ("application/font-sfnt", "ttf"),
            ("application/x-shockwave-flash", "swf"),
            ("application/mathematica", "nb"),
            ("text/plain", "txt"),
            ("text/html", "html"),
            ("text/xml", "xml"),
            ("application/xml", "xml"),
            ("text/javascript", "js"),
            ("text/vcard", "vcf"),
            ("application/postscript", "ps"),
            ("application/java-archive", "jar"),
            ("application/x-msdownload", "exe"),
            ("application/x-x509-ca-cert", "crt"),
            ("application/x-cbr", "cbr"),
            ("application/x-msmetafile", "wmf"),
            ("application/vnd.framemaker", "fm"),
            // Not in the table: the first `mime_guess` entry.
            (PDF, "pdf"),
            ("Text/Plain; charset=utf-8", "txt"),
        ] {
            assert_eq!(provisional("x.tmp", mime_type), format!("x.{extension}"));
        }
    }

    #[test]
    fn mime_type_without_a_known_extension_changes_nothing() {
        for mime_type in ["", UNKNOWN, "image/*", "*/*", "x-unknown/x-unknown", "junk"] {
            assert_eq!(provisional("x.tmp", mime_type), "x.tmp");
        }
    }

    #[test]
    fn names_never_select_a_directory() {
        assert_eq!(provisional("../../.bashrc", "text/plain"), ".bashrc");
        assert_eq!(provisional("/etc/x", UNKNOWN), "x");
        assert_eq!(provisional("a\\b.txt", "text/plain"), "b.txt");
        assert_eq!(resolve("123.txt", "text/plain", "../../b.txt"), "b.txt");
    }

    #[test]
    fn missing_names_get_a_fallback() {
        for name in ["", ".", ".."] {
            assert_eq!(provisional(name, UNKNOWN), "unnamed");
            assert_eq!(provisional(name, "text/plain"), "unnamed.txt");
        }
        assert_eq!(provisional("...", PDF), "unnamed.pdf");
    }

    #[test]
    fn id_without_an_extension_is_completed() {
        assert_eq!(provisional("1000012345", "text/plain"), "1000012345.txt");
        assert_eq!(provisional("1000012345", "image/jpeg"), "1000012345.jpg");
    }

    #[test]
    fn trailing_dots_are_dropped() {
        assert_eq!(provisional("foo.", UNKNOWN), "foo");
        assert_eq!(provisional("foo..", UNKNOWN), "foo");
    }

    #[test]
    fn clashes_are_numbered_before_the_extension() {
        let dir = TempDir::new();
        assert_eq!(
            create(&dir, "Report.v2.pdf", 3),
            ["Report.v2.pdf", "Report.v2 (1).pdf", "Report.v2 (2).pdf"]
        );
    }

    #[test]
    fn dangling_symlink_is_not_followed() {
        let dir = TempDir::new();
        let target = dir.path().join("target");
        std::os::unix::fs::symlink(&target, dir.path().join("a.txt")).unwrap();
        assert_eq!(create(&dir, "a.txt", 1), ["a (1).txt"]);
        assert!(!target.exists());
    }

    #[test]
    fn long_names_keep_their_extension() {
        let dir = TempDir::new();
        let name = format!("x{}.jpg", "é".repeat(125));
        assert_eq!(name.len(), 255);
        assert_eq!(provisional(&name, "image/jpeg"), name);
        let names = create(&dir, &name, 2);
        assert_eq!(names[0], name);
        assert!(names[1].ends_with("é (1).jpg"));
        assert!(names[1].len() <= 255);

        let extension = "a".repeat(33);
        let header = format!("{}.pdf.{extension}", "x".repeat(251));
        let name = resolve(&format!("123.{extension}"), UNKNOWN, &header);
        assert!(name.starts_with('x'));
        assert!(name.ends_with(&format!(".{extension}")));
        assert!(name.len() <= 255);
    }

    #[test]
    fn long_name_without_a_dot_gets_none() {
        let dir = TempDir::new();
        let names = create(&dir, &provisional(&"a".repeat(300), UNKNOWN), 2);
        assert_ne!(names[0], names[1]);
        assert!(names.iter().all(|name| !name.contains('.')));
    }

    #[test]
    fn long_tail_is_only_cut_without_room_for_a_stem() {
        let dir = TempDir::new();
        let tail = "文".repeat(67);
        let name = provisional(&format!("notes.{tail}"), UNKNOWN);
        assert_eq!(
            create(&dir, &name, 2),
            [format!("notes.{tail}"), format!("notes (1).{tail}")]
        );

        let names = create(
            &dir,
            &provisional(&format!("a.{}", "b".repeat(300)), UNKNOWN),
            2,
        );
        assert_ne!(names[0], names[1]);
        for name in names {
            assert!(name.len() <= 255);
            assert!(name.starts_with('a'));
            assert_eq!(name.matches('.').count(), 1);
        }
    }

    #[test]
    fn own_file_is_not_a_clash() {
        let dir = TempDir::new();
        let own = File::create(dir.path().join("own")).unwrap();
        std::fs::hard_link(dir.path().join("own"), dir.path().join("a.txt")).unwrap();
        let created = create_unique(dir.path(), "a.txt", &mut 0, Some(&own)).unwrap();
        assert!(created.is_none());
        assert_eq!(dir.names(), ["a.txt", "own"]);
    }

    #[test]
    fn only_our_empty_file_is_removed() {
        let dir = TempDir::new();
        let path = dir.path().join("a.txt");

        let file = File::create_new(&path).unwrap();
        remove_if_unused(&path, &file).unwrap();
        assert!(!path.exists());
        // Already deleted.
        remove_if_unused(&path, &file).unwrap();

        // Another file at the same path, also empty.
        File::create_new(&path).unwrap();
        remove_if_unused(&path, &file).unwrap();
        assert!(path.exists());
    }
}
