//! Recoverable quarantine vault for real-time detections.
//!
//! A matching file is moved out of its original location into
//! `%LOCALAPPDATA%\FeatherAV\quarantine` with a `.quarantine` extension, and a
//! sidecar text file records where it came from so the user can restore it by
//! hand. Nothing is deleted. When the vault and the source are on different
//! volumes, the file is copied, verified against its SHA-256 digest, and only
//! then is the original removed.
//!
//! The source is opened once, without write sharing and without following
//! reparse points, and every later step works from that handle: the digest is
//! recomputed through it, the same-volume move keeps it open while renaming,
//! and the cross-volume copy reads from it. A writer that was locked out for
//! the whole operation can therefore not swap the verified bytes for different
//! ones, and a name that was swapped for a link or a cloud placeholder is
//! rejected before anything is moved.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fcore::{from_hex, to_hex, SHA256_LEN};
use fengine::hash_open_file;

use crate::scanjob::format_timestamp;

pub const QUARANTINE_DIR: &str = "quarantine";
const MAX_STEM_CHARS: usize = 80;
const MAX_LOG_FIELD_CHARS: usize = 512;
/// Upper bound on a file that may be moved into the vault.
const MAX_QUARANTINE_BYTES: u64 = 256 * 1024 * 1024;
/// How many `stem.short-stamp[-attempt]` names are tried before giving up.
const MAX_CANDIDATE_ATTEMPTS: u32 = 1000;
/// Windows `ERROR_NOT_SAME_DEVICE`.
const CROSS_DEVICE_ERROR: i32 = 17;
/// Windows `ERROR_FILE_EXISTS` and `ERROR_ALREADY_EXISTS`.
const ERROR_FILE_EXISTS: i32 = 80;
const ERROR_ALREADY_EXISTS: i32 = 183;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;
#[cfg(windows)]
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_NO_RECALL: u32 = 0x0010_0000;

pub fn vault_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(QUARANTINE_DIR)
}

/// True when `path` is the vault, is inside the vault, or is the data folder
/// or inside the data folder. Watched folders are user folders, not the data
/// folder, but the check keeps a custom `LOCALAPPDATA` layout (or a data
/// folder the user pointed at a watched place) from re-scanning quarantined
/// files, the live log, or the app's own databases.
pub fn is_vault_path(path: &Path, data_dir: &Path) -> bool {
    let normalized = normalize_path(path);
    if normalized.is_empty() {
        return false;
    }
    let vault = normalize_path(&vault_dir(data_dir));
    let data = normalize_path(data_dir);
    is_within_normalized(&normalized, &vault) || is_within_normalized(&normalized, &data)
}

/// True when the path looks like a quarantine entry or sidecar and should not
/// itself be treated as a live detection (avoids loops when the vault sits
/// under a watched folder).
pub fn is_quarantine_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".quarantine") || lower.ends_with(".quarantine.txt")
}

/// Replace line breaks, control characters and bidi overrides with a single
/// space so a path or label cannot forge extra log or metadata lines, then cap
/// the result so an oversized name cannot blow up a log line.
pub fn single_line(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_LOG_FIELD_CHARS));
    for (count, ch) in value.chars().enumerate() {
        if count >= MAX_LOG_FIELD_CHARS {
            break;
        }
        out.push(if is_unsafe_text_char(ch) { ' ' } else { ch });
    }
    out
}

fn is_unsafe_text_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}' | '\u{2029}' | '\u{061C}' | '\u{200E}' | '\u{200F}'
        )
        || ('\u{202A}'..='\u{202E}').contains(&ch)
        || ('\u{2066}'..='\u{2069}').contains(&ch)
}

/// Move `source` into the quarantine vault.
///
/// Returns the destination path. The source must be a regular file, must not be
/// a reparse point, cloud placeholder or other recallable file, must not
/// already live inside the vault, and its current bytes must hash to
/// `digest_hex`. On any failure the source is left in place and no partial
/// vault entry or orphan sidecar is left behind.
pub fn quarantine_file(
    source: &Path,
    data_dir: &Path,
    digest_hex: &str,
    label: &str,
) -> Result<PathBuf, String> {
    if is_device_path(source) {
        return Err("refusing to quarantine a device or volume namespace path".to_string());
    }

    let Some(expected) = from_hex(digest_hex) else {
        return Err("invalid expected SHA-256 digest; the file was left in place".to_string());
    };
    let expected_hex = to_hex(&expected);

    let vault = vault_dir(data_dir);
    if path_is_within(source, &vault) {
        return Err("refusing to quarantine a file already inside the vault".to_string());
    }

    let before = fs::symlink_metadata(source)
        .map_err(|error| format!("cannot inspect the file: {error}"))?;
    if is_rejected_metadata(&before) {
        return Err("refusing to quarantine a symlink, reparse point or non-file".to_string());
    }

    fs::create_dir_all(&vault).map_err(|error| format!("cannot create the vault: {error}"))?;

    // Open once and keep this handle for the rest of the operation. The share
    // mode locks writers out while still allowing the rename below; the flags
    // open the directory entry itself (never a reparse target) and suppress
    // hydration of cloud placeholders.
    let mut file = open_source(source)
        .map_err(|error| format!("cannot open the file; it was left in place: {error}"))?;

    // Re-check through the handle: a file swapped for a reparse point,
    // placeholder or directory between the stat and the open must not pass.
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect the opened file: {error}"))?;
    if is_rejected_metadata(&metadata) {
        return Err("refusing to quarantine a symlink, reparse point or non-file".to_string());
    }
    if metadata.len() > MAX_QUARANTINE_BYTES {
        return Err("refusing to quarantine a file larger than 256 MiB".to_string());
    }

    // Hash the open handle. Writers are blocked by the share mode, so a match
    // here means the bytes that will be moved/copied are the matched bytes.
    let (digest, size) = hash_open_file(&mut file)
        .map_err(|error| format!("cannot hash the file; it was left in place: {error}"))?;
    if size != metadata.len() || digest != expected {
        return Err("file changed before quarantine; it was left in place".to_string());
    }

    let stem = safe_stem(&source_name(source));
    let short = digest_short(&expected_hex);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);

    for attempt in 0..MAX_CANDIDATE_ATTEMPTS {
        let suffix = if attempt == 0 {
            format!("{short}-{stamp}.quarantine")
        } else {
            format!("{short}-{stamp}-{attempt}.quarantine")
        };
        let destination = vault.join(format!("{stem}.{suffix}"));
        let sidecar = sidecar_path(&destination);

        // A live blob or an orphan sidecar at this name means it is taken.
        if destination.exists() || sidecar.exists() {
            continue;
        }

        // Write the restore record first. `create_new` makes the name ours
        // and a crash can then leave at worst a harmless orphan sidecar, never
        // a vault blob whose original location is unknown.
        match write_sidecar(&sidecar, source, &expected_hex, label) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("cannot write the restore metadata: {error}")),
        }

        match move_no_replace(source, &destination) {
            Ok(()) => return Ok(destination),
            Err(error) if is_exists_error(&error) => {
                let _ = fs::remove_file(&sidecar);
            }
            Err(error) if error.raw_os_error() == Some(CROSS_DEVICE_ERROR) => {
                match copy_handle_verified(&mut file, &destination, &expected) {
                    Ok(()) => {}
                    Err(CopyFailure::AlreadyExists) => {
                        let _ = fs::remove_file(&sidecar);
                        continue;
                    }
                    Err(CopyFailure::Failed(message)) => {
                        let _ = fs::remove_file(&sidecar);
                        return Err(message);
                    }
                }
                // The copy is synced and verified; only now may the original
                // go. If it cannot be removed, drop the vault copy so no
                // second copy of the threat is left behind.
                if let Err(remove_error) = remove_source_after_copy(source, Some(file)) {
                    let _ = fs::remove_file(&destination);
                    let _ = fs::remove_file(&sidecar);
                    return Err(format!(
                        "copied the file to quarantine but could not remove the original; it was left in place: {remove_error}"
                    ));
                }
                return Ok(destination);
            }
            Err(error) => {
                let _ = fs::remove_file(&sidecar);
                return Err(format!("cannot move the file to quarantine: {error}"));
            }
        }
    }

    Err("could not find a free name in the quarantine vault".to_string())
}

fn open_source(source: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL);
    }

    options.open(source)
}

fn is_rejected_metadata(metadata: &fs::Metadata) -> bool {
    !metadata.is_file() || is_directory(metadata) || has_unsafe_attributes(metadata)
}

#[cfg(windows)]
fn is_directory(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
}

#[cfg(not(windows))]
fn is_directory(metadata: &fs::Metadata) -> bool {
    metadata.is_dir()
}

/// Symlinks, junctions, OneDrive placeholders, dedup stubs, AppExecLink and
/// any other reparse point, plus offline/recallable cloud files. Following any
/// of these would quarantine the wrong bytes or hydrate a placeholder.
#[cfg(windows)]
fn has_unsafe_attributes(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    let unsafe_attributes = FILE_ATTRIBUTE_REPARSE_POINT
        | FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    metadata.file_attributes() & unsafe_attributes != 0
}

#[cfg(not(windows))]
fn has_unsafe_attributes(metadata: &fs::Metadata) -> bool {
    metadata.is_symlink()
}

fn is_device_path(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    text.starts_with(r"\\.\")
        || text.starts_with(r"\??\")
        || text.starts_with(r"\\?\globalroot")
        || text.starts_with(r"\\?\pipe\")
        || text.starts_with(r"\\?\volume{")
}

/// Move `from` to `to` without replacing an existing `to`.
#[cfg(windows)]
fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use crate::win32::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

    // `wide()` goes through `&str`, which would turn unpaired surrogates into
    // U+FFFD and rename a different (or missing) path. Encode the OS string
    // directly so the FFI call sees exactly the bytes the path holds.
    let from_w: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to_w: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: both buffers are NUL-terminated UTF-16 strings that outlive the
    // call. Flags are only WRITE_THROUGH: no COPY_ALLOWED (a cross-volume move
    // must fail with ERROR_NOT_SAME_DEVICE so the caller verifies its own
    // copy) and no REPLACE_EXISTING (an existing vault entry is never
    // overwritten).
    let moved = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if moved != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Portability fallback for non-Windows builds; Feather AV ships on Windows.
#[cfg(not(windows))]
fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    if to.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the quarantine destination already exists",
        ));
    }
    fs::rename(from, to)
}

fn is_exists_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AlreadyExists
        || matches!(
            error.raw_os_error(),
            Some(code) if code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS
        )
}

fn source_name(source: &Path) -> String {
    source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string())
}

/// `<destination>.txt`, i.e. `<name>.quarantine.txt`.
fn sidecar_path(destination: &Path) -> PathBuf {
    let mut name = destination.as_os_str().to_os_string();
    name.push(".txt");
    PathBuf::from(name)
}

fn write_sidecar(sidecar: &Path, source: &Path, digest_hex: &str, label: &str) -> io::Result<()> {
    // `create_new` refuses to overwrite another entry's metadata. The `?`
    // returns before anything is created, so the cleanup below only ever
    // removes a file this call made.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sidecar)?;

    let result = (|| -> io::Result<()> {
        writeln!(
            file,
            "Original: {}",
            single_line(&source.display().to_string())
        )?;
        writeln!(file, "SHA-256: {digest_hex}")?;
        writeln!(file, "Label: {}", single_line(label))?;
        writeln!(file, "Quarantined: {}", format_timestamp(SystemTime::now()))?;
        file.sync_all()
    })();

    if result.is_err() {
        drop(file);
        let _ = fs::remove_file(sidecar);
    }
    result
}

fn safe_stem(name: &str) -> String {
    let mut out = String::new();
    for (count, ch) in name.chars().enumerate() {
        if count >= MAX_STEM_CHARS {
            break;
        }
        let cleaned = if ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        {
            '_'
        } else {
            ch
        };
        out.push(cleaned);
    }

    let mut stem = out.trim_end_matches([' ', '.']).to_string();
    if stem.is_empty() {
        stem.push_str("file");
    }
    if is_reserved_dos_name(&stem) {
        stem.insert(0, '_');
    }
    if stem.chars().count() > MAX_STEM_CHARS {
        stem = stem.chars().take(MAX_STEM_CHARS).collect();
    }
    let trimmed = stem.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

/// True when the part of `stem` before the first `.` (minus trailing spaces
/// and dots) is a reserved DOS device name. Windows resolves `CON.x` to the
/// console device no matter what follows.
fn is_reserved_dos_name(stem: &str) -> bool {
    let base = stem
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let upper = base.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || is_numbered_device(&upper, "COM")
        || is_numbered_device(&upper, "LPT")
}

fn is_numbered_device(name: &str, prefix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    matches!(
        rest,
        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{00B9}" | "\u{00B2}" | "\u{00B3}"
    )
}

fn digest_short(digest_hex: &str) -> String {
    let short: String = digest_hex
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .map(|ch| ch.to_ascii_lowercase())
        .take(12)
        .collect();
    if short.is_empty() {
        "unknown".to_string()
    } else {
        short
    }
}

enum CopyFailure {
    /// The destination name was taken between the reservation and `create_new`.
    AlreadyExists,
    Failed(String),
}

/// Copy the open handle into `destination` and verify the copy's SHA-256
/// against `expected`. Removes the destination only when this call created it
/// and a later step failed; an existing file at that name is never touched.
fn copy_handle_verified(
    input: &mut File,
    destination: &Path,
    expected: &[u8; SHA256_LEN],
) -> Result<(), CopyFailure> {
    input.seek(SeekFrom::Start(0)).map_err(|error| {
        CopyFailure::Failed(format!("cannot read the file to quarantine: {error}"))
    })?;

    // Atomic claim: never open an existing destination for writing and never
    // delete one we did not create.
    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
    {
        Ok(output) => output,
        Err(error) if is_exists_error(&error) => return Err(CopyFailure::AlreadyExists),
        Err(error) => {
            return Err(CopyFailure::Failed(format!(
                "cannot copy the file to quarantine: {error}"
            )));
        }
    };

    let copy_result = io::copy(input, &mut output).and_then(|_| output.sync_all());
    drop(output);
    if let Err(error) = copy_result {
        let _ = fs::remove_file(destination);
        return Err(CopyFailure::Failed(format!(
            "cannot copy the file to quarantine: {error}"
        )));
    }

    let verified = (|| -> io::Result<bool> {
        let mut copy = File::open(destination)?;
        let (digest, _size) = hash_open_file(&mut copy)?;
        Ok(digest == *expected)
    })()
    .unwrap_or(false);

    if !verified {
        let _ = fs::remove_file(destination);
        return Err(CopyFailure::Failed(
            "quarantine copy failed SHA-256 verification".to_string(),
        ));
    }

    Ok(())
}

/// Remove the original after a verified copy. The first attempt happens while
/// the quarantine handle is still open (the handle shares delete, so Windows
/// allows it). A read-only file needs its attribute cleared, which in turn
/// needs write sharing the handle does not grant, so release it first and try
/// again.
fn remove_source_after_copy(source: &Path, handle: Option<File>) -> io::Result<()> {
    let first_error = match fs::remove_file(source) {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    drop(handle);
    if clear_readonly_and_remove(source) {
        Ok(())
    } else {
        Err(first_error)
    }
}

/// Remove a read-only file on Windows. The read-only attribute is what blocks
/// deletion; Unix mode bits are never involved for this Windows-only app.
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_and_remove(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    let mut permissions = metadata.permissions();
    if !permissions.readonly() {
        return false;
    }
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions).is_ok() && fs::remove_file(path).is_ok()
}

#[cfg(not(windows))]
fn clear_readonly_and_remove(_path: &Path) -> bool {
    false
}

/// Collapse `.` and `..` without touching the filesystem, for paths that do
/// not exist yet.
fn lexical_normalize(value: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in value.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Comparable form of a path: canonical when it exists (resolves links and
/// 8.3 names), lexically normalized otherwise; `/` folded to `\`, a leading
/// `\\?\` verbatim prefix dropped, trailing separators removed, and
/// lowercased on Windows for case-insensitive comparison.
fn normalize_path(value: &Path) -> String {
    let resolved = value
        .canonicalize()
        .unwrap_or_else(|_| lexical_normalize(value));
    let mut text = resolved.to_string_lossy().replace('/', "\\");
    if let Some(stripped) = text.strip_prefix(r"\\?\") {
        // `\\?\UNC\server\share` is the verbatim spelling of `\\server\share`.
        text = match stripped.strip_prefix(r"UNC\") {
            Some(unc) => format!(r"\\{unc}"),
            None => stripped.to_string(),
        };
    }
    while text.len() > 1 && text.ends_with('\\') {
        text.pop();
    }
    #[cfg(windows)]
    {
        text = text.to_lowercase();
    }
    text
}

fn is_within_normalized(path: &str, root: &str) -> bool {
    if path.is_empty() || root.is_empty() {
        return false;
    }
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn path_is_within(path: &Path, root: &Path) -> bool {
    is_within_normalized(&normalize_path(path), &normalize_path(root))
}

#[cfg(test)]
fn destination_matches(destination: &Path, digest_hex: &str) -> bool {
    fengine::hash_file(destination)
        .map(|(digest, _size)| to_hex(&digest).eq_ignore_ascii_case(digest_hex))
        .unwrap_or(false)
}

/// Low-level cross-volume move used by the tests. Production reads from the
/// already-open quarantine handle via [`copy_handle_verified`] instead of
/// reopening the path.
#[cfg(test)]
fn move_across_volumes(source: &Path, destination: &Path, digest_hex: &str) -> Result<(), String> {
    let Some(expected) = from_hex(digest_hex) else {
        return Err("quarantine copy failed SHA-256 verification".to_string());
    };
    let mut input = File::open(source).map_err(|error| format!("cannot open the file: {error}"))?;
    copy_handle_verified(&mut input, destination, &expected).map_err(copy_error_message)?;

    match remove_source_after_copy(source, Some(input)) {
        Ok(()) => Ok(()),
        Err(first_error) => {
            // The original is still present. Do not leave a second copy of a
            // threat behind in the vault.
            let _ = fs::remove_file(destination);
            Err(format!(
                "copied the file to quarantine but could not remove the original: {first_error}"
            ))
        }
    }
}

/// Low-level verified copy used by the tests. Mirrors the copy step of
/// [`quarantine_file`] without the handle-based source open.
#[cfg(test)]
fn copy_verified(source: &Path, destination: &Path, digest_hex: &str) -> Result<(), String> {
    let Some(expected) = from_hex(digest_hex) else {
        return Err("quarantine copy failed SHA-256 verification".to_string());
    };
    let mut input = File::open(source).map_err(|error| format!("cannot open the file: {error}"))?;
    copy_handle_verified(&mut input, destination, &expected).map_err(copy_error_message)
}

#[cfg(test)]
fn copy_error_message(failure: CopyFailure) -> String {
    match failure {
        CopyFailure::AlreadyExists => "quarantine copy destination already exists".to_string(),
        CopyFailure::Failed(message) => message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    /// A valid 64-character digest of something other than `b"abc"`.
    const WRONG: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn scratch(name: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "feather-quarantine-test-{}-{name}-{unique}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn write_sample(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, bytes).expect("write sample");
    }

    fn sidecar_of(destination: &Path) -> PathBuf {
        PathBuf::from(format!("{}.txt", destination.display()))
    }

    fn vault_files(vault: &Path) -> Vec<PathBuf> {
        match fs::read_dir(vault) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    #[test]
    fn moves_file_into_vault_with_sidecar() {
        let base = scratch("move");
        let data = base.join("data");
        let victim = base.join("Downloads").join("sample.exe");
        write_sample(&victim, b"abc");

        let destination = quarantine_file(&victim, &data, ABC, "test-label").expect("quarantine");
        assert!(!victim.exists(), "original must be gone");
        assert!(destination.starts_with(vault_dir(&data)));
        let destination_name = destination
            .file_name()
            .expect("destination name")
            .to_string_lossy()
            .into_owned();
        assert!(
            destination_name.ends_with(".quarantine"),
            "unexpected name: {destination_name}"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"abc");

        let sidecar = sidecar_of(&destination);
        assert!(sidecar
            .file_name()
            .expect("sidecar name")
            .to_string_lossy()
            .ends_with(".quarantine.txt"));
        let text = fs::read_to_string(&sidecar).expect("sidecar");
        let original_line = format!("Original: {}", victim.display());
        let digest_line = format!("SHA-256: {ABC}");
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(original_line.as_str()));
        assert_eq!(lines.next(), Some(digest_line.as_str()));
        assert_eq!(lines.next(), Some("Label: test-label"));
        let quarantined = lines.next().expect("timestamp line");
        assert!(
            quarantined.starts_with("Quarantined: ") && quarantined.ends_with(" UTC"),
            "unexpected timestamp line: {quarantined}"
        );
        assert_eq!(lines.next(), None, "sidecar must have exactly four fields");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn wrong_expected_digest_leaves_source_in_place_and_vault_clean() {
        let base = scratch("wrongdigest");
        let data = base.join("data");
        let victim = base.join("Downloads").join("sample.exe");
        write_sample(&victim, b"abc");

        let error = quarantine_file(&victim, &data, WRONG, "test-label")
            .expect_err("wrong digest must fail");
        assert!(
            error.contains("changed before quarantine"),
            "unexpected error: {error}"
        );
        assert!(victim.exists(), "source must be untouched");
        assert_eq!(fs::read(&victim).unwrap(), b"abc");
        assert!(
            vault_files(&vault_dir(&data)).is_empty(),
            "vault must not hold a blob or sidecar"
        );
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn invalid_expected_digest_is_rejected_without_touching_the_source() {
        let base = scratch("baddigest");
        let data = base.join("data");
        let victim = base.join("Downloads").join("sample.exe");
        write_sample(&victim, b"abc");

        assert!(quarantine_file(&victim, &data, "not-a-digest", "x").is_err());
        assert!(quarantine_file(&victim, &data, "deadbeef", "x").is_err());
        assert!(victim.exists());
        assert!(!vault_dir(&data).exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn duplicate_names_do_not_overwrite_existing_vault_entries() {
        let base = scratch("unique");
        let data = base.join("data");
        let victim = base.join("Downloads").join("same.bin");

        write_sample(&victim, b"abc");
        let first = quarantine_file(&victim, &data, ABC, "first").expect("first quarantine");
        write_sample(&victim, b"abc");
        let second = quarantine_file(&victim, &data, ABC, "second").expect("second quarantine");

        assert_ne!(first, second);
        assert!(first.exists() && second.exists());
        assert_eq!(fs::read(&first).unwrap(), b"abc");
        assert_eq!(fs::read(&second).unwrap(), b"abc");
        assert!(sidecar_of(&first).exists());
        assert!(sidecar_of(&second).exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn no_replace_move_refuses_an_existing_destination() {
        let base = scratch("noreplace");
        let from = base.join("from.bin");
        let to = base.join("to.quarantine");
        write_sample(&from, b"new");
        write_sample(&to, b"old");

        let error = move_no_replace(&from, &to).expect_err("must not overwrite");
        assert!(is_exists_error(&error), "unexpected error: {error}");
        assert_eq!(fs::read(&to).unwrap(), b"old");
        assert_eq!(fs::read(&from).unwrap(), b"new");
        assert!(from.exists(), "source must stay when the move fails");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn no_replace_move_renames_when_the_destination_is_free() {
        let base = scratch("replacefree");
        let from = base.join("from.bin");
        let to = base.join("to.quarantine");
        write_sample(&from, b"new");

        move_no_replace(&from, &to).expect("move");
        assert!(!from.exists());
        assert_eq!(fs::read(&to).unwrap(), b"new");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn rejects_directories_and_device_paths() {
        let base = scratch("reject");
        let data = base.join("data");
        let folder = base.join("folder");
        fs::create_dir_all(&folder).unwrap();

        assert!(quarantine_file(&folder, &data, ABC, "x").is_err());
        assert!(quarantine_file(&base.join("missing.bin"), &data, ABC, "x").is_err());
        assert!(quarantine_file(Path::new(r"\\.\pipe\feather-test"), &data, ABC, "x").is_err());
        assert!(
            quarantine_file(Path::new(r"\\?\globalroot\device\test"), &data, ABC, "x").is_err()
        );
        assert!(
            quarantine_file(Path::new(r"\\.\C:\Windows\notepad.exe"), &data, ABC, "x").is_err()
        );
        assert!(vault_files(&vault_dir(&data)).is_empty());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn refuses_files_already_inside_the_vault() {
        let base = scratch("inside");
        let data = base.join("data");
        let inside = vault_dir(&data).join("already.quarantine");
        write_sample(&inside, b"abc");

        let error = quarantine_file(&inside, &data, ABC, "x").expect_err("must refuse");
        assert!(error.contains("vault"), "unexpected error: {error}");
        assert!(inside.exists());

        // Same file addressed with different letter case must be refused too.
        let upper = PathBuf::from(inside.to_string_lossy().to_uppercase());
        let error = quarantine_file(&upper, &data, ABC, "x").expect_err("must refuse swapped case");
        assert!(error.contains("vault"), "unexpected error: {error}");
        assert!(inside.exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_loose_file_named_quarantine_outside_the_vault_is_not_refused() {
        let base = scratch("looseartifact");
        let data = base.join("data");
        let loose = base.join("Downloads").join("loose.quarantine");
        write_sample(&loose, b"abc");

        let destination = quarantine_file(&loose, &data, ABC, "loose").expect("quarantine loose");
        assert!(!loose.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"abc");
        fs::remove_dir_all(&base).ok();
    }

    #[cfg(windows)]
    #[test]
    fn locked_source_is_left_in_place_and_can_be_retried() {
        use std::os::windows::fs::OpenOptionsExt;

        let base = scratch("locked");
        let data = base.join("data");
        let victim = base.join("Downloads").join("locked.exe");
        write_sample(&victim, b"abc");

        let handle = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&victim)
            .expect("hold source without delete sharing");

        let error = quarantine_file(&victim, &data, ABC, "x").expect_err("locked source must fail");
        assert!(!error.is_empty());
        assert!(victim.exists(), "locked source must stay");
        assert_eq!(fs::read(&victim).unwrap(), b"abc");
        assert!(
            vault_files(&vault_dir(&data)).is_empty(),
            "no blob or sidecar may be left behind"
        );
        drop(handle);

        let destination = quarantine_file(&victim, &data, ABC, "x").expect("retry after release");
        assert!(!victim.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"abc");
        assert!(sidecar_of(&destination).exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn cross_volume_copy_is_verified_and_removes_source() {
        let base = scratch("copy");
        let source = base.join("source.bin");
        write_sample(&source, b"abc");
        let destination = base.join("vault").join("copy.quarantine");
        fs::create_dir_all(destination.parent().unwrap()).unwrap();

        copy_verified(&source, &destination, ABC).expect("verified copy");
        assert!(source.exists(), "copy_verified must not remove the source");
        assert_eq!(fs::read(&destination).unwrap(), b"abc");

        let other = base.join("vault").join("other.quarantine");
        let error = copy_verified(&source, &other, "deadbeef").expect_err("bad digest");
        assert!(error.contains("verification"));
        assert!(!other.exists(), "unverified copy must be removed");

        let wrong = base.join("vault").join("wrong.quarantine");
        let error = copy_verified(&source, &wrong, WRONG).expect_err("wrong digest");
        assert!(error.contains("verification"));
        assert!(!wrong.exists(), "unverified copy must be removed");

        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn verified_copy_refuses_an_existing_destination_without_touching_it() {
        let base = scratch("copyexists");
        let source = base.join("source.bin");
        write_sample(&source, b"abc");
        let destination = base.join("vault").join("taken.quarantine");
        write_sample(&destination, b"keep");

        let error = copy_verified(&source, &destination, ABC).expect_err("must not overwrite");
        assert!(error.contains("exists"), "unexpected error: {error}");
        assert_eq!(fs::read(&destination).unwrap(), b"keep");
        assert_eq!(fs::read(&source).unwrap(), b"abc");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn cross_volume_move_removes_original_only_after_copy() {
        let base = scratch("movecross");
        let source = base.join("source.bin");
        write_sample(&source, b"abc");
        let destination = base.join("vault").join("moved.quarantine");
        fs::create_dir_all(destination.parent().unwrap()).unwrap();

        move_across_volumes(&source, &destination, ABC).expect("cross-volume move");
        assert!(!source.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"abc");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn cross_volume_move_clears_readonly_and_removes_original() {
        let base = scratch("readonly");
        let source = base.join("source.bin");
        write_sample(&source, b"abc");
        let mut permissions = fs::metadata(&source).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&source, permissions).unwrap();
        let destination = base.join("vault").join("readonly.quarantine");
        fs::create_dir_all(destination.parent().unwrap()).unwrap();

        move_across_volumes(&source, &destination, ABC).expect("read-only cross-volume move");
        assert!(!source.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"abc");
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn cross_volume_verification_failure_keeps_source_and_leaves_no_copy() {
        let base = scratch("verifyfail");
        let source = base.join("source.bin");
        write_sample(&source, b"abc");
        let destination = base.join("vault").join("bad.quarantine");
        fs::create_dir_all(destination.parent().unwrap()).unwrap();

        let error = move_across_volumes(&source, &destination, WRONG).expect_err("bad digest");
        assert!(error.contains("verification"));
        assert!(source.exists(), "source must be intact");
        assert_eq!(fs::read(&source).unwrap(), b"abc");
        assert!(!destination.exists(), "unverified copy must be removed");
        assert!(!sidecar_of(&destination).exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn filename_sanitizing_keeps_paths_inside_vault() {
        assert_eq!(safe_stem("normal.exe"), "normal.exe");
        assert_eq!(safe_stem("a:b*c?.exe"), "a_b_c_.exe");
        assert_eq!(safe_stem("   "), "file");
        assert_eq!(safe_stem("..."), "file");
        assert_eq!(safe_stem("trailing..."), "trailing");
        assert_eq!(safe_stem("line\nbreak"), "line_break");
        let long = "x".repeat(300);
        assert_eq!(safe_stem(&long).chars().count(), MAX_STEM_CHARS);
    }

    #[test]
    fn reserved_device_names_are_neutralized() {
        assert_eq!(safe_stem("CON"), "_CON");
        assert_eq!(safe_stem("con"), "_con");
        assert_eq!(safe_stem("nul.txt"), "_nul.txt");
        assert_eq!(safe_stem("COM1.log"), "_COM1.log");
        assert_eq!(safe_stem("LPT9"), "_LPT9");
        assert_eq!(safe_stem("PRN"), "_PRN");
        assert_eq!(safe_stem("AUX.tar.gz"), "_AUX.tar.gz");
        assert_eq!(safe_stem("COM0"), "COM0");
        assert_eq!(safe_stem("CONSOLE.txt"), "CONSOLE.txt");
        // A reserved prefix must still respect the character cap.
        let long_reserved = format!("CON.{}", "y".repeat(300));
        let sanitized = safe_stem(&long_reserved);
        assert!(sanitized.starts_with("_CON"), "got {sanitized}");
        assert!(sanitized.chars().count() <= MAX_STEM_CHARS);
    }

    #[test]
    fn digest_short_is_lowercase_hex_and_bounded() {
        let upper = ABC.to_uppercase();
        assert_eq!(digest_short(&upper), &ABC[..12]);
        assert_eq!(digest_short(&upper).chars().count(), 12);
        assert_eq!(digest_short("zzzz"), "unknown");
        assert_eq!(digest_short(""), "unknown");
    }

    #[test]
    fn a_file_named_like_a_device_is_quarantined_under_a_safe_name() {
        let base = scratch("confile");
        let data = base.join("data");
        let downloads = base.join("Downloads");
        fs::create_dir_all(&downloads).unwrap();
        // A verbatim path bypasses Win32 device-name resolution. Creating a
        // reserved name is not guaranteed on every filesystem, so skip the
        // move half if the OS refuses; the naming rule is covered above.
        let verbatim = PathBuf::from(format!(r"\\?\{}", downloads.join("CON").display()));
        if fs::write(&verbatim, b"abc").is_err() {
            fs::remove_dir_all(&base).ok();
            return;
        }

        let destination = quarantine_file(&verbatim, &data, ABC, "con").expect("quarantine CON");
        assert!(!verbatim.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"abc");
        let name = destination
            .file_name()
            .expect("destination name")
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with("_CON."), "unexpected name: {name}");
        assert!(name.ends_with(".quarantine"));
        assert!(sidecar_of(&destination).exists());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn single_line_escapes_breaks_controls_bidi_and_caps_length() {
        assert_eq!(single_line("plain"), "plain");
        assert_eq!(single_line("a\r\nb"), "a  b");
        assert_eq!(single_line("a\tb"), "a b");
        assert_eq!(single_line("a\0b"), "a b");
        assert_eq!(single_line("a\u{202E}b"), "a b");
        assert_eq!(single_line("a\u{2028}b\u{2029}c"), "a b c");
        assert_eq!(single_line("a\u{2066}b\u{2069}c"), "a b c");
        assert_eq!(single_line("a\u{061C}b\u{200E}c\u{200F}d"), "a b c d");

        let long = "x".repeat(600);
        let capped = single_line(&long);
        assert_eq!(capped.chars().count(), MAX_LOG_FIELD_CHARS);
        assert!(capped.chars().all(|ch| ch == 'x'));

        // Cap counts characters, not bytes, and never splits a code point.
        let wide = "\u{00E9}".repeat(600);
        let capped = single_line(&wide);
        assert_eq!(capped.chars().count(), MAX_LOG_FIELD_CHARS);
    }

    #[test]
    fn vault_path_check_covers_the_vault_the_data_dir_and_case() {
        let base = scratch("vaultpath");
        let data = base.join("Data");
        let vault = vault_dir(&data);

        assert!(is_vault_path(&vault, &data));
        assert!(is_vault_path(&vault.join("a.quarantine"), &data));
        assert!(is_vault_path(&data, &data));
        assert!(is_vault_path(&data.join("live-log.txt"), &data));
        assert!(is_vault_path(&data.join("quarantine-notes.txt"), &data));
        assert!(!is_vault_path(&base.join("Data2"), &data));
        assert!(!is_vault_path(&base.join("Data2").join("a.txt"), &data));
        assert!(!is_vault_path(&base, &data));

        // Non-existent paths fall back to lexical normalization, so mixed
        // case, forward slashes and `\\?\` forms still compare equal.
        let mixed_data = Path::new(r"c:\x\data");
        assert!(is_vault_path(
            Path::new(r"C:\X\Data\QUARANTINE\a.quarantine"),
            mixed_data
        ));
        assert!(is_vault_path(
            Path::new(r"C:\X\Data\quarantine"),
            mixed_data
        ));
        assert!(is_vault_path(Path::new(r"C:\X\DATA"), mixed_data));
        assert!(is_vault_path(
            Path::new(r"\\?\C:\X\Data\QUARANTINE\a.quarantine"),
            mixed_data
        ));
        assert!(is_vault_path(
            Path::new(r"C:/X/Data/quarantine/a.quarantine"),
            mixed_data
        ));
        assert!(!is_vault_path(
            Path::new(r"C:\X\Data2\a.quarantine"),
            mixed_data
        ));

        // Existing paths are canonicalized before comparison.
        let verbatim_child = PathBuf::from(format!(
            r"\\?\{}",
            vault.join("existing.quarantine").display()
        ));
        assert!(is_vault_path(&verbatim_child, &data));

        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn destination_matches_only_the_expected_digest() {
        let base = scratch("verify");
        let file = base.join("sample.bin");
        write_sample(&file, b"abc");
        assert!(destination_matches(&file, ABC));
        assert!(destination_matches(&file, &ABC.to_uppercase()));
        assert!(!destination_matches(&file, "deadbeef"));
        assert!(!destination_matches(&base.join("missing.bin"), ABC));
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn quarantine_artifacts_are_recognized() {
        assert!(is_quarantine_artifact(Path::new(r"C:\x\a.quarantine")));
        assert!(is_quarantine_artifact(Path::new(r"C:\x\a.quarantine.txt")));
        assert!(is_quarantine_artifact(Path::new(r"C:\x\A.QUARANTINE")));
        assert!(is_quarantine_artifact(Path::new(r"C:\x\A.Quarantine.TXT")));
        assert!(!is_quarantine_artifact(Path::new(r"C:\x\a.exe")));
        assert!(!is_quarantine_artifact(Path::new(r"C:\x\a.quarantine.bak")));
    }
}
