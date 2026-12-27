//! User-mode real-time protection.
//!
//! A small set of user folders is watched with `ReadDirectoryChangesW`; files
//! that changed are hashed and checked against the same signature database,
//! optional rules directory, and PE header heuristics the on-demand scanner
//! uses. Both the database and the rules are reloaded for each batch. A match
//! is moved into the recoverable quarantine [`crate::quarantine`] vault and
//! reported to the UI.
//!
//! This is user-mode, post-write protection. It cannot block a write or an
//! execution before it happens: that needs a signed kernel minifilter, which
//! this project deliberately does not build. A file that stays locked can fail
//! to quarantine; the failure is reported and the file is left in place.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use fcore::Error as EngineError;
use fdetect::RuleSet;
use fengine::Scanner;
use fsig::SignatureDb;

use crate::events::UiEvent;
use crate::quarantine::{self, quarantine_file, single_line};
use crate::scanjob::format_timestamp;
use crate::settings;
use crate::win32::{
    wide, CancelIoEx, CloseHandle, CreateEventW, CreateFileW, GetLastError, GetOverlappedResult,
    ReadDirectoryChangesW, WaitForSingleObject, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    INVALID_HANDLE_VALUE, OPEN_EXISTING, WAIT_OBJECT_0, WAIT_TIMEOUT,
};

/// Files above this size are not hashed by the watcher. The on-demand scan
/// still covers them; real-time protection stays light on purpose.
pub const MAX_LIVE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// How long events are collected before a batch is scanned. One save typically
/// produces several notifications; hashing each of them would be wasteful.
/// Kept short so a new file is checked (and quarantined) promptly.
const DEBOUNCE: Duration = Duration::from_millis(600);

/// Repeat failure alerts for the same path and digest are suppressed for this
/// long. Successful quarantines always report: the file is gone afterwards.
const ALERT_COOLDOWN: Duration = Duration::from_secs(15);

/// Upper bound on remembered failure alerts. Expired entries are pruned every
/// batch; a burst of distinct failures inside one cooldown is still capped so
/// the map cannot grow without bound.
const ALERT_CACHE_CAP: usize = 256;

/// Buffer for `ReadDirectoryChangesW`. 64 KiB is the documented maximum for
/// network shares, so a watched folder on a share cannot overflow it just by
/// being large.
const WATCH_BUFFER_BYTES: usize = 64 * 1024;

/// Wait budget per watcher poll. Short so due retries are serviced promptly.
const WATCH_WAIT_MS: u32 = 200;

/// Retry delays after a transient hashing failure: 400 ms, then 800 ms, then
/// 1600 ms. After the third retry the file is dropped silently rather than
/// reported as a verdict.
const RETRY_MAX_ATTEMPTS: u32 = 3;

/// Bounds for the post-overflow rescan of a watched folder.
const MAX_RESCAN_PATHS: usize = 4096;
const MAX_RESCAN_DEPTH: usize = 8;
const MAX_RESCAN_ENTRIES: usize = 16_384;

/// Windows `ERROR_NOTIFY_ENUM_DIR`: the change buffer overflowed and events
/// were lost. The directory handle is still valid; a rescan recovers coverage.
const ERROR_NOTIFY_ENUM_DIR: i32 = 1022;

/// One notification record: `FILE_NOTIFY_INFORMATION` without the flexible
/// array member, which is parsed by hand.
const NOTIFY_HEADER: usize = 12;

/// What happened to a file that matched the signature database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveResponse {
    /// The matching file was moved into the recoverable quarantine vault.
    Quarantined { destination: PathBuf },
    /// The match could not be moved; the file is still in its original place.
    Failed { error: String },
}

#[derive(Debug, Clone)]
pub enum LiveEvent {
    /// Real-time protection opened at least one folder and is waiting for changes.
    Started { folders: usize },
    /// Earlier idle/error condition cleared; scanning works again.
    Resumed,
    /// The watcher thread has stopped (or never started).
    Stopped,
    /// The watcher is running but cannot scan, e.g. because the database is
    /// missing or empty. Reported once per state change.
    Idle(String),
    /// A changed file matched a signature; `response` says what was done.
    Detection {
        path: PathBuf,
        label: String,
        digest: String,
        response: LiveResponse,
    },
    /// A folder could not be watched, or the watcher failed.
    Error(String),
    /// Informational notice (for example: a change buffer overflowed and the
    /// folder is being rescanned). Non-sticky: it is logged once, not kept as
    /// the protection status.
    Notice(String),
}

/// Owns the watcher thread. Dropping it asks the thread to stop.
pub struct LiveHandle {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LiveHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            // Never join on the UI thread: hashing one large file can take a
            // while, and the window must stay responsive.
            std::thread::spawn(move || {
                let _ = thread.join();
            });
        }
    }
}

impl Drop for LiveHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Folders watched by default: the places downloads and attachments land.
pub fn default_folders() -> Vec<PathBuf> {
    match std::env::var_os("USERPROFILE").map(PathBuf::from) {
        Some(home) => folders_in(&home),
        None => Vec::new(),
    }
}

fn folders_in(home: &Path) -> Vec<PathBuf> {
    ["Desktop", "Downloads", "Documents"]
        .iter()
        .map(|name| home.join(name))
        .filter(|path| path.is_dir())
        .collect()
}

/// Start watching. The thread reports through `tx`; it exits within one wait
/// tick after [`LiveHandle::stop`].
pub fn start(
    db_path: PathBuf,
    data_dir: PathBuf,
    folders: Vec<PathBuf>,
    tx: Sender<UiEvent>,
) -> LiveHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        run_watcher(db_path, data_dir, folders, tx, thread_stop);
    });

    LiveHandle {
        stop,
        thread: Some(thread),
    }
}

fn run_watcher(
    db_path: PathBuf,
    data_dir: PathBuf,
    folders: Vec<PathBuf>,
    tx: Sender<UiEvent>,
    stop: Arc<AtomicBool>,
) {
    let mut watchers = Vec::new();
    for folder in &folders {
        match DirWatcher::open(folder) {
            Ok(watcher) => watchers.push(watcher),
            Err(error) => {
                let _ = tx.send(UiEvent::Live(LiveEvent::Error(format!(
                    "Real-time protection cannot watch {}: {error}",
                    single_line(&folder.display().to_string())
                ))));
            }
        }
    }

    if watchers.is_empty() {
        let _ = tx.send(UiEvent::Live(LiveEvent::Error(
            "Real-time protection could not open any of its folders.".to_string(),
        )));
        let _ = tx.send(UiEvent::Live(LiveEvent::Stopped));
        return;
    }

    let _ = tx.send(UiEvent::Live(LiveEvent::Started {
        folders: watchers.len(),
    }));

    let rules_path = settings::rules_dir(&data_dir);
    let mut pending: HashSet<PathBuf> = HashSet::new();
    let mut alerts: HashMap<PathBuf, (Instant, String)> = HashMap::new();
    let mut retry = RetryQueue::new();
    let mut last_idle: Option<String> = None;
    let mut overflow_reported = false;

    while !stop.load(Ordering::SeqCst) {
        // Move due retries into the batch before deciding how long to wait.
        for path in retry.due_paths(Instant::now()) {
            pending.insert(path);
        }

        // Do not sleep while there is work to scan (including a due retry).
        // Otherwise wait up to 200 ms, less when a retry falls due sooner.
        let wait_ms = if pending.is_empty() {
            wait_budget_ms(retry.next_due(), Instant::now())
        } else {
            0
        };

        let mut fresh = false;
        for watcher in &mut watchers {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            match watcher.wait(wait_ms) {
                WaitResult::Changed(paths) => {
                    pending.extend(paths);
                    fresh = true;
                }
                WaitResult::Overflow => {
                    handle_overflow(
                        watcher.folder(),
                        &data_dir,
                        &tx,
                        &mut overflow_reported,
                        &mut pending,
                    );
                }
                WaitResult::Failed(error) => {
                    report_watcher_failure(&tx, watcher.folder(), &error);
                }
                WaitResult::Timeout => {}
            }
        }

        // Retries that came due while the watchers were being polled.
        for path in retry.due_paths(Instant::now()) {
            pending.insert(path);
        }

        if pending.is_empty() {
            continue;
        }

        if fresh {
            // Debounce: keep draining events for a moment before hashing.
            let deadline = Instant::now() + DEBOUNCE;
            while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
                for watcher in &mut watchers {
                    match watcher.wait(WATCH_WAIT_MS) {
                        WaitResult::Changed(paths) => pending.extend(paths),
                        WaitResult::Overflow => {
                            handle_overflow(
                                watcher.folder(),
                                &data_dir,
                                &tx,
                                &mut overflow_reported,
                                &mut pending,
                            );
                        }
                        WaitResult::Failed(error) => {
                            report_watcher_failure(&tx, watcher.folder(), &error);
                        }
                        WaitResult::Timeout => {}
                    }
                }
            }
        }

        // Reload per batch so an edited `hashes.txt` or rules folder takes
        // effect without a restart. A broken database or rule file is reported
        // once, not per file.
        let scanner = match load_scanner(&db_path, &rules_path) {
            Ok(scanner) => {
                if last_idle.take().is_some() {
                    let _ = tx.send(UiEvent::Live(LiveEvent::Resumed));
                }
                scanner
            }
            Err(message) => {
                report_idle(&tx, &mut last_idle, message);
                pending.clear();
                retry.clear_all();
                continue;
            }
        };

        let batch: Vec<PathBuf> = pending.drain().collect();
        for path in batch {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            match scan_changed_file(&path, &scanner, &data_dir, &tx, &mut alerts) {
                ScanOutcome::Done => retry.clear(&path),
                ScanOutcome::Retry => {
                    retry.schedule(&path, Instant::now());
                }
            }
        }
        prune_alerts(&mut alerts, Instant::now());
    }

    for watcher in &mut watchers {
        watcher.close();
    }
    let _ = tx.send(UiEvent::Live(LiveEvent::Stopped));
}

fn report_watcher_failure(tx: &Sender<UiEvent>, folder: &Path, error: &str) {
    let _ = tx.send(UiEvent::Live(LiveEvent::Error(format!(
        "Real-time protection stopped watching {}: {error}",
        single_line(&folder.display().to_string())
    ))));
}

/// Handle `ERROR_NOTIFY_ENUM_DIR`: announce once, then queue a bounded rescan
/// of the watched folder so files whose notifications were dropped still get
/// hashed. The watcher itself stays alive.
fn handle_overflow(
    folder: &Path,
    data_dir: &Path,
    tx: &Sender<UiEvent>,
    reported: &mut bool,
    pending: &mut HashSet<PathBuf>,
) {
    if !*reported {
        *reported = true;
        let _ = tx.send(UiEvent::Live(LiveEvent::Notice(format!(
            "Real-time protection missed change notifications in {} because the change buffer overflowed; rescanning the folder for new and changed files.",
            single_line(&folder.display().to_string())
        ))));
    }
    pending.extend(collect_rescan(folder, data_dir, MAX_RESCAN_PATHS));
}

/// Bounded recursive walk used after a change-buffer overflow. Skips reparse
/// points, quarantine artifacts and the vault/data directory so a rescan
/// cannot follow a link out of the tree or re-detect quarantined content.
fn collect_rescan(root: &Path, data_dir: &Path, limit: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if limit == 0 || quarantine::is_vault_path(root, data_dir) {
        return files;
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut remaining_entries = MAX_RESCAN_ENTRIES;
    while let Some((dir, depth)) = stack.pop() {
        if files.len() >= limit || remaining_entries == 0 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            if files.len() >= limit || remaining_entries == 0 {
                break;
            }
            remaining_entries -= 1;
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            if quarantine::is_vault_path(&path, data_dir)
                || quarantine::is_quarantine_artifact(&path)
            {
                continue;
            }
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_point(&metadata) {
                continue;
            }
            let entry_depth = depth + 1;
            if metadata.is_dir() {
                if entry_depth < MAX_RESCAN_DEPTH {
                    stack.push((path, entry_depth));
                }
            } else if metadata.is_file() && entry_depth <= MAX_RESCAN_DEPTH {
                files.push(path);
            }
        }
    }
    files
}

fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || metadata.is_symlink()
    }
    #[cfg(not(windows))]
    {
        metadata.is_symlink()
    }
}

/// Longest the watcher loop sleeps before re-checking retries: always at most
/// 200 ms, shorter when a retry falls due within that window.
fn wait_budget_ms(next_due: Option<Instant>, now: Instant) -> u32 {
    match next_due {
        Some(due) => {
            let remaining = due.saturating_duration_since(now);
            let millis = remaining.as_millis().min(u128::from(WATCH_WAIT_MS)) as u32;
            millis.max(1)
        }
        None => WATCH_WAIT_MS,
    }
}

fn report_idle(tx: &Sender<UiEvent>, last: &mut Option<String>, message: String) {
    if last.as_deref() != Some(message.as_str()) {
        let _ = tx.send(UiEvent::Live(LiveEvent::Idle(message.clone())));
        *last = Some(message);
    }
}

/// What the caller should do after examining one changed path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanOutcome {
    /// Nothing more to do: clean, skipped, quarantined, reported, or a
    /// permanent error.
    Done,
    /// Hashing failed for a condition that may clear shortly (file still being
    /// written or scanned by another process). Retry after a short delay.
    Retry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashFailure {
    Transient,
    Permanent,
}

/// Classify a hashing error. Sharing/lock/access failures and unstable files
/// are often momentary (writer still flushing, antivirus inspecting the file);
/// missing files and unsupported/reparse paths will not improve with a retry.
fn classify_hash_failure(error: &EngineError) -> HashFailure {
    match error {
        EngineError::Unstable { .. } => HashFailure::Transient,
        EngineError::Io { source, .. } => match source.raw_os_error() {
            // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND: the file vanished.
            Some(2) | Some(3) => HashFailure::Permanent,
            _ if source.kind() == std::io::ErrorKind::NotFound => HashFailure::Permanent,
            // 5 access denied, 32 sharing violation, 33 lock violation, and
            // other I/O failures may be transient while another process holds
            // the file.
            _ => HashFailure::Transient,
        },
        EngineError::ReparsePoint { .. }
        | EngineError::Unsupported { .. }
        | EngineError::SignatureDb { .. }
        | EngineError::Config { .. } => HashFailure::Permanent,
    }
}

/// Delay before the next attempt: 400 ms, then 800 ms, then 1600 ms.
fn retry_delay(attempt: u32) -> Duration {
    match attempt {
        0 => Duration::from_millis(400),
        1 => Duration::from_millis(800),
        _ => Duration::from_millis(1600),
    }
}

/// Bounded map of paths awaiting a retry after a transient hashing failure.
#[derive(Default)]
struct RetryQueue {
    entries: HashMap<PathBuf, (Instant, u32)>,
}

impl RetryQueue {
    fn new() -> Self {
        Self::default()
    }

    /// Schedule another attempt for `path`. Returns false when the attempt cap
    /// has been reached; the entry is dropped so the map stays bounded and the
    /// path is never turned into a false verdict.
    fn schedule(&mut self, path: &Path, now: Instant) -> bool {
        let attempts = self
            .entries
            .get(path)
            .map(|(_, attempts)| *attempts)
            .unwrap_or(0);
        if attempts >= RETRY_MAX_ATTEMPTS {
            self.entries.remove(path);
            return false;
        }
        let due = now.checked_add(retry_delay(attempts)).unwrap_or(now);
        self.entries.insert(path.to_path_buf(), (due, attempts + 1));
        true
    }

    /// Paths whose delay has elapsed. Does not remove them: the caller clears
    /// the entry once the scan settles.
    fn due_paths(&self, now: Instant) -> Vec<PathBuf> {
        let mut due: Vec<PathBuf> = self
            .entries
            .iter()
            .filter(|(_, (at, _))| *at <= now)
            .map(|(path, _)| path.clone())
            .collect();
        due.sort();
        due
    }

    fn next_due(&self) -> Option<Instant> {
        self.entries.values().map(|(at, _)| *at).min()
    }

    fn clear(&mut self, path: &Path) {
        self.entries.remove(path);
    }

    fn clear_all(&mut self) {
        self.entries.clear();
    }
}

/// Keep the failure-alert cooldown map bounded. Expired entries are dropped
/// every batch; a burst of distinct failures inside one cooldown is still
/// capped at [`ALERT_CACHE_CAP`], dropping the oldest.
fn prune_alerts(alerts: &mut HashMap<PathBuf, (Instant, String)>, now: Instant) {
    alerts.retain(|_, (at, _)| now.saturating_duration_since(*at) < ALERT_COOLDOWN);
    if alerts.len() > ALERT_CACHE_CAP {
        let mut entries: Vec<(PathBuf, Instant)> = alerts
            .iter()
            .map(|(path, (at, _))| (path.clone(), *at))
            .collect();
        entries.sort_by_key(|(_, at)| *at);
        let excess = alerts.len() - ALERT_CACHE_CAP;
        for (path, _) in entries.into_iter().take(excess) {
            alerts.remove(&path);
        }
    }
}

/// Build a scanner from the database and optional rules folder for one batch.
///
/// A missing rules folder means no rules and no PE heuristics. A broken rules
/// folder is an error, like a broken database: skipping it would hide
/// detections the operator expects. A missing or empty database is allowed
/// only when rules are loaded, because PE heuristics still run in that case.
fn load_scanner(db_path: &Path, rules_path: &Path) -> Result<Scanner, String> {
    let rules = if rules_path.exists() {
        match RuleSet::load_from_path(rules_path) {
            Ok(rules) => Some(rules),
            Err(error) => {
                return Err(format!(
                    "Real-time protection is idle: cannot load detection rules at {} ({error}).",
                    single_line(&rules_path.display().to_string())
                ));
            }
        }
    } else {
        None
    };
    let rule_count = rules.as_ref().map_or(0, |set| set.len());

    let db = if !db_path.exists() && rule_count > 0 {
        SignatureDb::new()
    } else {
        match SignatureDb::load_from_path(db_path) {
            Ok(db) => db,
            Err(error) => {
                return Err(format!(
                    "Real-time protection is idle: cannot load the database at {} ({error}).",
                    single_line(&db_path.display().to_string())
                ));
            }
        }
    };
    if db.is_empty() && rule_count == 0 {
        return Err(format!(
            "Real-time protection is idle: the database at {} is empty.",
            single_line(&db_path.display().to_string())
        ));
    }

    let mut scanner = Scanner::new(db);
    if let Some(rules) = rules {
        scanner = scanner.with_rules(Arc::new(rules));
    }
    Ok(scanner)
}

fn scan_changed_file(
    path: &Path,
    scanner: &Scanner,
    data_dir: &Path,
    tx: &Sender<UiEvent>,
    alerts: &mut HashMap<PathBuf, (Instant, String)>,
) -> ScanOutcome {
    // Never re-scan quarantine entries or the vault itself.
    if quarantine::is_quarantine_artifact(path) || quarantine::is_vault_path(path, data_dir) {
        return ScanOutcome::Done;
    }

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        // Deleted or inaccessible between the notification and now.
        Err(_) => return ScanOutcome::Done,
    };
    if !metadata.is_file() || metadata.len() > MAX_LIVE_FILE_BYTES {
        return ScanOutcome::Done;
    }

    let result = match scanner.scan_file(path) {
        Ok(result) => result,
        // A transient failure (still being written, locked by another process)
        // is retried shortly; a vanished or unsupported path is dropped
        // silently. A live event is never a verdict.
        Err(error) => {
            return match classify_hash_failure(&error) {
                HashFailure::Transient => ScanOutcome::Retry,
                HashFailure::Permanent => ScanOutcome::Done,
            };
        }
    };
    if !result.verdict.is_detection() {
        return ScanOutcome::Done;
    }

    let hex = result.sha256_hex();
    let label = result
        .detection
        .as_ref()
        .map(|detection| detection.label())
        .unwrap_or("unknown")
        .to_string();

    // Act first: a match is moved out of its original location into the
    // recoverable vault. This happens even when an earlier failure alert for
    // the same file is still cooling down, so a retry can still succeed.
    let response = match quarantine_file(path, data_dir, &hex, &label) {
        Ok(destination) => LiveResponse::Quarantined { destination },
        Err(error) => LiveResponse::Failed { error },
    };

    if matches!(response, LiveResponse::Failed { .. }) {
        let now = Instant::now();
        if let Some((at, previous)) = alerts.get(path) {
            if previous == &hex && now.saturating_duration_since(*at) < ALERT_COOLDOWN {
                // Already told the user this file is stuck; do not spam.
                return ScanOutcome::Done;
            }
        }
        alerts.insert(path.to_path_buf(), (now, hex.clone()));
        prune_alerts(alerts, now);
    } else {
        alerts.remove(path);
    }

    append_live_log(data_dir, path, &label, &hex, &response);
    let _ = tx.send(UiEvent::Live(LiveEvent::Detection {
        path: path.to_path_buf(),
        label,
        digest: hex,
        response,
    }));
    ScanOutcome::Done
}

fn append_live_log(
    data_dir: &Path,
    path: &Path,
    label: &str,
    digest: &str,
    response: &LiveResponse,
) {
    if std::fs::create_dir_all(data_dir).is_err() {
        return;
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(settings::live_log_path(data_dir))
    else {
        return;
    };
    let path = single_line(&path.display().to_string());
    let label = single_line(label);
    let line = match response {
        LiveResponse::Quarantined { destination } => format!(
            "QUARANTINED  {path}  {label}  [{digest}] -> {}",
            single_line(&destination.display().to_string())
        ),
        LiveResponse::Failed { error } => format!(
            "DETECTED  {path}  {label}  [{digest}]  quarantine failed: {}",
            single_line(error)
        ),
    };
    let _ = writeln!(file, "{}  {line}", format_timestamp(SystemTime::now()));
}

enum WaitResult {
    Timeout,
    Changed(Vec<PathBuf>),
    /// The change buffer overflowed (`ERROR_NOTIFY_ENUM_DIR`). Events were
    /// lost, but the directory handle is still valid and a new read was issued.
    Overflow,
    Failed(String),
}

/// What a failed `GetOverlappedResult` call for a directory read means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlappedOutcome {
    Success,
    EventsLost,
    Fatal,
}

fn classify_overlapped_error(code: i32) -> OverlappedOutcome {
    match code {
        0 => OverlappedOutcome::Success,
        ERROR_NOTIFY_ENUM_DIR => OverlappedOutcome::EventsLost,
        _ => OverlappedOutcome::Fatal,
    }
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: *mut c_void,
}

struct DirWatcher {
    folder: PathBuf,
    handle: *mut c_void,
    event: *mut c_void,
    overlapped: Overlapped,
    buffer: Vec<u8>,
    pending_read: bool,
    failed: bool,
}

impl DirWatcher {
    fn open(folder: &Path) -> Result<Self, String> {
        let name = wide(&folder.display().to_string());
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(format!("cannot open the folder (error {})", unsafe {
                GetLastError()
            }));
        }

        let event = unsafe { CreateEventW(null_mut(), 0, 0, null()) };
        if event.is_null() {
            unsafe {
                CloseHandle(handle);
            }
            return Err("cannot create the change event".to_string());
        }

        let mut watcher = Self {
            folder: folder.to_path_buf(),
            handle,
            event,
            overlapped: Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event,
            },
            buffer: vec![0u8; WATCH_BUFFER_BYTES],
            pending_read: false,
            failed: false,
        };
        watcher.issue();
        if watcher.failed {
            let error = format!("cannot watch the folder (error {})", unsafe {
                GetLastError()
            });
            watcher.close();
            return Err(error);
        }
        Ok(watcher)
    }

    fn issue(&mut self) {
        if self.failed || self.pending_read {
            return;
        }
        self.overlapped.internal = 0;
        self.overlapped.internal_high = 0;
        self.overlapped.offset = 0;
        self.overlapped.offset_high = 0;

        let ok = unsafe {
            ReadDirectoryChangesW(
                self.handle,
                self.buffer.as_mut_ptr() as *mut c_void,
                self.buffer.len() as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                null_mut(),
                &mut self.overlapped as *mut Overlapped as *mut c_void,
                null_mut(),
            )
        };
        self.pending_read = ok != 0;
        if ok == 0 {
            self.failed = true;
        }
    }

    fn folder(&self) -> &Path {
        &self.folder
    }

    fn wait(&mut self, millis: u32) -> WaitResult {
        if self.failed {
            // The failure was reported once already.
            return WaitResult::Timeout;
        }
        if !self.pending_read {
            self.issue();
            if !self.pending_read {
                self.failed = true;
                return WaitResult::Failed(format!("cannot read the folder (error {})", unsafe {
                    GetLastError()
                }));
            }
        }

        let wait = unsafe { WaitForSingleObject(self.event, millis) };
        if wait == WAIT_TIMEOUT {
            return WaitResult::Timeout;
        }
        if wait != WAIT_OBJECT_0 {
            self.failed = true;
            return WaitResult::Failed(format!("wait failed (status {wait})"));
        }

        let mut transferred = 0u32;
        let ok = unsafe {
            GetOverlappedResult(
                self.handle,
                &mut self.overlapped as *mut Overlapped as *mut c_void,
                &mut transferred,
                0,
            )
        };
        self.pending_read = false;

        if ok == 0 {
            let code = unsafe { GetLastError() } as i32;
            return match classify_overlapped_error(code) {
                OverlappedOutcome::EventsLost => {
                    // The buffer overflowed; the folder is still watchable.
                    // Reissue the read and let the caller rescan the folder
                    // instead of marking the watcher failed forever.
                    self.issue();
                    if self.failed {
                        WaitResult::Failed(format!("cannot read the folder (error {})", unsafe {
                            GetLastError()
                        }))
                    } else {
                        WaitResult::Overflow
                    }
                }
                OverlappedOutcome::Success | OverlappedOutcome::Fatal => {
                    self.failed = true;
                    WaitResult::Failed(format!("directory read failed (error {code})"))
                }
            };
        }

        // `transferred` comes from the OS; never slice past our own buffer.
        let length = (transferred as usize).min(self.buffer.len());
        let paths = parse_notifications(&self.folder, &self.buffer[..length]);
        self.issue();
        WaitResult::Changed(paths)
    }

    fn close(&mut self) {
        unsafe {
            CancelIoEx(
                self.handle,
                &mut self.overlapped as *mut Overlapped as *mut c_void,
            );
            if self.pending_read {
                let mut transferred = 0u32;
                GetOverlappedResult(
                    self.handle,
                    &mut self.overlapped as *mut Overlapped as *mut c_void,
                    &mut transferred,
                    1,
                );
            }
            CloseHandle(self.event);
            CloseHandle(self.handle);
        }
        self.pending_read = false;
    }
}

const FILE_ACTION_ADDED: u32 = 1;
const FILE_ACTION_MODIFIED: u32 = 3;
const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

/// Parse a `ReadDirectoryChangesW` buffer into the paths worth scanning.
///
/// Removed and renamed-away names are dropped: there is nothing left to hash.
fn parse_notifications(folder: &Path, buffer: &[u8]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut offset = 0usize;

    while offset + NOTIFY_HEADER <= buffer.len() {
        let next = read_u32(buffer, offset) as usize;
        let action = read_u32(buffer, offset + 4);
        let name_len = read_u32(buffer, offset + 8) as usize;
        let name_start = offset + NOTIFY_HEADER;
        let name_end = match name_start.checked_add(name_len) {
            Some(end) if end <= buffer.len() && name_len % 2 == 0 => end,
            _ => break,
        };

        let units: Vec<u16> = buffer[name_start..name_end]
            .chunks_exact(2)
            .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
            .collect();
        let name = String::from_utf16_lossy(&units);

        if matches!(
            action,
            FILE_ACTION_ADDED | FILE_ACTION_MODIFIED | FILE_ACTION_RENAMED_NEW_NAME
        ) && !name.is_empty()
        {
            paths.push(folder.join(name));
        }

        if next == 0 {
            break;
        }
        match offset.checked_add(next) {
            Some(next_offset) if next_offset > offset && next_offset < buffer.len() => {
                offset = next_offset;
            }
            _ => break,
        }
    }

    paths
}

fn read_u32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn test_scanner(dir: &Path) -> Scanner {
        let db_path = dir.join("hashes.txt");
        std::fs::write(&db_path, format!("{ABC} live-test\n")).expect("write db");
        let db = SignatureDb::load_from_path(&db_path).expect("load db");
        Scanner::new(db)
    }

    const MARKER_RULE: &str = "rule Live_Marker {\n  meta:\n    severity = \"malicious\"\n  strings:\n    $a = \"FEATHER-LIVE-MARKER\"\n  condition:\n    $a\n}\n";

    /// Smallest PE32 image with a zero section table: only `pe_no_sections`.
    fn minimal_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 0x58 + 224];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44 + 16..0x44 + 18].copy_from_slice(&224u16.to_le_bytes());
        pe[0x58..0x5A].copy_from_slice(&0x10bu16.to_le_bytes());
        pe
    }

    fn scratch(name: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "feather-live-test-{}-{name}-{unique}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn record(next: u32, action: u32, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&next.to_ne_bytes());
        bytes.extend_from_slice(&action.to_ne_bytes());
        bytes.extend_from_slice(&((units.len() * 2) as u32).to_ne_bytes());
        for unit in units {
            bytes.extend_from_slice(&unit.to_ne_bytes());
        }
        bytes
    }

    #[test]
    fn notifications_keep_new_and_modified_names_only() {
        let folder = Path::new(r"C:\Users\test\Downloads");
        let mut entries = [
            record(0, FILE_ACTION_ADDED, "a.txt"),
            record(0, FILE_ACTION_MODIFIED, "sub\\b.txt"),
            record(0, 2, "gone.txt"),
            record(0, 4, "old.txt"),
        ];
        // Each entry's NextEntryOffset points at the following entry; only the
        // last entry carries zero.
        let last = entries.len().saturating_sub(1);
        for entry in entries.iter_mut().take(last) {
            let next = entry.len() as u32;
            entry[..4].copy_from_slice(&next.to_ne_bytes());
        }
        let buffer: Vec<u8> = entries.concat();

        let paths = parse_notifications(folder, &buffer);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0], folder.join("a.txt"));
        assert_eq!(paths[1], folder.join("sub\\b.txt"));
    }

    #[test]
    fn notifications_follow_the_next_entry_offset() {
        let folder = Path::new(r"C:\watch");
        let first = record(0, FILE_ACTION_ADDED, "ignored.txt");
        let second = record(0, FILE_ACTION_RENAMED_NEW_NAME, "kept.txt");
        let next = first.len() as u32;
        let first = record(next, 2, "ignored.txt");

        let mut buffer = Vec::new();
        buffer.extend_from_slice(&first);
        buffer.extend_from_slice(&second);

        let paths = parse_notifications(folder, &buffer);
        assert_eq!(paths, vec![folder.join("kept.txt")]);
    }

    #[test]
    fn truncated_buffers_do_not_panic_or_invent_paths() {
        let folder = Path::new(r"C:\watch");
        let record = record(0, FILE_ACTION_ADDED, "a.txt");
        for cut in 0..record.len() {
            let paths = parse_notifications(folder, &record[..cut]);
            assert!(paths.is_empty(), "cut {cut} produced {paths:?}");
        }
    }

    #[test]
    fn matching_changed_file_is_moved_to_quarantine_and_reported() {
        let base = scratch("quarantine");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let scanner = test_scanner(&base);
        let file = folder.join("bad.bin");
        std::fs::write(&file, b"abc").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        scan_changed_file(&file, &scanner, &data, &tx, &mut alerts);

        assert!(!file.exists(), "the original must be moved out");
        let event = rx.try_recv().expect("detection event");
        match event {
            UiEvent::Live(LiveEvent::Detection {
                path,
                label,
                digest,
                response,
            }) => {
                assert_eq!(path, file);
                assert_eq!(label, "live-test");
                assert_eq!(digest, ABC);
                match response {
                    LiveResponse::Quarantined { destination } => {
                        assert!(destination.starts_with(quarantine::vault_dir(&data)));
                        assert_eq!(std::fs::read(&destination).unwrap(), b"abc");
                        let sidecar = PathBuf::from(format!("{}.txt", destination.display()));
                        assert!(sidecar.exists(), "restore metadata must be written");
                    }
                    other => panic!("expected quarantine, got {other:?}"),
                }
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let log = std::fs::read_to_string(data.join("live-log.txt")).expect("live log");
        assert!(log.contains("QUARANTINED"));
        assert!(log.contains(ABC));
        assert!(rx.try_recv().is_err(), "one event per file");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn clean_changed_file_is_left_alone() {
        let base = scratch("clean");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let scanner = test_scanner(&base);
        let file = folder.join("note.txt");
        std::fs::write(&file, b"benign content").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        scan_changed_file(&file, &scanner, &data, &tx, &mut alerts);

        assert!(file.exists());
        assert_eq!(std::fs::read(&file).unwrap(), b"benign content");
        assert!(rx.try_recv().is_err());
        assert!(!quarantine::vault_dir(&data).exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn live_log_keeps_label_and_error_on_one_line() {
        let base = scratch("log");
        let data = base.join("data");
        let destination = quarantine::vault_dir(&data).join("held.quarantine");
        append_live_log(
            &data,
            Path::new(r"C:\watch\bad.bin"),
            "bad\nlabel",
            ABC,
            &LiveResponse::Quarantined { destination },
        );
        append_live_log(
            &data,
            Path::new(r"C:\watch\bad.bin"),
            "bad\r\nlabel",
            ABC,
            &LiveResponse::Failed {
                error: "first\nsecond".to_string(),
            },
        );

        let log = std::fs::read_to_string(data.join("live-log.txt")).expect("live log");
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "got: {log}");
        assert!(
            lines[0].contains(r"QUARANTINED  C:\watch\bad.bin  bad label  ["),
            "got: {}",
            lines[0]
        );
        assert!(
            lines[1].contains(r"DETECTED  C:\watch\bad.bin  bad  label  ["),
            "got: {}",
            lines[1]
        );
        assert!(
            lines[1].contains("quarantine failed: first second"),
            "got: {}",
            lines[1]
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn quarantine_artifacts_and_vault_paths_are_not_rescanned() {
        let base = scratch("skip");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let vault = quarantine::vault_dir(&data);
        std::fs::create_dir_all(&vault).unwrap();
        let scanner = test_scanner(&base);
        let artifact = folder.join("copy.quarantine");
        let sidecar = folder.join("copy.quarantine.txt");
        let inside = vault.join("held.quarantine");
        for path in [&artifact, &sidecar, &inside] {
            std::fs::write(path, b"abc").unwrap();
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        for path in [&artifact, &sidecar, &inside] {
            scan_changed_file(path, &scanner, &data, &tx, &mut alerts);
            assert!(path.exists(), "{} must not be moved", path.display());
        }
        assert!(rx.try_recv().is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn folders_in_only_returns_existing_places() {
        let base = scratch("folders");
        let home = base.join("home");
        std::fs::create_dir_all(home.join("Desktop")).unwrap();
        std::fs::create_dir_all(home.join("Documents")).unwrap();

        let folders = folders_in(&home);
        assert_eq!(folders.len(), 2);
        assert!(folders.iter().any(|path| path.ends_with("Desktop")));
        assert!(folders.iter().any(|path| path.ends_with("Documents")));
        assert!(!folders.iter().any(|path| path.ends_with("Downloads")));

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn overlapped_error_classification_treats_overflow_as_events_lost() {
        assert_eq!(classify_overlapped_error(0), OverlappedOutcome::Success);
        assert_eq!(
            classify_overlapped_error(ERROR_NOTIFY_ENUM_DIR),
            OverlappedOutcome::EventsLost
        );
        assert_eq!(classify_overlapped_error(5), OverlappedOutcome::Fatal);
        assert_eq!(classify_overlapped_error(87), OverlappedOutcome::Fatal);
        assert_eq!(classify_overlapped_error(-1), OverlappedOutcome::Fatal);
    }

    #[test]
    fn rescan_collects_nested_files_and_skips_artifacts_vault_and_depth_limit() {
        let base = scratch("rescan");
        let data = base.join("data");
        let folder = base.join("Downloads");
        let nested = folder.join("nested");
        let deep = folder
            .join("a")
            .join("b")
            .join("c")
            .join("d")
            .join("e")
            .join("f")
            .join("g");
        let too_deep = deep.join("h");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&too_deep).unwrap();

        let root_file = folder.join("root.bin");
        let nested_file = nested.join("child.bin");
        let depth_ok = deep.join("eight.bin");
        let depth_too_deep = too_deep.join("nine.bin");
        let artifact = nested.join("held.quarantine");
        let sidecar = nested.join("held.quarantine.txt");
        for path in [
            &root_file,
            &nested_file,
            &depth_ok,
            &depth_too_deep,
            &artifact,
            &sidecar,
        ] {
            std::fs::write(path, b"abc").unwrap();
        }

        let vault = quarantine::vault_dir(&data);
        std::fs::create_dir_all(&vault).unwrap();
        let vault_file = vault.join("regular.bin");
        std::fs::write(&vault_file, b"abc").unwrap();
        let data_file = data.join("inside-data.bin");
        std::fs::write(&data_file, b"abc").unwrap();

        let found = collect_rescan(&folder, &data, MAX_RESCAN_PATHS);
        assert!(found.contains(&root_file), "missing root file: {found:?}");
        assert!(
            found.contains(&nested_file),
            "missing nested file: {found:?}"
        );
        assert!(found.contains(&depth_ok), "depth 8 file must be collected");
        assert!(
            !found.contains(&depth_too_deep),
            "depth 9 file must be skipped"
        );
        assert!(!found.contains(&artifact), "quarantine artifact collected");
        assert!(!found.contains(&sidecar), "quarantine sidecar collected");
        assert_eq!(found.len(), 3, "unexpected rescan set: {found:?}");

        // The vault/data directory itself and anything below it are excluded.
        assert!(collect_rescan(&data, &data, MAX_RESCAN_PATHS).is_empty());
        assert!(collect_rescan(&vault, &data, MAX_RESCAN_PATHS).is_empty());
        assert!(collect_rescan(&folder, &data, 0).is_empty());
        assert_eq!(collect_rescan(&folder, &data, 2).len(), 2);

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn hash_failure_classifier_retries_only_transient_errors() {
        let path = Path::new(r"C:\watch\file.bin");
        for code in [5, 32, 33] {
            let error = EngineError::io(path, std::io::Error::from_raw_os_error(code));
            assert_eq!(
                classify_hash_failure(&error),
                HashFailure::Transient,
                "code {code}"
            );
        }
        assert_eq!(
            classify_hash_failure(&EngineError::unstable(path)),
            HashFailure::Transient
        );
        for code in [2, 3] {
            let error = EngineError::io(path, std::io::Error::from_raw_os_error(code));
            assert_eq!(
                classify_hash_failure(&error),
                HashFailure::Permanent,
                "code {code}"
            );
        }
        assert_eq!(
            classify_hash_failure(&EngineError::reparse_point(path)),
            HashFailure::Permanent
        );
        assert_eq!(
            classify_hash_failure(&EngineError::unsupported(path, "x")),
            HashFailure::Permanent
        );
    }

    #[test]
    fn retry_queue_schedules_bounded_attempts() {
        let t0 = Instant::now();
        let mut queue = RetryQueue::new();
        let path = Path::new(r"C:\watch\busy.bin");
        assert!(queue.due_paths(t0).is_empty());

        assert!(queue.schedule(path, t0));
        assert_eq!(queue.next_due(), Some(t0 + Duration::from_millis(400)));
        assert!(queue.due_paths(t0 + Duration::from_millis(399)).is_empty());
        assert_eq!(
            queue.due_paths(t0 + Duration::from_millis(400)),
            vec![path.to_path_buf()]
        );

        let t1 = t0 + Duration::from_millis(400);
        assert!(queue.schedule(path, t1));
        assert_eq!(queue.next_due(), Some(t1 + Duration::from_millis(800)));
        assert!(queue.due_paths(t1 + Duration::from_millis(799)).is_empty());
        assert_eq!(
            queue.due_paths(t1 + Duration::from_millis(800)),
            vec![path.to_path_buf()]
        );

        let t2 = t1 + Duration::from_millis(800);
        assert!(queue.schedule(path, t2));
        assert_eq!(queue.next_due(), Some(t2 + Duration::from_millis(1600)));
        assert!(queue.due_paths(t2 + Duration::from_millis(1599)).is_empty());
        assert_eq!(
            queue.due_paths(t2 + Duration::from_millis(1600)),
            vec![path.to_path_buf()]
        );

        // Fourth failure exceeds the retry cap and drops the entry silently.
        let t3 = t2 + Duration::from_millis(1600);
        assert!(!queue.schedule(path, t3));
        assert_eq!(queue.next_due(), None);
        assert!(queue.due_paths(t3 + Duration::from_secs(60)).is_empty());

        // A settled path is cleared and a fresh schedule starts over.
        assert!(queue.schedule(path, t3));
        queue.clear(path);
        assert_eq!(queue.next_due(), None);
        assert!(queue.schedule(path, t3));
        assert_eq!(queue.next_due(), Some(t3 + Duration::from_millis(400)));
        queue.clear_all();
        assert_eq!(queue.next_due(), None);
    }

    #[test]
    fn wait_budget_is_short_when_a_retry_is_due_soon() {
        let now = Instant::now();
        assert_eq!(wait_budget_ms(None, now), WATCH_WAIT_MS);
        assert_eq!(
            wait_budget_ms(Some(now + Duration::from_secs(5)), now),
            WATCH_WAIT_MS
        );
        assert_eq!(
            wait_budget_ms(Some(now + Duration::from_millis(50)), now),
            50
        );
        assert_eq!(wait_budget_ms(Some(now), now), 1);
    }

    #[test]
    fn missing_changed_file_is_dropped_silently() {
        let base = scratch("vanished");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let scanner = test_scanner(&base);
        let missing = folder.join("gone.bin");
        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        assert_eq!(
            scan_changed_file(&missing, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(rx.try_recv().is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(windows)]
    #[test]
    fn locked_file_is_retried_not_reported() {
        use std::os::windows::fs::OpenOptionsExt;

        let base = scratch("locked");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let scanner = test_scanner(&base);
        let file = folder.join("busy.bin");
        std::fs::write(&file, b"abc").unwrap();
        let guard = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&file)
            .expect("open exclusively");

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        let outcome = scan_changed_file(&file, &scanner, &data, &tx, &mut alerts);
        assert_eq!(outcome, ScanOutcome::Retry);
        assert!(file.exists());
        assert!(
            rx.try_recv().is_err(),
            "no event while the file cannot be hashed"
        );
        assert!(!quarantine::vault_dir(&data).exists());

        drop(guard);
        let outcome = scan_changed_file(&file, &scanner, &data, &tx, &mut alerts);
        assert_eq!(outcome, ScanOutcome::Done);
        assert!(!file.exists(), "after unlocking, quarantine succeeds");
        assert!(rx.try_recv().is_ok());

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn quarantine_failure_alerts_cool_down_and_success_resets_them() {
        let base = scratch("cooldown");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        // Occupy the vault path with a file so quarantine cannot create it.
        std::fs::write(quarantine::vault_dir(&data), b"not a directory").unwrap();
        let scanner = test_scanner(&base);
        let file = folder.join("stuck.bin");
        std::fs::write(&file, b"abc").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        assert_eq!(
            scan_changed_file(&file, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        match rx.try_recv().expect("first failure event") {
            UiEvent::Live(LiveEvent::Detection {
                response: LiveResponse::Failed { error },
                ..
            }) => {
                assert!(error.contains("vault"), "unexpected error: {error}");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(file.exists());
        assert_eq!(alerts.len(), 1);
        let log = std::fs::read_to_string(data.join("live-log.txt")).expect("live log");
        assert!(log.contains("DETECTED"));
        assert!(log.contains("quarantine failed"));

        // Same path and digest within the cooldown: no duplicate alert.
        assert_eq!(
            scan_changed_file(&file, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(
            rx.try_recv().is_err(),
            "failure alert must be suppressed during cooldown"
        );

        // A successful quarantine acts even while an alert is cooling down and
        // clears the entry.
        std::fs::remove_file(quarantine::vault_dir(&data)).unwrap();
        alerts.insert(file.clone(), (Instant::now(), ABC.to_string()));
        assert_eq!(
            scan_changed_file(&file, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(!file.exists());
        assert!(alerts.is_empty());
        match rx.try_recv().expect("quarantine event") {
            UiEvent::Live(LiveEvent::Detection {
                response: LiveResponse::Quarantined { .. },
                ..
            }) => {}
            other => panic!("unexpected event: {other:?}"),
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn prune_alerts_expires_and_caps_the_failure_cache() {
        let now = Instant::now();
        let mut alerts: HashMap<PathBuf, (Instant, String)> = HashMap::new();
        // Even a small map drops entries once their cooldown has elapsed.
        alerts.insert(PathBuf::from("older"), (now, "old".to_string()));
        prune_alerts(&mut alerts, now + ALERT_COOLDOWN);
        assert!(alerts.is_empty(), "expired alerts must be pruned");

        for index in 0..80 {
            alerts.insert(
                PathBuf::from(format!("old-{index}")),
                (now, "old".to_string()),
            );
        }
        let later = now + ALERT_COOLDOWN + Duration::from_secs(1);
        prune_alerts(&mut alerts, later);
        assert!(alerts.is_empty(), "expired alerts must be pruned");

        for index in 0..300 {
            let at = later + Duration::from_millis(index);
            alerts.insert(
                PathBuf::from(format!("fresh-{index}")),
                (at, "fresh".to_string()),
            );
        }
        let check = later + Duration::from_secs(1);
        prune_alerts(&mut alerts, check);
        assert_eq!(alerts.len(), ALERT_CACHE_CAP);
        assert!(!alerts.contains_key(Path::new("fresh-0")));
        assert!(alerts.contains_key(Path::new("fresh-299")));
    }

    #[test]
    fn load_scanner_allows_missing_database_when_rules_exist() {
        let base = scratch("rules-no-db");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let rules_dir = settings::rules_dir(&base);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("marker.yar"), MARKER_RULE).unwrap();

        let scanner = load_scanner(&base.join("hashes.txt"), &rules_dir)
            .expect("rules should allow a missing database");
        let file = folder.join("marked.bin");
        std::fs::write(&file, b"xx FEATHER-LIVE-MARKER yy").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        assert_eq!(
            scan_changed_file(&file, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(!file.exists(), "rule match must be quarantined");
        match rx.try_recv().expect("detection event") {
            UiEvent::Live(LiveEvent::Detection { label, .. }) => {
                assert_eq!(label, "Live_Marker");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let log = std::fs::read_to_string(data.join("live-log.txt")).expect("live log");
        assert!(log.contains("Live_Marker"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn load_scanner_rejects_a_malformed_rule_file() {
        let base = scratch("bad-rules");
        let rules_dir = settings::rules_dir(&base);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("broken.yar"), "rule Broken {\n").unwrap();
        std::fs::write(base.join("hashes.txt"), format!("{ABC} live-test\n")).unwrap();

        let Err(error) = load_scanner(&base.join("hashes.txt"), &rules_dir) else {
            panic!("malformed rules must fail");
        };
        assert!(
            error.contains("cannot load detection rules"),
            "unexpected error: {error}"
        );
        assert!(error.contains("broken.yar"), "unexpected error: {error}");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn load_scanner_stays_idle_when_database_is_empty_and_no_rules_exist() {
        let base = scratch("empty-db");
        let db_path = base.join("hashes.txt");
        std::fs::write(&db_path, "# no entries\n").unwrap();

        let Err(error) = load_scanner(&db_path, &settings::rules_dir(&base)) else {
            panic!("an empty database with no rules must keep live idle");
        };
        assert!(error.contains("is empty"), "unexpected error: {error}");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn load_scanner_without_rules_runs_hash_only() {
        let base = scratch("hash-only");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(base.join("hashes.txt"), format!("{ABC} live-test\n")).unwrap();
        let rules_dir = settings::rules_dir(&base);
        let scanner = load_scanner(&base.join("hashes.txt"), &rules_dir)
            .expect("valid database should load without rules");
        let file = folder.join("bad.bin");
        std::fs::write(&file, b"abc").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        assert_eq!(
            scan_changed_file(&file, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(!file.exists());
        match rx.try_recv().expect("detection event") {
            UiEvent::Live(LiveEvent::Detection { label, .. }) => {
                assert_eq!(label, "live-test");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn empty_rules_directory_enables_pe_heuristics_in_live_scans() {
        let base = scratch("live-pe");
        let data = base.join("data");
        let folder = base.join("Downloads");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(base.join("hashes.txt"), format!("{ABC} live-test\n")).unwrap();
        let rules_dir = settings::rules_dir(&base);
        std::fs::create_dir_all(&rules_dir).unwrap();
        let scanner = load_scanner(&base.join("hashes.txt"), &rules_dir)
            .expect("empty rules directory should still enable PE checks");

        let pe_file = folder.join("tiny.exe");
        std::fs::write(&pe_file, minimal_pe()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut alerts = HashMap::new();
        assert_eq!(
            scan_changed_file(&pe_file, &scanner, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(!pe_file.exists(), "PE heuristic match must be quarantined");
        match rx.try_recv().expect("detection event") {
            UiEvent::Live(LiveEvent::Detection { label, .. }) => {
                assert_eq!(label, "pe_no_sections");
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // Without the rules directory the same bytes are not a detection.
        std::fs::remove_dir_all(&rules_dir).unwrap();
        let hash_only = load_scanner(&base.join("hashes.txt"), &rules_dir)
            .expect("valid database should load without rules");
        let clean_copy = folder.join("plain.exe");
        std::fs::write(&clean_copy, minimal_pe()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        assert_eq!(
            scan_changed_file(&clean_copy, &hash_only, &data, &tx, &mut alerts),
            ScanOutcome::Done
        );
        assert!(clean_copy.exists(), "no rules directory means no PE checks");
        assert!(rx.try_recv().is_err());
        std::fs::remove_dir_all(&base).ok();
    }
}
