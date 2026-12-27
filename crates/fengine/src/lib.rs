//! Scan engine: walks paths, hashes files and consults the signature database.
//!
//! When a rule set is attached with [`Scanner::with_rules`], the same streaming
//! read that computes the SHA-256 also feeds the content analyzer, so the
//! built-in PE header heuristics and the YARA-style rules run without a second
//! pass over the file.
//!
//! Two invariants drive the design:
//!
//! 1. A file that was not examined must never be reported clean. Anything the
//!    walker refuses to look at is counted as skipped or truncated, and every
//!    read failure is an error.
//! 2. A digest must describe a state the file was actually in. Files are opened
//!    without write sharing, and a length or timestamp change during hashing is
//!    retried once and then reported as an error rather than as a verdict.
//!
//!    This is best effort, not a guarantee: a section mapped writable before the
//!    scan can rewrite pages through a mapping the scanner cannot see, without
//!    changing length or necessarily the last-write time before flush. `std`
//!    offers no way to detect or prevent that, so the check closes the ordinary
//!    concurrent-writer case, not every case.

use std::fmt;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fcore::{Detection, Error, ScanResult, Verdict, SHA256_LEN};
use fdetect::{Analyzer, Match, RuleSet};
use fsig::SignatureDb;
use sha2::{Digest, Sha256};

/// Streaming read buffer. 64 KiB keeps syscall overhead low without holding a
/// large allocation per worker.
const CHUNK_SIZE: usize = 64 * 1024;

/// Label used when a database entry carries no description.
const UNLABELLED: &str = "sha256-match";

/// Default recursion cap. Deep enough for real install trees, shallow enough
/// that a hostile directory bomb cannot eat the clock.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// How many truncation points are kept for inspection. The total count is kept
/// separately so a wide tree cannot exhaust memory.
pub const MAX_TRUNCATION_EXAMPLES: usize = 16;

#[cfg(windows)]
mod attributes {
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    pub const FILE_SHARE_READ: u32 = 0x0000_0001;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub const FILE_FLAG_OPEN_NO_RECALL: u32 = 0x0010_0000;
}

/// Knobs for directory traversal.
#[derive(Debug, Clone, Copy)]
pub struct WalkOptions {
    /// Maximum directory levels below the root to descend.
    ///
    /// `0` scans only files directly inside the root, `1` also scans files in
    /// its immediate subdirectories, and so on.
    pub max_depth: usize,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Why an entry was not examined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Symbolic link, junction, or any other reparse point.
    ///
    /// This also covers files on Data-Deduplication volumes, which carry the
    /// reparse attribute: `std` exposes the attribute but not the reparse tag,
    /// so those files are reported as reparse points and are not scanned.
    ReparsePoint,
    /// Cloud placeholder or otherwise offline data; opening it would hydrate it.
    Offline,
    /// Neither a regular file nor a directory (device, pipe, socket, ...).
    Opaque,
    /// Open failed because another process holds the file without read sharing.
    InUse,
    /// The entry disappeared between enumeration and opening.
    Vanished,
}

impl SkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            SkipReason::ReparsePoint => "reparse_point",
            SkipReason::Offline => "offline",
            SkipReason::Opaque => "opaque",
            SkipReason::InUse => "in_use",
            SkipReason::Vanished => "vanished",
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One entry that was deliberately not examined.
#[derive(Debug, Clone)]
pub struct Skipped {
    pub path: PathBuf,
    pub reason: SkipReason,
}

/// One event produced while walking a tree.
#[derive(Debug)]
pub enum WalkEvent<'a> {
    /// A regular file was found.
    File(&'a Path),
    /// An entry was deliberately not examined.
    Skipped { path: &'a Path, reason: SkipReason },
    /// A directory was not descended into because of the depth limit.
    Truncated { path: &'a Path },
    /// Something could not be read; the walk continues.
    Error(Error),
}

/// Walk `root`, reporting every regular file to `emit`.
///
/// Traversal is iterative rather than recursive, and reparse points are never
/// followed, so a walk cannot escape the requested subtree or loop forever.
/// Skipped entries, truncation points and read failures are all reported; none
/// of them are silently dropped.
pub fn walk_files<F>(root: &Path, options: &WalkOptions, mut emit: F)
where
    F: for<'a> FnMut(WalkEvent<'a>),
{
    if let Err(err) = check_supported_path(root) {
        emit(WalkEvent::Error(err));
        return;
    }

    let metadata = match std::fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(source) => {
            emit(WalkEvent::Error(Error::io(root, source)));
            return;
        }
    };

    if is_reparse_point(&metadata) {
        emit(WalkEvent::Error(Error::reparse_point(root)));
        return;
    }
    if !metadata.is_dir() {
        emit(WalkEvent::Error(Error::unsupported(
            root,
            "not a directory",
        )));
        return;
    }

    // Depth 0 is the root itself: files here are always scanned.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(source) => {
                // The directory was pushed earlier and has since been removed
                // or replaced: that is an entry that vanished, not a failure.
                if matches!(
                    source.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) {
                    emit(WalkEvent::Skipped {
                        path: &dir,
                        reason: SkipReason::Vanished,
                    });
                } else {
                    emit(WalkEvent::Error(Error::io(&dir, source)));
                }
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(source) => {
                    emit(WalkEvent::Error(Error::io(&dir, source)));
                    continue;
                }
            };

            let path = entry.path();

            // `DirEntry::metadata` does not follow reparse points, which is
            // exactly what is needed here. Attributes must be inspected, not
            // just the reparse tag: cloud, dedup and provider tags are reparse
            // points that std does not classify as symlinks.
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(source) => {
                    emit(WalkEvent::Error(Error::io(&path, source)));
                    continue;
                }
            };

            // Offline is checked first: a cloud placeholder is both offline and
            // a reparse point, and "offline" is the reason the operator needs.
            if is_offline(&metadata) {
                emit(WalkEvent::Skipped {
                    path: &path,
                    reason: SkipReason::Offline,
                });
            } else if is_reparse_point(&metadata) {
                emit(WalkEvent::Skipped {
                    path: &path,
                    reason: SkipReason::ReparsePoint,
                });
            } else if metadata.is_dir() {
                if depth < options.max_depth {
                    stack.push((path, depth + 1));
                } else {
                    emit(WalkEvent::Truncated { path: &path });
                }
            } else if metadata.is_file() {
                emit(WalkEvent::File(&path));
            } else {
                emit(WalkEvent::Skipped {
                    path: &path,
                    reason: SkipReason::Opaque,
                });
            }
        }
    }
}

/// Aggregate outcome of scanning a path.
///
/// Errors are collected rather than swallowed: a file that could not be read is
/// not evidence of being clean. Skipped entries and truncated subtrees are kept
/// as their own channels so the caller can report *why* coverage was
/// incomplete, instead of collapsing "not examined" into either "clean" or
/// "error".
#[derive(Debug, Default)]
pub struct ScanReport {
    pub results: Vec<ScanResult>,
    pub errors: Vec<Error>,
    pub skipped: Vec<Skipped>,
    truncated: Vec<PathBuf>,
    truncated_total: usize,
}

impl ScanReport {
    pub fn files_scanned(&self) -> usize {
        self.results.len()
    }

    pub fn detections(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.verdict.is_detection())
            .count()
    }

    pub fn bytes_scanned(&self) -> u64 {
        self.results.iter().map(|result| result.size).sum()
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    /// Total directories not descended into because of the depth limit.
    pub fn truncated_count(&self) -> usize {
        self.truncated_total
    }

    /// Up to [`MAX_TRUNCATION_EXAMPLES`] of the directories that were not
    /// descended into. The total is [`Self::truncated_count`]; this is a
    /// bounded sample for reporting, not the full list.
    pub fn truncated_examples(&self) -> &[PathBuf] {
        &self.truncated
    }

    fn record_skipped(&mut self, path: &Path, reason: SkipReason) {
        self.skipped.push(Skipped {
            path: path.to_path_buf(),
            reason,
        });
    }

    fn record_truncated(&mut self, path: &Path) {
        self.truncated_total += 1;
        if self.truncated.len() < MAX_TRUNCATION_EXAMPLES {
            self.truncated.push(path.to_path_buf());
        }
    }
}

/// Stream a file through SHA-256, returning the digest and byte count.
///
/// The file is opened without write sharing, and a length or modification time
/// change during the read is retried once before being reported as
/// [`Error::Unstable`]. A changed file never yields a verdict.
pub fn hash_file(path: &Path) -> Result<([u8; SHA256_LEN], u64), Error> {
    // Guard here too, not only in `scan_file`: this function is public and its
    // first act would otherwise be a filesystem call. Opening `\\.\pipe\name`
    // blocks until a pipe instance exists, so the check must precede any stat.
    check_supported_path(path)?;

    for _ in 0..2 {
        if let HashOutcome::Stable { digest, size, .. } = hash_file_once(path, None)? {
            return Ok((digest, size));
        }
    }

    Err(Error::unstable(path))
}

/// Stream a file once, hashing it and optionally running the content analyzer.
fn analyze_file(
    path: &Path,
    rules: Option<&Arc<RuleSet>>,
) -> Result<([u8; SHA256_LEN], u64, Vec<Match>), Error> {
    check_supported_path(path)?;

    for _ in 0..2 {
        if let HashOutcome::Stable {
            digest,
            size,
            matches,
        } = hash_file_once(path, rules)?
        {
            return Ok((digest, size, matches));
        }
    }

    Err(Error::unstable(path))
}

/// Stream an already-open handle through SHA-256, returning the digest and
/// byte count.
///
/// The handle is rewound to offset zero first and left at end-of-file. Unlike
/// [`hash_file`], this does not inspect the path or retry an unstable file:
/// the caller owns the handle and decides whether its sharing mode makes the
/// bytes stable. Reading through the same handle that will be moved or copied
/// closes the gap between the path that was checked and the file that is
/// actually handled.
pub fn hash_open_file(file: &mut File) -> io::Result<([u8; SHA256_LEN], u64)> {
    file.seek(SeekFrom::Start(0))?;

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut total = 0u64;

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }

    Ok((hasher.finalize().into(), total))
}

enum HashOutcome {
    Stable {
        digest: [u8; SHA256_LEN],
        size: u64,
        matches: Vec<Match>,
    },
    Changed,
}

fn hash_file_once(path: &Path, rules: Option<&Arc<RuleSet>>) -> Result<HashOutcome, Error> {
    // Inspect before opening so an offline placeholder is never hydrated.
    let pre = std::fs::symlink_metadata(path).map_err(|source| Error::io(path, source))?;
    if is_offline(&pre) {
        return Err(Error::unsupported(
            path,
            "offline or cloud placeholder file",
        ));
    }
    if is_reparse_point(&pre) {
        return Err(Error::reparse_point(path));
    }
    if !pre.is_file() {
        return Err(Error::unsupported(path, "not a regular file"));
    }

    let mut file = open_for_hash(path).map_err(|source| Error::io(path, source))?;

    // Re-check through the handle: a file swapped for a reparse point between
    // the stat and the open must not be followed.
    let before = file.metadata().map_err(|source| Error::io(path, source))?;
    if is_offline(&before) {
        return Err(Error::unsupported(
            path,
            "offline or cloud placeholder file",
        ));
    }
    if is_reparse_point(&before) {
        return Err(Error::reparse_point(path));
    }
    if !before.is_file() {
        return Err(Error::unsupported(path, "not a regular file"));
    }

    let mut hasher = Sha256::new();
    let mut analyzer = rules.map(|rules| Analyzer::new(Arc::clone(rules)));
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut total = 0u64;

    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| Error::io(path, source))?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        hasher.update(chunk);
        if let Some(analyzer) = analyzer.as_mut() {
            analyzer.update(chunk);
        }
        total += read as u64;
    }

    let after = file.metadata().map_err(|source| Error::io(path, source))?;

    // An unavailable timestamp is "unknown", not "unchanged": a filesystem that
    // cannot answer `modified()` must not be able to turn a rewrite into a
    // stable verdict.
    let timestamp_matches = match (before.modified(), after.modified()) {
        (Ok(pre), Ok(post)) => pre == post,
        _ => false,
    };
    let unchanged = total == before.len() && after.len() == before.len() && timestamp_matches;

    if unchanged {
        let matches = analyzer
            .map(|analyzer| analyzer.finish(total))
            .unwrap_or_default();
        Ok(HashOutcome::Stable {
            digest: hasher.finalize().into(),
            size: total,
            matches,
        })
    } else {
        // A changed file discards the analyzer with the read: its partial
        // content says nothing about the state the file settled in.
        Ok(HashOutcome::Changed)
    }
}

fn open_for_hash(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .share_mode(attributes::FILE_SHARE_READ)
            .custom_flags(
                attributes::FILE_FLAG_OPEN_REPARSE_POINT | attributes::FILE_FLAG_OPEN_NO_RECALL,
            );
    }

    options.open(path)
}

/// Holds the signature database and evaluates files against it.
///
/// The database sits behind an [`Arc`], so cloning a scanner for a worker pool
/// is cheap and does not copy the signature map. An optional [`RuleSet`] enables
/// content analysis: the built-in PE header heuristics plus the rules.
#[derive(Debug, Clone)]
pub struct Scanner {
    db: Arc<SignatureDb>,
    rules: Option<Arc<RuleSet>>,
}

impl Scanner {
    pub fn new(db: SignatureDb) -> Self {
        Self {
            db: Arc::new(db),
            rules: None,
        }
    }

    pub fn from_shared(db: Arc<SignatureDb>) -> Self {
        Self { db, rules: None }
    }

    /// Attach a parsed rule set. Enables the built-in PE header heuristics and
    /// the rules during the same streaming read that computes the SHA-256.
    pub fn with_rules(mut self, rules: Arc<RuleSet>) -> Self {
        self.rules = Some(rules);
        self
    }

    pub fn db(&self) -> &SignatureDb {
        self.db.as_ref()
    }

    /// Scan one regular file.
    ///
    /// A database match always wins and yields [`Verdict::Malicious`] with
    /// [`Detection::Hash`], even when a rule also matches. Otherwise the best
    /// analyzer match is reported as [`Detection::Rule`]: highest severity
    /// first, and among equal severities the first match in emitted order (PE
    /// heuristics, then rules in declaration order). PE heuristics and rules
    /// only run when a rule set was attached via [`Scanner::with_rules`].
    pub fn scan_file(&self, path: &Path) -> Result<ScanResult, Error> {
        check_supported_path(path)?;
        let (sha256, size, matches) = analyze_file(path, self.rules.as_ref())?;

        let (verdict, detection) = match self.db.lookup(&sha256) {
            Some(signature) => {
                let label = signature.label().unwrap_or(UNLABELLED).to_string();
                (Verdict::Malicious, Some(Detection::Hash { label }))
            }
            None => match best_match(&matches) {
                Some(hit) => (
                    hit.verdict,
                    Some(Detection::Rule {
                        name: hit.label.clone(),
                    }),
                ),
                None => (Verdict::Clean, None),
            },
        };

        Ok(ScanResult {
            path: path.to_path_buf(),
            size,
            sha256,
            verdict,
            detection,
        })
    }

    /// Scan a file or walk a directory tree.
    pub fn scan_path(&self, path: &Path) -> ScanReport {
        self.scan_path_with(path, &WalkOptions::default())
    }

    /// Scan with explicit traversal options.
    pub fn scan_path_with(&self, path: &Path, options: &WalkOptions) -> ScanReport {
        let mut report = ScanReport::default();

        if let Err(err) = check_supported_path(path) {
            report.errors.push(err);
            return report;
        }

        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(source) => {
                report.errors.push(Error::io(path, source));
                return report;
            }
        };

        if is_offline(&metadata) {
            report.record_skipped(path, SkipReason::Offline);
            return report;
        }
        // An explicitly named reparse point is refused rather than followed:
        // "scan this" must not silently become "scan whatever it points at".
        if is_reparse_point(&metadata) {
            report.errors.push(Error::reparse_point(path));
            return report;
        }

        if metadata.is_file() {
            self.record_file(path, &mut report);
            return report;
        }

        if !metadata.is_dir() {
            report
                .errors
                .push(Error::unsupported(path, "not a regular file or directory"));
            return report;
        }

        walk_files(path, options, |event| match event {
            WalkEvent::File(file) => self.record_file(file, &mut report),
            WalkEvent::Skipped { path, reason } => report.record_skipped(path, reason),
            WalkEvent::Truncated { path } => report.record_truncated(path),
            WalkEvent::Error(err) => report.errors.push(err),
        });

        report
    }

    /// Scan one file discovered by a walk, translating transient conditions
    /// into skips and everything else into errors.
    fn record_file(&self, path: &Path, report: &mut ScanReport) {
        match self.scan_file(path) {
            Ok(result) => report.results.push(result),
            Err(err) if is_in_use(&err) => report.record_skipped(path, SkipReason::InUse),
            Err(err) if is_not_found(&err) => report.record_skipped(path, SkipReason::Vanished),
            Err(Error::ReparsePoint { .. }) => {
                report.record_skipped(path, SkipReason::ReparsePoint)
            }
            Err(err) => report.errors.push(err),
        }
    }
}

/// Pick the match to report: highest severity wins and ties keep the first
/// match in emitted order.
fn best_match(matches: &[Match]) -> Option<&Match> {
    let mut best: Option<&Match> = None;
    for hit in matches.iter().filter(|hit| hit.verdict.is_detection()) {
        let replace = match best {
            None => true,
            Some(current) => severity_rank(hit.verdict) > severity_rank(current.verdict),
        };
        if replace {
            best = Some(hit);
        }
    }
    best
}

fn severity_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Clean => 0,
        Verdict::Suspicious => 1,
        Verdict::Malicious => 2,
    }
}

#[cfg(windows)]
fn is_reparse_point(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & attributes::FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn is_offline(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const MASK: u32 = attributes::FILE_ATTRIBUTE_OFFLINE
        | attributes::FILE_ATTRIBUTE_RECALL_ON_OPEN
        | attributes::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

    metadata.file_attributes() & MASK != 0
}

#[cfg(not(windows))]
fn is_offline(_metadata: &Metadata) -> bool {
    false
}

/// Reject device and volume namespace paths before any filesystem call.
///
/// `\\.\pipe\name` blocks inside `CreateFile` until a pipe instance exists, so
/// opening first and validating afterwards is not an option.
#[cfg(windows)]
fn check_supported_path(path: &Path) -> Result<(), Error> {
    let text = path.to_string_lossy().to_ascii_lowercase();
    let device = text.starts_with(r"\\.\")
        || text.starts_with(r"\\?\globalroot")
        || text.starts_with(r"\\?\pipe\")
        || text.starts_with(r"\\?\volume{");

    if device {
        return Err(Error::unsupported(path, "device or volume namespace path"));
    }

    Ok(())
}

#[cfg(not(windows))]
fn check_supported_path(_path: &Path) -> Result<(), Error> {
    Ok(())
}

fn is_in_use(err: &Error) -> bool {
    matches!(
        err,
        Error::Io { source, .. }
            if matches!(source.raw_os_error(), Some(32) | Some(33))
    )
}

fn is_not_found(err: &Error) -> bool {
    matches!(
        err,
        Error::Io { source, .. } if source.kind() == io::ErrorKind::NotFound
    )
}

/// Create a unique scratch directory for tests.
#[cfg(test)]
pub(crate) fn scratch_dir(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "feather-test-{}-{}-{}",
        std::process::id(),
        name,
        unique
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcore::{from_hex, to_hex};

    /// SHA-256 of the three bytes `abc`.
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    /// SHA-256 of the empty input.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn write_file(dir: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).expect("write test file");
        path
    }

    #[derive(Default)]
    struct Walked {
        files: Vec<PathBuf>,
        skipped: Vec<(PathBuf, SkipReason)>,
        truncated: Vec<PathBuf>,
        errors: Vec<Error>,
    }

    fn collect_files(root: &Path, options: &WalkOptions) -> Walked {
        let mut walked = Walked::default();
        walk_files(root, options, |event| match event {
            WalkEvent::File(path) => walked.files.push(path.to_path_buf()),
            WalkEvent::Skipped { path, reason } => {
                walked.skipped.push((path.to_path_buf(), reason));
            }
            WalkEvent::Truncated { path } => walked.truncated.push(path.to_path_buf()),
            WalkEvent::Error(err) => walked.errors.push(err),
        });
        walked
    }

    #[test]
    fn hash_matches_known_vector() {
        let dir = scratch_dir("hash");
        let path = write_file(&dir, "abc.bin", b"abc");

        let (digest, size) = hash_file(&path).unwrap();
        assert_eq!(to_hex(&digest), ABC);
        assert_eq!(size, 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_file_hashes_to_the_known_empty_digest() {
        let dir = scratch_dir("empty");
        let path = write_file(&dir, "empty.bin", b"");

        let (digest, size) = hash_file(&path).unwrap();
        assert_eq!(to_hex(&digest), EMPTY);
        assert_eq!(size, 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hashes_files_larger_than_one_chunk() {
        let dir = scratch_dir("multichunk");
        let data: Vec<u8> = (0..(CHUNK_SIZE * 3 + 17))
            .map(|index| (index % 251) as u8)
            .collect();
        let path = write_file(&dir, "big.bin", &data);

        let (digest, size) = hash_file(&path).unwrap();
        let expected: [u8; SHA256_LEN] = Sha256::digest(&data).into();

        assert_eq!(size, data.len() as u64);
        assert_eq!(digest, expected);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn matching_hash_is_flagged_malicious() {
        let dir = scratch_dir("match");
        let path = write_file(&dir, "sample.bin", b"abc");

        let mut db = SignatureDb::new();
        db.insert(from_hex(ABC).unwrap(), Some("unit-test-sample".into()));

        let result = Scanner::new(db).scan_file(&path).unwrap();
        assert_eq!(result.verdict, Verdict::Malicious);
        assert_eq!(
            result.detection,
            Some(Detection::Hash {
                label: "unit-test-sample".into()
            })
        );
        assert_eq!(result.sha256_hex(), ABC);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn entry_without_a_label_uses_the_fallback_label() {
        let dir = scratch_dir("unlabelled");
        let path = write_file(&dir, "sample.bin", b"abc");

        let mut db = SignatureDb::new();
        db.insert(from_hex(ABC).unwrap(), None);

        let result = Scanner::new(db).scan_file(&path).unwrap();
        assert_eq!(
            result.detection,
            Some(Detection::Hash {
                label: UNLABELLED.into()
            })
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unknown_hash_is_clean_against_a_non_empty_database() {
        let dir = scratch_dir("clean");
        let path = write_file(&dir, "plain.bin", b"definitely not a test sample");

        // The database must be non-empty, otherwise this test cannot tell a
        // consulted database from an empty one.
        let mut db = SignatureDb::new();
        db.insert([0x11; SHA256_LEN], Some("unrelated".into()));

        let result = Scanner::new(db).scan_file(&path).unwrap();
        assert_eq!(result.verdict, Verdict::Clean);
        assert!(result.detection.is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn directory_walk_visits_nested_files() {
        let dir = scratch_dir("walk");
        let nested = dir.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        write_file(&dir, "one.bin", b"abc");
        write_file(&nested, "two.bin", b"abc");

        let mut db = SignatureDb::new();
        db.insert(from_hex(ABC).unwrap(), None);

        let report = Scanner::new(db).scan_path(&dir);
        assert_eq!(report.files_scanned(), 2);
        assert_eq!(report.detections(), 2);
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn walker_reports_only_regular_files_once() {
        let dir = scratch_dir("once");
        write_file(&dir, "a.bin", b"x");
        write_file(&dir, "b.bin", b"x");

        let mut walked = collect_files(&dir, &WalkOptions::default());
        walked.files.sort();

        assert_eq!(walked.files.len(), 2);
        assert!(
            walked.errors.is_empty(),
            "unexpected errors: {:?}",
            walked.errors
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn max_depth_zero_scans_only_files_in_the_root() {
        let dir = scratch_dir("depth-zero");
        let nested = dir.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        write_file(&dir, "root.bin", b"abc");
        write_file(&nested, "nested.bin", b"abc");

        let walked = collect_files(&dir, &WalkOptions { max_depth: 0 });

        assert_eq!(walked.files, vec![dir.join("root.bin")]);
        assert!(walked.errors.is_empty());
        assert_eq!(walked.truncated, vec![nested]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn depth_limit_is_recorded_as_truncation_not_as_an_error() {
        let dir = scratch_dir("depth");
        let deep = dir.join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        write_file(&deep, "hidden.bin", b"abc");

        let walked = collect_files(&dir, &WalkOptions { max_depth: 1 });

        assert!(walked.files.is_empty(), "should not descend past the limit");
        assert!(
            walked.errors.is_empty(),
            "truncation is not an i/o error: {:?}",
            walked.errors
        );
        assert_eq!(walked.truncated, vec![dir.join("a").join("b")]);

        let report =
            Scanner::new(SignatureDb::new()).scan_path_with(&dir, &WalkOptions { max_depth: 1 });
        assert_eq!(report.files_scanned(), 0);
        assert_eq!(report.truncated_count(), 1);
        assert!(report.errors.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_path_produces_an_error_not_a_clean_report() {
        let dir = scratch_dir("missing-root");
        let missing = dir.join("nope");

        let report = Scanner::new(SignatureDb::new()).scan_path(&missing);
        assert_eq!(report.files_scanned(), 0);
        assert!(!report.errors.is_empty(), "missing path must be reported");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_file_is_an_error_not_a_clean_verdict() {
        let dir = scratch_dir("missing-file");
        let missing = dir.join("does-not-exist.bin");

        let err = Scanner::new(SignatureDb::new())
            .scan_file(&missing)
            .unwrap_err();
        assert!(matches!(err, Error::Io { .. }));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scanning_a_directory_as_a_file_is_unsupported() {
        let dir = scratch_dir("dir-as-file");

        let err = Scanner::new(SignatureDb::new())
            .scan_file(&dir)
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported { .. }), "got: {err:?}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(windows)]
    #[test]
    fn device_namespace_paths_are_rejected_without_opening_them() {
        let err = Scanner::new(SignatureDb::new())
            .scan_file(Path::new(r"\\.\pipe\feather-test"))
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported { .. }), "got: {err:?}");
    }

    #[test]
    fn paths_longer_than_max_path_are_scanned() {
        let dir = scratch_dir("long-path");
        let mut deep = dir.clone();
        for _ in 0..14 {
            deep.push("0123456789abcdefghij");
        }
        std::fs::create_dir_all(&deep).expect("create deep tree");
        let path = deep.join("payload.bin");
        std::fs::write(&path, b"abc").expect("write deep file");
        assert!(
            path.as_os_str().len() > 260,
            "test path is not long enough: {}",
            path.as_os_str().len()
        );

        let report = Scanner::new(SignatureDb::new()).scan_path(&dir);
        assert_eq!(report.files_scanned(), 1, "errors: {:?}", report.errors);
        assert!(report.errors.is_empty(), "{:?}", report.errors);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) -> Result<(), String> {
        use std::os::windows::process::CommandExt;

        // `raw_arg` passes the command line to cmd verbatim. Building it as a
        // normal `.arg()` makes std backslash-escape the embedded quotes, which
        // cmd does not understand, and `mklink` then fails to parse its paths.
        let command = format!("mklink /J \"{}\" \"{}\"", link.display(), target.display());
        let output = std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(command)
            .output()
            .map_err(|err| format!("cannot run cmd: {err}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "mklink /J exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    #[cfg(windows)]
    #[test]
    fn junction_is_reported_as_skipped_and_never_followed() {
        let dir = scratch_dir("junction");
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        write_file(&target, "payload.bin", b"abc");
        let link = dir.join("link");

        // The reparse-point invariant is the whole reason this test exists;
        // passing silently when `mklink /J` fails would hide its absence.
        make_junction(&link, &target).expect("create junction");

        let report = Scanner::new(SignatureDb::new()).scan_path(&dir);
        assert_eq!(
            report.files_scanned(),
            1,
            "payload must be scanned once, not through the junction"
        );
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.skipped_count(), 1);
        assert_eq!(report.skipped[0].reason, SkipReason::ReparsePoint);
        assert!(report.skipped[0].path.ends_with("link"));

        // Naming the junction directly is refused, not followed.
        let direct = Scanner::new(SignatureDb::new()).scan_path(&link);
        assert_eq!(direct.files_scanned(), 0);
        assert!(matches!(
            direct.errors.as_slice(),
            [Error::ReparsePoint { .. }]
        ));

        std::fs::remove_dir(&link).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(windows)]
    #[test]
    fn file_open_without_read_sharing_is_reported_as_skipped() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = scratch_dir("in-use");
        let path = write_file(&dir, "locked.bin", b"abc");
        let guard = std::fs::OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(&path)
            .expect("open exclusively");

        let report = Scanner::new(SignatureDb::new()).scan_path(&dir);

        assert_eq!(report.files_scanned(), 0);
        assert!(
            report.errors.is_empty(),
            "a sharing violation is a skip, not a failure: {:?}",
            report.errors
        );
        assert_eq!(report.skipped_count(), 1);
        assert_eq!(report.skipped[0].reason, SkipReason::InUse);

        drop(guard);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn rule_text(name: &str, severity: Option<&str>, pattern: &str) -> String {
        let meta = match severity {
            Some(severity) => format!("  meta:\n    severity = \"{severity}\"\n"),
            None => String::new(),
        };
        format!(
            "rule {name} {{\n{meta}  strings:\n    $a = \"{pattern}\"\n  condition:\n    $a\n}}\n"
        )
    }

    fn parse_rules(text: &str) -> Arc<RuleSet> {
        Arc::new(RuleSet::parse(text).expect("parse test rules"))
    }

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

    #[test]
    fn rule_match_is_reported_when_the_database_has_no_entry() {
        let dir = scratch_dir("rule-match");
        let path = write_file(&dir, "sample.bin", b"abc");
        let rules = parse_rules(&rule_text("Test_Marker", Some("malicious"), "abc"));

        let result = Scanner::new(SignatureDb::new())
            .with_rules(rules)
            .scan_file(&path)
            .unwrap();
        assert_eq!(result.verdict, Verdict::Malicious);
        assert_eq!(
            result.detection,
            Some(Detection::Rule {
                name: "Test_Marker".into()
            })
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hash_match_wins_over_a_matching_malicious_rule() {
        let dir = scratch_dir("hash-wins");
        let path = write_file(&dir, "sample.bin", b"abc");
        let mut db = SignatureDb::new();
        db.insert(from_hex(ABC).unwrap(), Some("hash-label".into()));
        let rules = parse_rules(&rule_text("Test_Marker", Some("malicious"), "abc"));

        let result = Scanner::new(db).with_rules(rules).scan_file(&path).unwrap();
        assert_eq!(result.verdict, Verdict::Malicious);
        assert_eq!(
            result.detection,
            Some(Detection::Hash {
                label: "hash-label".into()
            })
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn malicious_rule_beats_an_earlier_suspicious_rule() {
        let dir = scratch_dir("severity-order");
        let path = write_file(&dir, "sample.bin", b"abc");
        let text = format!(
            "{}{}",
            rule_text("Earlier_Suspicious", None, "abc"),
            rule_text("Later_Malicious", Some("malicious"), "abc")
        );

        let result = Scanner::new(SignatureDb::new())
            .with_rules(parse_rules(&text))
            .scan_file(&path)
            .unwrap();
        assert_eq!(result.verdict, Verdict::Malicious);
        assert_eq!(
            result.detection,
            Some(Detection::Rule {
                name: "Later_Malicious".into()
            })
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn equal_severity_tie_keeps_the_first_declared_rule() {
        let dir = scratch_dir("tie-order");
        let path = write_file(&dir, "sample.bin", b"abc");
        let text = format!(
            "{}{}",
            rule_text("First_Suspicious", Some("suspicious"), "abc"),
            rule_text("Second_Suspicious", None, "abc")
        );

        let result = Scanner::new(SignatureDb::new())
            .with_rules(parse_rules(&text))
            .scan_file(&path)
            .unwrap();
        assert_eq!(result.verdict, Verdict::Suspicious);
        assert_eq!(
            result.detection,
            Some(Detection::Rule {
                name: "First_Suspicious".into()
            })
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pe_heuristic_runs_with_an_empty_rule_set() {
        let dir = scratch_dir("pe-empty-rules");
        let path = write_file(&dir, "tiny.exe", &minimal_pe());
        let mut db = SignatureDb::new();
        db.insert([0x11; SHA256_LEN], Some("unrelated".into()));

        let without_rules = Scanner::new(db.clone()).scan_file(&path).unwrap();
        assert_eq!(without_rules.verdict, Verdict::Clean);
        assert!(without_rules.detection.is_none());

        let with_rules = Scanner::new(db)
            .with_rules(Arc::new(RuleSet::new()))
            .scan_file(&path)
            .unwrap();
        assert_eq!(with_rules.verdict, Verdict::Suspicious);
        assert_eq!(
            with_rules.detection,
            Some(Detection::Rule {
                name: "pe_no_sections".into()
            })
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rules_apply_to_every_file_in_a_directory_scan() {
        let dir = scratch_dir("rules-dir");
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        write_file(&root, "one.bin", b"abc");
        write_file(&root, "two.bin", b"xx abc yy");
        write_file(&root, "clean.bin", b"nothing to see");

        let scanner = Scanner::new(SignatureDb::new()).with_rules(parse_rules(&rule_text(
            "Test_Marker",
            Some("malicious"),
            "abc",
        )));
        let report = scanner.scan_path(&root);

        assert_eq!(report.files_scanned(), 3);
        assert_eq!(report.detections(), 2);
        assert!(report.errors.is_empty(), "{:?}", report.errors);

        std::fs::remove_dir_all(&dir).ok();
    }
}
