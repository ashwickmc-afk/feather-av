//! SHA-256 signature database.
//!
//! File format is line-delimited. Blank lines and lines starting with `#` are
//! ignored. Each entry is a 64-character hex digest, optionally followed by a
//! human readable label:
//!
//! ```text
//! # rules/hashes.txt
//! ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  example-label
//! ```
//!
//! Parsing is atomic: a database is either accepted in full or rejected. A
//! malformed line never leaves a half-populated database behind, because a
//! scanner running on a prefix of its ruleset reports blind results as clean.
//!
//! Lines are bounded, control and bidirectional formatting characters are
//! rejected (a compromised feed must not be able to inject terminal escapes
//! into logs), labels are length-capped, and a UTF-8 BOM is tolerated so a
//! Notepad-saved file still loads.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use fcore::{from_hex, Error, SHA256_LEN};

/// Maximum accepted length of one database line, in bytes.
pub const MAX_LINE_BYTES: usize = 4096;

/// Maximum accepted number of entries in one database.
pub const MAX_ENTRIES: usize = 5_000_000;

/// Maximum accepted label length, in bytes.
pub const MAX_LABEL_BYTES: usize = 128;

/// One database entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    label: Option<String>,
}

impl Signature {
    /// Human readable name for this signature, when the feed supplied one.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
}

/// Set of known-bad SHA-256 digests.
#[derive(Debug, Default, Clone)]
pub struct SignatureDb {
    entries: HashMap<[u8; SHA256_LEN], Signature>,
    duplicates: usize,
}

impl SignatureDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of duplicate digests seen while loading. The last label wins.
    pub fn duplicates(&self) -> usize {
        self.duplicates
    }

    /// Add a single digest.
    pub fn insert(&mut self, digest: [u8; SHA256_LEN], label: Option<String>) {
        if self.entries.insert(digest, Signature { label }).is_some() {
            self.duplicates += 1;
        }
    }

    /// Entry attached to a digest, if the digest is known.
    pub fn lookup(&self, digest: &[u8; SHA256_LEN]) -> Option<&Signature> {
        self.entries.get(digest)
    }

    /// Load a database from disk. Nothing is returned on error.
    pub fn load_from_path(path: &Path) -> Result<Self, Error> {
        let file = std::fs::File::open(path).map_err(|source| Error::io(path, source))?;
        Self::load_from_reader(file)
    }

    /// Parse a database from any reader. Nothing is returned on error.
    ///
    /// The parse is atomic by construction: entries are collected in a local
    /// map and only handed back on success.
    pub fn load_from_reader<R: Read>(reader: R) -> Result<Self, Error> {
        let mut reader = BufReader::new(reader);
        let mut db = Self::new();
        let mut line_number = 0usize;
        let mut line = Vec::new();

        loop {
            line_number += 1;
            match read_line_bounded(&mut reader, &mut line, MAX_LINE_BYTES).map_err(|reason| {
                Error::SignatureDb {
                    line: line_number,
                    reason,
                }
            })? {
                LineOutcome::Eof => break,
                LineOutcome::Line => {}
            }

            let text = std::str::from_utf8(&line).map_err(|err| Error::SignatureDb {
                line: line_number,
                reason: format!("not valid UTF-8: {err}"),
            })?;
            let text = if line_number == 1 {
                text.strip_prefix('\u{feff}').unwrap_or(text)
            } else {
                text
            };

            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if db.len() >= MAX_ENTRIES {
                return Err(Error::SignatureDb {
                    line: line_number,
                    reason: format!("more than {MAX_ENTRIES} entries"),
                });
            }

            validate_visible(trimmed).map_err(|reason| Error::SignatureDb {
                line: line_number,
                reason,
            })?;

            let mut parts = trimmed.split_whitespace();
            let digest_text = parts.next().unwrap_or_default();
            let digest = from_hex(digest_text).ok_or_else(|| Error::SignatureDb {
                line: line_number,
                reason: format!("not a 64-character hex SHA-256: {digest_text:?}"),
            })?;

            let label = parts.collect::<Vec<_>>().join(" ");
            let label = if label.is_empty() {
                None
            } else {
                if label.len() > MAX_LABEL_BYTES {
                    return Err(Error::SignatureDb {
                        line: line_number,
                        reason: format!(
                            "label is {} bytes, limit is {MAX_LABEL_BYTES}",
                            label.len()
                        ),
                    });
                }
                Some(label)
            };

            db.insert(digest, label);
        }

        Ok(db)
    }
}

enum LineOutcome {
    Line,
    Eof,
}

/// Read one line without ever buffering more than `limit` bytes.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<LineOutcome, String> {
    line.clear();

    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| format!("read error: {err}"))?;

        if available.is_empty() {
            return if line.is_empty() {
                Ok(LineOutcome::Eof)
            } else {
                Ok(LineOutcome::Line)
            };
        }

        match available.iter().position(|&byte| byte == b'\n') {
            Some(index) => {
                if line.len() + index > limit {
                    return Err(format!("line exceeds {limit} bytes"));
                }
                line.extend_from_slice(&available[..index]);
                reader.consume(index + 1);
                return Ok(LineOutcome::Line);
            }
            None => {
                let length = available.len();
                if line.len() + length > limit {
                    return Err(format!("line exceeds {limit} bytes"));
                }
                line.extend_from_slice(available);
                reader.consume(length);
            }
        }
    }
}

/// Reject characters that can corrupt a terminal or a log line.
fn validate_visible(text: &str) -> Result<(), String> {
    for ch in text.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            return Err(format!("control character U+{:04X} in entry", ch as u32));
        }
    }
    Ok(())
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcore::{to_hex, Error};

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn parse(text: &str) -> Result<SignatureDb, Error> {
        SignatureDb::load_from_reader(text.as_bytes())
    }

    #[test]
    fn parses_entries_and_labels() {
        let text = format!("# a comment\n\n{ABC}  test-label\n");
        let db = parse(&text).unwrap();

        assert_eq!(db.len(), 1);
        let digest = from_hex(ABC).unwrap();
        assert_eq!(
            db.lookup(&digest).and_then(Signature::label),
            Some("test-label")
        );
    }

    #[test]
    fn entry_without_label_is_still_a_match() {
        let db = parse(ABC).unwrap();

        let digest = from_hex(ABC).unwrap();
        let signature = db.lookup(&digest).expect("entry should exist");
        assert_eq!(signature.label(), None);
    }

    #[test]
    fn unknown_digest_is_not_a_match() {
        let db = SignatureDb::new();
        assert!(db.lookup(&[0u8; SHA256_LEN]).is_none());
    }

    #[test]
    fn malformed_line_reports_line_number_and_applies_nothing() {
        let text = format!("# header\n{ABC} good\nnot-a-hash\n");
        let err = parse(&text).unwrap_err();

        match err {
            Error::SignatureDb { line, .. } => assert_eq!(line, 3),
            other => panic!("unexpected error: {other:?}"),
        }
        // Atomic parse: the caller gets no partially populated database.
        assert!(parse(&text).is_err());
    }

    #[test]
    fn duplicate_digest_keeps_last_label_and_counts_duplicate() {
        let db = parse(&format!("{ABC} first\n{ABC} second\n")).unwrap();

        assert_eq!(db.len(), 1);
        assert_eq!(db.duplicates(), 1);
        let digest = from_hex(ABC).unwrap();
        assert_eq!(
            db.lookup(&digest).and_then(Signature::label),
            Some("second")
        );
    }

    #[test]
    fn utf8_bom_is_ignored() {
        let text = format!("\u{feff}{ABC} bom-label\n");
        let db = parse(&text).unwrap();

        assert_eq!(db.len(), 1);
        let digest = from_hex(ABC).unwrap();
        assert_eq!(
            db.lookup(&digest).and_then(Signature::label),
            Some("bom-label")
        );
    }

    #[test]
    fn crlf_line_endings_are_accepted() {
        let text = format!("{ABC} crlf-label\r\n");
        let db = parse(&text).unwrap();

        assert_eq!(db.len(), 1);
    }

    #[test]
    fn multi_entry_cr_only_file_is_rejected() {
        let text = format!("{ABC} one\r{ABC} two\r");
        let err = parse(&text).unwrap_err();

        assert!(
            matches!(err, Error::SignatureDb { .. }),
            "multi-entry CR-only file must be rejected, got: {err:?}"
        );
    }

    #[test]
    fn single_entry_with_a_trailing_cr_is_treated_as_whitespace() {
        // A one-line file with only a trailing CR has no interior CR to reject;
        // `trim()` removes the trailing one, so the digest itself still loads.
        let db = parse(&format!("{ABC} label\r")).unwrap();
        assert_eq!(db.len(), 1);
    }

    #[test]
    fn control_characters_in_labels_are_rejected() {
        let text = format!("{ABC} bad\u{1b}[31m\n");
        let err = parse(&text).unwrap_err();
        assert!(matches!(err, Error::SignatureDb { .. }));

        let bidi = format!("{ABC} bad\u{202e}label\n");
        assert!(parse(&bidi).is_err());
    }

    #[test]
    fn label_length_is_capped() {
        let text = format!("{ABC} {}\n", "x".repeat(MAX_LABEL_BYTES + 1));
        let err = parse(&text).unwrap_err();
        assert!(matches!(err, Error::SignatureDb { .. }));
    }

    #[test]
    fn overlong_line_is_rejected_without_buffering_it_all() {
        let text = "x".repeat(MAX_LINE_BYTES + 1);
        let err = parse(&text).unwrap_err();
        assert!(matches!(err, Error::SignatureDb { .. }));
    }

    #[test]
    fn empty_input_is_an_empty_database() {
        let db = parse("").unwrap();
        assert!(db.is_empty());
    }

    #[test]
    fn missing_path_reports_an_io_error() {
        let err = SignatureDb::load_from_path(std::path::Path::new(
            r"C:\feather-does-not-exist\hashes.txt",
        ))
        .unwrap_err();
        assert!(matches!(err, Error::Io { .. }), "got: {err:?}");
    }

    #[test]
    fn hex_helper_agrees_with_digest() {
        assert_eq!(to_hex(&from_hex(ABC).unwrap()), ABC);
    }
}
