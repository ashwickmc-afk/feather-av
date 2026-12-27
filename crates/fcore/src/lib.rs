//! Shared types, errors and encoding helpers for Feather AV.
//!
//! This crate deliberately has no Windows dependencies so it can be unit
//! tested anywhere.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

/// Length of a SHA-256 digest in bytes.
pub const SHA256_LEN: usize = 32;

/// Outcome of scanning a single object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    /// Stable lowercase name used in JSON output and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
        }
    }

    /// True when the verdict warrants user attention.
    pub fn is_detection(self) -> bool {
        matches!(self, Verdict::Suspicious | Verdict::Malicious)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a verdict was reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Detection {
    /// Matched a SHA-256 entry in the signature database.
    Hash { label: String },
    /// Matched a named detection rule.
    Rule { name: String },
}

impl Detection {
    /// Human readable name for the console.
    pub fn label(&self) -> &str {
        match self {
            Detection::Hash { label } => label,
            Detection::Rule { name } => name,
        }
    }
}

/// Result of scanning one file.
///
/// Serialisation is infallible by construction: the path is emitted lossily and
/// the digest as hex, so a record can never be dropped because a filename is
/// not valid UTF-8. Earlier drafts let `serde` fail on such a path, which
/// silently removed a detection from the JSON stream.
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size: u64,
    #[serde(serialize_with = "serialize_digest_hex")]
    pub sha256: [u8; SHA256_LEN],
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection: Option<Detection>,
}

impl ScanResult {
    /// Lowercase hex digest, for display and JSON.
    pub fn sha256_hex(&self) -> String {
        to_hex(&self.sha256)
    }
}

fn serialize_path_lossy<S>(path: &Path, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&path.to_string_lossy())
}

fn serialize_digest_hex<S>(digest: &[u8; SHA256_LEN], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&to_hex(digest))
}

/// Everything that can go wrong inside the engine.
///
/// Paths are stored as `String` because [`std::path::PathBuf`] does not
/// implement [`fmt::Display`], and these messages are user-facing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid signature database at line {line}: {reason}")]
    SignatureDb { line: usize, reason: String },

    #[error("file changed while it was being scanned: {path}")]
    Unstable { path: String },

    #[error("path is a reparse point and will not be followed: {path}")]
    ReparsePoint { path: String },

    #[error("unsupported path {path}: {reason}")]
    Unsupported { path: String, reason: String },

    #[error("{message}")]
    Config { message: String },
}

impl Error {
    /// Wrap an I/O error together with the path that produced it.
    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }

    /// The file changed underneath the scanner, so no verdict can be trusted.
    pub fn unstable(path: impl AsRef<Path>) -> Self {
        Error::Unstable {
            path: path.as_ref().display().to_string(),
        }
    }

    /// Refused to follow a reparse point.
    pub fn reparse_point(path: impl AsRef<Path>) -> Self {
        Error::ReparsePoint {
            path: path.as_ref().display().to_string(),
        }
    }

    /// The path is not a kind of object the scanner will open.
    pub fn unsupported(path: impl AsRef<Path>, reason: impl Into<String>) -> Self {
        Error::Unsupported {
            path: path.as_ref().display().to_string(),
            reason: reason.into(),
        }
    }

    /// The operation was refused because configuration is unsafe.
    pub fn config(message: impl Into<String>) -> Self {
        Error::Config {
            message: message.into(),
        }
    }

    /// Path associated with this error, when one exists.
    pub fn path(&self) -> Option<&str> {
        match self {
            Error::Io { path, .. }
            | Error::Unstable { path }
            | Error::ReparsePoint { path }
            | Error::Unsupported { path, .. } => Some(path),
            Error::SignatureDb { .. } | Error::Config { .. } => None,
        }
    }
}

/// Lowercase hex encoding without pulling in a dependency.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character hex SHA-256. Accepts either case.
pub fn from_hex(text: &str) -> Option<[u8; SHA256_LEN]> {
    let bytes = text.trim().as_bytes();
    if bytes.len() != SHA256_LEN * 2 {
        return None;
    }

    let mut out = [0u8; SHA256_LEN];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = hex_digit(bytes[index * 2])?;
        let low = hex_digit(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let digest = [0x00u8, 0x0f, 0xa0, 0xff];
        assert_eq!(to_hex(&digest), "000fa0ff");
    }

    #[test]
    fn from_hex_accepts_upper_and_lower_case() {
        let lower = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let upper = lower.to_uppercase();
        assert_eq!(from_hex(lower), from_hex(&upper));
        assert!(from_hex(lower).is_some());
    }

    #[test]
    fn from_hex_rejects_wrong_length_and_bad_chars() {
        assert!(from_hex("abcd").is_none());
        assert!(from_hex(&"z".repeat(64)).is_none());
    }

    #[test]
    fn verdict_detection_predicate() {
        assert!(!Verdict::Clean.is_detection());
        assert!(Verdict::Suspicious.is_detection());
        assert!(Verdict::Malicious.is_detection());
    }

    #[test]
    fn io_error_includes_the_path_in_its_message() {
        let err = Error::io(
            r"C:\Windows\notepad.exe",
            std::io::Error::from_raw_os_error(5),
        );
        let rendered = err.to_string();
        assert!(rendered.contains("notepad.exe"), "message was: {rendered}");
        assert!(rendered.contains("i/o error"));
        assert_eq!(err.path(), Some(r"C:\Windows\notepad.exe"));
    }

    #[test]
    fn scan_result_serialises_digest_as_hex_not_a_number_array() {
        let result = ScanResult {
            path: PathBuf::from("sample.bin"),
            size: 3,
            sha256: from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap(),
            verdict: Verdict::Clean,
            detection: None,
        };

        let json = serde_json::to_string(&result).unwrap();
        assert!(
            json.contains(
                "\"sha256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""
            ),
            "digest should be a hex string, got: {json}"
        );
    }
}
