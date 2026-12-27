//! Byte-level pattern matching used by the streaming analyzer.

use crate::ast::{HexByte, Pattern, PatternKind};

/// Test whether `pattern` matches at `data[rel..]`.
///
/// When `at_eof` is false, a `fullword` match that ends exactly at the end of
/// `data` is reported as a non-match because the following byte is not known
/// yet. When `at_eof` is true, the end of `data` is treated as the file end
/// and therefore as a word boundary.
pub(crate) fn pattern_matches_at(data: &[u8], rel: usize, pattern: &Pattern, at_eof: bool) -> bool {
    match &pattern.kind {
        PatternKind::Text {
            bytes,
            ascii,
            wide,
            nocase,
            fullword,
        } => {
            if *ascii && text_matches(data, rel, bytes, false, *nocase, *fullword, at_eof) {
                return true;
            }
            if *wide && text_matches(data, rel, bytes, true, *nocase, *fullword, at_eof) {
                return true;
            }
            false
        }
        PatternKind::Hex { bytes } => hex_matches(data, rel, bytes),
    }
}

fn text_matches(
    data: &[u8],
    rel: usize,
    pattern: &[u8],
    wide: bool,
    nocase: bool,
    fullword: bool,
    at_eof: bool,
) -> bool {
    let len = if wide {
        match pattern.len().checked_mul(2) {
            Some(value) => value,
            None => return false,
        }
    } else {
        pattern.len()
    };
    let Some(end) = rel.checked_add(len) else {
        return false;
    };
    if end > data.len() {
        return false;
    }
    let bytes_ok = if wide {
        wide_bytes_match(data, rel, pattern, nocase)
    } else {
        ascii_bytes_match(data, rel, pattern, nocase)
    };
    if !bytes_ok {
        return false;
    }
    if !fullword {
        return true;
    }
    if let Some(previous) = rel.checked_sub(1).and_then(|index| data.get(index)) {
        if is_word_byte(*previous) {
            return false;
        }
    }
    if end == data.len() {
        return at_eof;
    }
    match data.get(end) {
        Some(byte) => !is_word_byte(*byte),
        None => false,
    }
}

fn ascii_bytes_match(data: &[u8], rel: usize, pattern: &[u8], nocase: bool) -> bool {
    for (index, &expected) in pattern.iter().enumerate() {
        let Some(position) = rel.checked_add(index) else {
            return false;
        };
        let Some(&actual) = data.get(position) else {
            return false;
        };
        if !byte_matches(actual, expected, nocase) {
            return false;
        }
    }
    true
}

fn wide_bytes_match(data: &[u8], rel: usize, pattern: &[u8], nocase: bool) -> bool {
    for (index, &expected) in pattern.iter().enumerate() {
        let Some(paired) = index.checked_mul(2) else {
            return false;
        };
        let Some(position) = rel.checked_add(paired) else {
            return false;
        };
        let Some(high_position) = position.checked_add(1) else {
            return false;
        };
        let (Some(&low), Some(&high)) = (data.get(position), data.get(high_position)) else {
            return false;
        };
        if !byte_matches(low, expected, nocase) || high != 0 {
            return false;
        }
    }
    true
}

fn hex_matches(data: &[u8], rel: usize, pattern: &[HexByte]) -> bool {
    let Some(end) = rel.checked_add(pattern.len()) else {
        return false;
    };
    if end > data.len() {
        return false;
    }
    for (index, hex_byte) in pattern.iter().enumerate() {
        let Some(position) = rel.checked_add(index) else {
            return false;
        };
        let Some(&actual) = data.get(position) else {
            return false;
        };
        if actual & hex_byte.mask != hex_byte.value & hex_byte.mask {
            return false;
        }
    }
    true
}

fn byte_matches(actual: u8, expected: u8, nocase: bool) -> bool {
    actual == expected || (nocase && actual.eq_ignore_ascii_case(&expected))
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
