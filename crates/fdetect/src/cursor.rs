//! Low-level cursor over rule text: whitespace, comments and primitive tokens.

use crate::error::RuleError;

/// Maximum nesting depth accepted inside a `condition:` expression.
pub(crate) const MAX_CONDITION_DEPTH: usize = 128;

/// Byte-oriented cursor that tracks the 1-based line number.
pub(crate) struct Cursor<'a> {
    pub(crate) text: &'a str,
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
    pub(crate) line: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub(crate) fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        if byte == b'\n' {
            self.line += 1;
        }
        Some(byte)
    }

    pub(crate) fn save(&self) -> (usize, usize) {
        (self.pos, self.line)
    }

    pub(crate) fn restore(&mut self, saved: (usize, usize)) {
        self.pos = saved.0;
        self.line = saved.1;
    }

    /// Skip whitespace, `//` line comments and `/* ... */` block comments.
    pub(crate) fn skip_trivia(&mut self) -> Result<(), RuleError> {
        loop {
            match self.peek() {
                Some(byte) if is_space(byte) => {
                    self.bump();
                }
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'/') => {
                    self.bump();
                    self.bump();
                    while let Some(byte) = self.peek() {
                        if byte == b'\n' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    self.skip_block_comment()?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn skip_block_comment(&mut self) -> Result<(), RuleError> {
        let start_line = self.line;
        self.bump();
        self.bump();
        loop {
            match self.peek() {
                None => return Err(RuleError::at(start_line, "unterminated block comment")),
                Some(b'*') if self.bytes.get(self.pos + 1) == Some(&b'/') => {
                    self.bump();
                    self.bump();
                    return Ok(());
                }
                Some(_) => {
                    self.bump();
                }
            }
        }
    }

    /// Read an identifier at the current position without skipping trivia.
    pub(crate) fn read_ident(&mut self) -> Option<(String, usize)> {
        let first = self.peek()?;
        if !is_ident_start(first) {
            return None;
        }
        let start = self.pos;
        let line = self.line;
        self.bump();
        while let Some(byte) = self.peek() {
            if is_ident_continue(byte) {
                self.bump();
            } else {
                break;
            }
        }
        let word = self.text.get(start..self.pos)?.to_string();
        Some((word, line))
    }

    /// Consume `keyword` if it is the next identifier, restoring on mismatch.
    pub(crate) fn eat_keyword(&mut self, keyword: &str) -> Result<bool, RuleError> {
        let saved = self.save();
        self.skip_trivia()?;
        let matched = match self.read_ident() {
            Some((word, _)) => word == keyword,
            None => false,
        };
        if !matched {
            self.restore(saved);
        }
        Ok(matched)
    }

    /// Skip trivia and describe the next byte for an error message.
    pub(crate) fn describe(&mut self) -> String {
        match self.peek() {
            None => "end of file".to_string(),
            Some(b'\n') | Some(b'\r') => "end of line".to_string(),
            Some(byte) if byte.is_ascii_graphic() => format!("`{}`", byte as char),
            Some(byte) if is_space(byte) => "whitespace".to_string(),
            Some(byte) => format!("byte 0x{byte:02X}"),
        }
    }

    /// Parse a decimal integer, optionally negated. Skips leading trivia.
    pub(crate) fn parse_integer(&mut self) -> Result<(i128, usize), RuleError> {
        self.skip_trivia()?;
        let line = self.line;
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        let digits_start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit() {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            let found = self.describe();
            return Err(RuleError::at(
                line,
                format!("expected integer, found {found}"),
            ));
        }
        if self.peek().is_some_and(is_ident_continue) {
            return Err(RuleError::at(line, "invalid integer literal"));
        }
        let raw = self.text.get(start..self.pos).unwrap_or_default();
        let value = raw
            .parse::<i128>()
            .map_err(|_| RuleError::at(line, format!("integer literal `{raw}` is out of range")))?;
        Ok((value, line))
    }

    /// Decode a double-quoted string starting at the current `"` byte.
    ///
    /// Raw newlines are rejected; escapes `\\`, `\"`, `\n`, `\r`, `\t` and
    /// `\xHH` are decoded to single bytes. Other raw bytes are copied as-is.
    pub(crate) fn read_quoted_bytes(&mut self) -> Result<Vec<u8>, RuleError> {
        let start_line = self.line;
        if self.peek() != Some(b'"') {
            return Err(RuleError::at(start_line, "expected `\"`"));
        }
        self.bump();
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(b'\n') | Some(b'\r') => {
                    return Err(RuleError::at(start_line, "unterminated string literal"));
                }
                Some(b'"') => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.bump();
                    let byte = self.read_escape(start_line)?;
                    out.push(byte);
                }
                Some(byte) => {
                    self.bump();
                    out.push(byte);
                }
            }
        }
    }

    fn read_escape(&mut self, string_line: usize) -> Result<u8, RuleError> {
        match self.bump() {
            None => Err(RuleError::at(string_line, "unterminated string literal")),
            Some(b'\\') => Ok(b'\\'),
            Some(b'"') => Ok(b'"'),
            Some(b'n') => Ok(b'\n'),
            Some(b'r') => Ok(b'\r'),
            Some(b't') => Ok(b'\t'),
            Some(b'x') => self.read_hex_escape(string_line),
            Some(other) => Err(RuleError::at(
                string_line,
                format!("unknown escape sequence `\\{}`", other as char),
            )),
        }
    }

    fn read_hex_escape(&mut self, string_line: usize) -> Result<u8, RuleError> {
        let mut value = 0u8;
        for _ in 0..2 {
            let digit = self.peek().and_then(hex_digit).ok_or_else(|| {
                RuleError::at(string_line, "invalid `\\x` escape: expected two hex digits")
            })?;
            self.bump();
            value = (value << 4) | digit;
        }
        Ok(value)
    }
}

pub(crate) fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

pub(crate) fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

pub(crate) fn is_ident_continue(byte: u8) -> bool {
    is_ident_start(byte) || byte.is_ascii_digit()
}

/// Hex digit value (`0-9`, `a-f`, `A-F`).
pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Shorten arbitrary text before embedding it in an error message.
pub(crate) fn clip(text: &str) -> String {
    const LIMIT: usize = 32;
    match text.char_indices().nth(LIMIT) {
        Some((index, _)) => format!("{}...", text.get(..index).unwrap_or_default()),
        None => text.to_string(),
    }
}
