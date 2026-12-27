//! Grammar for the supported YARA-like rule subset.

use std::collections::HashSet;

use fcore::Verdict;

use crate::ast::{
    HexByte, Pattern, PatternKind, Rule, MAX_PATTERN_BYTES, MAX_RULES, MAX_RULE_FILE_BYTES,
    MAX_RULE_NAME_BYTES, MAX_STRINGS_PER_RULE,
};
use crate::cursor::{clip, Cursor};
use crate::error::RuleError;

/// Parse a complete rule file. The caller's text must be valid UTF-8.
///
/// Returns each rule with the 1-based line of its name.
pub(crate) fn parse_rules(text: &str) -> Result<Vec<(Rule, usize)>, RuleError> {
    if text.len() > MAX_RULE_FILE_BYTES {
        return Err(RuleError::global(format!(
            "rule text is {} bytes, limit is {MAX_RULE_FILE_BYTES}",
            text.len()
        )));
    }
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut cursor = Cursor::new(body);
    cursor.skip_trivia()?;
    if cursor.peek().is_none() {
        return Err(RuleError::global("expected at least one rule"));
    }
    let mut rules: Vec<(Rule, usize)> = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    while cursor.peek().is_some() {
        if rules.len() >= MAX_RULES {
            return Err(RuleError::at(
                cursor.line,
                format!("more than {MAX_RULES} rules"),
            ));
        }
        let (rule, name_line) = cursor.parse_rule()?;
        if !names.insert(rule.name.clone()) {
            return Err(RuleError::at(
                name_line,
                format!("duplicate rule name `{}`", clip(&rule.name)),
            ));
        }
        rules.push((rule, name_line));
        cursor.skip_trivia()?;
    }
    Ok(rules)
}

enum SeverityValue {
    String(String),
    Other,
}

#[derive(Clone, Copy)]
struct TextModifiers {
    ascii: bool,
    wide: bool,
    nocase: bool,
    fullword: bool,
    wide_line: usize,
    fullword_line: usize,
}

fn is_modifier(word: &str) -> bool {
    matches!(word, "ascii" | "wide" | "nocase" | "fullword")
}

impl Cursor<'_> {
    fn parse_rule(&mut self) -> Result<(Rule, usize), RuleError> {
        self.skip_trivia()?;
        let start_line = self.line;
        let Some((keyword, keyword_line)) = self.read_ident() else {
            let found = self.describe();
            return Err(RuleError::at(
                start_line,
                format!("expected `rule` keyword, found {found}"),
            ));
        };
        if keyword != "rule" {
            return Err(RuleError::at(
                keyword_line,
                format!("expected `rule` keyword, found `{}`", clip(&keyword)),
            ));
        }
        let (name, name_line) = self.parse_rule_name()?;
        self.skip_trivia()?;
        if self.peek() != Some(b'{') {
            let found = self.describe();
            return Err(RuleError::at(
                self.line,
                format!(
                    "expected `{{` after rule name `{}`, found {found}",
                    clip(&name)
                ),
            ));
        }
        self.bump();

        let mut verdict = Verdict::Suspicious;
        if matches!(self.peek_section()?, Some(("meta", _))) {
            self.consume_section_keyword("meta")?;
            verdict = self.parse_meta_section()?;
        }
        let mut patterns = Vec::new();
        if matches!(self.peek_section()?, Some(("strings", _))) {
            self.consume_section_keyword("strings")?;
            patterns = self.parse_strings_section()?;
        }
        self.expect_condition_section()?;
        let condition = self.parse_condition(&patterns)?;

        self.skip_trivia()?;
        if self.peek() != Some(b'}') {
            let found = self.describe();
            return Err(RuleError::at(
                self.line,
                format!(
                    "expected `}}` to close rule `{}`, found {found}",
                    clip(&name)
                ),
            ));
        }
        self.bump();
        Ok((
            Rule {
                name,
                verdict,
                patterns,
                condition,
            },
            name_line,
        ))
    }

    fn parse_rule_name(&mut self) -> Result<(String, usize), RuleError> {
        self.skip_trivia()?;
        let line = self.line;
        let Some((name, _)) = self.read_ident() else {
            let found = self.describe();
            return Err(RuleError::at(
                line,
                format!("expected rule name after `rule`, found {found}"),
            ));
        };
        if name.len() > MAX_RULE_NAME_BYTES {
            return Err(RuleError::at(
                line,
                format!(
                    "rule name `{}` is {} bytes, limit is {MAX_RULE_NAME_BYTES}",
                    clip(&name),
                    name.len()
                ),
            ));
        }
        Ok((name, line))
    }

    fn expect_condition_section(&mut self) -> Result<(), RuleError> {
        match self.peek_section()? {
            Some(("condition", _)) => self.consume_section_keyword("condition"),
            Some((keyword, line)) => Err(RuleError::at(
                line,
                format!("expected `condition` section, found `{keyword}` section"),
            )),
            None => {
                self.skip_trivia()?;
                let found = self.describe();
                Err(RuleError::at(
                    self.line,
                    format!("expected `condition` section, found {found}"),
                ))
            }
        }
    }

    /// Look ahead for a `meta:`, `strings:` or `condition:` section header.
    fn peek_section(&mut self) -> Result<Option<(&'static str, usize)>, RuleError> {
        let saved = self.save();
        let result = self.peek_section_inner();
        self.restore(saved);
        result
    }

    fn peek_section_inner(&mut self) -> Result<Option<(&'static str, usize)>, RuleError> {
        self.skip_trivia()?;
        let Some((word, line)) = self.read_ident() else {
            return Ok(None);
        };
        self.skip_trivia()?;
        if self.peek() != Some(b':') {
            return Ok(None);
        }
        let keyword = match word.as_str() {
            "meta" => "meta",
            "strings" => "strings",
            "condition" => "condition",
            _ => return Ok(None),
        };
        Ok(Some((keyword, line)))
    }

    fn consume_section_keyword(&mut self, expected: &str) -> Result<(), RuleError> {
        self.skip_trivia()?;
        let line = self.line;
        let Some((word, _)) = self.read_ident() else {
            let found = self.describe();
            return Err(RuleError::at(
                line,
                format!("expected `{expected}`, found {found}"),
            ));
        };
        if word != expected {
            return Err(RuleError::at(
                line,
                format!("expected `{expected}`, found `{}`", clip(&word)),
            ));
        }
        self.skip_trivia()?;
        if self.peek() != Some(b':') {
            let found = self.describe();
            return Err(RuleError::at(
                self.line,
                format!("expected `:` after `{expected}`, found {found}"),
            ));
        }
        self.bump();
        Ok(())
    }

    fn parse_meta_section(&mut self) -> Result<Verdict, RuleError> {
        let mut severity: Option<(SeverityValue, usize)> = None;
        loop {
            self.skip_trivia()?;
            match self.peek() {
                None | Some(b'}') => break,
                _ => {}
            }
            if self.peek_section()?.is_some() {
                break;
            }
            let Some((key, _)) = self.read_ident() else {
                let found = self.describe();
                return Err(RuleError::at(
                    self.line,
                    format!("expected meta key, found {found}"),
                ));
            };
            self.skip_trivia()?;
            if self.peek() != Some(b'=') {
                let found = self.describe();
                return Err(RuleError::at(
                    self.line,
                    format!(
                        "expected `=` after meta key `{}`, found {found}",
                        clip(&key)
                    ),
                ));
            }
            self.bump();
            let (value, value_line) = self.parse_meta_value()?;
            if key == "severity" {
                severity = Some((value, value_line));
            }
        }
        self.finish_severity(severity)
    }

    fn finish_severity(
        &self,
        severity: Option<(SeverityValue, usize)>,
    ) -> Result<Verdict, RuleError> {
        match severity {
            None => Ok(Verdict::Suspicious),
            Some((SeverityValue::String(text), line)) => match text.as_str() {
                "malicious" => Ok(Verdict::Malicious),
                "suspicious" => Ok(Verdict::Suspicious),
                other => Err(RuleError::at(
                    line,
                    format!(
                        "invalid meta severity `{}`: expected `malicious` or `suspicious`",
                        clip(other)
                    ),
                )),
            },
            Some((SeverityValue::Other, line)) => {
                Err(RuleError::at(line, "meta `severity` must be a string"))
            }
        }
    }

    fn parse_meta_value(&mut self) -> Result<(SeverityValue, usize), RuleError> {
        self.skip_trivia()?;
        let line = self.line;
        match self.peek() {
            Some(b'"') => {
                let bytes = self.read_quoted_bytes()?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| RuleError::at(line, "meta string is not valid UTF-8"))?;
                Ok((SeverityValue::String(text), line))
            }
            Some(b'-') | Some(b'0'..=b'9') => {
                self.parse_integer()?;
                Ok((SeverityValue::Other, line))
            }
            Some(byte) if byte.is_ascii_alphabetic() || byte == b'_' => self.parse_meta_word(line),
            _ => {
                let found = self.describe();
                Err(RuleError::at(
                    line,
                    format!("expected meta value, found {found}"),
                ))
            }
        }
    }

    fn parse_meta_word(&mut self, line: usize) -> Result<(SeverityValue, usize), RuleError> {
        match self.read_ident() {
            Some((word, _)) if word == "true" || word == "false" => {
                Ok((SeverityValue::Other, line))
            }
            Some((word, _)) => Err(RuleError::at(
                line,
                format!(
                    "expected meta value (string, integer, `true`, or `false`), found `{}`",
                    clip(&word)
                ),
            )),
            None => Err(RuleError::at(line, "expected meta value")),
        }
    }

    fn parse_strings_section(&mut self) -> Result<Vec<Pattern>, RuleError> {
        let mut patterns: Vec<Pattern> = Vec::new();
        loop {
            self.skip_trivia()?;
            match self.peek() {
                None | Some(b'}') => break,
                Some(b'$') => {
                    let (pattern, line) = self.parse_pattern_entry()?;
                    if patterns.iter().any(|existing| existing.id == pattern.id) {
                        return Err(RuleError::at(
                            line,
                            format!("duplicate pattern `${}`", clip(&pattern.id)),
                        ));
                    }
                    if patterns.len() >= MAX_STRINGS_PER_RULE {
                        return Err(RuleError::at(
                            line,
                            format!("more than {MAX_STRINGS_PER_RULE} patterns in rule"),
                        ));
                    }
                    patterns.push(pattern);
                }
                Some(_) => {
                    if self.peek_section()?.is_some() {
                        break;
                    }
                    let found = self.describe();
                    return Err(RuleError::at(
                        self.line,
                        format!("expected pattern definition starting with `$`, found {found}"),
                    ));
                }
            }
        }
        Ok(patterns)
    }

    fn parse_pattern_entry(&mut self) -> Result<(Pattern, usize), RuleError> {
        let line = self.line;
        self.bump();
        let Some((id, _)) = self.read_ident() else {
            let found = self.describe();
            return Err(RuleError::at(
                line,
                format!("expected pattern identifier after `$`, found {found}"),
            ));
        };
        self.skip_trivia()?;
        if self.peek() != Some(b'=') {
            let found = self.describe();
            return Err(RuleError::at(
                self.line,
                format!("expected `=` after pattern `${}`, found {found}", clip(&id)),
            ));
        }
        self.bump();
        self.skip_trivia()?;
        let kind = match self.peek() {
            Some(b'"') => self.parse_text_pattern(line)?,
            Some(b'{') => self.parse_hex_pattern(line)?,
            _ => {
                let found = self.describe();
                return Err(RuleError::at(
                    self.line,
                    format!(
                        "expected string literal or `{{` hex pattern after `${}`, found {found}",
                        clip(&id)
                    ),
                ));
            }
        };
        Ok((Pattern { id, kind }, line))
    }

    fn parse_text_pattern(&mut self, line: usize) -> Result<PatternKind, RuleError> {
        let bytes = self.read_quoted_bytes()?;
        if bytes.is_empty() {
            return Err(RuleError::at(line, "text pattern must not be empty"));
        }
        if bytes.len() > MAX_PATTERN_BYTES {
            return Err(RuleError::at(
                line,
                format!(
                    "text pattern is {} bytes, limit is {MAX_PATTERN_BYTES}",
                    bytes.len()
                ),
            ));
        }
        if let Some(bad) = bytes
            .iter()
            .copied()
            .find(|byte| !(0x01..=0x7F).contains(byte))
        {
            return Err(RuleError::at(
                line,
                format!(
                    "text pattern contains byte 0x{bad:02X}; only ASCII bytes 0x01..=0x7F are supported"
                ),
            ));
        }
        let flags = self.parse_text_modifiers(line)?;
        if flags.wide && flags.fullword {
            let conflict_line = flags.wide_line.max(flags.fullword_line);
            return Err(RuleError::at(
                conflict_line,
                "modifiers `wide` and `fullword` cannot be combined",
            ));
        }
        let ascii = flags.ascii || !flags.wide;
        Ok(PatternKind::Text {
            bytes,
            ascii,
            wide: flags.wide,
            nocase: flags.nocase,
            fullword: flags.fullword,
        })
    }

    fn parse_text_modifiers(&mut self, base_line: usize) -> Result<TextModifiers, RuleError> {
        let mut flags = TextModifiers {
            ascii: false,
            wide: false,
            nocase: false,
            fullword: false,
            wide_line: base_line,
            fullword_line: base_line,
        };
        loop {
            let saved = self.save();
            self.skip_trivia()?;
            let Some((word, word_line)) = self.read_ident() else {
                self.restore(saved);
                break;
            };
            match word.as_str() {
                "ascii" => flags.ascii = true,
                "wide" => {
                    flags.wide = true;
                    flags.wide_line = word_line;
                }
                "nocase" => flags.nocase = true,
                "fullword" => {
                    flags.fullword = true;
                    flags.fullword_line = word_line;
                }
                _ => {
                    self.restore(saved);
                    break;
                }
            }
        }
        Ok(flags)
    }

    fn parse_hex_pattern(&mut self, open_line: usize) -> Result<PatternKind, RuleError> {
        self.bump();
        let mut bytes: Vec<HexByte> = Vec::new();
        loop {
            self.skip_trivia()?;
            match self.peek() {
                None => return Err(RuleError::at(self.line, "unterminated hex pattern")),
                Some(b'}') => {
                    self.bump();
                    break;
                }
                Some(b'[') => {
                    return Err(RuleError::at(self.line, "hex jumps are not supported"));
                }
                Some(b'(') | Some(b'|') => {
                    return Err(RuleError::at(self.line, "hex alternation is not supported"));
                }
                Some(_) => {}
            }
            let token_line = self.line;
            if bytes.len() >= MAX_PATTERN_BYTES {
                return Err(RuleError::at(
                    token_line,
                    format!("hex pattern exceeds {MAX_PATTERN_BYTES} bytes"),
                ));
            }
            let high = self.read_hex_nibble(token_line)?;
            let low = self.read_hex_nibble(token_line)?;
            bytes.push(HexByte {
                value: (high.0 << 4) | low.0,
                mask: (high.1 << 4) | low.1,
            });
        }
        if bytes.is_empty() {
            return Err(RuleError::at(open_line, "hex pattern must not be empty"));
        }
        self.reject_hex_modifiers()?;
        Ok(PatternKind::Hex { bytes })
    }

    fn read_hex_nibble(&mut self, token_line: usize) -> Result<(u8, u8), RuleError> {
        let nibble = match self.peek() {
            Some(b'?') => (0, 0),
            Some(byte @ b'0'..=b'9') => (byte - b'0', 0x0F),
            Some(byte @ b'a'..=b'f') => (byte - b'a' + 10, 0x0F),
            Some(byte @ b'A'..=b'F') => (byte - b'A' + 10, 0x0F),
            _ => {
                return Err(RuleError::at(
                    token_line,
                    "hex byte must contain only 0-9, A-F, or ? (two characters per byte)",
                ));
            }
        };
        self.bump();
        Ok(nibble)
    }

    fn reject_hex_modifiers(&mut self) -> Result<(), RuleError> {
        let saved = self.save();
        self.skip_trivia()?;
        let result = match self.read_ident() {
            Some((word, line)) if is_modifier(&word) => Err(RuleError::at(
                line,
                format!("modifiers are not allowed on hex patterns (found `{word}`)"),
            )),
            _ => Ok(()),
        };
        self.restore(saved);
        result
    }
}
