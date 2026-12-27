//! Recursive-descent parser for `condition:` expressions.

use crate::ast::{CompareOp, Condition, Pattern};
use crate::cursor::{clip, Cursor, MAX_CONDITION_DEPTH};
use crate::error::RuleError;

impl Cursor<'_> {
    /// Parse a complete condition expression. Stops before the closing `}`.
    pub(crate) fn parse_condition(&mut self, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        self.parse_or(0, patterns)
    }

    fn parse_or(&mut self, depth: usize, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        self.check_depth(depth)?;
        let mut left = self.parse_and(depth, patterns)?;
        while self.eat_keyword("or")? {
            let right = self.parse_and(depth, patterns)?;
            left = Condition::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        self.check_depth(depth)?;
        let mut left = self.parse_not(depth, patterns)?;
        while self.eat_keyword("and")? {
            let right = self.parse_not(depth, patterns)?;
            left = Condition::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self, depth: usize, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        self.check_depth(depth)?;
        if self.eat_keyword("not")? {
            let inner = self.parse_not(depth + 1, patterns)?;
            return Ok(Condition::Not(Box::new(inner)));
        }
        self.parse_primary(depth, patterns)
    }

    fn parse_primary(
        &mut self,
        depth: usize,
        patterns: &[Pattern],
    ) -> Result<Condition, RuleError> {
        self.check_depth(depth)?;
        self.skip_trivia()?;
        match self.peek() {
            Some(b'(') => self.parse_parenthesized(depth, patterns),
            Some(b'$') => self.parse_pattern_ref(patterns),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_count_of_them(patterns),
            Some(byte) if byte.is_ascii_alphabetic() || byte == b'_' => {
                self.parse_keyword_primary(patterns)
            }
            _ => {
                let found = self.describe();
                Err(RuleError::at(
                    self.line,
                    format!("expected condition expression, found {found}"),
                ))
            }
        }
    }

    fn parse_parenthesized(
        &mut self,
        depth: usize,
        patterns: &[Pattern],
    ) -> Result<Condition, RuleError> {
        self.bump();
        let inner = self.parse_or(depth + 1, patterns)?;
        self.skip_trivia()?;
        if self.peek() != Some(b')') {
            let found = self.describe();
            return Err(RuleError::at(
                self.line,
                format!("expected `)`, found {found}"),
            ));
        }
        self.bump();
        Ok(inner)
    }

    fn parse_pattern_ref(&mut self, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        let line = self.line;
        self.bump();
        let Some((id, _)) = self.read_ident() else {
            return Err(RuleError::at(line, "expected pattern identifier after `$`"));
        };
        match patterns.iter().position(|pattern| pattern.id == id) {
            Some(index) => Ok(Condition::Pattern(index)),
            None => Err(RuleError::at(
                line,
                format!("unknown pattern `${}` in condition", clip(&id)),
            )),
        }
    }

    fn parse_keyword_primary(&mut self, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        let line = self.line;
        if self.eat_keyword("true")? {
            return Ok(Condition::True);
        }
        if self.eat_keyword("false")? {
            return Ok(Condition::False);
        }
        if self.eat_keyword("any")? {
            self.expect_of_them(line, patterns)?;
            return Ok(Condition::Any);
        }
        if self.eat_keyword("all")? {
            self.expect_of_them(line, patterns)?;
            return Ok(Condition::All);
        }
        if self.eat_keyword("filesize")? {
            return self.parse_filesize();
        }
        let found = self.read_ident();
        match found {
            Some((word, _)) => Err(RuleError::at(
                line,
                format!("unexpected `{}` in condition", clip(&word)),
            )),
            None => {
                let described = self.describe();
                Err(RuleError::at(
                    line,
                    format!("expected condition expression, found {described}"),
                ))
            }
        }
    }

    fn parse_count_of_them(&mut self, patterns: &[Pattern]) -> Result<Condition, RuleError> {
        let (value, line) = self.parse_integer()?;
        if value < 0 {
            return Err(RuleError::at(
                line,
                "pattern count in `of them` must not be negative",
            ));
        }
        self.expect_of_them(line, patterns)?;
        let count = usize::try_from(value)
            .map_err(|_| RuleError::at(line, "pattern count is out of range"))?;
        Ok(Condition::AtLeast(count))
    }

    fn expect_of_them(&mut self, line: usize, patterns: &[Pattern]) -> Result<(), RuleError> {
        if patterns.is_empty() {
            return Err(RuleError::at(
                line,
                "`of them` requires at least one pattern in the rule",
            ));
        }
        if !self.eat_keyword("of")? {
            let found = self.peek_after_trivia()?;
            return Err(RuleError::at(
                line,
                format!("expected `of them`, found {found}"),
            ));
        }
        if !self.eat_keyword("them")? {
            let found = self.peek_after_trivia()?;
            return Err(RuleError::at(
                line,
                format!("expected `them` after `of`, found {found}"),
            ));
        }
        Ok(())
    }

    fn parse_filesize(&mut self) -> Result<Condition, RuleError> {
        self.skip_trivia()?;
        let op = self.parse_compare_op()?;
        let (value, _) = self.parse_integer()?;
        Ok(Condition::FileSize(op, value))
    }

    fn parse_compare_op(&mut self) -> Result<CompareOp, RuleError> {
        let line = self.line;
        let two = self.bytes.get(self.pos..self.pos + 2).unwrap_or_default();
        let two_char = match two {
            b"==" => Some(CompareOp::Eq),
            b"!=" => Some(CompareOp::Ne),
            b"<=" => Some(CompareOp::Le),
            b">=" => Some(CompareOp::Ge),
            _ => None,
        };
        if let Some(op) = two_char {
            self.bump();
            self.bump();
            return Ok(op);
        }
        let one = match self.peek() {
            Some(b'<') => Some(CompareOp::Lt),
            Some(b'>') => Some(CompareOp::Gt),
            _ => None,
        };
        if let Some(op) = one {
            self.bump();
            return Ok(op);
        }
        let found = self.describe();
        Err(RuleError::at(
            line,
            format!("expected comparison operator after `filesize`, found {found}"),
        ))
    }

    fn peek_after_trivia(&mut self) -> Result<String, RuleError> {
        self.skip_trivia()?;
        Ok(self.describe())
    }

    fn check_depth(&self, depth: usize) -> Result<(), RuleError> {
        if depth > MAX_CONDITION_DEPTH {
            return Err(RuleError::at(
                self.line,
                "condition expression is nested too deeply",
            ));
        }
        Ok(())
    }
}
