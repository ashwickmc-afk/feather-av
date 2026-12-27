//! Error type for rule parsing and loading.

use std::fmt;

/// A rule set was rejected. `line` is 1-based when the problem is tied to a
/// specific line of the rule text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// 1-based line number inside the rule file, when known.
    pub line: Option<usize>,
    /// Human readable reason.
    pub message: String,
}

impl RuleError {
    /// Error attached to a 1-based line number.
    pub fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            message: message.into(),
        }
    }

    /// Error that is not tied to a single line.
    pub fn global(message: impl Into<String>) -> Self {
        Self {
            line: None,
            message: message.into(),
        }
    }

    /// Prefix the message with the path of the file that failed to load.
    pub(crate) fn with_path(self, path: &std::path::Path) -> Self {
        Self {
            line: self.line,
            message: format!("{}: {}", path.display(), self.message),
        }
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "invalid rule set at line {line}: {}", self.message),
            None => write!(f, "invalid rule set: {}", self.message),
        }
    }
}

impl std::error::Error for RuleError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn display_with_and_without_line() {
        let lined = RuleError::at(3, "boom");
        assert_eq!(lined.to_string(), "invalid rule set at line 3: boom");
        let global = RuleError::global("nope");
        assert_eq!(global.to_string(), "invalid rule set: nope");
    }

    #[test]
    fn with_path_keeps_line_and_prefixes_message() {
        let err = RuleError::at(2, "bad").with_path(Path::new("rules/x.yar"));
        assert_eq!(err.line, Some(2));
        assert_eq!(err.message, "rules/x.yar: bad");
        assert_eq!(
            err.to_string(),
            "invalid rule set at line 2: rules/x.yar: bad"
        );
    }

    #[test]
    fn error_trait_is_implemented() {
        let err = RuleError::global("x");
        let dyn_err: &dyn std::error::Error = &err;
        assert!(dyn_err.to_string().contains('x'));
    }
}
