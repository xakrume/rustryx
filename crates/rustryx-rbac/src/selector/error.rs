//! Errors of the selector engine.
//!
//! Compile errors are shown to the administrator who saves a selector, so the
//! messages name the byte offset and the rule that was broken. Evaluation errors
//! never reach a client: authorization turns every one of them into "no match".

/// A selector expression was rejected when it was compiled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorCompileError {
    /// The expression has no tokens.
    #[error("expression is empty")]
    Empty,
    /// The source text is longer than the configured maximum.
    #[error("expression is {len} bytes long, the limit is {max}")]
    TooLong {
        /// Length of the source in bytes.
        len: usize,
        /// Configured maximum.
        max: usize,
    },
    /// Parentheses, negations or call arguments nest deeper than the configured maximum.
    #[error("expression is nested deeper than {max} levels")]
    TooDeep {
        /// Configured maximum.
        max: usize,
    },
    /// Lexical or grammatical error, or a construct outside the supported subset.
    #[error("syntax error at byte {pos}: {message}")]
    Syntax {
        /// Byte offset in the source.
        pos: usize,
        /// What is wrong.
        message: String,
    },
    /// An operand has the wrong type (for example `path && true`).
    #[error("type error at byte {pos}: {message}")]
    Type {
        /// Byte offset in the source.
        pos: usize,
        /// What is wrong.
        message: String,
    },
    /// A regular expression is invalid or exceeds the complexity limits.
    #[error("invalid regular expression at byte {pos}: {message}")]
    Regex {
        /// Byte offset of the pattern in the source.
        pos: usize,
        /// What is wrong, on one line.
        message: String,
    },
}

impl SelectorCompileError {
    /// Stable name of the error class, as the editor of the web UI receives it.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooLong { .. } => "too_long",
            Self::TooDeep { .. } => "too_deep",
            Self::Syntax { .. } => "syntax",
            Self::Type { .. } => "type",
            Self::Regex { .. } => "regex",
        }
    }

    /// Byte offset in the source, `None` for an error of the expression as a whole.
    #[must_use]
    pub const fn offset(&self) -> Option<usize> {
        match self {
            Self::Syntax { pos, .. } | Self::Type { pos, .. } | Self::Regex { pos, .. } => {
                Some(*pos)
            }
            Self::Empty | Self::TooLong { .. } | Self::TooDeep { .. } => None,
        }
    }

    /// The text without the position, for a caller that shows [`Self::offset`] on its own.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Syntax { message, .. } => format!("syntax error: {message}"),
            Self::Type { message, .. } => format!("type error: {message}"),
            Self::Regex { message, .. } => format!("invalid regular expression: {message}"),
            whole => whole.to_string(),
        }
    }
}

/// A compiled selector could not be evaluated for one resource.
///
/// Authorization treats every variant as "the selector does not match".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorEvalError {
    /// The outcome depends on an input the format could not provide (for example
    /// `coordinate.groupId` of a path that has no coordinate) and no other part of
    /// the expression decides the result.
    #[error("{0} is not available for this resource")]
    MissingInput(&'static str),
    /// One input string is longer than the configured maximum.
    #[error("input {field} is {len} bytes long, the limit is {max}")]
    InputTooLarge {
        /// Name of the input.
        field: &'static str,
        /// Length in bytes.
        len: usize,
        /// Configured maximum.
        max: usize,
    },
    /// The evaluation visited more nodes than the configured budget.
    #[error("evaluation exceeded the step budget of {max}")]
    StepBudgetExceeded {
        /// Configured budget.
        max: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_with_a_position_tells_it_apart_from_its_text() {
        let error = SelectorCompileError::Syntax {
            pos: 8,
            message: "unexpected ')'".to_owned(),
        };
        assert_eq!((error.kind(), error.offset()), ("syntax", Some(8)));
        assert_eq!(error.summary(), "syntax error: unexpected ')'");
        assert_eq!(error.to_string(), "syntax error at byte 8: unexpected ')'");
    }

    #[test]
    fn an_error_of_the_whole_expression_has_no_position() {
        for (error, kind) in [
            (SelectorCompileError::Empty, "empty"),
            (SelectorCompileError::TooLong { len: 2, max: 1 }, "too_long"),
            (SelectorCompileError::TooDeep { max: 1 }, "too_deep"),
        ] {
            assert_eq!((error.kind(), error.offset()), (kind, None));
            assert_eq!(error.summary(), error.to_string());
        }
    }
}
