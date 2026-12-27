//! What an asset listing over several repositories may be narrowed by
//! ([`AssetRepo::search`](super::AssetRepo::search)).
//!
//! The matching rules live here as plain functions, so the in-memory double applies the same
//! ones the SQL of `rustryx-db` states.

use crate::ids::{ComponentId, RepositoryId};

/// How one text column is compared. Case sensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextMatch {
    /// The whole value.
    Exact(String),
    /// The beginning of the value, byte for byte: `%` and `_` are ordinary characters.
    Prefix(String),
}

impl TextMatch {
    /// True when `value` matches.
    #[must_use]
    pub fn matches(&self, value: &str) -> bool {
        match self {
            Self::Exact(wanted) => value == wanted,
            Self::Prefix(prefix) => value.starts_with(prefix),
        }
    }
}

/// One term of a keyword query, matched without regard to case against
/// `group name version path` (absent parts are left out, one space between two parts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keyword {
    /// The text occurs anywhere.
    Contains(String),
    /// A word starts with the text. A word is a run of letters and digits, so punctuation in
    /// the term separates words that must follow each other.
    WordPrefix(String),
}

impl Keyword {
    /// True when the term occurs in `text`, the joined parts of one asset.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        match self {
            Self::Contains(term) => text.to_lowercase().contains(&term.to_lowercase()),
            Self::WordPrefix(term) => {
                format!(" {}", words(text)).contains(&format!(" {}", words(term)))
            }
        }
    }
}

/// `text` in lower case with every run of other characters than letters and digits replaced by
/// one space, and none at the start.
#[must_use]
pub fn words(text: &str) -> String {
    let spaced: String = text
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Filter of an asset search. Every criterion that is set must hold.
#[derive(Debug, Clone, Default)]
pub struct AssetFilter {
    /// Only assets of these repositories. The caller puts the repositories the principal may
    /// browse here; an empty list matches nothing.
    pub repositories: Vec<RepositoryId>,
    /// Only assets of this component.
    pub component_id: Option<ComponentId>,
    /// Path inside the repository.
    pub path: Option<TextMatch>,
    /// Namespace of the component. An asset without a component never matches.
    pub group: Option<TextMatch>,
    /// Name of the component. An asset without a component never matches.
    pub name: Option<TextMatch>,
    /// Version of the component. An asset without a component never matches.
    pub version: Option<TextMatch>,
    /// Exact SHA-256 of the content, lower case hex.
    pub sha256: Option<String>,
    /// Exact SHA-1 of the content, lower case hex.
    pub sha1: Option<String>,
    /// Exact MD5 of the content, lower case hex.
    pub md5: Option<String>,
    /// Terms that must all occur.
    pub keywords: Vec<Keyword>,
}

/// Order of an asset search: the path in byte order, then the repository id.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AssetOrder {
    /// First path first.
    #[default]
    Path,
    /// Last path first.
    PathDescending,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_match_is_exact_or_a_literal_prefix() {
        assert!(TextMatch::Exact("lib".into()).matches("lib"));
        assert!(!TextMatch::Exact("lib".into()).matches("Lib"));
        assert!(TextMatch::Prefix("a_".into()).matches("a_b"));
        assert!(!TextMatch::Prefix("a_".into()).matches("axb"));
    }

    #[test]
    fn a_keyword_ignores_case_and_a_word_prefix_starts_at_a_word() {
        let text = "org.example lib 1.0 org/example/Guava-1.0.jar";
        assert!(Keyword::Contains("UAVA-1".into()).matches(text));
        assert!(Keyword::WordPrefix("GUA".into()).matches(text));
        assert!(!Keyword::WordPrefix("uava".into()).matches(text));
        assert!(Keyword::WordPrefix("org.exa".into()).matches(text));
    }

    #[test]
    fn words_are_runs_of_letters_and_digits() {
        assert_eq!(words("--Com.Example_lib  1.0/"), "com example lib 1 0");
        assert_eq!(words("***"), "");
    }
}
