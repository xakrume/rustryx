//! Parameters and page tokens of the asset listings (`docs/api-conventions.md`, sections 6
//! and 7). Everything a client can get wrong is answered here with 400, before the store.

use http::StatusCode;
use rustryx_api::{ApiError, ErrorDetails};
use rustryx_core::ids::ComponentId;
use rustryx_core::model::RepoFormat;
use rustryx_core::names::RepoName;
use rustryx_core::ports::asset_search::words;
use rustryx_core::ports::{AssetFilter, AssetOrder, Keyword, TextMatch};
use serde::Deserialize;

use super::MAX_HITS;

const LIST_DEFAULT: u32 = 100;
const LIST_MAX: u32 = 1000;
const SEARCH_DEFAULT: u32 = 50;
const SEARCH_MAX: u32 = 200;
/// Characters a trailing `*` needs before it.
const MIN_PREFIX: u32 = 3;
const MAX_KEYWORDS_CHARS: usize = 256;
/// The longest path the store holds.
const MAX_PATH_CHARS: usize = 2048;

/// Parameters of `GET /api/v1/assets`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListQuery {
    limit: Option<u64>,
    after: Option<String>,
    repository: Option<RepoName>,
    component_id: Option<ComponentId>,
    prefix: Option<String>,
    sha256: Option<String>,
    sha1: Option<String>,
    md5: Option<String>,
}

/// Parameters of `GET /api/v1/search/assets`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SearchQuery {
    limit: Option<u64>,
    after: Option<String>,
    q: Option<String>,
    pub(super) format: Option<RepoFormat>,
    repository: Option<RepoName>,
    group: Option<String>,
    name: Option<String>,
    version: Option<String>,
    path: Option<String>,
    sha256: Option<String>,
    sha1: Option<String>,
    md5: Option<String>,
    sort: Option<String>,
}

/// A checked request: the filter still lacks the repositories.
#[derive(Debug)]
pub(super) struct Request {
    pub(super) limit: u32,
    pub(super) after: Option<String>,
    pub(super) repository: Option<RepoName>,
    pub(super) filter: AssetFilter,
}

impl ListQuery {
    /// Checks the parameters.
    pub(super) fn read(self) -> Result<Request, ApiError> {
        if self.repository.is_none()
            && self.component_id.is_none()
            && self.sha256.is_none()
            && self.sha1.is_none()
            && self.md5.is_none()
        {
            return Err(invalid(
                "Name a repository, a component or a checksum to list assets",
            ));
        }
        let prefix = self.prefix.filter(|prefix| !prefix.is_empty());
        if let Some(prefix) = &prefix {
            check_text("prefix", prefix, MAX_PATH_CHARS)?;
        }
        Ok(Request {
            limit: page_limit(self.limit, LIST_DEFAULT, LIST_MAX)?,
            after: self.after,
            repository: self.repository,
            filter: AssetFilter {
                component_id: self.component_id,
                path: prefix.map(TextMatch::Prefix),
                sha256: checksum("sha256", self.sha256, 64)?,
                sha1: checksum("sha1", self.sha1, 40)?,
                md5: checksum("md5", self.md5, 32)?,
                ..AssetFilter::default()
            },
        })
    }
}

impl SearchQuery {
    /// Checks the parameters and names the listing `sort` selects.
    pub(super) fn read(self) -> Result<(Request, Listing), ApiError> {
        let listing = Listing::sorted(self.sort.as_deref())?;
        let criteria = [
            &self.q,
            &self.group,
            &self.name,
            &self.version,
            &self.path,
            &self.sha256,
            &self.sha1,
            &self.md5,
        ];
        if criteria.iter().all(|criterion| criterion.is_none())
            && self.repository.is_none()
            && self.format.is_none()
        {
            return Err(invalid("A search needs at least one criterion"));
        }
        let request = Request {
            limit: page_limit(self.limit, SEARCH_DEFAULT, SEARCH_MAX)?,
            after: self.after,
            repository: self.repository,
            filter: AssetFilter {
                group: text_match("group", self.group)?,
                name: text_match("name", self.name)?,
                version: text_match("version", self.version)?,
                path: text_match("path", self.path)?,
                sha256: checksum("sha256", self.sha256, 64)?,
                sha1: checksum("sha1", self.sha1, 40)?,
                md5: checksum("md5", self.md5, 32)?,
                keywords: self
                    .q
                    .as_deref()
                    .map(keywords)
                    .transpose()?
                    .unwrap_or_default(),
                ..AssetFilter::default()
            },
        };
        Ok((request, listing))
    }
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_query", message)
}

fn invalid_token() -> ApiError {
    ApiError::bad_request(
        "invalid_page_token",
        "The page token is malformed or was issued for another request",
    )
}

/// Above the maximum is clamped, below 1 is refused.
pub(in crate::wiring) fn page_limit(
    requested: Option<u64>,
    default: u32,
    max: u32,
) -> Result<u32, ApiError> {
    match requested {
        None => Ok(default),
        Some(0) => Err(invalid("limit must be at least 1")),
        Some(limit) => Ok(u32::try_from(limit).unwrap_or(max).min(max)),
    }
}

/// Not empty, not longer than `max` characters, and without NUL, which no stored text holds
/// and PostgreSQL refuses.
fn check_text(field: &str, value: &str, max: usize) -> Result<(), ApiError> {
    if value.trim().is_empty() {
        return Err(invalid(format!("{field} must not be empty")));
    }
    if value.chars().count() > max || value.contains('\0') {
        return Err(invalid(format!("{field} is not valid")));
    }
    Ok(())
}

fn checksum(field: &str, value: Option<String>, length: usize) -> Result<Option<String>, ApiError> {
    let hex = |sum: &String| {
        sum.len() == length && sum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    if value.as_ref().is_some_and(|sum| !hex(sum)) {
        return Err(invalid(format!(
            "{field} must be {length} lower case hexadecimal digits"
        )));
    }
    Ok(value)
}

fn check_prefix(prefix: &str) -> Result<(), ApiError> {
    if prefix.chars().take(MIN_PREFIX as usize).count() < MIN_PREFIX as usize {
        return Err(too_short());
    }
    Ok(())
}

fn too_short() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "query_too_short",
        "A trailing * needs at least 3 characters before it",
    )
    .with_details(ErrorDetails::new().with_min_prefix(MIN_PREFIX))
}

/// The exact value, or a prefix when it ends in `*`.
fn text_match(field: &str, value: Option<String>) -> Result<Option<TextMatch>, ApiError> {
    let Some(value) = value else { return Ok(None) };
    check_text(field, &value, MAX_PATH_CHARS)?;
    let Some(prefix) = value.strip_suffix('*') else {
        return Ok(Some(TextMatch::Exact(value)));
    };
    check_prefix(prefix)?;
    Ok(Some(TextMatch::Prefix(prefix.to_owned())))
}

/// `"a quoted phrase"` as a whole, otherwise every word; a word that ends in `*` is the
/// beginning of a word.
fn keywords(q: &str) -> Result<Vec<Keyword>, ApiError> {
    check_text("q", q, MAX_KEYWORDS_CHARS)?;
    let q = q.trim();
    let phrase = q.strip_prefix('"').and_then(|rest| rest.strip_suffix('"'));
    if let Some(phrase) = phrase {
        check_text("q", phrase, MAX_KEYWORDS_CHARS)?;
        return Ok(vec![Keyword::Contains(phrase.to_owned())]);
    }
    q.split_whitespace()
        .map(|term| {
            let Some(prefix) = term.strip_suffix('*') else {
                return Ok(Keyword::Contains(term.to_owned()));
            };
            check_prefix(prefix)?;
            // Punctuation alone starts no word and would match every file.
            if words(prefix).is_empty() {
                return Err(too_short());
            }
            Ok(Keyword::WordPrefix(prefix.to_owned()))
        })
        .collect()
}

/// A listing and its order. A page token names the one it was issued for, so it is refused by
/// the other endpoint and by another sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Listing {
    Assets,
    SearchRelevance,
    SearchPath,
    SearchPathDescending,
}

/// Where a page starts.
#[derive(Debug, Default)]
pub(super) struct Position {
    /// Hits on the pages before.
    pub(super) seen: u32,
    /// The token of the store.
    pub(super) token: Option<String>,
}

impl Listing {
    fn sorted(sort: Option<&str>) -> Result<Self, ApiError> {
        match sort {
            None | Some("relevance") => Ok(Self::SearchRelevance),
            Some("path") => Ok(Self::SearchPath),
            Some("-path") => Ok(Self::SearchPathDescending),
            Some(_) => Err(ApiError::bad_request(
                "unsupported_sort",
                "sort must be relevance, path or -path",
            )),
        }
    }

    /// Hits are not ranked yet: `relevance` is the path order.
    pub(super) const fn order(self) -> AssetOrder {
        match self {
            Self::Assets | Self::SearchRelevance | Self::SearchPath => AssetOrder::Path,
            Self::SearchPathDescending => AssetOrder::PathDescending,
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Assets => "a",
            Self::SearchRelevance => "r",
            Self::SearchPath => "p",
            Self::SearchPathDescending => "d",
        }
    }

    /// `<listing>.<hits so far>.<store token>`. Nothing in it is trusted: the permission and
    /// the filters are applied on every request, and a forged count only moves the end of the
    /// caller's own search.
    pub(super) fn token(self, seen: u32, store_token: &str) -> String {
        format!("{}.{seen}.{store_token}", self.tag())
    }

    /// Reads `after`.
    pub(super) fn position(self, after: Option<&str>) -> Result<Position, ApiError> {
        let Some(after) = after else {
            return Ok(Position::default());
        };
        let mut parts = after.splitn(3, '.');
        let (Some(tag), Some(seen), Some(token)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid_token());
        };
        let seen: u32 = seen.parse().map_err(|_| invalid_token())?;
        if tag != self.tag() || seen >= MAX_HITS {
            return Err(invalid_token());
        }
        Ok(Position {
            seen,
            token: Some(token.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_is_clamped_above_and_refused_below() {
        assert_eq!(page_limit(None, 50, 200).expect("default"), 50);
        assert_eq!(page_limit(Some(u64::MAX), 50, 200).expect("clamped"), 200);
        assert_eq!(
            page_limit(Some(0), 50, 200).expect_err("zero").code(),
            "invalid_query"
        );
    }

    #[test]
    fn a_query_is_a_phrase_or_words_that_may_end_in_a_star() {
        assert_eq!(
            keywords(r#" "guava 1.0" "#).expect("phrase"),
            [Keyword::Contains("guava 1.0".into())]
        );
        assert_eq!(
            keywords("jar gua*").expect("words"),
            [
                Keyword::Contains("jar".into()),
                Keyword::WordPrefix("gua".into())
            ]
        );
        for short in ["gu*", "*", "---*"] {
            assert_eq!(
                keywords(short).expect_err(short).code(),
                "query_too_short",
                "{short}"
            );
        }
        for empty in ["", "  ", "\"\"", "\"", "a\0b"] {
            let refused = keywords(empty);
            // A lone quote is a word like any other.
            if empty == "\"" {
                assert!(refused.is_ok());
            } else {
                assert_eq!(
                    refused.expect_err(empty).code(),
                    "invalid_query",
                    "{empty:?}"
                );
            }
        }
    }

    #[test]
    fn a_token_belongs_to_one_listing_and_stops_at_the_cap() {
        let token = Listing::SearchPath.token(50, "store.token");
        let read = Listing::SearchPath.position(Some(&token)).expect("own");
        assert_eq!(
            (read.seen, read.token.as_deref()),
            (50, Some("store.token"))
        );
        for other in [
            Listing::Assets,
            Listing::SearchRelevance,
            Listing::SearchPathDescending,
        ] {
            assert!(other.position(Some(&token)).is_err(), "{other:?}");
        }
        for bad in ["", "p", "p.1", "p.x.t", "p.-1.t", "p.1000.t"] {
            assert!(Listing::SearchPath.position(Some(bad)).is_err(), "{bad}");
        }
    }
}
