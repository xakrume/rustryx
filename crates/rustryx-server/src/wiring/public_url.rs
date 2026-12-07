//! The public address of this node, as clients use it (REG-12).
//!
//! Every place that writes the address goes through here: the artifact routes (which put it
//! into format documents such as npm tarball URLs), the native repository API, the
//! compatibility API and the client setup. So the address a description gives is the one the
//! documents carry and the one that serves the content.
//!
//! With `server.base_url` that URL is the answer. Without it the request's `Host` is used with
//! the fallback scheme, parsed as a URL authority: the host comes out lower case and a default
//! port is dropped, the same way everywhere. A `Host` that is not a bare authority is a client
//! error, and it is never echoed into a URL or a snippet. Bare means: only letters, digits, `.`,
//! `-`, `_`, `:` and the brackets of an IPv6 literal, and once parsed no path, query, fragment or
//! credentials. The allowlist comes first because the URL parser keeps characters such as `$`,
//! `;`, `(` or a quote in a host, and the client setup puts the host into shell commands.

use http::HeaderMap;
use http::header::HOST;
use rustryx_api::ApiError;
use url::Url;

/// The host used when a request carries no `Host` header.
const NO_HOST: &str = "localhost";

/// The scheme used with the request host when no base URL is configured.
pub(crate) const fn fallback_scheme(require_https: bool) -> &'static str {
    if require_https { "https" } else { "http" }
}

/// The base URL clients use to reach this node, ending in `/`.
///
/// # Errors
/// `400 invalid_host` when no base URL is configured and `Host` is not a bare authority.
pub(crate) fn base(
    base_url: Option<&Url>,
    fallback_scheme: &str,
    headers: &HeaderMap,
) -> Result<Url, ApiError> {
    if let Some(url) = base_url {
        return Ok(url.clone());
    }
    let host = match headers.get(HOST) {
        None => NO_HOST,
        Some(value) => value.to_str().map_err(|_| invalid_host())?,
    };
    if host.is_empty() || !host.bytes().all(authority_byte) {
        return Err(invalid_host());
    }
    let url = Url::parse(&format!("{fallback_scheme}://{host}")).map_err(|_| invalid_host())?;
    let bare = url.host_str().is_some()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    if bare { Ok(url) } else { Err(invalid_host()) }
}

/// [`base`] without its trailing `/`: `scheme://authority[/path]`.
///
/// # Errors
/// As [`base`].
pub(crate) fn origin(
    base_url: Option<&Url>,
    fallback_scheme: &str,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let url = base(base_url, fallback_scheme, headers)?;
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// A byte a bare `host[:port]` may hold, IPv6 literals included. Nothing a shell, a URL or a
/// JSON string treats specially.
const fn authority_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'[' | b']')
}

fn invalid_host() -> ApiError {
    ApiError::bad_request("invalid_host", "The Host header is not valid")
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn with_host(host: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_str(host).expect("header"));
        headers
    }

    #[test]
    fn the_configured_base_url_wins_over_the_request_host() {
        let configured = Url::parse("https://repo.example.org/").expect("url");
        let answer = origin(Some(&configured), "http", &with_host("internal:8081"));
        assert_eq!(answer.expect("origin"), "https://repo.example.org");
    }

    #[test]
    fn the_request_host_is_normalised_like_a_url_authority() {
        let plain = origin(None, "http", &with_host("Repo.EXAMPLE.org:80"));
        assert_eq!(plain.expect("origin"), "http://repo.example.org");
        let tls = origin(None, "https", &with_host("repo.example.org:8443"));
        assert_eq!(tls.expect("origin"), "https://repo.example.org:8443");
    }

    #[test]
    fn ipv6_literals_and_ports_pass() {
        let answer = origin(None, "http", &with_host("[::1]:8081"));
        assert_eq!(answer.expect("origin"), "http://[::1]:8081");
        let answer = origin(None, "http", &with_host("registry_1:5000"));
        assert_eq!(answer.expect("origin"), "http://registry_1:5000");
    }

    #[test]
    fn a_missing_host_is_localhost() {
        let answer = origin(None, "http", &HeaderMap::new());
        assert_eq!(answer.expect("origin"), "http://localhost");
    }

    #[test]
    fn must_not_accept_a_host_that_is_not_a_bare_authority() {
        for host in [
            "evil.example/x",
            "evil.example?x",
            "evil.example#x",
            "user@evil.example",
            "user:pw@evil.example",
            "bad host",
            "",
            "a.b$(id)",
            "x.com;id;",
            "x.com`id`",
            "x.com'",
            "x.com\"",
            "x.com&y",
            "evil.com\\",
            "%65vil.com",
            "a\tb.com",
        ] {
            let error = base(None, "http", &with_host(host)).expect_err(host);
            assert_eq!(error.status(), http::StatusCode::BAD_REQUEST, "{host}");
        }
    }

    #[test]
    fn https_is_the_fallback_scheme_only_when_required() {
        assert_eq!(fallback_scheme(true), "https");
        assert_eq!(fallback_scheme(false), "http");
    }
}
