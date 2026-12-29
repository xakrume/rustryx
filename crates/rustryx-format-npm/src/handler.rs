//! [`NpmHandler`]: the npm registry format.
//!
//! `classify` turns the URL into a [`Route`] (before the body is read) so that authorization and
//! routing rules see the package, the scope as group and the version of the request. `handle`
//! dispatches the route by repository type to [`crate::hosted`], [`crate::proxied`] or
//! [`crate::grouped`]; the routes that concern the caller and not the content (`ping`, `whoami`,
//! login, audit) are answered the same on every repository type.

use std::borrow::Cow;
use std::sync::Arc;

use async_trait::async_trait;
use axum_core::body::Body;
use http::{Method, Response};
use rustryx_core::model::{Asset, Component, RepoFormat, RepoType, Repository};
use rustryx_format_core::{
    ArtifactRequest, ErrorInfo, FormatContext, FormatError, FormatHandler, GroupIndexMerger,
    GroupNameClaimer, NormalizedPath, PathRules, RequestHead,
};

use crate::blocking::Blocking;
use crate::group::{NpmClaims, NpmMerger};
use crate::respond;
use crate::route::Route;
use crate::session::TokenIssuer;

/// Tunable limits of the npm format.
#[derive(Debug, Clone)]
pub struct NpmConfig {
    /// Largest package document that is parsed: stored documents and upstream documents. A
    /// larger one is refused (`413` on a write, `502` for an upstream document).
    pub max_packument_bytes: u64,
    /// Largest metadata part of a publish or a document `PUT` (everything but the tarball).
    pub max_publish_metadata_bytes: usize,
    /// Permits of the pool that parses documents (see [`crate::blocking`]).
    pub blocking_permits: usize,
    /// Components a search reads before it stops looking for more packages.
    pub search_scan_limit: usize,
    /// Most results one search returns (the registry's own maximum is 250; every result of a
    /// hosted search costs a document read).
    pub search_max_results: usize,
}

impl Default for NpmConfig {
    fn default() -> Self {
        Self {
            max_packument_bytes: 32 * 1024 * 1024,
            max_publish_metadata_bytes: 16 * 1024 * 1024,
            blocking_permits: 4,
            search_scan_limit: 2_000,
            search_max_results: 50,
        }
    }
}

/// The npm format handler. Register one instance per engine.
pub struct NpmHandler {
    pub(crate) config: NpmConfig,
    pub(crate) blocking: Blocking,
    pub(crate) tokens: Option<Arc<dyn TokenIssuer>>,
    merger: NpmMerger,
    claims: NpmClaims,
}

impl Default for NpmHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl NpmHandler {
    /// A handler with the default limits and without a token issuer.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(NpmConfig::default())
    }

    /// A handler with explicit limits.
    #[must_use]
    pub fn with_config(config: NpmConfig) -> Self {
        Self {
            blocking: Blocking::new(config.blocking_permits),
            config,
            tokens: None,
            merger: NpmMerger,
            claims: NpmClaims,
        }
    }

    /// Lets the legacy `npm login` and `npm logout` routes mint and revoke API tokens through
    /// `issuer`. Without one they answer `501`.
    #[must_use]
    pub fn with_token_issuer(mut self, issuer: Arc<dyn TokenIssuer>) -> Self {
        self.tokens = Some(issuer);
        self
    }

    /// The limits in force.
    #[must_use]
    pub fn config(&self) -> &NpmConfig {
        &self.config
    }
}

/// Path rules of the registry: `%2f` is the slash of a scoped name.
fn path_rules() -> PathRules {
    PathRules {
        allow_encoded_slash: true,
        allow_empty: true,
        ..PathRules::default()
    }
}

/// The user a login request names in its URL, `None` for every other request.
///
/// `raw_path` is the path below the repository as [`RequestHead::path`] carries it. The
/// composition root recognises the request whose body holds a password with this, through the same
/// parser `classify` uses, so the two cannot disagree about what a login is.
#[must_use]
pub fn login_user(method: &Method, raw_path: &str) -> Option<String> {
    if *method != Method::PUT {
        return None;
    }
    let path = NormalizedPath::parse_with(raw_path, &path_rules()).ok()?;
    match Route::parse(method, &path) {
        Ok(Route::Login { user }) => Some(user),
        _ => None,
    }
}

/// What an audit record names in place of a logout path, which holds the token itself.
const LOGOUT_AUDIT_PATH: &str = "-/user/token/[redacted]";

fn names_a_token<'a>(segments: impl Iterator<Item = &'a str>) -> bool {
    let segments: Vec<&str> = segments.filter(|segment| !segment.is_empty()).collect();
    segments.first() == Some(&"-")
        && segments
            .windows(3)
            .any(|window| matches!(window, ["user", "token", _]))
}

#[async_trait]
impl FormatHandler for NpmHandler {
    fn formats(&self) -> &'static [RepoFormat] {
        &[RepoFormat::Npm]
    }

    fn classify(
        &self,
        _repository: &Repository,
        head: &RequestHead,
    ) -> Result<ArtifactRequest, FormatError> {
        let path = NormalizedPath::parse_with(&head.path, &path_rules())?;
        let route = Route::parse(&head.method, &path)?;
        let mut request = ArtifactRequest::new(head, path, route.action(&head.method));
        if let Some(coordinate) = route.coordinate() {
            request = request.with_coordinate(coordinate);
        }
        if route.is_index(&head.method) {
            request = request.index();
        }
        Ok(request)
    }

    async fn handle(
        &self,
        cx: FormatContext,
        req: ArtifactRequest,
        body: Body,
    ) -> Result<Response<Body>, FormatError> {
        let route = Route::parse(req.method(), &req.path)?;
        match &route {
            Route::Ping => return Ok(respond::json(http::StatusCode::OK, &serde_json::json!({}))),
            Route::Whoami => return Self::whoami(&cx),
            Route::Audit => return Ok(crate::session::audit_answer(&req)),
            Route::Login { user } => return self.login(&cx, user, body).await,
            Route::Logout { token } => return self.logout(&cx, token).await,
            _ => {}
        }
        match cx.repository().repo_type {
            RepoType::Hosted => self.hosted(&cx, &req, route, body).await,
            RepoType::Proxy => self.proxied(&cx, &req, route).await,
            RepoType::Group => self.grouped(&cx, &req, &route).await,
        }
    }

    async fn delete_component(
        &self,
        cx: &FormatContext,
        component: &Component,
        files: &[Asset],
    ) -> Result<bool, FormatError> {
        self.delete_component_and_entry(cx, component, files).await
    }

    /// Whatever the method: a mistyped logout holds the token as well. The raw text is looked at
    /// next to the decoded one, because a path that does not decode is recorded too.
    fn audit_path<'a>(&self, path: &'a str) -> Cow<'a, str> {
        // No package name starts with either character, so ordinary requests stop here.
        if !path.trim_start_matches('/').starts_with(['-', '%']) {
            return Cow::Borrowed(path);
        }
        let holds_token = names_a_token(path.split('/'))
            || NormalizedPath::parse_with(path, &path_rules())
                .is_ok_and(|path| names_a_token(path.segments()));
        if holds_token {
            Cow::Borrowed(LOGOUT_AUDIT_PATH)
        } else {
            Cow::Borrowed(path)
        }
    }

    fn group_merge(&self) -> Option<&dyn GroupIndexMerger> {
        Some(&self.merger)
    }

    fn group_claims(&self) -> Option<&dyn GroupNameClaimer> {
        Some(&self.claims)
    }

    fn render_error(&self, error: &FormatError, info: &ErrorInfo<'_>) -> Response<Body> {
        respond::render_error(error, info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "ryx_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";

    #[test]
    fn a_login_is_recognised_by_method_and_path() {
        for path in [
            "-/user/org.couchdb.user:alice",
            "-/user/org.couchdb.user%3Aalice",
            "/-/user/org.couchdb.user:alice",
        ] {
            assert_eq!(
                login_user(&Method::PUT, path).as_deref(),
                Some("alice"),
                "{path}"
            );
        }
    }

    #[test]
    fn must_not_take_another_request_for_a_login() {
        assert_eq!(
            login_user(&Method::GET, "-/user/org.couchdb.user:alice"),
            None
        );
        for path in [
            "",
            "demo",
            "-/user/alice",
            "-/user/org.couchdb.user:",
            "-/user/org.couchdb.user:alice/more",
            "-/user/token/abc",
            "../-/user/org.couchdb.user:alice",
        ] {
            assert_eq!(login_user(&Method::PUT, path), None, "{path}");
        }
    }

    #[test]
    fn must_not_let_an_audit_record_name_the_token_of_a_logout() {
        let handler = NpmHandler::new();
        for path in [
            format!("-/user/token/{TOKEN}"),
            format!("/-/user/token/{TOKEN}"),
            format!("-//user//token/{TOKEN}"),
            format!("-/user/token/{TOKEN}/more"),
            format!("%2d/us%65r/token/{TOKEN}"),
            format!("-/user%2ftoken%2f{TOKEN}"),
            format!("-/user/token/{TOKEN}%00"),
        ] {
            assert_eq!(handler.audit_path(&path), LOGOUT_AUDIT_PATH, "{path}");
        }
    }

    #[test]
    fn an_audit_record_names_every_other_path_as_it_is() {
        let handler = NpmHandler::new();
        for path in [
            "demo/-/demo-1.0.0.tgz",
            "@scope%2fname",
            "-/whoami",
            "-/user/org.couchdb.user:alice",
            "user/token",
        ] {
            assert_eq!(handler.audit_path(path), path);
        }
    }
}
