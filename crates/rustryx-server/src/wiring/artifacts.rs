//! `/repository/{name}/...` and `/v2/...`: the routes that hand artifact traffic to the format
//! engine.
//!
//! Authorization is the engine's: it classifies the request first and asks the authorizer about
//! the repository, the action and the coordinate, so a handler here must not decide anything.
//! That is why the routes are declared as delegated (`RouteSet::delegated`, the one spelled out
//! opt-out of the structural deny-by-default) and why this file stays free of any permission check:
//! all it does is find the repository, build the request head and copy the engine's labels onto
//! the response. One request needs more before the engine: `npm login` carries its password in the
//! body, and `npm_login` verifies it. The same request is the one on which the middleware ignores
//! a bearer that is no longer valid ([`body_sign_in`]), and `serve_repository` is where such a
//! request ends unless that password verified.
//!
//! Format handlers are registered in `wiring::formats`. `/v2` is the OCI distribution API:
//! the ping, the token endpoint and the catalog are mounted here, and
//! `/v2/<repository>/...` is the same engine call as `/repository/<repository>/v2/...`.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use http::header::{AUTHORIZATION, USER_AGENT};
use http::request::Parts;
use http::{HeaderMap, StatusCode};
use rustryx_api::{
    ApiError, AppState, BodySignIn, RequestClientIp, RequestPrincipal, RouteModule, RouteSet,
    current_request_id, record_repo,
};
use rustryx_core::identity::Principal;
use rustryx_core::names::RepoName;
use rustryx_core::ports::{Authenticator, RepositoryRepo};
use rustryx_format_core::{
    CacheLabel, ClientInfo, FormatEngine, RequestClass as FormatClass, RequestHead,
    RequestLabels as FormatLabels,
};
use rustryx_format_oci::{CatalogService, OciTokenService};
use rustryx_observability::{CacheStatus, RequestClass, RequestLabels};
use url::Url;

/// Why the delegated routes are exempt from the up-front requirement, as it appears in the
/// route catalogue.
const REASON: &str = "format engine: it classifies the request and authorizes it per repository, action and coordinate";

mod npm_login;
mod oci;

#[derive(Clone)]
struct ArtifactState {
    /// The state of the HTTP layer, for a password that arrives in a body: its authenticator, its
    /// HTTPS rule and its metrics. Set when the routes are mounted.
    api: AppState,
    engine: FormatEngine,
    repositories: Arc<dyn RepositoryRepo>,
    base_url: Option<Url>,
    /// Scheme of the fallback base URL when none is configured (development).
    fallback_scheme: &'static str,
    /// Signs and checks `/v2/token` bearers.
    tokens: OciTokenService,
    /// `GET /v2/_catalog`.
    catalog: CatalogService,
    /// Password grant of `POST /v2/token`. `None` in a process that has no authenticator.
    authenticator: Option<Arc<dyn Authenticator>>,
}

/// The module that mounts the artifact routes.
pub struct ArtifactModule {
    state: ArtifactState,
}

impl ArtifactModule {
    /// A module serving through `engine`. `base_url` is the public URL formats write into
    /// documents (`server.base_url`); without it the request's `Host` is used, over `http` when
    /// `require_https` is off and `https` otherwise.
    #[must_use]
    pub fn new(
        engine: FormatEngine,
        repositories: Arc<dyn RepositoryRepo>,
        base_url: Option<Url>,
        require_https: bool,
        tokens: OciTokenService,
        catalog: CatalogService,
        authenticator: Option<Arc<dyn Authenticator>>,
    ) -> Self {
        Self {
            state: ArtifactState {
                // Until the routes are mounted there is no authenticator, which is a refusal.
                api: AppState::unwired(),
                engine,
                repositories,
                base_url,
                fallback_scheme: super::public_url::fallback_scheme(require_https),
                tokens,
                catalog,
                authenticator,
            },
        }
    }
}

impl RouteModule for ArtifactModule {
    fn name(&self) -> &'static str {
        "artifacts"
    }

    fn mount_artifacts(&self, routes: RouteSet) -> RouteSet {
        let state = ArtifactState {
            api: routes.app_state().clone(),
            ..self.state.clone()
        };
        let artifact_routes = Router::new()
            .route("/repository/{name}", any(serve_repository))
            .route("/repository/{name}/", any(serve_repository))
            .route("/repository/{name}/{*path}", any(serve_repository))
            .route("/v2", get(oci_ping))
            .route("/v2/", get(oci_ping))
            .route("/v2/token", get(oci_token).post(token_post))
            .route("/v2/_catalog", get(oci_catalog))
            .route("/v2/{*path}", any(oci_repository))
            .with_state(state);
        routes.delegated(REASON, artifact_routes)
    }
}

/// Splits `/repository/<name>[/<rest>]` into the name and the raw rest, which stays
/// percent-encoded and loses its leading slash: the format decodes it exactly once.
fn split_path(path: &str) -> Option<(&str, &str)> {
    let below = path.strip_prefix("/repository/")?;
    Some(below.split_once('/').unwrap_or((below, "")))
}

/// The predicate the HTTP layer asks which request signs in with a password in its body
/// (`AppState::with_body_sign_in`): the login of an npm client,
/// `PUT /repository/<name>/-/user/org.couchdb.user:<user>`.
///
/// It reads the method and the path with the parsers the route itself uses, so the two cannot
/// disagree about what a login is. It cannot know the format of the repository, and it says yes
/// for a repository that does not exist: `serve_repository` settles both.
pub(super) fn body_sign_in() -> BodySignIn {
    Arc::new(|parts: &Parts| {
        split_path(parts.uri.path())
            .is_some_and(|(_, rest)| rustryx_format_npm::login_user(&parts.method, rest).is_some())
    })
}

fn not_found() -> Response {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "repository_not_found",
        "No such repository",
    )
    .into_response()
}

/// The labels the engine decided, in the vocabulary of the metrics crate.
fn metric_labels(labels: FormatLabels) -> RequestLabels {
    let class = match labels.class {
        FormatClass::Metadata => RequestClass::Metadata,
        FormatClass::Download => RequestClass::Download,
        FormatClass::Upload => RequestClass::Upload,
        FormatClass::Api => RequestClass::Api,
        FormatClass::Other => RequestClass::Other,
    };
    let cache = match labels.cache {
        CacheLabel::Hit => CacheStatus::Hit,
        CacheLabel::Miss => CacheStatus::Miss,
        CacheLabel::Stale => CacheStatus::Stale,
        CacheLabel::Bypass => CacheStatus::Bypass,
        CacheLabel::None => CacheStatus::Uncached,
    };
    RequestLabels::class(class).with_cache(cache)
}

/// The URL clients use to reach this node. A `Host` that is not a valid authority is a client
/// error; it is never echoed.
fn base_url(state: &ArtifactState, headers: &HeaderMap) -> Result<Url, ApiError> {
    super::public_url::base(state.base_url.as_ref(), state.fallback_scheme, headers)
}

fn sensitive_authorization(mut headers: HeaderMap) -> HeaderMap {
    if let Some(value) = headers.get_mut(AUTHORIZATION) {
        value.set_sensitive(true);
    }
    headers
}

fn user_agent(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(USER_AGENT)?;
    value.to_str().ok().map(str::to_owned)
}

/// Who sent the request, as the engine records it.
fn client_info(ip: Option<IpAddr>, headers: &HeaderMap) -> ClientInfo {
    ClientInfo {
        ip,
        user_agent: user_agent(headers),
        request_id: current_request_id().map(|id| id.as_str().to_owned()),
        ..ClientInfo::default()
    }
}

async fn serve_repository(
    State(state): State<ArtifactState>,
    RequestPrincipal(principal): RequestPrincipal,
    RequestClientIp(ip): RequestClientIp,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let Some((raw_name, rest)) = split_path(parts.uri.path()) else {
        return not_found();
    };
    // An invalid name cannot exist: the same answer as an unknown one, without a lookup.
    let Ok(name) = RepoName::parse(raw_name) else {
        return not_found();
    };
    record_repo(raw_name);
    let repository = match state.repositories.get_by_name(&name).await {
        Ok(Some(repository)) => repository,
        Ok(None) => return not_found(),
        Err(error) => return ApiError::from(error).into_response(),
    };
    let base = match base_url(&state, &parts.headers) {
        Ok(url) => url,
        Err(error) => return error.into_response(),
    };
    let signed_in = npm_login::sign_in(&state, &parts, rest, &repository, principal, body).await;
    let (principal, body) = match signed_in {
        // The middleware ignored a bearer it had refused, for the sake of the password in the
        // body. Only that password can stand in for it. Without one, or in a repository of
        // another format, the request ends here: it never reaches the engine as an anonymous one.
        Ok((caller, _)) if npm_login::left_without_a_caller(&parts, &caller) => {
            return npm_login::unauthenticated(&state, &repository);
        }
        Ok(passed) => passed,
        Err(answer) => return *answer,
    };
    let mut head = RequestHead::new(parts.method.clone(), rest, principal, base)
        .with_client(client_info(ip, &parts.headers))
        .with_headers(sensitive_authorization(parts.headers));
    if let Some(query) = parts.uri.query() {
        head = head.with_query(query);
    }
    let mut response = state.engine.serve(Arc::new(repository), head, body).await;
    let labels = metric_labels(FormatLabels::of(&response));
    response.extensions_mut().insert(labels);
    response
}

async fn oci_ping(
    State(state): State<ArtifactState>,
    RequestPrincipal(principal): RequestPrincipal,
    request: Request,
) -> Response {
    oci::ping(&state, request.headers(), &principal)
}

async fn oci_token(
    State(state): State<ArtifactState>,
    RequestPrincipal(principal): RequestPrincipal,
    request: Request,
) -> Response {
    oci::token(&state, request, principal).await
}

async fn token_post(State(state): State<ArtifactState>, request: Request) -> Response {
    oci::token(&state, request, Principal::anonymous()).await
}

async fn oci_catalog(
    State(state): State<ArtifactState>,
    RequestPrincipal(principal): RequestPrincipal,
    request: Request,
) -> Response {
    oci::catalog(&state, request.headers(), &principal, request.uri().query()).await
}

async fn oci_repository(
    State(state): State<ArtifactState>,
    RequestPrincipal(principal): RequestPrincipal,
    RequestClientIp(ip): RequestClientIp,
    request: Request,
) -> Response {
    oci::repository(&state, request, principal, ip).await
}

#[cfg(test)]
mod anonymous_tests;
#[cfg(test)]
mod npm_address_limit_tests;
#[cfg(test)]
mod npm_login_tests;
#[cfg(test)]
mod npm_logout_tests;
#[cfg(test)]
mod npm_stale_token_tests;
#[cfg(test)]
mod project_role_tests;
#[cfg(test)]
mod registry_bearer_tests;
#[cfg(test)]
mod registry_hook_tests;
#[cfg(test)]
mod registry_node;
#[cfg(test)]
mod registry_token_tests;
#[cfg(test)]
mod tests;
