//! `POST /api/v1/components?repository=`: publish one file from the browser.
//!
//! The body is `multipart/form-data`: a JSON `attributes` part first, then one `file` part. The
//! format that owns the repository turns the attributes into a path
//! ([`FormatHandler::upload_path`](rustryx_format_core::FormatHandler::upload_path)), and the file
//! then goes through the engine as a `PUT` of that path, the way a client's own `PUT` does:
//! authorization, write policy, quota, size limits, audit and events happen there, once. This
//! module decides nothing about who may write.
//!
//! Where it differs from the contract (each is also said in the upload schema or the error):
//!
//! * One file per upload (`max_files: 1`). The files of one request would be published one by
//!   one, not in one commit, so a second file part is refused.
//! * A declared `sha256` is refused: the engine cannot verify it on this path yet.
//! * `Idempotency-Key` is not honoured; a retry follows the write policy of the repository.
//! * The engine's refusals come back as its status with the contract code of that status and its
//!   message, without `details`: a 409 is `write_policy_violation` (also for the engine's "being
//!   written by another request"), a 507 is `quota_exceeded` without the byte counts.
//!
//! The route sits in the API group, next to the `GET` of the same path (one path cannot be
//! answered by two groups), and asks the router for the artifact body limit for its `POST`. It is
//! declared delegated because the engine authorizes.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures::StreamExt;
use http::header::{CONTENT_TYPE, LOCATION, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use multer::{Constraints, Multipart, SizeLimit};
use rustryx_api::{
    ApiError, ApiQuery, RequestClientIp, RequestPrincipal, Requires, RouteModule, RouteSet,
    current_request_id,
};
use rustryx_core::identity::{Action, Principal};
use rustryx_core::model::{RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, ComponentRepo, Decision, RbacChecker, RepositoryRepo, ResourceRef,
};
use rustryx_format_core::{ClientInfo, FormatEngine, FormatError, RequestHead, UploadInput};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use super::browse::{AssetItem, ComponentView, asset_item, component_view};

/// Why the route is exempt from the up-front requirement, as it appears in the route catalogue.
const PATH: &str = "/api/v1/components";

const REASON: &str = "format engine: the file goes through it as a PUT, and it authorizes the repository and the path";

/// What the `attributes` part may take.
const ATTRIBUTES_MAX_BYTES: u64 = 64 * 1024;
/// Boundaries, headers and the attributes part around the file.
const MULTIPART_OVERHEAD: u64 = 128 * 1024;
/// How much of the body may be read before the file part begins: the attributes and the part
/// headers. Without it multer keeps buffering a body that never shows a boundary or the end of
/// the part headers, before anything has authorized a write.
const PRE_FILE_MAX_BYTES: u64 = 256 * 1024;
const ATTRIBUTES: &str = "attributes";
const FILE: &str = "file";
/// Longest message of an engine error that is read back.
const ENGINE_ERROR_BYTES: usize = 16 * 1024;

/// What the module needs.
pub struct UploadDeps {
    /// Publishes the file.
    pub engine: FormatEngine,
    /// Finds the repository.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Finds the published file.
    pub assets: Arc<dyn AssetRepo>,
    /// Finds its component.
    pub components: Arc<dyn ComponentRepo>,
    /// Decides whether the caller may see the repository at all (404 otherwise).
    pub rbac: Arc<dyn RbacChecker>,
    /// `server.base_url`.
    pub base_url: Option<Url>,
    /// Scheme of the fallback base URL when none is configured.
    pub require_https: bool,
    /// `limits.max_blob_bytes`: the largest file.
    pub max_file_bytes: u64,
}

#[derive(Clone)]
struct UploadState {
    deps: Arc<UploadDeps>,
    fallback_scheme: &'static str,
}

/// The module that mounts the upload route.
pub struct ComponentUploadModule {
    state: UploadState,
}

impl ComponentUploadModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: UploadDeps) -> Self {
        let fallback_scheme = super::public_url::fallback_scheme(deps.require_https);
        Self {
            state: UploadState {
                deps: Arc::new(deps),
                fallback_scheme,
            },
        }
    }
}

impl RouteModule for ComponentUploadModule {
    fn name(&self) -> &'static str {
        "component-upload"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes
            .route(
                PATH,
                Requires::Delegated(REASON),
                post(upload).with_state(self.state.clone()),
            )
            .large_body(Method::POST, PATH)
    }
}

#[derive(Debug, Deserialize)]
struct UploadQuery {
    repository: String,
}

/// The `attributes` part, as the upload form builds it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attributes {
    #[serde(default)]
    fields: Map<String, Value>,
    #[serde(default)]
    assets: Vec<AssetAttributes>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetAttributes {
    #[serde(default)]
    fields: Map<String, Value>,
    #[serde(default)]
    sha256: Option<String>,
}

#[derive(Serialize)]
struct UploadResult {
    component: ComponentView,
    assets: Vec<AssetItem>,
    replaced: Vec<String>,
}

/// What went wrong inside the multipart stream while the file was being published. The hosted
/// pipeline reports any broken body in the same words, so the cause is kept on the side.
#[derive(Debug, Clone, Copy)]
enum Fault {
    TooLarge,
    TimedOut,
    Broken,
}

impl Fault {
    /// The multipart limits, and the limits and timeouts of the layers around the body, which
    /// multer wraps in `StreamReadFailed`.
    fn of(error: &multer::Error) -> Self {
        match error {
            multer::Error::FieldSizeExceeded { .. } | multer::Error::StreamSizeExceeded { .. } => {
                Self::TooLarge
            }
            other => match ApiError::from_body_error(other).status() {
                StatusCode::PAYLOAD_TOO_LARGE => Self::TooLarge,
                StatusCode::REQUEST_TIMEOUT => Self::TimedOut,
                _ => Self::Broken,
            },
        }
    }
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "repository_not_found",
        "No such repository",
    )
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_input", message)
}

fn too_large(what: &str, limit: u64) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        format!("The {what} is larger than the {limit} byte limit"),
    )
}

fn timed_out() -> ApiError {
    ApiError::new(
        StatusCode::REQUEST_TIMEOUT,
        "request_timeout",
        "The upload stalled and was not received in time",
    )
}

fn from_multer(error: &multer::Error, what: &str, limit: u64) -> ApiError {
    match Fault::of(error) {
        Fault::TooLarge => too_large(what, limit),
        Fault::TimedOut => timed_out(),
        Fault::Broken => invalid("The multipart body is malformed or was cut off"),
    }
}

/// A format's own refusal, in the vocabulary of this endpoint.
fn from_format(error: &FormatError) -> ApiError {
    match error {
        FormatError::BadRequest(message) => invalid(message.clone()),
        other => ApiError::new(other.status(), other.code(), other.public_message()),
    }
}

async fn upload(
    State(state): State<UploadState>,
    RequestPrincipal(principal): RequestPrincipal,
    RequestClientIp(ip): RequestClientIp,
    ApiQuery(query): ApiQuery<UploadQuery>,
    request: Request,
) -> Response {
    match run(&state, principal, ip, &query.repository, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

/// The repository, when the caller may see it and a browser can publish to it. A repository the
/// caller may not browse is as absent as one that does not exist.
async fn target(
    state: &UploadState,
    principal: &Principal,
    raw_name: &str,
) -> Result<Repository, ApiError> {
    let deps = &state.deps;
    let name = RepoName::parse(raw_name).map_err(|_| not_found())?;
    let repository = deps
        .repositories
        .get_by_name(&name)
        .await?
        .ok_or_else(not_found)?;
    let allowed = if deps
        .rbac
        .is_admin(principal)
        .await
        .map_err(ApiError::from)?
    {
        true
    } else {
        let resource = ResourceRef::for_repository(&repository, "");
        matches!(
            deps.rbac
                .check(principal, Action::Browse, &resource)
                .await
                .map_err(ApiError::from)?,
            Decision::Allow
        )
    };
    if !allowed {
        return Err(not_found());
    }
    if repository.repo_type != RepoType::Hosted {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "repository_not_hosted",
            "Only hosted repositories take uploads",
        ));
    }
    let uploadable = deps
        .engine
        .registry()
        .get(repository.format)
        .is_some_and(|handler| handler.upload_form().is_some());
    if !uploadable {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "unsupported_for_format",
            "This format cannot be uploaded from the browser; use its client",
        ));
    }
    Ok(repository)
}

/// Every byte but an unreserved one and `/` as `%XX`: the head carries the path as received.
pub(super) fn encode_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn build_head(
    state: &UploadState,
    principal: Principal,
    ip: Option<std::net::IpAddr>,
    headers: &HeaderMap,
    path: &str,
    content_type: Option<&str>,
) -> Result<RequestHead, ApiError> {
    let base =
        super::public_url::base(state.deps.base_url.as_ref(), state.fallback_scheme, headers)?;
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    // Only the type of the file travels on: the multipart request's own length and encoding
    // describe the whole body, not the file.
    let mut forwarded = HeaderMap::new();
    if let Some(value) = content_type.and_then(|text| HeaderValue::from_str(text).ok()) {
        forwarded.insert(CONTENT_TYPE, value);
    }
    Ok(
        RequestHead::new(Method::PUT, encode_path(path), principal, base)
            .with_headers(forwarded)
            .with_client(ClientInfo {
                ip,
                user_agent,
                request_id: current_request_id().map(|id| id.as_str().to_owned()),
                ..ClientInfo::default()
            }),
    )
}

type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// The request body as multer reads it: refuses to go on once more than [`PRE_FILE_MAX_BYTES`]
/// were read while the file part has not begun (`reading_file`). The chunk that crosses the
/// line is let through, so the bound is the limit plus one transport chunk.
fn before_the_file(
    body: Body,
    reading_file: Arc<AtomicBool>,
) -> impl futures::Stream<Item = Result<axum::body::Bytes, BodyError>> {
    let seen = AtomicU64::new(0);
    body.into_data_stream().map(move |item| {
        let chunk = item.map_err(|error| Box::new(error) as BodyError)?;
        let before = seen.fetch_add(chunk.len() as u64, Ordering::AcqRel);
        if before > PRE_FILE_MAX_BYTES && !reading_file.load(Ordering::Acquire) {
            return Err(
                Box::new(io::Error::other("the upload has no file part in time")) as BodyError,
            );
        }
        Ok(chunk)
    })
}

/// The `attributes` part, which must come first.
async fn read_attributes(multipart: &mut Multipart<'_>) -> Result<Attributes, ApiError> {
    let field = multipart
        .next_field()
        .await
        .map_err(|error| from_multer(&error, "attributes part", ATTRIBUTES_MAX_BYTES))?
        .ok_or_else(|| invalid("The upload has no parts"))?;
    if field.name() != Some(ATTRIBUTES) {
        return Err(invalid("Send the attributes part before the file part"));
    }
    let bytes = field
        .bytes()
        .await
        .map_err(|error| from_multer(&error, "attributes part", ATTRIBUTES_MAX_BYTES))?;
    let attributes: Attributes = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("The attributes part is not the JSON the upload form builds"))?;
    if attributes.assets.len() > 1 {
        return Err(invalid(
            "Only one file per upload is accepted: describe at most one asset",
        ));
    }
    if attributes.assets.iter().any(|asset| asset.sha256.is_some()) {
        return Err(invalid(
            "A declared sha256 cannot be checked yet: leave it out",
        ));
    }
    Ok(attributes)
}

async fn run(
    state: &UploadState,
    principal: Principal,
    ip: Option<std::net::IpAddr>,
    repository_name: &str,
    request: Request,
) -> Result<Response, ApiError> {
    let deps = &state.deps;
    if principal.is_anonymous() {
        return Err(ApiError::unauthenticated());
    }
    let repository = target(state, &principal, repository_name).await?;
    let handler = deps
        .engine
        .registry()
        .get(repository.format)
        .cloned()
        .ok_or_else(|| ApiError::internal("no handler is registered for the repository format"))?;
    let (parts, body) = request.into_parts();
    let boundary = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| multer::parse_boundary(value).ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Send multipart/form-data",
            )
        })?;
    let max = deps.max_file_bytes;
    let constraints = Constraints::new()
        .allowed_fields(vec![ATTRIBUTES, FILE])
        .size_limit(
            SizeLimit::new()
                .whole_stream(max.saturating_add(MULTIPART_OVERHEAD))
                .for_field(ATTRIBUTES, ATTRIBUTES_MAX_BYTES)
                .for_field(FILE, max),
        );
    let reading_file = Arc::new(AtomicBool::new(false));
    let mut multipart = Multipart::with_constraints(
        before_the_file(body, Arc::clone(&reading_file)),
        boundary,
        constraints,
    );

    let attributes = read_attributes(&mut multipart).await?;
    let file = multipart
        .next_field()
        .await
        .map_err(|error| from_multer(&error, "file", max))?
        .ok_or_else(|| invalid("The upload has no file part"))?;
    if file.name() != Some(FILE) {
        return Err(invalid("The second part must be the file"));
    }
    reading_file.store(true, Ordering::Release);
    let file_name = file.file_name().unwrap_or_default().to_owned();
    let content_type = file.content_type().map(ToString::to_string);
    let no_fields = Map::new();
    let asset_fields = attributes
        .assets
        .first()
        .map_or(&no_fields, |asset| &asset.fields);
    let path = handler
        .upload_path(&UploadInput {
            component: &attributes.fields,
            asset: asset_fields,
            file_name: &file_name,
        })
        .map_err(|error| from_format(&error))?;

    let head = build_head(
        state,
        principal,
        ip,
        &parts.headers,
        &path,
        content_type.as_deref(),
    )?;
    let fault = Arc::new(Mutex::new(None));
    let recorder = Arc::clone(&fault);
    let stream = file.map(move |item| {
        item.map_err(|error| {
            *recorder.lock().unwrap_or_else(PoisonError::into_inner) = Some(Fault::of(&error));
            io::Error::other("multipart stream failed")
        })
    });
    let response = deps
        .engine
        .serve(
            Arc::new(repository.clone()),
            head,
            Body::from_stream(stream),
        )
        .await;
    let status = response.status();
    if !status.is_success() {
        let cause = *fault.lock().unwrap_or_else(PoisonError::into_inner);
        return Err(refusal(response, cause, max).await);
    }
    // The file is committed once multer sees its closing delimiter, so what follows cannot undo
    // it. A second part is refused in words that say so; a body that is cut off or ragged after
    // the delimiter changes nothing: the file is in, and the caller gets the result.
    if let Ok(Some(_)) = multipart.next_field().await {
        return Err(invalid(format!(
            "Only one file per upload is accepted; {path} was published"
        )));
    }
    let replaced = if status == StatusCode::OK {
        vec![path.clone()]
    } else {
        Vec::new()
    };
    result(state, &repository, &parts.headers, &path, replaced).await
}

/// The engine's refusal as this endpoint's error: its status and its client-safe text, with the
/// contract's code for that status, unless the multipart stream itself failed, which the engine
/// can only call a bad body. A format renders its own errors (Maven answers in plain text), so
/// the status decides the code and the first line of the body is the message.
async fn refusal(response: Response, cause: Option<Fault>, limit: u64) -> ApiError {
    match cause {
        Some(Fault::TooLarge) => return too_large("file", limit),
        Some(Fault::TimedOut) => return timed_out(),
        Some(Fault::Broken) => return invalid("The upload was cut off or malformed"),
        None => {}
    }
    let status = response.status();
    let bytes = to_bytes(response.into_body(), ENGINE_ERROR_BYTES)
        .await
        .unwrap_or_default();
    let message = String::from_utf8_lossy(&bytes)
        .lines()
        .next()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('{'))
        .map_or_else(
            || "The repository refused the upload".to_owned(),
            str::to_owned,
        );
    let code = match status {
        StatusCode::BAD_REQUEST => "invalid_input",
        StatusCode::UNAUTHORIZED => "unauthenticated",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::CONFLICT => "write_policy_violation",
        StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
        StatusCode::TOO_MANY_REQUESTS => "too_many_requests",
        StatusCode::INSUFFICIENT_STORAGE => "quota_exceeded",
        _ => "upload_failed",
    };
    ApiError::new(status, code, message)
}

/// The published file, its component and the `201`.
async fn result(
    state: &UploadState,
    repository: &Repository,
    headers: &HeaderMap,
    path: &str,
    replaced: Vec<String>,
) -> Result<Response, ApiError> {
    let deps = &state.deps;
    let missing = || ApiError::internal("the published file is not in the catalogue");
    let asset = deps
        .assets
        .get_by_path(repository.id, path)
        .await?
        .ok_or_else(missing)?;
    let component_id = asset.component_id.ok_or_else(missing)?;
    let component = deps
        .components
        .get(component_id)
        .await?
        .ok_or_else(missing)?;
    let stats = deps
        .components
        .component_stats(&[component.id])
        .await?
        .remove(&component.id)
        .unwrap_or_default();
    let origin = super::public_url::origin(deps.base_url.as_ref(), state.fallback_scheme, headers)?;
    let location = format!("/api/v1/components/{}", component.id);
    let body = UploadResult {
        component: component_view(repository, component, stats),
        assets: vec![asset_item(repository, &origin, asset)],
        replaced,
    };
    let mut response = (StatusCode::CREATED, axum::Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

#[cfg(test)]
mod tests;
