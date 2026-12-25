//! `POST /api/v1/content-selectors/preview`: which stored files of a repository match.
//!
//! A file is judged as a download of it would be. The authorizer decides on the path and the
//! coordinate the format's `classify` reads from the request, so the preview asks the same
//! function instead of the component row, which knows neither extension nor classifier. A file no
//! request reaches under its stored path has no coordinate: a condition on one is then unknown
//! and does not match.
//!
//! A group repository stores no files of its own, so its preview is empty.

use axum::Json;
use axum::extract::State;
use http::{Method, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiJson, Authorized, RequestPrincipal};
use rustryx_core::identity::{Action, Principal};
use rustryx_core::ids::{AssetId, ComponentId};
use rustryx_core::model::{RepoFormat, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{Coordinate, Decision, PageRequest, ResourceRef};
use rustryx_format_core::{FormatRegistry, RequestHead};
use rustryx_rbac::{Program, SelectorEngine, SelectorInput, selector_path};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use super::expression;
use crate::wiring::catalog::CatalogApi;
use crate::wiring::component_upload::encode_path;

/// `maximum` and `default` of `limit` in `SelectorPreviewRequest`.
const MAX_HITS: usize = 10;

/// How much of a repository one preview reads.
#[derive(Debug, Clone, Copy)]
struct Budget {
    page: u32,
    files: usize,
}

const BUDGET: Budget = Budget {
    page: 500,
    files: 10_000,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviewBody {
    expression: String,
    repository: RepoName,
    #[serde(default = "max_hits")]
    limit: usize,
}

const fn max_hits() -> usize {
    MAX_HITS
}

#[derive(Debug, Serialize)]
struct Hit {
    asset_id: AssetId,
    path: String,
    component_id: Option<ComponentId>,
}

#[derive(Debug, Default)]
struct Hits {
    items: Vec<Hit>,
    truncated: bool,
}

pub(super) async fn preview(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiJson(body): ApiJson<PreviewBody>,
) -> Result<Json<Value>, ApiError> {
    expression::check_request(&body.expression)?;
    if !(1..=MAX_HITS).contains(&body.limit) {
        return Err(expression::invalid_field(
            "/limit",
            "out_of_range",
            "The limit must be between 1 and 10",
        ));
    }
    let repository = browsable(&api, &principal, &body.repository).await?;
    let (hits, errors) = match expression::compile(&body.expression) {
        Ok(program) => {
            let judge = Judge::new(&api.formats, &repository, &program)?;
            (scan(&api, &judge, body.limit, BUDGET).await?, Vec::new())
        }
        Err(error) => (Hits::default(), vec![expression::issue(&error)]),
    };
    Ok(Json(json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "items": hits.items,
        "truncated": hits.truncated,
    })))
}

/// The repository, or the same 404 whether it is missing or hidden from the caller.
async fn browsable(
    api: &CatalogApi,
    principal: &Principal,
    name: &RepoName,
) -> Result<Repository, ApiError> {
    let hidden = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "repository_not_found",
            "The repository was not found",
        )
    };
    let repository = api
        .repositories
        .get_by_name(name)
        .await?
        .ok_or_else(hidden)?;
    let resource = ResourceRef::for_repository(&repository, "");
    match api.rbac.check(principal, Action::Browse, &resource).await? {
        Decision::Allow => Ok(repository),
        Decision::Deny => Err(hidden()),
    }
}

/// Reads files in path order until one more than `limit` matched or the budget is spent.
async fn scan(
    api: &CatalogApi,
    judge: &Judge<'_>,
    limit: usize,
    budget: Budget,
) -> Result<Hits, ApiError> {
    let mut items = Vec::new();
    let mut read = 0;
    let mut after = None;
    loop {
        let request = PageRequest {
            limit: budget.page,
            after,
        };
        let page = api.assets.list(judge.repository.id, "", &request).await?;
        read += page.items.len();
        for asset in page.items {
            if !judge.matches(&asset.path) {
                continue;
            }
            if items.len() == limit {
                return Ok(Hits {
                    items,
                    truncated: true,
                });
            }
            items.push(Hit {
                asset_id: asset.id,
                path: asset.path,
                component_id: asset.component_id,
            });
        }
        if page.next.is_none() || read >= budget.files {
            return Ok(Hits {
                items,
                truncated: page.next.is_some(),
            });
        }
        after = page.next;
    }
}

/// Decides whether the selector covers a file of one repository.
struct Judge<'a> {
    formats: &'a FormatRegistry,
    repository: &'a Repository,
    program: &'a Program,
    /// A request needs one; no `classify` reads it.
    base_url: Url,
}

impl<'a> Judge<'a> {
    fn new(
        formats: &'a FormatRegistry,
        repository: &'a Repository,
        program: &'a Program,
    ) -> Result<Self, ApiError> {
        let base_url = Url::parse("http://localhost/")
            .map_err(|error| ApiError::internal(format!("preview base url: {error}")))?;
        Ok(Self {
            formats,
            repository,
            program,
            base_url,
        })
    }

    fn matches(&self, stored: &str) -> bool {
        let Some(path) = selector_path(stored) else {
            return false;
        };
        let coordinate = self.coordinate(stored);
        let input = SelectorInput {
            format: self.repository.format,
            path: &path,
            repository: self.repository.name.as_str(),
            coordinate: coordinate.as_ref(),
        };
        matches!(
            expression::engine().evaluate(self.program, &input),
            Ok(true)
        )
    }

    /// The coordinate a download of the file is authorized with. A request that resolves to
    /// another path is not a download of this file.
    fn coordinate(&self, stored: &str) -> Option<Coordinate> {
        let head = RequestHead::new(
            Method::GET,
            request_path(self.repository.format, stored),
            Principal::anonymous(),
            self.base_url.clone(),
        );
        self.formats
            .get(self.repository.format)
            .and_then(|handler| handler.classify(self.repository, &head).ok())
            .filter(|request| request.path.as_str() == stored)
            .and_then(|request| request.coordinate)
    }
}

/// The URL path of a stored file. The registry API lies below `v2/`, which its stored paths
/// leave out.
fn request_path(format: RepoFormat, stored: &str) -> String {
    let encoded = encode_path(stored);
    match format {
        RepoFormat::Docker | RepoFormat::Oci => format!("v2/{encoded}"),
        _ => encoded,
    }
}

#[cfg(test)]
mod tests;
