//! The rows of `GET /api/v1/repositories`: the filters, the order and the page.
//!
//! The blob store of a repository is one of its settings, which only an administrator sees. A
//! filter by it would tell the store of a repository to anyone who tries names, so for any other
//! caller the filter is refused, whatever its value and before a store is looked up.

use rustryx_api::ApiError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::Repository;

use super::{ListQuery, RepoApi, first_page, invalid_page_token};
use crate::wiring::visibility::require_admin;

/// The `blob_store` parameter, resolved.
enum StoreFilter {
    /// Not asked for.
    Any,
    /// The repositories of this store. `None`: no store has the name, so no repository matches.
    Only(Option<BlobStoreId>),
}

impl StoreFilter {
    async fn of(
        api: &RepoApi,
        principal: &Principal,
        name: Option<&str>,
    ) -> Result<Self, ApiError> {
        let Some(name) = name else {
            return Ok(Self::Any);
        };
        require_admin(api.views.rbac.as_ref(), principal).await?;
        let store = api.blob_stores.get_by_name(name).await?;
        Ok(Self::Only(store.map(|store| store.id)))
    }

    fn keeps(&self, repository: &Repository) -> bool {
        match self {
            Self::Any => true,
            Self::Only(store) => *store == Some(repository.blob_store_id),
        }
    }
}

/// The page of the list `query` asks for, out of the repositories the principal may browse.
///
/// # Errors
/// 401 or 403 for a `blob_store` filter of a caller who is no administrator, 400 for an unknown
/// `sort` and for a page token this list did not hand out.
pub(super) async fn visible(
    api: &RepoApi,
    principal: &Principal,
    query: &ListQuery,
) -> Result<(Vec<Repository>, Option<String>), ApiError> {
    let store = StoreFilter::of(api, principal, query.blob_store.as_deref()).await?;
    let mut rows = api.repositories.list().await?;
    rows.retain(|repository| store.keeps(repository) && matches_query(repository, query));
    let mut kept = Vec::new();
    for repository in rows {
        if api.views.may_browse(principal, &repository).await? {
            kept.push(repository);
        }
    }
    sort_rows(&mut kept, query.sort.as_deref())?;
    page(kept, query)
}

fn matches_query(repository: &Repository, query: &ListQuery) -> bool {
    if query
        .format
        .is_some_and(|format| repository.format != format)
        || query
            .repo_type
            .is_some_and(|kind| repository.repo_type != kind)
        || query
            .online
            .is_some_and(|online| repository.online != online)
    {
        return false;
    }
    query.q.as_ref().is_none_or(|needle| {
        repository
            .name
            .as_str()
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    })
}

fn sort_rows(rows: &mut [Repository], sort: Option<&str>) -> Result<(), ApiError> {
    match sort.unwrap_or("name") {
        "name" => rows.sort_by(|left, right| left.name.cmp(&right.name)),
        "-name" => rows.sort_by(|left, right| right.name.cmp(&left.name)),
        "created_at" => rows.sort_by_key(|repository| repository.created_at),
        "-created_at" => rows.sort_by_key(|repository| std::cmp::Reverse(repository.created_at)),
        _ => {
            return Err(ApiError::bad_request(
                "invalid_query",
                "sort must be name, -name, created_at or -created_at",
            ));
        }
    }
    Ok(())
}

fn page(
    mut rows: Vec<Repository>,
    query: &ListQuery,
) -> Result<(Vec<Repository>, Option<String>), ApiError> {
    let limit = usize::try_from(query.limit.unwrap_or(50).clamp(1, 1000)).unwrap_or(usize::MAX);
    if let Some(after) = query.after.as_deref() {
        let Some(position) = rows
            .iter()
            .position(|repository| repository.name.as_str() == after)
        else {
            return Err(invalid_page_token());
        };
        rows = rows.split_off(position.saturating_add(1));
    }
    Ok(first_page(rows, limit))
}
