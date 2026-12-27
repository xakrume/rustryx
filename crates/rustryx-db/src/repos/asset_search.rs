//! `AssetRepo::search` on `PostgreSQL`: one parameterized `SELECT` over the repositories the
//! caller names.

use rustryx_core::StoreError;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::Asset;
use rustryx_core::ports::asset_search::words;
use rustryx_core::ports::{AssetFilter, AssetOrder, Keyword, Page, PageRequest, TextMatch};
use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::common::escape_like;
use super::rows::{AssetRow, asset_select};
use crate::cursor;
use crate::error::map_err;

/// What a keyword is looked for in. `assets.path` is `COLLATE "C"`, which would win for the
/// joined text and fold only ASCII letters, hence the explicit database default.
const TEXT: &str =
    "lower(concat_ws(' ', c.group_id, c.name, c.version, a.path) COLLATE \"default\")";

/// The page of the assets that match, by `(path, repository)`.
///
/// One repository without text criteria is answered from the index on `(repository_id, path)`,
/// a component from `ix_assets_component`. Keywords (a substring of a joined text) and
/// checksums have no index: they read every asset of the named repositories.
pub(super) async fn search(
    pool: &PgPool,
    filter: &AssetFilter,
    order: AssetOrder,
    page: &PageRequest,
) -> Result<Page<Asset>, StoreError> {
    let kind = kind(order);
    // Read first: a malformed token is refused also when there is nothing to search.
    let after = page
        .after
        .as_deref()
        .map(|token| position(kind, token))
        .transpose()?;
    if filter.repositories.is_empty() {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    }
    let (limit, fetch) = cursor::fetch_limit(page);
    let rows = select(filter, order, after, fetch)
        .build_query_as::<AssetRow>()
        .fetch_all(pool)
        .await
        .map_err(|e| map_err("search assets", e))?;
    let items = rows
        .into_iter()
        .map(AssetRow::into_asset)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cursor::finish(items, limit, kind, key))
}

/// What a token holds of a row.
fn key(asset: &Asset) -> String {
    format!("{}:{}", asset.repository_id, asset.path)
}

/// The token that continues a search behind `asset`: the one a page ending with it carries.
pub(super) fn position_of(order: AssetOrder, asset: &Asset) -> String {
    cursor::encode(kind(order), &key(asset))
}

/// The token kind, one per direction: a position read in the other direction would skip rows.
const fn kind(order: AssetOrder) -> &'static str {
    match order {
        AssetOrder::Path => "asset-path",
        AssetOrder::PathDescending => "asset-path-desc",
    }
}

/// The `(path, repository)` a token stands for.
fn position(kind: &str, token: &str) -> Result<(String, Uuid), StoreError> {
    let key = cursor::decode(kind, token)?;
    let (repository, path) = key.split_once(':').ok_or_else(cursor::invalid_token)?;
    let repository = Uuid::parse_str(repository).map_err(|_| cursor::invalid_token())?;
    // PostgreSQL text cannot hold NUL; a forged token must not become a server error.
    if path.contains('\0') {
        return Err(cursor::invalid_token());
    }
    Ok((path.to_owned(), repository))
}

fn select(
    filter: &AssetFilter,
    order: AssetOrder,
    after: Option<(String, Uuid)>,
    fetch: i64,
) -> QueryBuilder<Postgres> {
    let mut builder = QueryBuilder::<Postgres>::new(asset_select!());
    if needs_component(filter) {
        builder.push("LEFT JOIN components c ON c.id = a.component_id ");
    }
    push_repositories(&mut builder, &filter.repositories);
    if let Some(id) = filter.component_id {
        builder
            .push(" AND a.component_id = ")
            .push_bind(id.as_uuid());
    }
    push_text(&mut builder, "a.path", filter.path.as_ref());
    push_text(&mut builder, "c.group_id", filter.group.as_ref());
    push_text(&mut builder, "c.name", filter.name.as_ref());
    push_text(&mut builder, "c.version", filter.version.as_ref());
    push_checksums(&mut builder, filter);
    for keyword in &filter.keywords {
        push_keyword(&mut builder, keyword);
    }
    push_keyset(&mut builder, order, after);
    builder.push_bind(fetch);
    builder
}

fn push_checksums(builder: &mut QueryBuilder<Postgres>, filter: &AssetFilter) {
    for (column, sum) in [
        ("b.sha256", &filter.sha256),
        ("b.sha1", &filter.sha1),
        ("b.md5", &filter.md5),
    ] {
        if let Some(sum) = sum {
            builder
                .push(" AND ")
                .push(column)
                .push(" = ")
                .push_bind(sum.clone());
        }
    }
}

/// The rows after the position, the order and `LIMIT`, whose value the caller binds.
fn push_keyset(
    builder: &mut QueryBuilder<Postgres>,
    order: AssetOrder,
    after: Option<(String, Uuid)>,
) {
    let (comparison, tail) = match order {
        AssetOrder::Path => (" > (", " ORDER BY a.path, a.repository_id LIMIT "),
        AssetOrder::PathDescending => {
            (" < (", " ORDER BY a.path DESC, a.repository_id DESC LIMIT ")
        }
    };
    if let Some((path, repository)) = after {
        builder
            .push(" AND (a.path, a.repository_id)")
            .push(comparison)
            .push_bind(path)
            .push(", ")
            .push_bind(repository)
            .push(")");
    }
    builder.push(tail);
}

fn needs_component(filter: &AssetFilter) -> bool {
    filter.group.is_some()
        || filter.name.is_some()
        || filter.version.is_some()
        || !filter.keywords.is_empty()
}

/// One repository is an equality, so the index on `(repository_id, path)` also gives the order.
fn push_repositories(builder: &mut QueryBuilder<Postgres>, repositories: &[RepositoryId]) {
    builder.push("WHERE a.repository_id = ");
    if let [only] = repositories {
        builder.push_bind(only.as_uuid());
    } else {
        let ids: Vec<Uuid> = repositories.iter().map(RepositoryId::as_uuid).collect();
        builder.push("ANY(").push_bind(ids).push(")");
    }
}

/// `column` is one of the literals of [`select`], never input.
fn push_text(
    builder: &mut QueryBuilder<Postgres>,
    column: &'static str,
    wanted: Option<&TextMatch>,
) {
    let Some(wanted) = wanted else { return };
    builder.push(" AND ").push(column);
    match wanted {
        TextMatch::Exact(value) => {
            builder.push(" = ").push_bind(value.clone());
        }
        TextMatch::Prefix(prefix) => {
            builder
                .push(" LIKE ")
                .push_bind(format!("{}%", escape_like(prefix)))
                .push(" ESCAPE '\\'");
        }
    }
}

fn push_keyword(builder: &mut QueryBuilder<Postgres>, keyword: &Keyword) {
    match keyword {
        Keyword::Contains(term) => {
            builder
                .push(" AND ")
                .push(TEXT)
                .push(" LIKE ")
                .push_bind(format!("%{}%", escape_like(&term.to_lowercase())));
        }
        Keyword::WordPrefix(term) => {
            builder
                .push(" AND ' ' || regexp_replace(")
                .push(TEXT)
                .push(", '[^[:alnum:]]+', ' ', 'g') LIKE ")
                .push_bind(format!("% {}%", escape_like(&words(term))));
        }
    }
    builder.push(" ESCAPE '\\'");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sql(filter: &AssetFilter, order: AssetOrder) -> String {
        select(filter, order, None, 11).sql().as_str().to_owned()
    }

    #[test]
    fn user_text_is_bound_and_never_part_of_the_statement() {
        let hostile = "x' OR 1=1 --";
        let filter = AssetFilter {
            repositories: vec![RepositoryId::generate()],
            path: Some(TextMatch::Prefix(hostile.into())),
            name: Some(TextMatch::Exact(hostile.into())),
            sha1: Some(hostile.into()),
            keywords: vec![
                Keyword::Contains(hostile.into()),
                Keyword::WordPrefix(hostile.into()),
            ],
            ..AssetFilter::default()
        };
        let sql = sql(&filter, AssetOrder::Path);
        assert!(!sql.contains("OR 1=1"), "{sql}");
        assert!(sql.contains("LEFT JOIN components"), "{sql}");
    }

    #[test]
    fn a_plain_listing_of_one_repository_can_use_the_path_index() {
        let filter = AssetFilter {
            repositories: vec![RepositoryId::generate()],
            ..AssetFilter::default()
        };
        let sql = sql(&filter, AssetOrder::PathDescending);
        assert!(sql.contains("WHERE a.repository_id = $1"), "{sql}");
        assert!(!sql.contains("components"), "{sql}");
        assert!(
            sql.contains("ORDER BY a.path DESC, a.repository_id DESC"),
            "{sql}"
        );
    }

    #[test]
    fn a_token_is_bound_to_the_direction_and_a_forged_one_is_refused() {
        let repository = RepositoryId::generate();
        let token = cursor::encode("asset-path", &format!("{repository}:a:b"));
        assert_eq!(
            position("asset-path", &token).unwrap(),
            ("a:b".to_owned(), repository.as_uuid())
        );
        assert!(position("asset-path-desc", &token).is_err());
        for key in ["no-uuid:a", "a", &format!("{repository}:a\0b")] {
            let forged = cursor::encode("asset-path", key);
            assert!(position("asset-path", &forged).is_err(), "{key:?}");
        }
    }
}
