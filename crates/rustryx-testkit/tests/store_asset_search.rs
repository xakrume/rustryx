//! `MemStore`: assets of several repositories, filtered and paged.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

use rustryx_core::StoreError;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    AssetFilter, AssetOrder, AssetRepo, Keyword, PageRequest, RepositoryRepo, TextMatch,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{new_asset, repository};

async fn seeded() -> (MemStore, Vec<RepositoryId>) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let mut ids = Vec::new();
    for name in ["one", "two", "three"] {
        let hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
        RepositoryRepo::create(&store, &hosted).await.unwrap();
        for path in ["a", "a/b", "a_b"] {
            let content = format!("{name}{path}");
            let new = new_asset(hosted.id, path, content.as_bytes());
            store.publish(&new).await.unwrap();
        }
        ids.push(hosted.id);
    }
    (store, ids)
}

#[tokio::test]
async fn pages_follow_path_and_repository_in_both_directions() {
    let (store, ids) = seeded().await;
    let filter = AssetFilter {
        repositories: ids[..2].to_vec(),
        ..AssetFilter::default()
    };
    let mut expected: Vec<_> = ["a", "a/b", "a_b"]
        .iter()
        .flat_map(|path| ids[..2].iter().map(|id| ((*path).to_owned(), *id)))
        .collect();
    expected.sort();
    for order in [AssetOrder::Path, AssetOrder::PathDescending] {
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let request = PageRequest { limit: 1, after };
            let page = store.search(&filter, order, &request).await.unwrap();
            seen.extend(page.items.into_iter().map(|a| (a.path, a.repository_id)));
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(seen, expected, "{order:?}");
        expected.reverse();
    }
}

#[tokio::test]
async fn no_repository_matches_nothing_and_a_bad_token_is_still_refused() {
    let (store, ids) = seeded().await;
    let nothing = AssetFilter::default();
    let page = store
        .search(&nothing, AssetOrder::Path, &PageRequest::default())
        .await
        .unwrap();
    assert!(page.items.is_empty() && page.next.is_none());
    let forged = PageRequest {
        limit: 10,
        after: Some("garbage".to_owned()),
    };
    let refused = store.search(&nothing, AssetOrder::Path, &forged).await;
    assert!(matches!(refused, Err(StoreError::Invalid(ref text)) if text == "invalid page token"));

    let filter = AssetFilter {
        repositories: ids,
        path: Some(TextMatch::Prefix("a_".to_owned())),
        keywords: vec![Keyword::Contains("A_B".to_owned())],
        ..AssetFilter::default()
    };
    let page = store
        .search(&filter, AssetOrder::Path, &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 3, "`_` is a character, not a wildcard");
}
