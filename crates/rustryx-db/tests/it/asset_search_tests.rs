//! `AssetRepo::search`: scope, criteria, literal wildcards and the keyset over
//! `(path, repository)`.

use rustryx_core::StoreError;
use rustryx_core::ids::RepositoryId;
use rustryx_core::ports::{
    AssetFilter, AssetOrder, AssetRepo, ComponentRepo, Keyword, PageRequest, TextMatch,
};
use rustryx_db::PgStore;

use crate::fixtures::{blob, new_asset, new_component, publish, seed_repository};
use crate::support::TestDb;

fn scope(repositories: &[RepositoryId]) -> AssetFilter {
    AssetFilter {
        repositories: repositories.to_vec(),
        ..AssetFilter::default()
    }
}

async fn paths(store: &PgStore, filter: &AssetFilter) -> Vec<String> {
    store
        .assets
        .search(filter, AssetOrder::Path, &PageRequest::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|asset| asset.path)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn search_pages_over_the_named_repositories_only_in_both_directions() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let (bs, repo) = seed_repository(&store).await;
        for path in ["a", "a/b", "a_b", "Z"] {
            publish(&store, repo.id, bs.id, path).await;
        }
        ids.push(repo.id);
    }
    let filter = scope(&ids[..2]);
    let mut expected: Vec<_> = ["Z", "a", "a/b", "a_b"]
        .iter()
        .flat_map(|path| ids[..2].iter().map(|id| ((*path).to_owned(), *id)))
        .collect();
    expected.sort();
    for order in [AssetOrder::Path, AssetOrder::PathDescending] {
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let request = PageRequest { limit: 3, after };
            let page = store.assets.search(&filter, order, &request).await.unwrap();
            seen.extend(page.items.into_iter().map(|a| (a.path, a.repository_id)));
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(seen, expected, "{order:?}");
        expected.reverse();
    }
    assert!(paths(&store, &scope(&[])).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_position_of_an_asset_continues_the_search_behind_it() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let (bs, repo) = seed_repository(&store).await;
        for path in ["a", "a/b", "a_b", "Z"] {
            publish(&store, repo.id, bs.id, path).await;
        }
        ids.push(repo.id);
    }
    let filter = scope(&ids);
    for order in [AssetOrder::Path, AssetOrder::PathDescending] {
        let all = PageRequest::default();
        let rows = store
            .assets
            .search(&filter, order, &all)
            .await
            .unwrap()
            .items;
        let token = store.assets.search_position(order, &rows[3]).unwrap();
        // The same token the store hands out for a page that ends with that asset.
        let first = PageRequest {
            limit: 4,
            after: None,
        };
        let page = store.assets.search(&filter, order, &first).await.unwrap();
        assert_eq!(page.next.as_deref(), Some(token.as_str()), "{order:?}");
        let behind = PageRequest {
            limit: 100,
            after: Some(token),
        };
        let rest = store.assets.search(&filter, order, &behind).await.unwrap();
        let seen: Vec<_> = rest.items.iter().map(|asset| asset.id).collect();
        let expected: Vec<_> = rows[4..].iter().map(|asset| asset.id).collect();
        assert_eq!(seen, expected, "{order:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn search_matches_component_path_and_checksum() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    let component = store
        .components
        .find_or_create(&new_component(
            repo.id,
            Some("org.example"),
            "Guava",
            Some("1.0"),
        ))
        .await
        .unwrap();
    let record = blob(bs.id, 5);
    let sums = record.checksums.clone();
    let mut jar = new_asset(repo.id, "lib/a_1.jar", record);
    jar.component_id = Some(component.id);
    store.assets.publish(&jar).await.unwrap();
    publish(&store, repo.id, bs.id, "lib/ax1.jar").await;

    let exact = |text: &str| Some(TextMatch::Exact(text.to_owned()));
    let prefix = |text: &str| Some(TextMatch::Prefix(text.to_owned()));
    let contains = |text: &str| vec![Keyword::Contains(text.to_owned())];
    let begins = |text: &str| vec![Keyword::WordPrefix(text.to_owned())];
    let all = || scope(&[repo.id]);
    let jar = &["lib/a_1.jar"][..];
    let both = &["lib/a_1.jar", "lib/ax1.jar"][..];
    let none = &[][..];
    for (what, filter, expected) in [
        (
            "component",
            AssetFilter {
                component_id: Some(component.id),
                ..all()
            },
            jar,
        ),
        (
            "name",
            AssetFilter {
                name: exact("Guava"),
                ..all()
            },
            jar,
        ),
        (
            "name case",
            AssetFilter {
                name: exact("guava"),
                ..all()
            },
            none,
        ),
        (
            "group",
            AssetFilter {
                group: prefix("org."),
                ..all()
            },
            jar,
        ),
        (
            "version",
            AssetFilter {
                version: exact("1.0"),
                ..all()
            },
            jar,
        ),
        (
            "path",
            AssetFilter {
                path: exact("lib/ax1.jar"),
                ..all()
            },
            &both[1..],
        ),
        (
            "path prefix",
            AssetFilter {
                path: prefix("lib/a"),
                ..all()
            },
            both,
        ),
        (
            "literal prefix",
            AssetFilter {
                path: prefix("lib/a_"),
                ..all()
            },
            jar,
        ),
        (
            "sha256",
            AssetFilter {
                sha256: Some(sums.sha256),
                ..all()
            },
            jar,
        ),
        (
            "sha1",
            AssetFilter {
                sha1: Some(sums.sha1),
                ..all()
            },
            jar,
        ),
        (
            "md5",
            AssetFilter {
                md5: Some(sums.md5),
                ..all()
            },
            jar,
        ),
        (
            "keyword",
            AssetFilter {
                keywords: contains("GUAVA 1.0"),
                ..all()
            },
            jar,
        ),
        (
            "literal keyword",
            AssetFilter {
                keywords: contains("A_1"),
                ..all()
            },
            jar,
        ),
        (
            "percent",
            AssetFilter {
                keywords: contains("a%1"),
                ..all()
            },
            none,
        ),
        (
            "no component",
            AssetFilter {
                keywords: contains("AX1"),
                ..all()
            },
            &both[1..],
        ),
        (
            "word",
            AssetFilter {
                keywords: begins("GUA"),
                ..all()
            },
            jar,
        ),
        (
            "words",
            AssetFilter {
                keywords: begins("org.exa"),
                ..all()
            },
            jar,
        ),
        (
            "inside a word",
            AssetFilter {
                keywords: begins("uava"),
                ..all()
            },
            none,
        ),
        (
            "quote",
            AssetFilter {
                keywords: contains("' OR 1=1 --"),
                ..all()
            },
            none,
        ),
    ] {
        assert_eq!(paths(&store, &filter).await, expected, "{what}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_accept_a_forged_search_token() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    for path in ["a", "b"] {
        publish(&store, repo.id, bs.id, path).await;
    }
    let first = PageRequest {
        limit: 1,
        after: None,
    };
    let forward = store
        .assets
        .search(&scope(&[repo.id]), AssetOrder::Path, &first)
        .await
        .unwrap()
        .next
        .unwrap();
    for (order, token) in [
        (AssetOrder::Path, "not base64!!"),
        (AssetOrder::Path, ""),
        (AssetOrder::PathDescending, forward.as_str()),
    ] {
        for repositories in [&[repo.id][..], &[]] {
            let request = PageRequest {
                limit: 1,
                after: Some(token.to_owned()),
            };
            let refused = store
                .assets
                .search(&scope(repositories), order, &request)
                .await;
            assert!(
                matches!(refused, Err(StoreError::Invalid(ref m)) if m == "invalid page token"),
                "{token}: {refused:?}"
            );
        }
    }
}
