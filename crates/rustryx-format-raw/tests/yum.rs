//! Yum repositories (format `rpm`) as a proxy and as a group, through the real engine.
//!
//! Every test walks a repository as `dnf` does: `repomd.xml`, the metadata it names, then the
//! packages the primary index names. A file that is missing or changed on the way fails the walk.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::duration_suboptimal_units,
    reason = "test scenarios read best as straight-line code"
)]

mod support;
mod yum_fixture;

use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use rustryx_core::identity::Principal;
use rustryx_core::model::{GroupConfig, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{AssetRepo, ComponentRepo};
use rustryx_format_core::testing::Reply;
use rustryx_format_raw::rpm_index;
use rustryx_testkit::fixtures;
use support::{World, body_bytes, header_of, principal};
use yum_fixture::{REPOMD, YumFile, YumRepo, yum_repo};

/// Longer than both the metadata and the content freshness of a fixture proxy.
const PAST_EVERY_TTL: Duration = Duration::from_secs(2 * 3600);

/// A proxy whose upstream is `https://upstream.example.test/<name>/`, so that two proxies of one
/// test do not share upstream paths.
async fn yum_proxy(world: &World, name: &str) -> Arc<Repository> {
    let mut repository = fixtures::repository(name, RepoFormat::Rpm, RepoType::Proxy);
    let remote_url = format!("https://upstream.example.test/{name}/");
    repository.proxy.as_mut().unwrap().remote_url = remote_url;
    world.add(repository).await
}

async fn yum_hosted(world: &World, name: &str) -> Arc<Repository> {
    world
        .add(fixtures::repository(
            name,
            RepoFormat::Rpm,
            RepoType::Hosted,
        ))
        .await
}

async fn yum_group(world: &World, name: &str, members: &[&Arc<Repository>]) -> Arc<Repository> {
    let mut repository = fixtures::repository(name, RepoFormat::Rpm, RepoType::Group);
    repository.group = Some(GroupConfig {
        members: members.iter().map(|member| member.name.clone()).collect(),
    });
    world.add(repository).await
}

/// Puts every file of `content` on the upstream of the proxy `name`.
fn publish_upstream(world: &World, name: &str, content: &YumRepo) {
    for (path, body) in &content.files {
        world
            .upstream
            .route(&format!("/{name}/{path}"), vec![Reply::ok(body.clone())]);
    }
}

/// The reader of a test, with `read` and `browse` on `repositories`.
fn reader(world: &World, repositories: &[&Arc<Repository>]) -> Principal {
    world.grant_read("reader", repositories);
    principal("reader")
}

/// What a walk downloaded, in order, and the `X-Rustryx-Cache` value of every answer.
struct Walk {
    files: Vec<YumFile>,
    cache: Vec<Option<String>>,
}

impl Walk {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            cache: Vec::new(),
        }
    }

    async fn fetch(
        &mut self,
        world: &World,
        repo: &Arc<Repository>,
        path: &str,
        who: &Principal,
    ) -> Vec<u8> {
        let response = world.get(repo, path, who).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        self.cache
            .push(header_of(&response, "x-rustryx-cache").map(str::to_owned));
        let body = body_bytes(response).await.to_vec();
        world.settle().await;
        self.files.push((path.to_owned(), body.clone()));
        body
    }
}

/// Reads the repository from `repomd.xml` down to the packages.
async fn walk(world: &World, repo: &Arc<Repository>, who: &Principal) -> Walk {
    let mut walk = Walk::new();
    let repomd = walk.fetch(world, repo, REPOMD, who).await;
    let metadata = rpm_index::metadata_paths(std::str::from_utf8(&repomd).unwrap()).unwrap();
    let primary_path = rpm_index::primary_path(&metadata).unwrap().to_owned();
    let mut packages = Vec::new();
    for path in &metadata {
        let body = walk.fetch(world, repo, path, who).await;
        if *path == primary_path {
            let xml = String::from_utf8(rpm_index::inflate(&body).unwrap()).unwrap();
            packages = rpm_index::package_paths(&xml).unwrap();
        }
    }
    assert_eq!(packages.len(), 1, "the fixture holds one package");
    for path in &packages {
        walk.fetch(world, repo, path, who).await;
    }
    walk
}

#[tokio::test]
async fn a_yum_proxy_serves_metadata_and_package_and_then_the_cache() {
    let world = World::new();
    let proxy = yum_proxy(&world, "el9").await;
    // `+` and `~` are ordinary in package file names and must survive to the upstream.
    let content = yum_repo("libdemo++", "1.0~rc1");
    publish_upstream(&world, "el9", &content);
    let reader = reader(&world, &[&proxy]);

    for expected in ["MISS", "HIT"] {
        let seen = walk(&world, &proxy, &reader).await;
        assert_eq!(seen.files, content.files, "{expected}: byte for byte");
        assert!(
            seen.cache
                .iter()
                .all(|cache| cache.as_deref() == Some(expected)),
            "{expected}: {:?}",
            seen.cache
        );
    }
    for (path, _) in &content.files {
        assert_eq!(
            world.upstream.calls_for(&format!("/el9/{path}")),
            1,
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_yum_proxy_records_the_package_as_a_component_and_not_the_metadata() {
    let world = World::new();
    let proxy = yum_proxy(&world, "el9").await;
    let content = yum_repo("libdemo++", "1.0~rc1");
    publish_upstream(&world, "el9", &content);
    let reader = reader(&world, &[&proxy]);
    walk(&world, &proxy, &reader).await;

    for (path, _) in &content.files {
        let asset = AssetRepo::get_by_path(&world.store, proxy.id, path)
            .await
            .unwrap()
            .unwrap();
        if *path != content.package_path {
            assert!(asset.component_id.is_none(), "{path} is not a package");
            continue;
        }
        let component = ComponentRepo::get(&world.store, asset.component_id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(component.format, RepoFormat::Rpm);
        assert_eq!(component.name, "libdemo++");
        assert_eq!(component.version.as_deref(), Some("1.0~rc1-1"));
        assert_eq!(component.group_id.as_deref(), Some("noarch"));
    }
}

#[tokio::test]
async fn a_yum_proxy_follows_new_upstream_metadata_once_the_copy_expired() {
    let world = World::new();
    let proxy = yum_proxy(&world, "el9").await;
    let reader = reader(&world, &[&proxy]);
    let old = yum_repo("demo", "1.0");
    publish_upstream(&world, "el9", &old);
    assert_eq!(walk(&world, &proxy, &reader).await.files, old.files);

    let new = yum_repo("demo", "2.0");
    publish_upstream(&world, "el9", &new);
    world.clock.advance(PAST_EVERY_TTL);
    assert_eq!(walk(&world, &proxy, &reader).await.files, new.files);
}

#[tokio::test]
async fn a_yum_proxy_serves_stale_metadata_when_the_upstream_fails() {
    let world = World::new();
    let proxy = yum_proxy(&world, "el9").await;
    let reader = reader(&world, &[&proxy]);
    let content = yum_repo("demo", "1.0");
    publish_upstream(&world, "el9", &content);
    walk(&world, &proxy, &reader).await;

    for (path, _) in &content.files {
        world
            .upstream
            .route(&format!("/el9/{path}"), vec![Reply::status(500)]);
    }
    world.clock.advance(PAST_EVERY_TTL);
    let seen = walk(&world, &proxy, &reader).await;
    assert_eq!(seen.files, content.files);
    assert!(
        seen.cache
            .iter()
            .all(|cache| cache.as_deref() == Some("STALE")),
        "{:?}",
        seen.cache
    );
}

#[tokio::test]
async fn a_yum_group_serves_metadata_and_package_of_a_proxy_behind_a_hosted_member() {
    let world = World::new();
    let hosted = yum_hosted(&world, "local").await;
    let proxy = yum_proxy(&world, "el9").await;
    let group = yum_group(&world, "all", &[&hosted, &proxy]).await;
    let content = yum_repo("libdemo++", "1.0~rc1");
    publish_upstream(&world, "el9", &content);
    world
        .seed(&hosted, "Packages/own-1.0-1.noarch.rpm", b"own package")
        .await;
    let reader = reader(&world, &[&group, &hosted, &proxy]);

    for round in ["first", "second"] {
        let seen = walk(&world, &group, &reader).await;
        assert_eq!(seen.files, content.files, "{round} walk");
    }
    for (path, _) in &content.files {
        assert_eq!(
            world.upstream.calls_for(&format!("/el9/{path}")),
            1,
            "{path}: the second walk came from the cache of the member"
        );
    }
    let own = world
        .get(&group, "Packages/own-1.0-1.noarch.rpm", &reader)
        .await;
    assert_eq!(own.status(), StatusCode::OK);
    assert_eq!(&body_bytes(own).await[..], b"own package");
}

/// The group takes the first hit for each path independently. In this fixture the first
/// member serves all the requested metadata paths, so its index wins without a merge.
#[tokio::test]
async fn a_yum_group_serves_the_metadata_of_the_first_member_without_a_merge() {
    let world = World::new();
    let first = yum_proxy(&world, "first").await;
    let second = yum_proxy(&world, "second").await;
    let alpha = yum_repo("alpha", "1.0");
    let beta = yum_repo("beta", "1.0");
    publish_upstream(&world, "first", &alpha);
    publish_upstream(&world, "second", &beta);
    let group = yum_group(&world, "all", &[&first, &second]).await;
    let reversed = yum_group(&world, "reversed", &[&second, &first]).await;
    let reader = reader(&world, &[&group, &reversed, &first, &second]);

    assert_eq!(walk(&world, &group, &reader).await.files, alpha.files);
    assert_eq!(walk(&world, &reversed, &reader).await.files, beta.files);

    // A package of the second member is served by its path, although no index names it.
    let unlisted = world.get(&group, &beta.package_path, &reader).await;
    assert_eq!(unlisted.status(), StatusCode::OK);
    assert_eq!(body_bytes(unlisted).await.to_vec(), beta.package);
}

#[tokio::test]
async fn a_yum_group_goes_on_to_the_next_member_when_the_first_upstream_fails() {
    let world = World::new();
    let broken = yum_proxy(&world, "broken").await;
    let healthy = yum_proxy(&world, "healthy").await;
    let group = yum_group(&world, "all", &[&broken, &healthy]).await;
    let content = yum_repo("demo", "1.0");
    publish_upstream(&world, "healthy", &content);
    world
        .upstream
        .route(&format!("/broken/{REPOMD}"), vec![Reply::status(500)]);
    let reader = reader(&world, &[&group, &broken, &healthy]);

    let repomd = world.get(&group, REPOMD, &reader).await;
    assert_eq!(repomd.status(), StatusCode::OK);
    assert_eq!(header_of(&repomd, "x-rustryx-group-skipped"), Some("1"));
    drop(body_bytes(repomd).await);
    world.settle().await;
    assert_eq!(walk(&world, &group, &reader).await.files, content.files);
}

#[tokio::test]
async fn must_not_leak_a_yum_member_the_caller_may_not_read() {
    let world = World::new();
    let closed = yum_proxy(&world, "closed").await;
    let open = yum_proxy(&world, "open").await;
    let group = yum_group(&world, "all", &[&closed, &open]).await;
    let secret = yum_repo("secret", "1.0");
    let public = yum_repo("public", "1.0");
    publish_upstream(&world, "closed", &secret);
    publish_upstream(&world, "open", &public);
    let reader = reader(&world, &[&group, &open]);

    assert_eq!(walk(&world, &group, &reader).await.files, public.files);
    let hidden = world.get(&group, &secret.package_path, &reader).await;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    assert!(
        !world
            .upstream
            .requests()
            .iter()
            .any(|request| request.path.starts_with("/closed/")),
        "the closed member was not asked"
    );
}
