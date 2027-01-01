//! Yum repositories driven by real clients over HTTP: `curl` and `dnf`.
//!
//! Gated: these run only with `RUSTRYX_IT=1` and print `SKIP` otherwise. `dnf` runs in a
//! container. Its image is never pulled by the test: pull it once with
//! `docker pull almalinux:9`, or name another image that has `dnf` in `RUSTRYX_DNF_IMAGE`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::duration_suboptimal_units,
    reason = "test scenarios read best as straight-line code"
)]

mod common;
mod yum_fixture;

use std::time::Duration;

use common::raw_builder;
use rustryx_core::model::RepoFormat;
use rustryx_format_raw::rpm_index;
use rustryx_testserver::{
    NewTestRepo, TempProject, TestServer, Tool, UpstreamStub, it_enabled, require_tool, run,
    run_program,
};
use yum_fixture::{REPOMD, YumRepo, sha256_hex, yum_repo};

const DEFAULT_DNF_IMAGE: &str = "almalinux:9";
const PACKAGE: &str = "libdemo++";

/// An upstream with `content`, and a server with the proxy `mirror` of it and the group `all`
/// of an empty hosted repository and that proxy.
async fn yum_world(content: &YumRepo) -> (UpstreamStub, TestServer) {
    let upstream = UpstreamStub::start().await;
    for (path, body) in &content.files {
        upstream
            .serve_file(
                &format!("/{path}"),
                body.clone(),
                "application/octet-stream",
            )
            .await;
    }
    // A container reaches the server only when it listens on every interface.
    let server = raw_builder().bind_all(true).start().await;
    server
        .add_repository(NewTestRepo::hosted("local", RepoFormat::Rpm))
        .await;
    server
        .add_repository(NewTestRepo::proxy(
            "mirror",
            RepoFormat::Rpm,
            &upstream.base_url(),
        ))
        .await;
    server
        .add_repository(NewTestRepo::group(
            "all",
            RepoFormat::Rpm,
            &["local", "mirror"],
        ))
        .await;
    (upstream, server)
}

/// Every file was asked from the upstream once, whatever number of clients read it.
async fn assert_fetched_once(upstream: &UpstreamStub, paths: &[String]) {
    for path in paths {
        assert_eq!(
            upstream.count("GET", &format!("/{path}")).await,
            1,
            "{path}"
        );
    }
}

async fn download(project: &TempProject, credentials: &str, url: &str) -> Vec<u8> {
    run_program(
        "curl",
        &[
            "-sS",
            "--fail",
            "--noproxy",
            "*",
            "--max-time",
            "60",
            "-u",
            credentials,
            "-o",
            "download.bin",
            url,
        ],
        &[],
        project.path(),
        Duration::from_secs(90),
    )
    .await
    .assert_success();
    project.read("download.bin").await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn curl_walks_a_yum_proxy_and_a_yum_group() {
    if !it_enabled() {
        println!("SKIP: curl: real-client tests are off (set RUSTRYX_IT=1 to run them)");
        return;
    }
    let project = TempProject::new();
    let probe = run_program(
        "curl",
        &["--version"],
        &[],
        project.path(),
        Duration::from_secs(20),
    )
    .await;
    if !probe.success() {
        println!("SKIP: curl: `curl` cannot run on this machine");
        return;
    }

    let content = yum_repo(PACKAGE, "1.0~rc1");
    let (upstream, server) = yum_world(&content).await;
    let user = server.add_user("reader", &["nx-admin"]).await;
    let credentials = format!("{}:{}", user.username, user.password);

    for repository in ["mirror", "all"] {
        let base = server.repository_url(repository);
        let repomd = download(&project, &credentials, &format!("{base}/{REPOMD}")).await;
        server.settle().await;
        let metadata = rpm_index::metadata_paths(std::str::from_utf8(&repomd).unwrap()).unwrap();
        let primary_path = rpm_index::primary_path(&metadata).unwrap().to_owned();
        let mut packages = Vec::new();
        for path in &metadata {
            let body = download(&project, &credentials, &format!("{base}/{path}")).await;
            server.settle().await;
            // The file name carries the digest, which is what a client checks the body against.
            let expected = format!("repodata/{}-", sha256_hex(&body));
            assert!(path.starts_with(&expected), "{repository}: {path}");
            if *path == primary_path {
                let xml = String::from_utf8(rpm_index::inflate(&body).unwrap()).unwrap();
                packages = rpm_index::package_paths(&xml).unwrap();
            }
        }
        assert_eq!(
            packages,
            std::slice::from_ref(&content.package_path),
            "{repository}"
        );
        let url = format!("{base}/{}", content.package_path);
        let package = download(&project, &credentials, &url).await;
        server.settle().await;
        assert_eq!(package, content.package, "{repository}");
    }
    let paths: Vec<String> = content.files.iter().map(|(path, _)| path.clone()).collect();
    assert_fetched_once(&upstream, &paths).await;
    server.shutdown().await;
}

/// `dnf` reads the metadata, checks its digests, resolves the package and checks the digest of
/// the download. It does not install: the package of the fixture is not a real RPM file.
#[tokio::test(flavor = "multi_thread")]
async fn dnf_resolves_and_downloads_through_a_yum_proxy_and_a_yum_group() {
    require_tool!(Tool::Docker);
    let project = TempProject::new();
    let image = std::env::var("RUSTRYX_DNF_IMAGE").unwrap_or_else(|_| DEFAULT_DNF_IMAGE.to_owned());
    let present = run(
        Tool::Docker,
        &["image", "inspect", "--format", "{{.Id}}", &image],
        &[],
        project.path(),
    )
    .await;
    if !present.success() {
        println!("SKIP: dnf: image {image} is not present locally (run `docker pull {image}`)");
        return;
    }

    let content = yum_repo(PACKAGE, "1.0~rc1");
    let (upstream, server) = yum_world(&content).await;
    let user = server.add_user("reader", &["nx-admin"]).await;

    for repository in ["mirror", "all"] {
        // The shape of the client setup snippet. The password stays out of the command line.
        let config = format!(
            "[rustryx]\nname=rustryx\nbaseurl={}\nenabled=1\ngpgcheck=0\nusername={}\npassword={}\n",
            server.host_repository_url(repository),
            user.username,
            user.password
        );
        project
            .write(&format!("{repository}/rustryx.repo"), config)
            .await;
        let repos = std::fs::canonicalize(project.join(repository)).unwrap();
        let mount = format!("{}:/repos:ro", repos.display());
        let script = format!(
            "dnf -y --noplugins --setopt=reposdir=/repos --setopt=timeout=20 --setopt=retries=1 \
             install --downloadonly --downloaddir=/tmp/out '{PACKAGE}' && sha256sum /tmp/out/*.rpm"
        );
        let output = run(
            Tool::Docker,
            &[
                "run",
                "--rm",
                "--add-host",
                "host.docker.internal:host-gateway",
                "-v",
                &mount,
                &image,
                "sh",
                "-c",
                &script,
            ],
            &[],
            project.path(),
        )
        .await;
        output.assert_success();
        assert!(
            output.stdout.contains(&sha256_hex(&content.package)),
            "{repository}: {}",
            output.combined()
        );
        server.settle().await;
    }
    // `dnf` may leave out `other`, which only holds changelogs, so only these two are counted.
    let paths = [REPOMD.to_owned(), content.package_path.clone()];
    assert_fetched_once(&upstream, &paths).await;
    server.shutdown().await;
}
