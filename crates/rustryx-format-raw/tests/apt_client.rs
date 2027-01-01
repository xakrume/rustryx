//! An APT proxy driven by the real `apt-get` in a Debian container.
//!
//! Gated: runs only with `RUSTRYX_IT=1`, a Docker daemon and the image present locally
//! (`docker pull debian:stable-slim`; `RUSTRYX_APT_IMAGE` replaces it). Otherwise it prints
//! `SKIP`. The upstream is not signed, so the source line says `trusted=yes`: `apt` checks the
//! hashes of the index and of the package here, not a signature.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test scenarios read best as straight-line code"
)]

mod common;

use std::fmt::Write as _;
use std::io::Write as _;

use base64::Engine as _;
use common::raw_builder;
use rustryx_core::model::RepoFormat;
use rustryx_testserver::{NewTestRepo, Output, TempProject, Tool, UpstreamStub, require, run};
use sha2::{Digest, Sha256};

const DEB: &str = "pool/main/r/rustryx-probe/rustryx-probe_1.0+b1_all.deb";

/// Builds a package and prints the architecture of the image, then the package in base64.
const BUILD: &str = r"set -e
mkdir -p /tmp/p/DEBIAN /tmp/p/opt/rustryx-probe
echo 'from the proxy' > /tmp/p/opt/rustryx-probe/marker
printf 'Package: rustryx-probe\nVersion: 1.0+b1\nArchitecture: all\nMaintainer: Test <test@example.test>\nDescription: probe\n' > /tmp/p/DEBIAN/control
dpkg-deb --build /tmp/p /tmp/p.deb >/dev/null
dpkg --print-architecture
base64 -w0 /tmp/p.deb
";

/// Installs the package with nothing but the proxy as a source.
const INSTALL: &str = r#"set -e
rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/*
mkdir -p /etc/apt/auth.conf.d
echo "machine $REPO_URL login $REPO_USER password $REPO_PASSWORD" > /etc/apt/auth.conf.d/rustryx.conf
echo "deb [trusted=yes] $REPO_URL stable main" > /etc/apt/sources.list.d/rustryx.list
apt-get -o APT::Update::Error-Mode=any update
apt-get install -y --no-install-recommends rustryx-probe
cat /opt/rustryx-probe/marker
"#;

fn image() -> String {
    std::env::var("RUSTRYX_APT_IMAGE").unwrap_or_else(|_| "debian:stable-slim".to_owned())
}

async fn docker_sh(project: &TempProject, script: &str, env: &[(&str, &str)]) -> Output {
    let image = image();
    let mut args = vec![
        "run",
        "--rm",
        "--add-host",
        "host.docker.internal:host-gateway",
    ];
    // Without a value docker reads it from its own environment, so no secret is an argument.
    for (key, _) in env {
        args.extend(["-e", *key]);
    }
    args.extend([image.as_str(), "sh", "-c", script]);
    run(Tool::Docker, &args, env, project.path()).await
}

async fn image_present(project: &TempProject) -> bool {
    let image = image();
    let found = run(
        Tool::Docker,
        &["image", "inspect", "--format", "{{.Id}}", &image],
        &[],
        project.path(),
    )
    .await;
    if !found.success() {
        println!("SKIP: apt: image {image} is not present locally (run `docker pull {image}`)");
    }
    found.success()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Serves a repository with one package. Returns the paths `apt` needs.
async fn publish(upstream: &UpstreamStub, arch: &str, deb: Vec<u8>) -> Vec<String> {
    let packages = format!(
        "Package: rustryx-probe\nVersion: 1.0+b1\nArchitecture: all\nMaintainer: Test <test@example.test>\nFilename: {DEB}\nSize: {}\nSHA256: {}\nDescription: probe\n\n",
        deb.len(),
        sha256(&deb)
    );
    let packed = gzip(packages.as_bytes());
    let index = format!("main/binary-{arch}/Packages");
    let mut release = format!(
        "Origin: Test\nSuite: stable\nCodename: stable\nDate: Thu, 01 Jan 2026 00:00:00 UTC\nArchitectures: {arch}\nComponents: main\nSHA256:\n"
    );
    for (path, body) in [
        (index.clone(), packages.as_bytes()),
        (format!("{index}.gz"), packed.as_slice()),
    ] {
        writeln!(release, " {} {} {path}", sha256(body), body.len()).unwrap();
    }
    let files = [
        ("dists/stable/Release".to_owned(), release.into_bytes()),
        (format!("dists/stable/{index}.gz"), packed),
        (DEB.to_owned(), deb),
    ];
    let mut paths = Vec::new();
    for (path, body) in files {
        let path = format!("/{path}");
        upstream
            .serve_file(&path, body, "application/octet-stream")
            .await;
        paths.push(path);
    }
    paths
}

#[tokio::test(flavor = "multi_thread")]
async fn apt_get_installs_a_package_through_the_proxy_and_then_from_its_cache() {
    if !require(Tool::Docker).await {
        return;
    }
    let project = TempProject::new();
    if !image_present(&project).await {
        return;
    }
    let built = docker_sh(&project, BUILD, &[]).await;
    built.assert_success();
    let (arch, encoded) = built.stdout.trim().split_once('\n').unwrap();
    let deb = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .unwrap();

    let upstream = UpstreamStub::start().await;
    let paths = publish(&upstream, arch.trim(), deb).await;
    let server = raw_builder().bind_all(true).start().await;
    server
        .add_repository(NewTestRepo::proxy(
            "debian",
            RepoFormat::Apt,
            &upstream.base_url(),
        ))
        .await;
    let user = server.add_user("installer", &["nx-admin"]).await;
    let url = format!("{}/", server.host_repository_url("debian"));
    let env = [
        ("REPO_URL", url.as_str()),
        ("REPO_USER", user.username.as_str()),
        ("REPO_PASSWORD", user.password.as_str()),
    ];

    let first = docker_sh(&project, INSTALL, &env).await;
    first.assert_success();
    assert!(first.stdout.contains("from the proxy"), "{}", first.stdout);
    server.settle().await;
    for path in &paths {
        assert_eq!(upstream.count("GET", path).await, 1, "{path}");
    }

    // The upstream now answers 404 to everything: a new machine lives on the cache alone.
    upstream.reset().await;
    let second = docker_sh(&project, INSTALL, &env).await;
    second.assert_success();
    assert!(
        second.stdout.contains("from the proxy"),
        "{}",
        second.stdout
    );
    for path in &paths {
        assert_eq!(upstream.count("GET", path).await, 0, "{path}");
    }
    server.shutdown().await;
}
