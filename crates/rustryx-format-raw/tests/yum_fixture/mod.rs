//! A small Yum repository built in memory, the way `createrepo_c` lays one out: `repomd.xml`
//! names metadata files by their digest, and the primary index names the package.
//!
//! The metadata is complete enough for `dnf` to resolve and download the package. The package
//! itself is opaque bytes: neither the repository nor a download opens it, only an install does.
#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of the fixture"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a panic is the failure signal"
)]

use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};

/// The entry point of every Yum repository.
pub const REPOMD: &str = "repodata/repomd.xml";

/// A file of the repository: its path below the root and its bytes.
pub type YumFile = (String, Vec<u8>);

/// A repository with one package.
pub struct YumRepo {
    /// Every file, in the order a client reads them: `repomd.xml`, the metadata, the package.
    pub files: Vec<YumFile>,
    /// Path of the package.
    pub package_path: String,
    /// Bytes of the package.
    pub package: Vec<u8>,
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// A repository that holds `name`-`version`-1.noarch.
pub fn yum_repo(name: &str, version: &str) -> YumRepo {
    let package = format!("package bytes of {name} {version}").into_bytes();
    let package_path = format!("Packages/{name}-{version}-1.noarch.rpm");
    let pkgid = sha256_hex(&package);
    let documents = [
        (
            "primary",
            primary_xml(name, version, &pkgid, &package_path, package.len()),
        ),
        ("filelists", file_xml("filelists", name, version, &pkgid)),
        ("other", file_xml("other", name, version, &pkgid)),
    ];

    let mut entries = String::new();
    let mut metadata = Vec::new();
    for (kind, xml) in documents {
        let packed = gzip(xml.as_bytes());
        let digest = sha256_hex(&packed);
        let path = format!("repodata/{digest}-{kind}.xml.gz");
        entries.push_str(&repomd_entry(kind, &xml, &packed, &path));
        metadata.push((path, packed));
    }
    let repomd = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>1700000000</revision>
{entries}</repomd>
"#
    );

    let mut files = vec![(REPOMD.to_owned(), repomd.into_bytes())];
    files.extend(metadata);
    files.push((package_path.clone(), package.clone()));
    YumRepo {
        files,
        package_path,
        package,
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn repomd_entry(kind: &str, xml: &str, packed: &[u8], path: &str) -> String {
    let checksum = sha256_hex(packed);
    let open_checksum = sha256_hex(xml.as_bytes());
    let size = packed.len();
    let open_size = xml.len();
    format!(
        r#"  <data type="{kind}">
    <checksum type="sha256">{checksum}</checksum>
    <open-checksum type="sha256">{open_checksum}</open-checksum>
    <location href="{path}"/>
    <timestamp>1700000000</timestamp>
    <size>{size}</size>
    <open-size>{open_size}</open-size>
  </data>
"#
    )
}

fn primary_xml(name: &str, version: &str, pkgid: &str, path: &str, size: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="1">
<package type="rpm">
  <name>{name}</name>
  <arch>noarch</arch>
  <version epoch="0" ver="{version}" rel="1"/>
  <checksum type="sha256" pkgid="YES">{pkgid}</checksum>
  <summary>A test package</summary>
  <description>A test package</description>
  <packager></packager>
  <url></url>
  <time file="1700000000" build="1700000000"/>
  <size package="{size}" installed="0" archive="0"/>
  <location href="{path}"/>
  <format>
    <rpm:license>MIT</rpm:license>
    <rpm:vendor></rpm:vendor>
    <rpm:group>Unspecified</rpm:group>
    <rpm:buildhost>localhost</rpm:buildhost>
    <rpm:sourcerpm>{name}-{version}-1.src.rpm</rpm:sourcerpm>
    <rpm:header-range start="0" end="0"/>
    <rpm:provides>
      <rpm:entry name="{name}" flags="EQ" epoch="0" ver="{version}" rel="1"/>
    </rpm:provides>
  </format>
</package>
</metadata>
"#
    )
}

/// The `filelists` and `other` documents differ only in the root element here: the package has
/// no files and no changelog.
fn file_xml(kind: &str, name: &str, version: &str, pkgid: &str) -> String {
    let root = if kind == "other" {
        "otherdata"
    } else {
        "filelists"
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<{root} xmlns="http://linux.duke.edu/metadata/{kind}" packages="1">
<package pkgid="{pkgid}" name="{name}" arch="noarch">
  <version epoch="0" ver="{version}" rel="1"/>
</package>
</{root}>
"#
    )
}
