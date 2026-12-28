//! The component searches over several repositories, native and compatible: a caller who holds a
//! part of a repository finds a component only through a file of it.

mod compat;
mod native;
mod node;
mod routes;

use node::{Account, Grant, NOT_SECRET, Node, OTHER_FORMAT, PUBLIC};
use serde_json::Value;

use super::assets::ScanBudget;
use super::component_listing::ComponentBudget;

/// One account for each kind of caller of `first`; `both` also holds the whole of `second`, and
/// `reader` may read `first`, browse nothing of it, and holds the whole of `second`. The
/// selector of `other-format` can match no file of `first`.
const CALLERS: [Account; 7] = [
    ("not-secret", &[Grant::Part("first", NOT_SECRET)]),
    ("public-only", &[Grant::Part("first", PUBLIC)]),
    ("whole", &[Grant::Whole("first")]),
    (
        "both",
        &[Grant::Part("first", NOT_SECRET), Grant::Whole("second")],
    ),
    (
        "reader",
        &[Grant::ReadOnly("first"), Grant::Whole("second")],
    ),
    ("other-format", &[Grant::Part("first", OTHER_FORMAT)]),
    ("nobody", &[]),
];

/// Four components of `first` and two of `second`.
async fn fill(node: &Node) {
    let content: [(&str, &str, &[&str]); 6] = [
        ("first", "hidden", &["secret/h1.bin"]),
        (
            "first",
            "mixed",
            &["public/m1.bin", "lib/m2.bin", "secret/m3.bin"],
        ),
        ("first", "open", &["lib/o1.bin"]),
        ("first", "empty", &[]),
        ("second", "other", &["secret/x1.bin"]),
        ("second", "bare", &[]),
    ];
    for (repository, name, files) in content {
        node.component(repository, name, files).await;
    }
}

/// The names of a page in a fixed order: components made in one millisecond have no order a
/// test should rely on.
fn names(page: &Value) -> Vec<String> {
    let mut names = texts(&page["items"], "name");
    names.sort();
    names
}

/// The text of `field` in every item.
fn texts(items: &Value, field: &str) -> Vec<String> {
    items
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item[field].as_str().expect("text").to_owned())
        .collect()
}

/// A page and the two reads behind it, of three components each.
fn small() -> ComponentBudget {
    ComponentBudget {
        list: ScanBudget {
            reads: 3,
            scan_rows: 3,
        },
        ..ComponentBudget::default()
    }
}

/// Three files to read for one page.
fn few_files() -> ComponentBudget {
    ComponentBudget {
        files: 3,
        ..ComponentBudget::default()
    }
}
