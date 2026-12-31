//! `/api/v1/privileges`: what a privilege looks like and the list. Create and replace are in
//! [`writes`], the delete in [`removal`], and every answer against the contract in
//! [`contract`]. The rights a node keeps of a privilege are with the roles (`roles::rights`).

use http::StatusCode;
use rustryx_core::identity::{ContentSelector, Privilege, PrivilegeGrant};
use rustryx_core::ids::{ContentSelectorId, PrivilegeId};
use rustryx_core::ports::{PrivilegeRepo, SelectorRepo};
use serde_json::{Value, json};
use time::macros::datetime;

use super::roles::{QUERY, names};
use super::users::{Users, users};

mod contract;
mod removal;
mod writes;

pub(super) const PRIVILEGES: &str = "/api/v1/privileges";
pub(super) const NO_PRIVILEGE: (StatusCode, &str) = (StatusCode::NOT_FOUND, "privilege_not_found");

pub(super) fn privilege_uri(id: PrivilegeId) -> String {
    format!("{PRIVILEGES}/{id}")
}

impl Users {
    /// A stored content selector.
    pub(super) async fn selector(&self, name: &str) -> ContentSelector {
        let selector = ContentSelector {
            id: ContentSelectorId::generate(),
            name: name.to_owned(),
            description: String::new(),
            expression: "path.startsWith(\"/docs/\")".to_owned(),
            updated_at: datetime!(2026-01-01 10:00:00 UTC),
        };
        let stored = SelectorRepo::create(&self.store, &selector).await;
        stored.expect("selector");
        selector
    }

    pub(super) async fn stored_privilege(&self, id: PrivilegeId) -> Option<Privilege> {
        PrivilegeRepo::get(&self.store, id).await.expect("store")
    }

    pub(super) async fn privilege_count(&self) -> usize {
        let all = PrivilegeRepo::list(&self.store).await;
        all.expect("privileges").len()
    }
}

pub(super) fn through(repository: &str, selector: ContentSelectorId) -> PrivilegeGrant {
    PrivilegeGrant::RepositoryContentSelector {
        repository: repository.to_owned(),
        selector_id: selector,
    }
}

#[tokio::test]
async fn a_privilege_has_exactly_these_fields() {
    let node = users().await;
    let read = node.privilege("raw-read", "raw-files").await;
    node.role("zeta", &[read.id], &[]).await;
    let alpha = node.role("alpha", &[read.id], &[]).await;
    // A role that only nests a holder does not hold the privilege itself.
    node.role("outer", &[], &[alpha.id]).await;
    let roles = node.read("/api/v1/roles?builtin=false").await;
    let id_of = |name: &str| {
        let items = roles.body["items"].as_array().expect("items");
        let found = items.iter().find(|item| item["name"] == name);
        found.expect("listed")["id"].clone()
    };
    let expected = json!({
        "id": read.id.to_string(),
        "name": "raw-read",
        "description": "about raw-read",
        "builtin": false,
        "grant": { "type": "repository-view", "format": "raw", "repository": "raw-files" },
        // Stored as read, browse: an answer has the order of the contract.
        "actions": ["browse", "read"],
        "roles": [
            { "id": id_of("alpha"), "name": "alpha" },
            { "id": id_of("zeta"), "name": "zeta" },
        ],
        "selector": null,
    });
    let one = node.read(&privilege_uri(read.id)).await;
    assert_eq!(one.body, expected);
    assert!(one.tag().starts_with('"'), "a strong entity tag");
    let page = node.read(&format!("{PRIVILEGES}?q=RAW-")).await;
    assert_eq!(page.body, json!({ "items": [expected], "next": null }));
}

#[tokio::test]
async fn a_privilege_through_a_selector_names_it() {
    let node = users().await;
    let docs = node.selector("docs").await;
    let grant = through("raw-files", docs.id);
    let privilege = node.privilege_of("docs-read", grant).await;
    let one = node.read(&privilege_uri(privilege.id)).await;
    let grant = json!({
        "type": "repository-content-selector",
        "repository": "raw-files",
        "selector_id": docs.id.to_string(),
    });
    assert_eq!(one.body["grant"], grant);
    let named = json!({ "id": docs.id.to_string(), "name": "docs" });
    assert_eq!(one.body["selector"], named);
    let page = node
        .read(&format!("{PRIVILEGES}?kind=repository-content-selector"))
        .await;
    assert_eq!(page.body["items"][0]["selector"], named);
    assert_eq!(page.body["items"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn the_built_in_privileges_are_listed_with_their_roles() {
    let node = users().await;
    let page = node.read(PRIVILEGES).await;
    assert_eq!(page.body["items"].as_array().map(Vec::len), Some(3));
    let all = node.admin_privilege().await;
    let item = node.read(&privilege_uri(all.id)).await.body;
    assert_eq!(item["builtin"], true);
    assert_eq!(item["grant"], json!({ "type": "admin" }));
    assert_eq!(
        item["actions"],
        json!(["browse", "read", "write", "delete"])
    );
    assert_eq!(item["roles"][0]["name"], "nx-admin");
    let missing = privilege_uri(PrivilegeId::generate());
    let answer = node.send("GET", &missing, None, None).await;
    assert_eq!(answer.refusal(), NO_PRIVILEGE);
}

#[tokio::test]
async fn the_list_of_privileges_is_filtered_before_it_is_cut_into_pages() {
    let node = users().await;
    let docs = node.selector("docs").await;
    node.privilege("Raw-a", "raw-a").await;
    node.privilege("raw-b", "raw-b").await;
    node.privilege("raw-all", "*").await;
    node.privilege_of("docs-a", through("raw-a", docs.id)).await;
    let listed = async |query: &str| {
        let page = node.read(&format!("{PRIVILEGES}?{query}")).await;
        let found: Vec<String> = names(&page.body).into_iter().map(str::to_owned).collect();
        (found, page.body["next"].clone())
    };
    let custom = ["Raw-a", "docs-a", "raw-all", "raw-b"];
    assert_eq!(listed("builtin=false").await.0, custom);
    let (first, next) = listed("builtin=false&limit=3").await;
    assert_eq!(first, ["Raw-a", "docs-a", "raw-all"]);
    let token = next.as_str().expect("a next page").to_owned();
    let (rest, last) = listed(&format!("builtin=false&limit=3&after={token}")).await;
    assert_eq!((rest, last), (vec!["raw-b".to_owned()], Value::Null));

    assert_eq!(listed("q=RAW").await.0, ["Raw-a", "raw-all", "raw-b"]);
    assert_eq!(listed("kind=admin").await.0.len(), 1);
    assert_eq!(
        listed("kind=repository-content-selector").await.0,
        ["docs-a"]
    );
    assert_eq!(
        listed("kind=repository-view&builtin=false").await.0.len(),
        3
    );
    // The name as it is stored, in every kind of grant on a repository.
    assert_eq!(listed("repository=raw-a").await.0, ["Raw-a", "docs-a"]);
    assert_eq!(listed("repository=raw").await.0.len(), 0);
    // The star selects the grants on every repository, not every grant.
    assert_eq!(listed("repository=*&builtin=false").await.0, ["raw-all"]);
    assert_eq!(listed("repository=*").await.0.len(), 3);
}

#[tokio::test]
async fn a_query_of_the_list_that_is_not_valid_is_refused() {
    let node = users().await;
    let long = "x".repeat(129);
    for query in [
        "limit=0".to_owned(),
        "kind=application".to_owned(),
        "kind=".to_owned(),
        "builtin=perhaps".to_owned(),
        "type=admin".to_owned(),
        format!("q={long}"),
        "q=".to_owned(),
        format!("repository={long}"),
    ] {
        let answer = node
            .send("GET", &format!("{PRIVILEGES}?{query}"), None, None)
            .await;
        assert_eq!(answer.refusal(), QUERY, "{query}: {}", answer.text);
    }
    let bad_token = (StatusCode::BAD_REQUEST, "invalid_page_token");
    let answer = node
        .send("GET", &format!("{PRIVILEGES}?after=x"), None, None)
        .await;
    assert_eq!(answer.refusal(), bad_token);
}

#[tokio::test]
async fn only_an_administrator_reads_and_writes_privileges() {
    let node = users().await;
    let read = node.privilege("raw-read", "raw").await;
    let one = privilege_uri(read.id);
    let body = json!({ "name": "other" });
    for (method, uri) in [
        ("GET", PRIVILEGES),
        ("POST", PRIVILEGES),
        ("GET", one.as_str()),
        ("PUT", one.as_str()),
        ("DELETE", one.as_str()),
    ] {
        let sent = (method != "GET" && method != "DELETE").then_some(&body);
        let answer = node.send_as("reader", method, uri, None, sent).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{method} {uri}");
        let answer = node.send_as("nobody", method, uri, None, sent).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    assert_eq!(node.privilege_count().await, 4);
    assert_eq!(node.events().len(), 0);
}
