//! `/api/v1/content-selectors`: the stored selectors. The helpers of the editor are in
//! [`helpers`].

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{Action, ContentSelector, Privilege, PrivilegeGrant, Role};
use rustryx_core::ids::{ContentSelectorId, PrivilegeId, RoleId};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    Decision, PrivilegeRepo, RbacChecker, ResourceRef, RoleRepo, SelectorRepo,
};
use rustryx_rbac::{Rbac, RbacConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use rustryx_testkit::{MemInvalidationBus, MemStore};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use super::{Node, node, node_over};
use crate::wiring::mutation_audit::tests::{BrokenSink, unavailable};

mod helpers;
mod races;

const URI: &str = "/api/v1/content-selectors";

/// What a client reads of an answer.
struct Answer {
    status: StatusCode,
    etag: Option<String>,
    location: Option<String>,
    body: Value,
}

impl Answer {
    fn refusal(&self) -> (StatusCode, &str) {
        let code = self.body["error"]["code"].as_str().unwrap_or_default();
        (self.status, code)
    }

    fn tag(&self) -> &str {
        self.etag.as_deref().expect("an ETag")
    }

    fn uri(&self) -> String {
        format!("{URI}/{}", self.body["id"].as_str().expect("an id"))
    }
}

/// A request of the administrator.
async fn send(
    node: &Node,
    method: &str,
    uri: &str,
    if_match: Option<&str>,
    body: Option<&Value>,
) -> Answer {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer admin")
        .header("content-type", "application/json");
    if let Some(tag) = if_match {
        request = request.header("if-match", tag);
    }
    let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    let response = node
        .router
        .clone()
        .oneshot(request.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let header = |name: &str| {
        let value = response.headers().get(name)?;
        value.to_str().ok().map(str::to_owned)
    };
    let (etag, location) = (header("etag"), header("location"));
    let bytes = to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("body");
    Answer {
        status,
        etag,
        location,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn input(name: &str, expression: &str) -> Value {
    json!({ "name": name, "description": "Released files", "expression": expression })
}

async fn created(node: &Node, name: &str, expression: &str) -> Answer {
    let answer = send(node, "POST", URI, None, Some(&input(name, expression))).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    answer
}

fn selector_id(answer: &Answer) -> ContentSelectorId {
    serde_json::from_value(answer.body["id"].clone()).expect("a selector id")
}

/// A privilege to read what the selector matches in every repository.
async fn privilege_on(store: &MemStore, name: &str, selector_id: ContentSelectorId) -> PrivilegeId {
    let privilege = Privilege {
        id: PrivilegeId::generate(),
        name: name.to_owned(),
        description: String::new(),
        builtin: false,
        grant: PrivilegeGrant::RepositoryContentSelector {
            repository: "*".to_owned(),
            selector_id,
        },
        actions: vec![Action::Read],
    };
    PrivilegeRepo::create(store, &privilege)
        .await
        .expect("privilege");
    privilege.id
}

#[tokio::test]
async fn a_selector_has_exactly_these_fields() {
    let node = node().await;
    let empty = node.read(URI, "admin").await;
    assert_eq!(empty, json!({ "items": [], "next": null }));

    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: "releases".to_owned(),
        description: "Released files".to_owned(),
        expression: "path.startsWith(\"/releases/\")".to_owned(),
        updated_at: OffsetDateTime::UNIX_EPOCH,
    };
    SelectorRepo::create(&node.store, &selector)
        .await
        .expect("selector");
    let stored = SelectorRepo::get(&node.store, selector.id)
        .await
        .expect("read")
        .expect("stored");
    assert_eq!(
        node.read(URI, "admin").await,
        json!({
            "items": [{
                "id": selector.id.to_string(),
                "name": "releases",
                "description": "Released files",
                "expression": "path.startsWith(\"/releases/\")",
                "updated_at": super::stamp(stored.updated_at),
                "used_by_privileges": [],
            }],
            "next": null,
        })
    );
}

#[tokio::test]
async fn a_created_selector_can_be_read_by_its_location() {
    let node = node().await;
    let answer = created(&node, "releases", "path.startsWith(\"/releases/\")").await;
    assert_eq!(answer.location, Some(answer.uri()));
    assert_eq!(answer.body["name"], "releases");
    assert_eq!(answer.body["description"], "Released files");
    assert_eq!(answer.body["used_by_privileges"], json!([]));

    let read = send(&node, "GET", &answer.uri(), None, None).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body, answer.body);
    assert_eq!(read.etag, answer.etag);
}

#[tokio::test]
async fn a_description_is_optional() {
    let node = node().await;
    let body = json!({ "name": "all", "expression": "true" });
    let answer = send(&node, "POST", URI, None, Some(&body)).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    assert_eq!(answer.body["description"], "");
}

#[tokio::test]
async fn an_invalid_expression_is_refused_with_its_field_and_position() {
    let node = node().await;
    let stored = created(&node, "releases", "true").await;
    let bad = input("broken", "path == )");
    for (method, uri, tag) in [
        ("POST", URI.to_owned(), None),
        ("PUT", stored.uri(), stored.etag.as_deref()),
    ] {
        let refused = send(&node, method, &uri, tag, Some(&bad)).await;
        assert_eq!(
            refused.refusal(),
            (StatusCode::BAD_REQUEST, "invalid_selector"),
            "{method}"
        );
        let details = &refused.body["error"]["details"];
        assert_eq!(
            details["compile_errors"],
            json!([{
                "kind": "syntax",
                "message": "syntax error: unexpected ')'",
                "offset": 8,
            }])
        );
        assert_eq!(
            details["fields"],
            json!([{
                "field": "/expression",
                "code": "syntax",
                "message": "syntax error at byte 8: unexpected ')'",
            }])
        );
    }
    let list = node.read(URI, "admin").await;
    assert_eq!(list["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(node.store.audit_sink().events().len(), 1);
}

#[tokio::test]
async fn names_and_descriptions_outside_the_limits_are_refused_by_field() {
    let node = node().await;
    let body = json!({
        "name": "  ",
        "description": "d".repeat(1025),
        "expression": "true",
    });
    let refused = send(&node, "POST", URI, None, Some(&body)).await;
    assert_eq!(
        refused.refusal(),
        (StatusCode::BAD_REQUEST, "invalid_input")
    );
    let fields = refused.body["error"]["details"]["fields"]
        .as_array()
        .expect("fields")
        .iter()
        .map(|field| (field["field"].clone(), field["code"].clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        fields,
        [
            (json!("/name"), json!("required")),
            (json!("/description"), json!("too_long")),
        ]
    );
    for name in ["n".repeat(129), "a\u{0}b".to_owned()] {
        let refused = send(&node, "POST", URI, None, Some(&input(&name, "true"))).await;
        assert_eq!(
            refused.refusal(),
            (StatusCode::BAD_REQUEST, "invalid_input"),
            "{name:?}"
        );
    }
}

/// PostgreSQL cannot store it, so it must not depend on the store who refuses it.
#[tokio::test]
async fn must_not_store_an_expression_with_a_null_character() {
    let node = node().await;
    for expression in ["path == \"a\u{0}b\"", "path == \"a\"\u{0}"] {
        let body = input("null", expression);
        let answer = send(&node, "POST", URI, None, Some(&body)).await;
        assert_eq!(
            answer.refusal(),
            (StatusCode::BAD_REQUEST, "invalid_selector"),
            "{expression:?}"
        );
    }
}

#[tokio::test]
async fn a_name_belongs_to_one_selector() {
    let node = node().await;
    created(&node, "first", "true").await;
    let second = created(&node, "second", "true").await;
    let taken = input("first", "false");
    let create = send(&node, "POST", URI, None, Some(&taken)).await;
    assert_eq!(create.refusal(), (StatusCode::CONFLICT, "already_exists"));
    let rename = send(
        &node,
        "PUT",
        &second.uri(),
        second.etag.as_deref(),
        Some(&taken),
    )
    .await;
    assert_eq!(rename.refusal(), (StatusCode::CONFLICT, "already_exists"));
    // Neither refusal is a change, so neither has a record.
    assert_eq!(node.store.audit_sink().events().len(), 2);
}

#[tokio::test]
async fn an_update_names_the_version_it_replaces() {
    let node = node().await;
    let first = created(&node, "releases", "path.startsWith(\"/a/\")").await;
    let next = input("renamed", "path.startsWith(\"/b/\")");

    let blind = send(&node, "PUT", &first.uri(), None, Some(&next)).await;
    assert_eq!(
        blind.refusal(),
        (StatusCode::PRECONDITION_REQUIRED, "precondition_required")
    );

    let changed = send(&node, "PUT", &first.uri(), Some(first.tag()), Some(&next)).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["name"], "renamed");
    assert_eq!(changed.body["expression"], "path.startsWith(\"/b/\")");
    assert_ne!(changed.etag, first.etag);

    let stale = send(&node, "PUT", &first.uri(), Some(first.tag()), Some(&next)).await;
    assert_eq!(
        stale.refusal(),
        (StatusCode::PRECONDITION_FAILED, "precondition_failed")
    );
    let read = send(&node, "GET", &first.uri(), None, None).await;
    assert_eq!((read.body, read.etag), (changed.body, changed.etag));
    assert_eq!(node.store.audit_sink().events().len(), 2);
}

/// `updated_at` is part of the key of the compiled program: it moves although the clock may not.
#[tokio::test]
async fn an_update_always_moves_the_change_time() {
    let node = node().await;
    let far = OffsetDateTime::now_utc() + time::Duration::days(1);
    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: "ahead".to_owned(),
        description: String::new(),
        expression: "true".to_owned(),
        updated_at: far,
    };
    SelectorRepo::create(&node.store, &selector)
        .await
        .expect("selector");
    let uri = format!("{URI}/{}", selector.id);
    let read = send(&node, "GET", &uri, None, None).await;
    let changed = send(
        &node,
        "PUT",
        &uri,
        read.etag.as_deref(),
        Some(&input("ahead", "false")),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let stored = SelectorRepo::get(&node.store, selector.id)
        .await
        .expect("read")
        .expect("stored");
    assert!(stored.updated_at > far);
}

#[tokio::test]
async fn a_selector_in_use_names_its_privileges_and_stays() {
    let node = node().await;
    let selector = created(&node, "releases", "true").await;
    let free = created(&node, "unused", "true").await;
    let privilege = privilege_on(&node.store, "read-releases", selector_id(&selector)).await;
    let users = json!([{ "id": privilege.to_string(), "name": "read-releases" }]);

    let list = node.read(URI, "admin").await;
    assert_eq!(super::named(&list, "releases")["used_by_privileges"], users);
    assert_eq!(
        super::named(&list, "unused")["used_by_privileges"],
        json!([])
    );
    let read = send(&node, "GET", &selector.uri(), None, None).await;
    assert_eq!(read.body["used_by_privileges"], users);
    // Who uses a selector is not part of its version.
    assert_eq!(read.etag, selector.etag);

    let refused = send(&node, "DELETE", &selector.uri(), None, None).await;
    assert_eq!(refused.refusal(), (StatusCode::CONFLICT, "resource_in_use"));
    assert_eq!(
        refused.body["error"]["details"]["dependents"],
        json!([{
            "kind": "privilege",
            "id": privilege.to_string(),
            "name": "read-releases",
        }])
    );
    let read = send(&node, "GET", &selector.uri(), None, None).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(node.store.audit_sink().events().len(), 2);

    let deleted = send(&node, "DELETE", &free.uri(), None, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = send(&node, "GET", &free.uri(), None, None).await;
    assert_eq!(
        gone.refusal(),
        (StatusCode::NOT_FOUND, "content_selector_not_found")
    );
}

#[tokio::test]
async fn a_delete_honours_if_match_when_it_is_sent() {
    let node = node().await;
    let selector = created(&node, "releases", "true").await;
    let stale = send(&node, "DELETE", &selector.uri(), Some("\"other\""), None).await;
    assert_eq!(
        stale.refusal(),
        (StatusCode::PRECONDITION_FAILED, "precondition_failed")
    );
    let deleted = send(
        &node,
        "DELETE",
        &selector.uri(),
        selector.etag.as_deref(),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_selector_that_does_not_exist_is_not_found() {
    let node = node().await;
    let uri = format!("{URI}/{}", ContentSelectorId::generate());
    let body = input("ghost", "true");
    for (method, tag, body) in [
        ("GET", None, None),
        ("PUT", Some("\"1\""), Some(&body)),
        ("DELETE", None, None),
    ] {
        let answer = send(&node, method, &uri, tag, body).await;
        assert_eq!(
            answer.refusal(),
            (StatusCode::NOT_FOUND, "content_selector_not_found"),
            "{method}"
        );
    }
}

/// Action, target and detail of every record, all of them successful changes of access rules.
fn recorded(node: &Node) -> Vec<(String, String, Value)> {
    let events = node.store.audit_sink().events();
    assert!(
        events
            .iter()
            .all(|event| event.kind == AuditKind::RbacChange && event.outcome == "success")
    );
    events
        .into_iter()
        .map(|event| (event.action, event.target.unwrap_or_default(), event.detail))
        .collect()
}

#[tokio::test]
async fn every_change_has_one_record() {
    let node = node().await;
    let first = created(&node, "releases", "path.startsWith(\"/a/\")").await;
    let id = first.body["id"].clone();
    let next = json!({
        "name": "renamed",
        "description": "Released files",
        "expression": "path.startsWith(\"/b/\")",
    });
    let changed = send(&node, "PUT", &first.uri(), Some(first.tag()), Some(&next)).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let deleted = send(&node, "DELETE", &first.uri(), None, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    assert_eq!(
        recorded(&node),
        [
            (
                "content_selector.create".to_owned(),
                "releases".to_owned(),
                json!({ "id": id, "expression": "path.startsWith(\"/a/\")" })
            ),
            (
                "content_selector.update".to_owned(),
                "renamed".to_owned(),
                json!({
                    "id": id,
                    "changed": ["name", "expression"],
                    "previous_name": "releases",
                    "expression": "path.startsWith(\"/b/\")",
                    "previous_expression": "path.startsWith(\"/a/\")",
                })
            ),
            (
                "content_selector.delete".to_owned(),
                "renamed".to_owned(),
                json!({ "id": id, "expression": "path.startsWith(\"/b/\")" })
            ),
        ]
    );
}

#[tokio::test]
async fn must_not_report_success_when_the_record_cannot_be_written() {
    let store = MemStore::with_builtin_roles();
    let node = node_over(store, Arc::new(BrokenSink(unavailable))).await;
    let answer = send(&node, "POST", URI, None, Some(&input("releases", "true"))).await;
    assert_eq!(
        answer.refusal(),
        (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
    );
}

#[tokio::test]
async fn only_an_administrator_may_call_any_of_them() {
    let node = node().await;
    let selector = created(&node, "releases", "true").await;
    let body = input("other", "true");
    for (method, uri) in [
        ("GET", URI.to_owned()),
        ("POST", URI.to_owned()),
        ("GET", format!("{URI}/language")),
        ("POST", format!("{URI}/validate")),
        ("POST", format!("{URI}/test")),
        ("POST", format!("{URI}/preview")),
        ("GET", selector.uri()),
        ("PUT", selector.uri()),
        ("DELETE", selector.uri()),
    ] {
        for (who, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("reader"), StatusCode::FORBIDDEN),
        ] {
            let method = method.parse().expect("method");
            let (status, _) = node.call(method, &uri, who, Some(&body)).await;
            assert_eq!(status, expected, "{uri} as {who:?}");
        }
    }
    assert_eq!(node.store.audit_sink().events().len(), 1);
}

/// The authorizer of the node, with its caches and the listener the composition root starts.
struct Authorizer {
    rbac: Rbac,
    stop: CancellationToken,
}

impl Authorizer {
    fn over(store: &MemStore, bus: &MemInvalidationBus) -> Self {
        let rbac = Rbac::new(
            Arc::new(store.clone()),
            Arc::new(store.clone()),
            &RbacConfig::default(),
        );
        let stop = CancellationToken::new();
        // Detached: it ends with the token.
        drop(rbac.spawn_invalidation_listener(bus, stop.clone()));
        Self { rbac, stop }
    }

    /// Waits until a download of `path` by the role is answered with `expected`. The message
    /// of the change reaches the listener through a task, far sooner than the 60 seconds after
    /// which the caches expire on their own.
    async fn becomes(&self, role: &Role, path: &str, expected: Decision) {
        let mut principal = principal_with_roles(&[]);
        principal.roles.push(rustryx_core::identity::RoleRef {
            id: role.id,
            name: role.name.clone(),
        });
        let raw = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
        let resource = ResourceRef::for_repository(&raw, path);
        let decided = async {
            loop {
                let decision = self
                    .rbac
                    .check(&principal, Action::Read, &resource)
                    .await
                    .expect("decision");
                if decision == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), decided)
            .await
            .unwrap_or_else(|_| panic!("{path} never became {expected:?}"));
    }
}

#[tokio::test]
async fn a_change_decides_the_next_requests_without_a_restart() {
    let bus = MemInvalidationBus::new();
    let store = MemStore::with_builtin_roles().with_invalidation_bus(bus.clone());
    let audit = Arc::new(store.audit_sink());
    let node = node_over(store.clone(), audit).await;
    let selector = created(&node, "docs", "path.startsWith(\"/docs/\")").await;
    let privilege = privilege_on(&store, "read-docs", selector_id(&selector)).await;
    let role = Role {
        id: RoleId::generate(),
        name: "docs-readers".to_owned(),
        description: String::new(),
        builtin: false,
        privilege_ids: vec![privilege],
        nested_role_ids: Vec::new(),
    };
    RoleRepo::create(&store, &role).await.expect("role");
    let authorizer = Authorizer::over(&store, &bus);
    authorizer.becomes(&role, "docs/a", Decision::Allow).await;
    authorizer.becomes(&role, "site/a", Decision::Deny).await;

    let next = input("docs", "path.startsWith(\"/site/\")");
    let changed = send(
        &node,
        "PUT",
        &selector.uri(),
        Some(selector.tag()),
        Some(&next),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    authorizer.becomes(&role, "docs/a", Decision::Deny).await;
    authorizer.becomes(&role, "site/a", Decision::Allow).await;

    // A selector in use cannot go, so its privilege goes first and takes the access with it.
    PrivilegeRepo::delete(&store, privilege)
        .await
        .expect("privilege");
    let deleted = send(&node, "DELETE", &selector.uri(), None, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    authorizer.becomes(&role, "site/a", Decision::Deny).await;
    authorizer.stop.cancel();
}
