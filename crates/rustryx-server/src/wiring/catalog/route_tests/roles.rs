//! `/api/v1/roles`: what a role looks like, the list and the effective privileges. Create and
//! replace are in [`writes`], the delete in [`removal`], the writers that overtake each other in
//! [`races`], the rights the node keeps in [`rights`], and every answer against the contract in
//! [`contract`].
//!
//! The harness is the one of the accounts ([`super::users`]): the same node, the same answers.

use http::StatusCode;
use rustryx_core::identity::{
    Action, IdpGroupMapping, IdpProvider, Privilege, PrivilegeGrant, ROLE_NX_ADMIN,
    ROLE_NX_ANONYMOUS, ROLE_NX_DEVELOPER, Role, RoleOrigin,
};
use rustryx_core::ids::{IdpGroupMappingId, PrivilegeId, RoleId};
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::{
    IdpMappingRepo, PrivilegeCreation, PrivilegeRepo, RoleCreation, RoleRepo, UserRepo,
};
use rustryx_testkit::builtin_role_id;
use serde_json::{Value, json};

use super::keys;
use super::users::{Answer, Users, users};

pub(super) mod contract;
mod races;
mod removal;
mod rights;
mod writes;

pub(super) const ROLES: &str = "/api/v1/roles";
pub(super) const INVALID: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "invalid_input");
pub(super) const QUERY: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "invalid_query");
pub(super) const STALE: (StatusCode, &str) =
    (StatusCode::PRECONDITION_FAILED, "precondition_failed");
pub(super) const NO_TAG: (StatusCode, &str) =
    (StatusCode::PRECONDITION_REQUIRED, "precondition_required");
pub(super) const BUILTIN: (StatusCode, &str) = (StatusCode::CONFLICT, "builtin_read_only");
pub(super) const IN_USE: (StatusCode, &str) = (StatusCode::CONFLICT, "resource_in_use");
pub(super) const TAKEN: (StatusCode, &str) = (StatusCode::CONFLICT, "already_exists");
pub(super) const CYCLE: (StatusCode, &str) = (StatusCode::CONFLICT, "role_cycle");
pub(super) const NO_ROLE: (StatusCode, &str) = (StatusCode::NOT_FOUND, "role_not_found");
/// An entity tag no object has.
pub(super) const OLD_TAG: &str = "\"0000\"";

pub(super) fn role_uri(id: RoleId) -> String {
    format!("{ROLES}/{id}")
}

pub(super) fn builtin(name: &str) -> RoleId {
    builtin_role_id(name).expect("a built-in role")
}

pub(super) fn view_grant(repository: &str) -> PrivilegeGrant {
    PrivilegeGrant::RepositoryView {
        format: Some(RepoFormat::Raw),
        repository: repository.to_owned(),
    }
}

impl Users {
    /// A stored custom privilege that reads `repository`.
    pub(super) async fn privilege(&self, name: &str, repository: &str) -> Privilege {
        self.privilege_of(name, view_grant(repository)).await
    }

    pub(super) async fn privilege_of(&self, name: &str, grant: PrivilegeGrant) -> Privilege {
        let privilege = Privilege {
            id: PrivilegeId::generate(),
            name: name.to_owned(),
            description: format!("about {name}"),
            builtin: false,
            grant,
            actions: vec![Action::Read, Action::Browse],
        };
        let made = PrivilegeRepo::create_checked(&self.store, &privilege).await;
        assert_eq!(made.expect("store"), PrivilegeCreation::Created, "{name}");
        privilege
    }

    /// A stored custom role.
    pub(super) async fn role(
        &self,
        name: &str,
        privileges: &[PrivilegeId],
        nested: &[RoleId],
    ) -> Role {
        let role = Role {
            id: RoleId::generate(),
            name: name.to_owned(),
            description: format!("about {name}"),
            builtin: false,
            privilege_ids: privileges.to_vec(),
            nested_role_ids: nested.to_vec(),
        };
        let made = RoleRepo::create_checked(&self.store, &role).await;
        assert_eq!(made.expect("store"), RoleCreation::Created, "{name}");
        role
    }

    /// A group mapping that grants the role.
    pub(super) async fn mapping(&self, group: &str, role: RoleId) -> IdpGroupMapping {
        let mapping = IdpGroupMapping {
            id: IdpGroupMappingId::generate(),
            provider: IdpProvider::Oidc,
            external_group: group.to_owned(),
            role_id: role,
            priority: 0,
        };
        let stored = IdpMappingRepo::upsert(&self.store, &mapping).await;
        stored.expect("mapping");
        mapping
    }

    /// A stored local account that holds the roles through manual rows.
    pub(super) async fn holder(
        &self,
        name: &str,
        roles: &[RoleId],
    ) -> rustryx_core::identity::User {
        let user = self.local(name, &[]).await;
        let state = rustryx_core::ports::UserState::of(&user, []);
        let set = UserRepo::set_manual_roles_seen(&self.store, user.id, &state, roles).await;
        assert_eq!(set.expect("store"), rustryx_core::ports::UserWrite::Written);
        user
    }

    /// The built-in privilege that grants everything.
    pub(super) async fn admin_privilege(&self) -> Privilege {
        let all = PrivilegeRepo::list(&self.store).await.expect("privileges");
        let mut granting = all.into_iter().filter(|p| p.grant == PrivilegeGrant::Admin);
        granting.next().expect("the built-in admin privilege")
    }

    /// A GET that is answered with 200.
    pub(super) async fn read(&self, uri: &str) -> Answer {
        let answer = self.send("GET", uri, None, None).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri}: {}", answer.text);
        answer
    }

    /// The current entity tag of the object at `uri`.
    pub(super) async fn tag_at(&self, uri: &str) -> String {
        self.read(uri).await.tag().to_owned()
    }

    pub(super) async fn stored_role(&self, id: RoleId) -> Option<Role> {
        RoleRepo::get(&self.store, id).await.expect("store")
    }

    /// The names of every stored role, sorted.
    pub(super) async fn role_names(&self) -> Vec<String> {
        let roles = RoleRepo::list(&self.store).await.expect("roles");
        let mut names: Vec<_> = roles.into_iter().map(|role| role.name).collect();
        names.sort_unstable();
        names
    }

    /// How often the node was told to forget the rights it resolved.
    pub(super) fn rights_forgotten(&self) -> usize {
        self.accounts.rights_forgotten()
    }
}

/// The names of the items of a page, in its order.
pub(super) fn names(page: &Value) -> Vec<&str> {
    let items = page["items"].as_array().expect("items");
    items
        .iter()
        .map(|item| item["name"].as_str().expect("a name"))
        .collect()
}

/// The ids of a list of an answer, sorted the way the views sort them.
pub(super) fn sorted<T: ToString>(ids: &[T]) -> Vec<String> {
    let mut texts: Vec<_> = ids.iter().map(ToString::to_string).collect();
    texts.sort_unstable();
    texts
}

#[tokio::test]
async fn a_role_has_exactly_these_fields() {
    let node = users().await;
    let (write, read) = (
        node.privilege("raw-write", "raw-files").await,
        node.privilege("raw-read", "raw-files").await,
    );
    let developer = builtin(ROLE_NX_DEVELOPER);
    let inner = node.role("inner", &[], &[]).await;
    let nested = [developer, inner.id];
    let role = node.role("raw-users", &[write.id, read.id], &nested).await;
    node.holder("ada", &[role.id]).await;
    node.holder("bob", &[role.id, developer]).await;
    // A row a group wrote is no manual assignment.
    let synced = node.local("carol", &[]).await;
    UserRepo::replace_roles_for_origin(&node.store, synced.id, RoleOrigin::Ldap, &[role.id])
        .await
        .expect("roles");
    node.mapping("/team/raw", role.id).await;

    let expected = json!({
        "id": role.id.to_string(),
        "name": "raw-users",
        "description": "about raw-users",
        "builtin": false,
        "privilege_ids": sorted(&[write.id, read.id]),
        "nested_role_ids": sorted(&nested),
        "privileges": [
            { "id": read.id.to_string(), "name": "raw-read", "builtin": false },
            { "id": write.id.to_string(), "name": "raw-write", "builtin": false },
        ],
        "nested_roles": [
            { "id": inner.id.to_string(), "name": "inner" },
            { "id": developer.to_string(), "name": ROLE_NX_DEVELOPER },
        ],
        "assigned_users": 2,
        "mapped_groups": 1,
    });
    let one = node.read(&role_uri(role.id)).await;
    assert_eq!(one.body, expected);
    assert!(one.tag().starts_with('"'), "a strong entity tag");
    let page = node.read(&format!("{ROLES}?q=RAW")).await;
    assert_eq!(page.body, json!({ "items": [expected], "next": null }));
}

#[tokio::test]
async fn the_built_in_roles_are_listed_with_what_they_hold() {
    let node = users().await;
    let page = node.read(ROLES).await;
    let listed = names(&page.body);
    assert_eq!(
        listed,
        [ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, ROLE_NX_DEVELOPER]
    );
    let admin = &page.body["items"][0];
    assert_eq!(admin["builtin"], true);
    let all = node.admin_privilege().await;
    let held = json!([{ "id": all.id.to_string(), "name": all.name, "builtin": true }]);
    assert_eq!(admin["privileges"], held);
    assert_eq!(admin["assigned_users"], 0);
    node.root().await;
    let again = node.read(&role_uri(builtin(ROLE_NX_ADMIN))).await;
    assert_eq!(again.body["assigned_users"], 1);
}

#[tokio::test]
async fn the_list_of_roles_is_filtered_before_it_is_cut_into_pages() {
    let node = users().await;
    for name in ["beta", "Alpha", "alps", "gamma"] {
        node.role(name, &[], &[]).await;
    }
    // The order is the one of the bytes of the name, so capitals come first.
    let first = node.read(&format!("{ROLES}?builtin=false&limit=3")).await;
    assert_eq!(names(&first.body), ["Alpha", "alps", "beta"]);
    let token = first.body["next"].as_str().expect("a next page");
    let rest = format!("{ROLES}?builtin=false&limit=3&after={token}");
    let rest = node.read(&rest).await;
    assert_eq!(names(&rest.body), ["gamma"]);
    assert_eq!(rest.body["next"], Value::Null);

    let prefixed = node.read(&format!("{ROLES}?q=aL")).await;
    assert_eq!(names(&prefixed.body), ["Alpha", "alps"]);
    let builtin_only = node.read(&format!("{ROLES}?builtin=true&q=nx-a")).await;
    assert_eq!(
        names(&builtin_only.body),
        [ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS]
    );
    // A sign of a pattern is a character of the name here.
    assert_eq!(
        names(&node.read(&format!("{ROLES}?q=%25")).await.body).len(),
        0
    );
}

#[tokio::test]
async fn a_query_of_the_list_that_is_not_valid_is_refused() {
    let node = users().await;
    node.role("one", &[], &[]).await;
    node.role("two", &[], &[]).await;
    let long = "x".repeat(129);
    for (query, expected) in [
        ("limit=0".to_owned(), QUERY),
        ("limit=many".to_owned(), QUERY),
        (format!("q={long}"), QUERY),
        ("q=".to_owned(), QUERY),
        ("builtin=perhaps".to_owned(), QUERY),
        // A misspelt filter must not look like a list that was filtered.
        ("built_in=true".to_owned(), QUERY),
        (
            "after=bm90IGEgdG9rZW4".to_owned(),
            (StatusCode::BAD_REQUEST, "invalid_page_token"),
        ),
    ] {
        let answer = node
            .send("GET", &format!("{ROLES}?{query}"), None, None)
            .await;
        assert_eq!(answer.refusal(), expected, "{query}: {}", answer.text);
    }
    // A limit above the maximum is clamped, as the contract says.
    let clamped = node.read(&format!("{ROLES}?limit=5000")).await;
    assert_eq!(names(&clamped.body).len(), 5);
    // The token of another list is no position in this one.
    let other = node.read("/api/v1/privileges?limit=1").await;
    let token = other.body["next"].as_str().expect("a next page");
    let answer = node
        .send("GET", &format!("{ROLES}?after={token}"), None, None)
        .await;
    let bad_token = (StatusCode::BAD_REQUEST, "invalid_page_token");
    assert_eq!(answer.refusal(), bad_token);
}

#[tokio::test]
async fn the_effective_privileges_follow_the_nesting() {
    let node = users().await;
    let (own, deep) = (
        node.privilege("own", "raw-a").await,
        node.privilege("deep", "raw-b").await,
    );
    node.privilege("unrelated", "raw-c").await;
    let inner = node
        .role("inner", &[deep.id], &[builtin(ROLE_NX_DEVELOPER)])
        .await;
    let outer = node.role("outer", &[own.id, deep.id], &[inner.id]).await;
    let uri = format!("{}/effective-privileges", role_uri(outer.id));
    let answer = node.read(&uri).await;
    let listed = names(&answer.body);
    assert_eq!(listed, ["deep", "nx-developer-repository-view", "own"]);
    let item = &answer.body["items"][0];
    let fields = ["actions", "builtin", "description", "grant", "id", "name"];
    assert_eq!(
        keys(item),
        fields,
        "a privilege as it is, without its users"
    );
    assert_eq!(item["actions"], json!(["browse", "read"]));
    assert_eq!(keys(&answer.body), ["items"]);

    let empty = node.role("empty", &[], &[]).await;
    let uri = format!("{}/effective-privileges", role_uri(empty.id));
    assert_eq!(node.read(&uri).await.body, json!({ "items": [] }));
    let missing = format!("{}/effective-privileges", role_uri(RoleId::generate()));
    let answer = node.send("GET", &missing, None, None).await;
    assert_eq!(answer.refusal(), NO_ROLE);
}

#[tokio::test]
async fn only_an_administrator_reads_and_writes_roles() {
    let node = users().await;
    let role = node.role("team", &[], &[]).await;
    let one = role_uri(role.id);
    let effective = format!("{one}/effective-privileges");
    let body = json!({ "name": "other" });
    for (method, uri) in [
        ("GET", ROLES),
        ("POST", ROLES),
        ("GET", one.as_str()),
        ("PUT", one.as_str()),
        ("DELETE", one.as_str()),
        ("GET", effective.as_str()),
    ] {
        let sent = (method != "GET" && method != "DELETE").then_some(&body);
        let answer = node.send_as("reader", method, uri, None, sent).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{method} {uri}");
        let answer = node.send_as("nobody", method, uri, None, sent).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    assert_eq!(node.role_names().await.len(), 4);
    assert_eq!(node.events().len(), 0);
}
