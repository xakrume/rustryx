//! `/api/v1/users`: what an account looks like and the list. The writes with a body are in
//! [`writes`] and [`roles`], the delete, the password reset and the end of the sessions in
//! [`removal`], the writers that overtake each other in [`races`], what must never show a
//! password in [`secrets`], the real authentication chain in [`chain`], and every answer against
//! the contract in [`contract`].

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use rustryx_core::audit::AuditEvent;
use rustryx_core::identity::{
    ApiToken, NewUser, ROLE_NX_ADMIN, ROLE_NX_DEVELOPER, RoleOrigin, User, UserSource,
};
use rustryx_core::ids::{ApiTokenId, RoleId, UserId};
use rustryx_core::ports::{AuditSink, TokenRepo, UserCreation, UserRepo};
use rustryx_testkit::fixtures::user;
use rustryx_testkit::{FixedClock, MemStore, builtin_role_id};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;

use super::{Node, node_of, stamp};
use crate::wiring::account_security::doubles::NotedAccounts;
use crate::wiring::catalog::{CatalogDeps, CatalogModule};
use crate::wiring::catalog_search_tests::deps;

mod chain;
mod contract;
mod races;
mod removal;
mod roles;
mod secrets;
mod writes;

const URI: &str = "/api/v1/users";
const T0: OffsetDateTime = datetime!(2026-01-01 10:00:00.5 UTC);
/// A password the rules accept.
const PASSWORD: &str = "a long initial secret";

const LOCAL_FIELDS: [&str; 5] = ["display_name", "email", "enabled", "roles", "password"];
const EXTERNAL_REASON: &str = "Profile fields come from the identity provider.";

/// What a client reads of an answer. The tests of the roles and of the privileges read their
/// answers the same way, so this harness is theirs too.
pub(super) struct Answer {
    pub(super) status: StatusCode,
    pub(super) etag: Option<String>,
    pub(super) location: Option<String>,
    pub(super) text: String,
    pub(super) body: Value,
}

impl Answer {
    pub(super) fn refusal(&self) -> (StatusCode, &str) {
        let code = self.body["error"]["code"].as_str().unwrap_or_default();
        (self.status, code)
    }

    /// The first field error of a 400: its pointer and its code.
    pub(super) fn field(&self) -> (&str, &str) {
        let fault = &self.body["error"]["details"]["fields"][0];
        let text = |key: &str| fault[key].as_str().unwrap_or_default();
        (text("field"), text("code"))
    }

    /// The pointer and the code of the first field error of a 400 `invalid_input`.
    pub(super) fn fault(&self) -> (&str, &str) {
        let invalid = (StatusCode::BAD_REQUEST, "invalid_input");
        assert_eq!(self.refusal(), invalid, "{}", self.text);
        self.field()
    }

    pub(super) fn tag(&self) -> &str {
        self.etag.as_deref().expect("an ETag")
    }
}

/// A node whose store stamps with a clock of the test, and what it was told to forget.
pub(super) struct Users {
    pub(super) node: Node,
    pub(super) store: MemStore,
    pub(super) clock: FixedClock,
    pub(super) accounts: Arc<NotedAccounts>,
}

pub(super) async fn users() -> Users {
    let clock = FixedClock::new(T0);
    let store = MemStore::with_builtin_roles().with_clock(Arc::new(clock.clone()));
    users_of(store, clock, |ports| ports).await
}

/// [`users`] over a store of the test, with the ports the test replaces.
pub(super) async fn users_of(
    store: MemStore,
    clock: FixedClock,
    replace: impl FnOnce(CatalogDeps) -> CatalogDeps,
) -> Users {
    let accounts = Arc::new(NotedAccounts::new(Arc::new(clock.clone())));
    let audit: Arc<dyn AuditSink> = Arc::new(store.audit_sink());
    let (kept, time) = (Arc::clone(&accounts), clock.clone());
    let module = move |store: &MemStore, audit: Arc<dyn AuditSink>| {
        let ports = CatalogDeps {
            accounts: kept,
            clock: Arc::new(time),
            ..deps(store, audit)
        };
        CatalogModule::new(replace(ports))
    };
    let node = node_of(store.clone(), audit, module).await;
    Users {
        node,
        store,
        clock,
        accounts,
    }
}

fn role(name: &str) -> RoleId {
    builtin_role_id(name).expect("a built-in role")
}

impl Users {
    /// A request of `who`, one of the callers of the harness.
    pub(super) async fn send_as(
        &self,
        who: &str,
        method: &str,
        uri: &str,
        if_match: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        let text = body.map(Value::to_string);
        self.raw(who, method, uri, if_match, "application/json", text)
            .await
    }

    pub(super) async fn raw(
        &self,
        who: &str,
        method: &str,
        uri: &str,
        if_match: Option<&str>,
        content_type: &str,
        body: Option<String>,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {who}"))
            .header("content-type", content_type);
        if let Some(tag) = if_match {
            request = request.header("if-match", tag);
        }
        let body = body.map_or_else(Body::empty, Body::from);
        let request = request.body(body).expect("request");
        let response = self.node.router.clone().oneshot(request).await;
        let response = response.expect("response");
        let status = response.status();
        let header = |name: &str| {
            let value = response.headers().get(name)?;
            value.to_str().ok().map(str::to_owned)
        };
        let (etag, location) = (header("etag"), header("location"));
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await;
        let text = String::from_utf8(bytes.expect("body").to_vec()).expect("text");
        Answer {
            status,
            etag,
            location,
            body: serde_json::from_str(&text).unwrap_or(Value::Null),
            text,
        }
    }

    /// A request of the administrator that has no stored account.
    pub(super) async fn send(
        &self,
        method: &str,
        uri: &str,
        if_match: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        self.send_as("admin", method, uri, if_match, body).await
    }

    pub(super) async fn get(&self, id: UserId) -> Answer {
        let answer = self.send("GET", &one(id), None, None).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        answer
    }

    /// A stored account with manual roles.
    pub(super) async fn account(&self, new: &NewUser, roles: &[&str]) -> User {
        let roles: Vec<RoleId> = roles.iter().map(|name| role(name)).collect();
        let made = UserRepo::create_with_roles(&self.store, new, &roles).await;
        match made.expect("store") {
            UserCreation::Created(user) => Some(user),
            UserCreation::NameTaken(_) | UserCreation::UnknownRole(_) => None,
        }
        .expect("the account is created")
    }

    pub(super) async fn local(&self, name: &str, roles: &[&str]) -> User {
        self.account(&user(name, UserSource::Local), roles).await
    }

    /// The stored administrator that `Bearer root` signs in as.
    pub(super) async fn root(&self) -> User {
        self.local("root", &[ROLE_NX_ADMIN]).await
    }

    pub(super) async fn stored(&self, id: UserId) -> Option<User> {
        UserRepo::get(&self.store, id).await.expect("store")
    }

    /// Everything a write could change of an account, `null` when it is gone.
    pub(super) async fn shape(&self, id: UserId) -> Value {
        let Some(user) = self.stored(id).await else {
            return Value::Null;
        };
        let roles = UserRepo::roles_of(&self.store, id).await.expect("roles");
        let roles: Vec<_> = roles
            .into_iter()
            .map(|(role, origin)| json!([role.name, origin]))
            .collect();
        json!({
            "display_name": user.display_name,
            "email": user.email,
            "enabled": user.enabled,
            "tokens_valid_after": user.tokens_valid_after.map(stamp),
            "hash": user.password_hash.as_ref().map(|hash| hash.expose().to_owned()),
            "roles": roles,
        })
    }

    pub(super) fn forgotten(&self) -> Vec<UserId> {
        self.accounts.forgotten()
    }

    pub(super) fn events(&self) -> Vec<AuditEvent> {
        self.store.audit_sink().events()
    }

    /// The one record written since `before` records were there.
    pub(super) fn record_after(&self, before: usize) -> AuditEvent {
        let mut events = self.events();
        assert_eq!(events.len(), before + 1, "one record per change");
        events.pop().expect("a record")
    }
}

fn one(id: UserId) -> String {
    format!("{URI}/{id}")
}

fn token(owner: UserId, revoked: bool) -> ApiToken {
    let id = ApiTokenId::generate();
    ApiToken {
        id,
        user_id: owner,
        name: "ci".to_owned(),
        token_hash: id.to_string(),
        display_prefix: "ryx_ab".to_owned(),
        scopes: Vec::new(),
        expires_at: None,
        revoked_at: revoked.then_some(T0),
        last_used_at: None,
        created_at: T0,
    }
}

#[tokio::test]
async fn an_account_has_exactly_these_fields() {
    let users = users().await;
    let ada = users
        .local("ada", &[ROLE_NX_DEVELOPER, ROLE_NX_ADMIN])
        .await;
    let mapped = [role(ROLE_NX_DEVELOPER)];
    UserRepo::replace_roles_for_origin(&users.store, ada.id, RoleOrigin::Ldap, &mapped)
        .await
        .expect("roles");
    for new in [
        token(ada.id, false),
        token(ada.id, false),
        token(ada.id, true),
    ] {
        TokenRepo::create(&users.store, &new).await.expect("token");
    }
    let role_of = |name: &str, origin: &str| {
        json!({
            "role": { "id": role(name).to_string(), "name": name },
            "origin": origin,
            "groups": [],
        })
    };
    let expected = json!({
        "id": ada.id.to_string(),
        "username": "ada",
        "source": "local",
        "issuer": null,
        "subject": null,
        "email": "ada@example.test",
        "display_name": "ada",
        "enabled": true,
        "created_at": stamp(T0),
        "last_login_at": null,
        "roles": [
            role_of(ROLE_NX_ADMIN, "manual"),
            role_of(ROLE_NX_DEVELOPER, "manual"),
            role_of(ROLE_NX_DEVELOPER, "ldap"),
        ],
        "groups_seen": null,
        "token_count": 2,
        "tokens_valid_after": null,
        "editable_fields": LOCAL_FIELDS,
        "read_only_reason": null,
    });
    assert_eq!(users.get(ada.id).await.body, expected);
    let page = users.send("GET", &format!("{URI}?q=ad"), None, None).await;
    assert_eq!(page.body, json!({ "items": [expected], "next": null }));
}

#[tokio::test]
async fn an_account_of_an_identity_provider_shows_what_may_be_changed_here() {
    let users = users().await;
    for (name, source, label) in [
        ("kc", UserSource::Oidc, "oidc"),
        ("dir", UserSource::Ldap, "ldap"),
    ] {
        let stored = users.account(&user(name, source), &[]).await;
        let view = users.get(stored.id).await.body;
        assert_eq!(view["source"], label);
        assert_eq!(view["issuer"], json!(stored.issuer));
        assert_eq!(view["subject"], json!(stored.subject));
        assert_eq!(view["editable_fields"], json!(["enabled", "roles"]));
        assert_eq!(view["read_only_reason"], EXTERNAL_REASON);
    }
}

#[tokio::test]
async fn one_account_is_read_with_its_entity_tag_or_not_found() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let first = users.get(ada.id).await;
    let again = users.get(ada.id).await;
    assert_eq!(first.tag(), again.tag());
    assert!(first.tag().starts_with('"') && first.tag().ends_with('"'));

    let missing = users
        .send("GET", &one(UserId::generate()), None, None)
        .await;
    let not_found = (StatusCode::NOT_FOUND, "user_not_found");
    assert_eq!(missing.refusal(), not_found, "{}", missing.body);
    let odd = users.send("GET", &format!("{URI}/ada"), None, None).await;
    assert_eq!(odd.refusal(), (StatusCode::BAD_REQUEST, "invalid_path"));
}

/// Eight accounts with `alice` of the harness: two of one instant, names `LIKE` would read.
async fn crowd() -> Users {
    let users = users().await;
    for (name, source, roles) in [
        ("carol", UserSource::Local, vec![ROLE_NX_ADMIN]),
        ("Bob", UserSource::Local, vec![ROLE_NX_DEVELOPER]),
        ("a_b", UserSource::Local, vec![]),
        ("a%b", UserSource::Local, vec![]),
        ("axb", UserSource::Local, vec![]),
        ("kc", UserSource::Oidc, vec![]),
        ("dir", UserSource::Ldap, vec![]),
    ] {
        // `alice` was created with the node, at the first instant, and `carol` shares it.
        if name != "carol" {
            users.clock.advance(Duration::from_secs(1));
        }
        let mut new = user(name, source);
        new.display_name = (name == "carol").then(|| "Zed Admin".to_owned());
        new.email = (name == "Bob").then(|| "Robert@Example.test".to_owned());
        let id = users.account(&new, &roles).await.id;
        if name == "dir" {
            let mapped = [role(ROLE_NX_ADMIN)];
            UserRepo::replace_roles_for_origin(&users.store, id, RoleOrigin::Ldap, &mapped)
                .await
                .expect("roles");
            UserRepo::set_enabled(&users.store, id, false)
                .await
                .expect("disabled");
        }
    }
    users
}

impl Users {
    /// The names of every page of a list, read with pages of `limit`.
    async fn names(&self, query: &str, limit: usize) -> Vec<String> {
        let mut names = Vec::new();
        let mut after = String::new();
        loop {
            let uri = format!("{URI}?limit={limit}&{query}{after}");
            let page = self.send("GET", &uri, None, None).await;
            assert_eq!(page.status, StatusCode::OK, "{uri}: {}", page.body);
            let items = page.body["items"].as_array().expect("items");
            assert!(items.len() <= limit, "{uri}");
            let listed = items.iter().filter_map(|item| item["username"].as_str());
            names.extend(listed.map(str::to_owned));
            match page.body["next"].as_str() {
                Some(next) => after = format!("&after={next}"),
                None => return names,
            }
        }
    }
}

#[tokio::test]
async fn the_list_is_sorted_by_name_or_creation_across_pages() {
    let users = crowd().await;
    let by_name = ["a%b", "a_b", "alice", "axb", "Bob", "carol", "dir", "kc"];
    for limit in [1, 3, 1000] {
        assert_eq!(users.names("", limit).await, by_name, "the default order");
        assert_eq!(users.names("sort=username", limit).await, by_name);
        let mut backwards = users.names("sort=-username", limit).await;
        backwards.reverse();
        assert_eq!(backwards, by_name);

        let oldest = users.names("sort=created_at", limit).await;
        let mut tie = oldest[..2].to_vec();
        tie.sort();
        assert_eq!(tie, ["alice", "carol"], "each once");
        assert_eq!(oldest[2..], ["Bob", "a_b", "a%b", "axb", "kc", "dir"]);
        let mut newest = users.names("sort=-created_at", limit).await;
        newest.reverse();
        assert_eq!(newest, oldest);
    }
}

#[tokio::test]
async fn the_filters_combine_and_apply_before_the_page_is_cut() {
    const NOBODY: [&str; 0] = [];
    let users = crowd().await;
    // A page of one: a filter that ran after the cut would answer empty pages.
    let listed = |query: &'static str| users.names(query, 1);
    assert_eq!(listed("q=AL").await, ["alice"]);
    assert_eq!(listed("q=robert%40").await, ["Bob"]);
    assert_eq!(listed("q=zed").await, ["carol"]);
    assert_eq!(listed("q=lice").await, NOBODY, "a prefix, not a part");
    assert_eq!(listed("q=a_").await, ["a_b"]);
    assert_eq!(listed("q=a%25").await, ["a%b"]);
    assert_eq!(listed("q=%25").await, NOBODY);

    assert_eq!(listed("source=oidc").await, ["kc"]);
    assert_eq!(listed("source=ldap").await, ["dir"]);
    assert_eq!(listed("enabled=false").await, ["dir"]);
    assert_eq!(listed("role=nx-admin").await, ["carol", "dir"]);
    assert_eq!(listed("role=nx-developer").await, ["Bob"]);
    assert_eq!(listed("role=none").await, NOBODY);
    let counted = "role=nx-admin&source=local&enabled=true";
    assert_eq!(listed(counted).await, ["carol"], "what the guard counts");
    assert_eq!(listed("q=a&source=local&sort=-username").await.len(), 4);
}

#[tokio::test]
async fn the_page_size_has_a_default_a_floor_and_a_ceiling() {
    let users = crowd().await;
    let size = |body: &Value| body["items"].as_array().map(Vec::len);
    let all = users.send("GET", URI, None, None).await;
    assert_eq!(
        (size(&all.body), &all.body["next"]),
        (Some(8), &json!(null))
    );
    let clamped = users
        .send("GET", &format!("{URI}?limit=5000"), None, None)
        .await;
    assert_eq!(size(&clamped.body), Some(8));
    for query in ["limit=0", "limit=-1", "limit=many"] {
        let refused = users
            .send("GET", &format!("{URI}?{query}"), None, None)
            .await;
        let invalid = (StatusCode::BAD_REQUEST, "invalid_query");
        assert_eq!(refused.refusal(), invalid, "{query}: {}", refused.body);
    }
}

#[tokio::test]
async fn a_query_the_list_cannot_answer_is_refused_with_its_own_code() {
    let users = crowd().await;
    let long = format!("q={}", "a".repeat(129));
    for (query, code) in [
        ("sort=email", "unsupported_sort"),
        ("sort=", "unsupported_sort"),
        ("sort=USERNAME", "unsupported_sort"),
        ("source=keycloak", "invalid_query"),
        ("enabled=maybe", "invalid_query"),
        ("disabled=true", "invalid_query"),
        (long.as_str(), "invalid_query"),
        ("q=a%00", "invalid_query"),
        // The contract bounds `q` from below: an empty one is no way to ask for everything.
        ("q=", "invalid_query"),
        ("q=&source=local", "invalid_query"),
        ("role=a%0Ab", "invalid_query"),
        ("after=nonsense", "invalid_page_token"),
        ("after=dXNlcjp4", "invalid_page_token"),
    ] {
        let refused = users
            .send("GET", &format!("{URI}?{query}"), None, None)
            .await;
        let expected = (StatusCode::BAD_REQUEST, code);
        assert_eq!(refused.refusal(), expected, "{query}: {}", refused.body);
    }
}

#[tokio::test]
async fn a_page_token_belongs_to_the_order_it_was_issued_for() {
    let users = crowd().await;
    let orders = ["username", "-username", "created_at", "-created_at"];
    for issued in orders {
        let first = format!("{URI}?limit=2&sort={issued}");
        let first = users.send("GET", &first, None, None).await;
        let token = first.body["next"].as_str().expect("a next page");
        for used in orders {
            let uri = format!("{URI}?limit=2&sort={used}&after={token}");
            let answer = users.send("GET", &uri, None, None).await;
            if used == issued {
                assert_eq!(answer.status, StatusCode::OK, "{uri}");
            } else {
                let invalid = (StatusCode::BAD_REQUEST, "invalid_page_token");
                assert_eq!(answer.refusal(), invalid, "{issued} used for {used}");
            }
        }
    }
}

/// Every operation of the area, with a body that would pass.
fn operations(id: UserId) -> Vec<(&'static str, String, Option<Value>)> {
    let new = json!({ "username": "new", "password": PASSWORD });
    vec![
        ("GET", URI.to_owned(), None),
        ("POST", URI.to_owned(), Some(new)),
        ("GET", one(id), None),
        ("PATCH", one(id), Some(json!({ "enabled": false }))),
        ("DELETE", one(id), None),
        (
            "PUT",
            format!("{}/roles", one(id)),
            Some(json!({ "role_ids": [] })),
        ),
        (
            "POST",
            format!("{}/actions/reset-password", one(id)),
            Some(json!({ "password": PASSWORD })),
        ),
        ("POST", format!("{}/actions/sign-out", one(id)), None),
    ]
}

#[tokio::test]
async fn only_an_administrator_reaches_an_operation_and_a_stranger_changes_nothing() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let before = users.shape(ada.id).await;
    for (method, uri, body) in operations(ada.id) {
        for (who, status) in [
            ("nobody", StatusCode::UNAUTHORIZED),
            ("reader", StatusCode::FORBIDDEN),
            ("alice", StatusCode::FORBIDDEN),
        ] {
            let answer = users.send_as(who, method, &uri, None, body.as_ref()).await;
            assert_eq!(answer.status, status, "{who}: {method} {uri}");
        }
    }
    assert_eq!(users.shape(ada.id).await, before);
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());
    let found = UserRepo::find_by_username(&users.store, "new").await;
    assert!(found.expect("store").is_none());
}
