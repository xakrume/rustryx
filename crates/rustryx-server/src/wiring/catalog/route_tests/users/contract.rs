//! Every answer of the user operations is one the contract declares: the status is listed for
//! the operation, the body fits its schema, and the code of a refusal is in the catalogue.
//!
//! Each test ends with the list of the answers it saw, so a case that stops being reached is
//! a failure and not a gap nobody notices.

use std::collections::BTreeSet;

use http::StatusCode;
use rustryx_core::identity::{
    ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, ROLE_NX_DEVELOPER, RoleOrigin, User, UserSource,
};
use rustryx_core::ids::UserId;
use rustryx_core::ports::{TokenRepo, UserRepo};
use rustryx_testkit::fixtures::user;
use serde_json::{Value, json};

use super::{Answer, PASSWORD, T0, URI, Users, one, role, token, users};
use crate::wiring::contract_tests::shape::Contract;

const STALE: &str = "\"0000\"";

/// One request: who sends what, with which entity tag and body.
struct Ask {
    who: &'static str,
    method: &'static str,
    uri: String,
    tag: Option<String>,
    body: Option<Value>,
}

fn by(who: &'static str, method: &'static str, uri: &str) -> Ask {
    Ask {
        who,
        method,
        uri: uri.to_owned(),
        tag: None,
        body: None,
    }
}

impl Ask {
    fn tag(self, tag: &str) -> Self {
        Self {
            tag: Some(tag.to_owned()),
            ..self
        }
    }

    fn body(self, body: Value) -> Self {
        Self {
            body: Some(body),
            ..self
        }
    }
}

/// The node, the contract, and which answers were held against it.
struct Checked {
    users: Users,
    contract: Contract,
    seen: BTreeSet<(u16, String)>,
    root: User,
    ada: User,
    /// An account of an identity provider.
    kc: User,
}

async fn checked() -> Checked {
    let users = users().await;
    let root = users.root().await;
    let ada = users.local("ada", &[ROLE_NX_DEVELOPER]).await;
    let kc = users.account(&user("kc", UserSource::Oidc), &[]).await;
    Checked {
        users,
        contract: Contract::load(),
        seen: BTreeSet::new(),
        root,
        ada,
        kc,
    }
}

impl Checked {
    /// A request whose answer must be one the contract declares for `operation`.
    async fn ask(&mut self, operation: &str, ask: Ask) -> Answer {
        let (tag, body) = (ask.tag.as_deref(), ask.body.as_ref());
        let answer = self.users.send_as(ask.who, ask.method, &ask.uri, tag, body);
        self.hold(operation, answer.await)
    }

    fn hold(&mut self, operation: &str, answer: Answer) -> Answer {
        let shown = (!answer.text.is_empty()).then_some(&answer.body);
        let problems = self.contract.problems(operation, answer.status, shown);
        let status = answer.status;
        let none = Vec::<String>::new();
        assert_eq!(problems, none, "{operation} {status}: {}", answer.text);
        let code = answer.body["error"]["code"].as_str().unwrap_or_default();
        self.seen.insert((status.as_u16(), code.to_owned()));
        answer
    }

    async fn all(&mut self, operation: &str, asks: Vec<Ask>) {
        for ask in asks {
            self.ask(operation, ask).await;
        }
    }

    fn saw(&self) -> Vec<(u16, &str)> {
        let seen = self.seen.iter();
        seen.map(|(status, code)| (*status, code.as_str()))
            .collect()
    }

    async fn tag(&self, id: UserId) -> String {
        self.users.get(id).await.tag().to_owned()
    }
}

#[tokio::test]
async fn the_list_answers_what_the_contract_declares() {
    let mut node = checked().await;
    let (store, kc, ada) = (node.users.store.clone(), node.kc.id, node.ada.id);
    // An account with everything a view can show: a mapped role, a token, a cut.
    UserRepo::replace_roles_for_origin(&store, kc, RoleOrigin::Oidc, &[role(ROLE_NX_ADMIN)])
        .await
        .expect("roles");
    TokenRepo::create(&store, &token(ada, false))
        .await
        .expect("token");
    UserRepo::set_tokens_valid_after(&store, ada, T0)
        .await
        .expect("cut");

    let page = node.ask("listUsers", by("admin", "GET", "/api/v1/users?limit=2"));
    let page = page.await;
    assert!(page.body["next"].is_string(), "{}", page.body);
    assert_eq!(page.body["items"].as_array().map(Vec::len), Some(2));
    let asks = [
        "",
        "?q=a&source=oidc&enabled=true&role=nx-admin&sort=-created_at",
        "?limit=0",
        "?sort=email",
        "?after=nonsense",
        "?source=github",
        "?enabled=maybe",
    ];
    let asks = asks.map(|query| by("admin", "GET", &format!("{URI}{query}")));
    node.all("listUsers", asks.into()).await;
    node.ask("listUsers", by("alice", "GET", URI)).await;

    let expected = [
        (200, ""),
        (400, "invalid_page_token"),
        (400, "invalid_query"),
        (400, "unsupported_sort"),
        (403, "forbidden"),
    ];
    assert_eq!(node.saw(), expected);
}

#[tokio::test]
async fn one_account_answers_what_the_contract_declares() {
    let mut node = checked().await;
    let asks = vec![
        by("admin", "GET", &one(node.ada.id)),
        by("admin", "GET", &one(node.kc.id)),
        by("admin", "GET", &one(node.root.id)),
        by("admin", "GET", &one(UserId::generate())),
        by("admin", "GET", "/api/v1/users/ada"),
        by("alice", "GET", &one(node.ada.id)),
    ];
    node.all("getUser", asks).await;
    let expected = [
        (200, ""),
        (400, "invalid_path"),
        (403, "forbidden"),
        (404, "user_not_found"),
    ];
    assert_eq!(node.saw(), expected);
}

#[tokio::test]
async fn a_creation_answers_what_the_contract_declares() {
    let mut node = checked().await;
    let new = |name: &str| json!({ "username": name, "password": PASSWORD });
    let full = json!({
        "username": "bob",
        "display_name": "Bob Builder",
        "email": "bob@example.org",
        "password": PASSWORD,
        "role_ids": [role(ROLE_NX_DEVELOPER)],
    });
    let made = node.ask("createUser", by("admin", "POST", URI).body(full));
    assert_eq!(made.await.status, StatusCode::CREATED);
    let anonymous = json!([role(ROLE_NX_ANONYMOUS)]);
    let bodies = [
        new("eve"),
        json!({ "username": "", "password": "short", "nonsense": 1 }),
        json!({ "username": "eve2", "password": PASSWORD, "role_ids": anonymous }),
        json!([]),
        new("BOB"),
        new("KC"),
    ];
    let asks = bodies.map(|body| by("admin", "POST", URI).body(body));
    node.all("createUser", asks.into()).await;
    let stranger = by("alice", "POST", URI).body(new("mallory"));
    node.ask("createUser", stranger).await;
    let cut_off = Some("{\"username\": ".to_owned());
    let broken = node
        .users
        .raw("admin", "POST", URI, None, "application/json", cut_off);
    let broken = broken.await;
    node.hold("createUser", broken);

    let expected = [
        (201, ""),
        (400, "invalid_input"),
        (400, "invalid_json"),
        (403, "forbidden"),
        (409, "already_exists"),
        (409, "username_conflict"),
    ];
    assert_eq!(node.saw(), expected);
}

const WRITE_REFUSALS: [(u16, &str); 8] = [
    (200, ""),
    (400, "invalid_input"),
    (403, "forbidden"),
    (404, "user_not_found"),
    (409, "cannot_modify_self"),
    (409, "last_admin"),
    (412, "precondition_failed"),
    (428, "precondition_required"),
];

#[tokio::test]
async fn a_patch_answers_what_the_contract_declares() {
    let mut node = checked().await;
    let off = || json!({ "enabled": false });
    let (tag, root_tag) = (node.tag(node.ada.id).await, node.tag(node.root.id).await);
    let kc_tag = node.tag(node.kc.id).await;
    let (ada, root, kc) = (one(node.ada.id), one(node.root.id), one(node.kc.id));
    let asks = vec![
        by("admin", "PATCH", &ada).body(off()),
        by("admin", "PATCH", &ada).tag(STALE).body(off()),
        by("admin", "PATCH", &ada)
            .tag(&tag)
            .body(json!({ "email": 7 })),
        by("alice", "PATCH", &ada).tag(&tag).body(off()),
        by("admin", "PATCH", &ada)
            .tag(&tag)
            .body(json!({ "display_name": "A", "email": null })),
        by("admin", "PATCH", &kc)
            .tag(&kc_tag)
            .body(json!({ "display_name": "Eve" })),
        by("admin", "PATCH", &kc).tag(&kc_tag).body(off()),
        by("root", "PATCH", &root).tag(&root_tag).body(off()),
        by("admin", "PATCH", &root).tag(&root_tag).body(off()),
        by("admin", "PATCH", &one(UserId::generate()))
            .tag(&tag)
            .body(off()),
        by("admin", "PATCH", "/api/v1/users/ada")
            .tag(&tag)
            .body(off()),
    ];
    node.all("patchUser", asks).await;

    let mut expected = WRITE_REFUSALS.to_vec();
    expected.extend([(400, "invalid_path"), (409, "external_identity")]);
    expected.sort_unstable();
    assert_eq!(node.saw(), expected);
}

#[tokio::test]
async fn a_replacement_of_the_roles_answers_what_the_contract_declares() {
    let mut node = checked().await;
    let none = || json!({ "role_ids": [] });
    let roles = |id| format!("{}/roles", one(id));
    let (tag, root_tag) = (node.tag(node.ada.id).await, node.tag(node.root.id).await);
    let (ada, root) = (roles(node.ada.id), roles(node.root.id));
    let admin = json!({ "role_ids": [role(ROLE_NX_ADMIN), role(ROLE_NX_DEVELOPER)] });
    let asks = vec![
        by("admin", "PUT", &ada).body(none()),
        by("admin", "PUT", &ada).tag(STALE).body(none()),
        by("admin", "PUT", &ada).tag(&tag).body(json!({})),
        by("admin", "PUT", &ada)
            .tag(&tag)
            .body(json!({ "role_ids": [UserId::generate()] })),
        by("alice", "PUT", &ada).tag(&tag).body(none()),
        by("admin", "PUT", &ada).tag(&tag).body(admin),
        by("root", "PUT", &root).tag(&root_tag).body(none()),
        by("admin", "PUT", &roles(UserId::generate()))
            .tag(&tag)
            .body(none()),
    ];
    node.all("setUserRoles", asks).await;
    // Only root is left as an administrator once ada is disabled.
    UserRepo::set_enabled(&node.users.store, node.ada.id, false)
        .await
        .expect("disabled");
    let last = by("admin", "PUT", &root).tag(&root_tag).body(none());
    node.ask("setUserRoles", last).await;
    assert_eq!(node.saw(), WRITE_REFUSALS);
}

#[tokio::test]
async fn a_reset_and_a_sign_out_answer_what_the_contract_declares() {
    let mut node = checked().await;
    let password = || json!({ "password": PASSWORD });
    let reset = |id| format!("{}/actions/reset-password", one(id));
    let asks = vec![
        by("admin", "POST", &reset(node.ada.id)).body(password()),
        by("admin", "POST", &reset(node.ada.id)).body(json!({ "password": "short" })),
        by("admin", "POST", &reset(node.kc.id)).body(password()),
        by("alice", "POST", &reset(node.ada.id)).body(password()),
        by("admin", "POST", &reset(UserId::generate())).body(password()),
    ];
    node.all("resetUserPassword", asks).await;
    let expected = [
        (204, ""),
        (400, "invalid_input"),
        (403, "forbidden"),
        (404, "user_not_found"),
        (409, "external_identity"),
    ];
    assert_eq!(node.saw(), expected);

    node.seen.clear();
    let sign_out = |id| format!("{}/actions/sign-out", one(id));
    let asks = vec![
        by("admin", "POST", &sign_out(node.kc.id)),
        by("alice", "POST", &sign_out(node.kc.id)),
        by("admin", "POST", &sign_out(UserId::generate())),
        by("admin", "POST", "/api/v1/users/kc/actions/sign-out"),
    ];
    node.all("signOutUser", asks).await;
    let expected = [
        (204, ""),
        (400, "invalid_path"),
        (403, "forbidden"),
        (404, "user_not_found"),
    ];
    assert_eq!(node.saw(), expected);
}

#[tokio::test]
async fn a_delete_answers_what_the_contract_declares() {
    let mut node = checked().await;
    let (ada, root) = (one(node.ada.id), one(node.root.id));
    let asks = vec![
        by("root", "DELETE", &root),
        by("admin", "DELETE", &root),
        by("alice", "DELETE", &ada),
        by("admin", "DELETE", &ada).tag(STALE),
        by("admin", "DELETE", &ada),
        by("admin", "DELETE", &ada),
        by("admin", "DELETE", "/api/v1/users/ada"),
    ];
    node.all("deleteUser", asks).await;
    let expected = [
        (204, ""),
        (400, "invalid_path"),
        (403, "forbidden"),
        (404, "user_not_found"),
        (409, "cannot_modify_self"),
        (409, "last_admin"),
        (412, "precondition_failed"),
    ];
    assert_eq!(node.saw(), expected);
}
