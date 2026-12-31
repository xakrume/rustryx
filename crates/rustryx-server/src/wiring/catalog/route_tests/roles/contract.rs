//! Every answer of the role operations is one the contract declares: the status is listed for
//! the operation, the body fits its schema, and the code of a refusal is in the catalogue.
//!
//! Each test ends with the list of the answers it saw, so a case that stops being reached is a
//! failure and not a gap nobody notices.

use std::collections::BTreeSet;

use rustryx_core::identity::{ROLE_NX_ADMIN, ROLE_NX_DEVELOPER};
use rustryx_core::ids::RoleId;
use serde_json::{Value, json};

use super::super::users::{Answer, Users};
use super::{OLD_TAG, ROLES, builtin, role_uri, users};
use crate::wiring::contract_tests::shape::Contract;

/// The node, the contract, and which answers were held against it.
pub(in super::super) struct Checked {
    pub(in super::super) node: Users,
    contract: Contract,
    seen: BTreeSet<(u16, String)>,
}

pub(in super::super) async fn checked() -> Checked {
    Checked {
        node: users().await,
        contract: Contract::load(),
        seen: BTreeSet::new(),
    }
}

impl Checked {
    /// A request of `who` whose answer must be one the contract declares for `operation`.
    pub(in super::super) async fn ask(
        &mut self,
        operation: &str,
        who: &str,
        (method, uri): (&str, &str),
        tag: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        let answer = self.node.send_as(who, method, uri, tag, body).await;
        let shown = (!answer.text.is_empty()).then_some(&answer.body);
        let problems = self.contract.problems(operation, answer.status, shown);
        let status = answer.status;
        let none = Vec::<String>::new();
        assert_eq!(problems, none, "{operation} {status}: {}", answer.text);
        let code = answer.body["error"]["code"].as_str().unwrap_or_default();
        self.seen.insert((status.as_u16(), code.to_owned()));
        answer
    }

    /// The answers seen since the last call.
    pub(in super::super) fn saw(&mut self) -> Vec<(u16, String)> {
        std::mem::take(&mut self.seen).into_iter().collect()
    }
}

fn codes(expected: &[(u16, &str)]) -> Vec<(u16, String)> {
    let owned = expected.iter();
    owned
        .map(|(status, code)| (*status, (*code).to_owned()))
        .collect()
}

#[tokio::test]
async fn the_reads_answer_what_the_contract_declares() {
    let mut at = checked().await;
    let read = at.node.privilege("raw-read", "raw").await;
    let inner = at
        .node
        .role("inner", &[read.id], &[builtin(ROLE_NX_DEVELOPER)])
        .await;
    let outer = at.node.role("outer", &[read.id], &[inner.id]).await;
    at.node.holder("ada", &[outer.id]).await;
    at.node.mapping("/team", outer.id).await;

    let page = at
        .ask(
            "listRoles",
            "admin",
            ("GET", "/api/v1/roles?limit=2"),
            None,
            None,
        )
        .await;
    assert!(page.body["next"].is_string());
    for query in [
        "",
        "?q=o&builtin=false",
        "?limit=0",
        "?after=nonsense",
        "?builtin=maybe",
    ] {
        let uri = format!("{ROLES}{query}");
        at.ask("listRoles", "admin", ("GET", &uri), None, None)
            .await;
    }
    at.ask("listRoles", "alice", ("GET", ROLES), None, None)
        .await;
    let expected = [
        (200, ""),
        (400, "invalid_page_token"),
        (400, "invalid_query"),
        (403, "forbidden"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    let missing = role_uri(RoleId::generate());
    for uri in [
        role_uri(outer.id),
        role_uri(builtin(ROLE_NX_ADMIN)),
        missing.clone(),
    ] {
        at.ask("getRole", "admin", ("GET", &uri), None, None).await;
    }
    at.ask(
        "getRole",
        "admin",
        ("GET", "/api/v1/roles/outer"),
        None,
        None,
    )
    .await;
    at.ask("getRole", "alice", ("GET", &role_uri(outer.id)), None, None)
        .await;
    let expected = [
        (200, ""),
        (400, "invalid_path"),
        (403, "forbidden"),
        (404, "role_not_found"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    let operation = "getRoleEffectivePrivileges";
    for uri in [role_uri(outer.id), missing] {
        let uri = format!("{uri}/effective-privileges");
        at.ask(operation, "admin", ("GET", &uri), None, None).await;
    }
    let uri = format!("{}/effective-privileges", role_uri(outer.id));
    at.ask(operation, "alice", ("GET", &uri), None, None).await;
    let expected = [(200, ""), (403, "forbidden"), (404, "role_not_found")];
    assert_eq!(at.saw(), codes(&expected));
}

#[tokio::test]
async fn the_writes_answer_what_the_contract_declares() {
    let mut at = checked().await;
    let read = at.node.privilege("raw-read", "raw").await;
    let full = json!({
        "name": "team",
        "description": "The team",
        "privilege_ids": [read.id],
        "nested_role_ids": [builtin(ROLE_NX_DEVELOPER)],
    });
    let bodies = [
        full.clone(),
        full,
        json!({ "name": "" }),
        json!({ "name": "x", "nested_role_ids": [builtin(ROLE_NX_ADMIN)] }),
        json!([]),
    ];
    let mut made = Vec::new();
    for body in &bodies {
        let answer = at
            .ask("createRole", "admin", ("POST", ROLES), None, Some(body))
            .await;
        made.push(answer);
    }
    let stranger = json!({ "name": "theirs" });
    at.ask(
        "createRole",
        "alice",
        ("POST", ROLES),
        None,
        Some(&stranger),
    )
    .await;
    let expected = [
        (201, ""),
        (400, "invalid_input"),
        (403, "forbidden"),
        (409, "already_exists"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    let id: RoleId = serde_json::from_value(made[0].body["id"].clone()).expect("an id");
    let uri = role_uri(id);
    let tag = made[0].tag().to_owned();
    let own = json!({ "name": "team", "nested_role_ids": [id] });
    let renamed = json!({ "name": "crew" });
    let developer = role_uri(builtin(ROLE_NX_DEVELOPER));
    let developer_tag = at.node.tag_at(&developer).await;
    let missing = role_uri(RoleId::generate());
    let asks = [
        ("admin", uri.as_str(), None, &renamed),
        ("admin", uri.as_str(), Some(OLD_TAG), &renamed),
        ("admin", uri.as_str(), Some(tag.as_str()), &bodies[2]),
        ("admin", uri.as_str(), Some(tag.as_str()), &own),
        (
            "admin",
            developer.as_str(),
            Some(developer_tag.as_str()),
            &renamed,
        ),
        ("admin", missing.as_str(), Some(tag.as_str()), &renamed),
        ("alice", uri.as_str(), Some(tag.as_str()), &renamed),
        ("admin", uri.as_str(), Some(tag.as_str()), &renamed),
    ];
    for (who, uri, tag, body) in asks {
        at.ask("updateRole", who, ("PUT", uri), tag, Some(body))
            .await;
    }
    let expected = [
        (200, ""),
        (400, "invalid_input"),
        (403, "forbidden"),
        (404, "role_not_found"),
        (409, "builtin_read_only"),
        (409, "role_cycle"),
        (412, "precondition_failed"),
        (428, "precondition_required"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    at.node.holder("ada", &[id]).await;
    let forced = format!("{uri}?force=true");
    let odd = format!("{uri}?force=perhaps");
    let asks = [
        ("admin", uri.as_str(), None),
        ("admin", uri.as_str(), Some(OLD_TAG)),
        ("admin", odd.as_str(), None),
        ("admin", developer.as_str(), None),
        ("admin", missing.as_str(), None),
        ("alice", uri.as_str(), None),
        ("admin", forced.as_str(), None),
    ];
    for (who, uri, tag) in asks {
        at.ask("deleteRole", who, ("DELETE", uri), tag, None).await;
    }
    let expected = [
        (204, ""),
        (400, "invalid_query"),
        (403, "forbidden"),
        (404, "role_not_found"),
        (409, "builtin_read_only"),
        (409, "resource_in_use"),
        (412, "precondition_failed"),
    ];
    assert_eq!(at.saw(), codes(&expected));
}
