//! Every answer of the privilege operations is one the contract declares. The frame of these
//! tests is the one of the roles (`roles::contract`).

use rustryx_core::ids::PrivilegeId;
use serde_json::json;

use super::super::roles::OLD_TAG;
use super::super::roles::contract::checked;
use super::{PRIVILEGES, privilege_uri, through};

fn codes(expected: &[(u16, &str)]) -> Vec<(u16, String)> {
    let owned = expected.iter();
    owned
        .map(|(status, code)| (*status, (*code).to_owned()))
        .collect()
}

#[tokio::test]
async fn the_reads_answer_what_the_contract_declares() {
    let mut at = checked().await;
    let docs = at.node.selector("docs").await;
    let read = at.node.privilege("raw-read", "raw").await;
    let selected = at
        .node
        .privilege_of("docs-read", through("*", docs.id))
        .await;
    at.node.role("readers", &[read.id, selected.id], &[]).await;

    let first = format!("{PRIVILEGES}?limit=2");
    let page = at
        .ask("listPrivileges", "admin", ("GET", &first), None, None)
        .await;
    assert!(page.body["next"].is_string());
    let queries = [
        "",
        "?q=r&builtin=false&kind=repository-view&repository=raw",
        "?kind=admin",
        "?repository=*",
        "?kind=everything",
        "?limit=0",
        "?after=nonsense",
    ];
    for query in queries {
        let uri = format!("{PRIVILEGES}{query}");
        at.ask("listPrivileges", "admin", ("GET", &uri), None, None)
            .await;
    }
    at.ask("listPrivileges", "alice", ("GET", PRIVILEGES), None, None)
        .await;
    let expected = [
        (200, ""),
        (400, "invalid_page_token"),
        (400, "invalid_query"),
        (403, "forbidden"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    let all = at.node.admin_privilege().await;
    let missing = privilege_uri(PrivilegeId::generate());
    for id in [read.id, selected.id, all.id] {
        at.ask(
            "getPrivilege",
            "admin",
            ("GET", &privilege_uri(id)),
            None,
            None,
        )
        .await;
    }
    at.ask("getPrivilege", "admin", ("GET", &missing), None, None)
        .await;
    let named = format!("{PRIVILEGES}/raw-read");
    at.ask("getPrivilege", "admin", ("GET", &named), None, None)
        .await;
    at.ask(
        "getPrivilege",
        "alice",
        ("GET", &privilege_uri(read.id)),
        None,
        None,
    )
    .await;
    let expected = [
        (200, ""),
        (400, "invalid_path"),
        (403, "forbidden"),
        (404, "privilege_not_found"),
    ];
    assert_eq!(at.saw(), codes(&expected));
}

#[tokio::test]
async fn the_writes_answer_what_the_contract_declares() {
    let mut at = checked().await;
    let docs = at.node.selector("docs").await;
    let view = json!({ "type": "repository-view", "format": null, "repository": "*" });
    let selected = json!({
        "type": "repository-content-selector",
        "repository": "raw",
        "selector_id": docs.id,
    });
    let full = json!({ "name": "p", "description": "P", "grant": view, "actions": ["read"] });
    let bodies = [
        full.clone(),
        json!({ "name": "s", "grant": selected, "actions": ["browse", "delete"] }),
        full,
        json!({ "name": "a", "grant": { "type": "admin" }, "actions": ["read"] }),
        json!({ "name": "" }),
        json!("p"),
    ];
    let mut made = Vec::new();
    for body in &bodies {
        let answer = at
            .ask(
                "createPrivilege",
                "admin",
                ("POST", PRIVILEGES),
                None,
                Some(body),
            )
            .await;
        made.push(answer);
    }
    at.ask(
        "createPrivilege",
        "alice",
        ("POST", PRIVILEGES),
        None,
        Some(&bodies[0]),
    )
    .await;
    let expected = [
        (201, ""),
        (400, "invalid_input"),
        (403, "forbidden"),
        (409, "already_exists"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    let id: PrivilegeId = serde_json::from_value(made[0].body["id"].clone()).expect("an id");
    let uri = privilege_uri(id);
    let tag = made[0].tag().to_owned();
    let narrowed = json!({ "name": "p", "grant": view, "actions": ["browse"] });
    let taken = json!({ "name": "s", "grant": view, "actions": ["browse"] });
    let all = privilege_uri(at.node.admin_privilege().await.id);
    let all_tag = at.node.tag_at(&all).await;
    let missing = privilege_uri(PrivilegeId::generate());
    let asks = [
        ("admin", uri.as_str(), None, &narrowed),
        ("admin", uri.as_str(), Some(OLD_TAG), &narrowed),
        ("admin", uri.as_str(), Some(tag.as_str()), &bodies[4]),
        ("admin", uri.as_str(), Some(tag.as_str()), &taken),
        ("admin", all.as_str(), Some(all_tag.as_str()), &narrowed),
        ("admin", missing.as_str(), Some(tag.as_str()), &narrowed),
        ("alice", uri.as_str(), Some(tag.as_str()), &narrowed),
        ("admin", uri.as_str(), Some(tag.as_str()), &narrowed),
    ];
    for (who, uri, tag, body) in asks {
        at.ask("updatePrivilege", who, ("PUT", uri), tag, Some(body))
            .await;
    }
    let expected = [
        (200, ""),
        (400, "invalid_input"),
        (403, "forbidden"),
        (404, "privilege_not_found"),
        (409, "already_exists"),
        (409, "builtin_read_only"),
        (412, "precondition_failed"),
        (428, "precondition_required"),
    ];
    assert_eq!(at.saw(), codes(&expected));

    at.node.role("holders", &[id], &[]).await;
    let forced = format!("{uri}?force=true");
    let odd = format!("{uri}?force=perhaps");
    let asks = [
        ("admin", uri.as_str(), None),
        ("admin", uri.as_str(), Some(OLD_TAG)),
        ("admin", odd.as_str(), None),
        ("admin", all.as_str(), None),
        ("admin", missing.as_str(), None),
        ("alice", uri.as_str(), None),
        ("admin", forced.as_str(), None),
    ];
    for (who, uri, tag) in asks {
        at.ask("deletePrivilege", who, ("DELETE", uri), tag, None)
            .await;
    }
    let expected = [
        (204, ""),
        (400, "invalid_query"),
        (403, "forbidden"),
        (404, "privilege_not_found"),
        (409, "builtin_read_only"),
        (409, "resource_in_use"),
        (412, "precondition_failed"),
    ];
    assert_eq!(at.saw(), codes(&expected));
}
