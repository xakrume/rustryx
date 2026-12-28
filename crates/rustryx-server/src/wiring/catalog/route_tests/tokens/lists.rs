//! What `GET /api/v1/api-tokens`, `GET /api/v1/me/tokens` and `GET /api/v1/api-tokens/{token_id}`
//! select, how the lists page, and the entity tag of one token.

use axum::body::Body;
use http::Request;
use tower::ServiceExt;

use super::*;

fn names(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name"))
        .collect()
}

/// Tokens of two users, one per property a filter looks at. Every name says what is special, and
/// every token is a minute older than the one before it.
async fn several(node: &Node) -> (User, Vec<ApiToken>) {
    let bob = account(node, "bob").await;
    let alice = node.alice.id;
    let tokens: Vec<ApiToken> = [
        token(alice, "plain"),
        ApiToken {
            last_used_at: None,
            ..token(alice, "unused")
        },
        ApiToken {
            expires_at: None,
            ..token(alice, "endless")
        },
        ApiToken {
            expires_at: Some(NOW),
            ..token(alice, "expiring-now")
        },
        ApiToken {
            expires_at: Some(NOW + Duration::MICROSECOND),
            ..token(bob.id, "expiring-next")
        },
        ApiToken {
            expires_at: Some(NOW - Duration::DAY),
            revoked_at: Some(NOW - Duration::HOUR),
            last_used_at: None,
            ..token(bob.id, "revoked-and-expired")
        },
    ]
    .into_iter()
    .zip(1..)
    .map(|(token, age)| ApiToken {
        created_at: NOW - Duration::MINUTE * age,
        ..token
    })
    .collect();
    // Stored in another order than they are listed in.
    for token in tokens.iter().rev() {
        store(node, token).await;
    }
    (bob, tokens)
}

#[tokio::test]
async fn an_administrator_sees_the_tokens_of_every_user_with_their_owners_newest_first() {
    let (node, _) = recorded().await;
    let (bob, tokens) = several(&node).await;
    let states = ["active", "active", "active", "expired", "active", "revoked"];
    let expected: Vec<_> = tokens
        .iter()
        .zip(states)
        .map(|(token, state)| {
            let owner = if token.user_id == bob.id {
                &bob
            } else {
                &node.alice
            };
            item_of(owner, token, state)
        })
        .collect();
    let page = node.read(ALL, "admin").await;
    assert_eq!(page, json!({ "items": expected, "next": null }));

    // The whole items are compared above; this names what must never be added to them.
    let text = page.to_string();
    for hidden in ["token_hash", "hash-", "secret"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
}

#[tokio::test]
async fn every_filter_selects_alone_and_two_filters_select_together() {
    let (node, _) = recorded().await;
    let (bob, tokens) = several(&node).await;
    let everything: Vec<&str> = tokens.iter().map(|token| token.name.as_str()).collect();
    let bob = bob.id;
    let project = "0192f6c4-5a1e-7000-8000-000000000077";
    let soon = "2026-12-01T10:20:30.123457Z";
    for (query, expected) in [
        (
            format!("owner_id={bob}"),
            vec!["expiring-next", "revoked-and-expired"],
        ),
        ("kind=personal".to_owned(), everything.clone()),
        ("kind=robot".to_owned(), vec![]),
        ("kind=service".to_owned(), vec![]),
        (
            "state=active".to_owned(),
            vec!["plain", "unused", "endless", "expiring-next"],
        ),
        ("state=expired".to_owned(), vec!["expiring-now"]),
        ("state=revoked".to_owned(), vec!["revoked-and-expired"]),
        ("state=disabled".to_owned(), vec![]),
        (
            "never_used=true".to_owned(),
            vec!["unused", "revoked-and-expired"],
        ),
        ("never_used=false".to_owned(), everything),
        // Before the instant, not at it, and never a token without an expiry.
        (
            format!("expiring_before={soon}"),
            vec!["expiring-now", "revoked-and-expired"],
        ),
        (format!("project_id={project}"), vec![]),
        (
            format!("owner_id={bob}&state=active"),
            vec!["expiring-next"],
        ),
        ("never_used=true&state=active".to_owned(), vec!["unused"]),
        (
            format!("owner_id={bob}&expiring_before={soon}"),
            vec!["revoked-and-expired"],
        ),
        ("kind=robot&state=active".to_owned(), vec![]),
    ] {
        let page = node.read(&format!("{ALL}?{query}"), "admin").await;
        assert_eq!(names(&page), expected, "{query}");
        assert_eq!(page["next"], Value::Null, "{query}");
    }
}

/// A token is expired from the instant `expires_at` on, for the filter and for the shown state.
#[tokio::test]
async fn the_filter_and_the_shown_state_change_at_the_same_instant() {
    let (node, clock) = recorded().await;
    let expires_at = NOW + Duration::SECOND;
    let brief = ApiToken {
        expires_at: Some(expires_at),
        ..token(node.alice.id, "brief")
    };
    store(&node, &brief).await;
    for (at, state) in [
        (expires_at - Duration::MICROSECOND, "active"),
        (expires_at, "expired"),
        (expires_at + Duration::MICROSECOND, "expired"),
    ] {
        clock.set(at);
        for (uri, who) in [(ALL, "admin"), (URI, "alice")] {
            let shown = node.read(uri, who).await;
            assert_eq!(shown["items"][0]["state"], state, "{uri} {at}");
            for filter in ["active", "expired"] {
                let page = node.read(&format!("{uri}?state={filter}"), who).await;
                let expected = usize::from(filter == state);
                assert_eq!(names(&page).len(), expected, "{uri} {filter} {at}");
            }
        }
    }
}

/// Seven tokens, of which three were made at one instant, so a page ends inside the tie.
#[tokio::test]
async fn the_pages_of_a_list_hold_every_token_once() {
    let (node, _) = recorded().await;
    let bob = account(&node, "bob").await;
    store(&node, &token(bob.id, "of-bob")).await;
    for (n, age) in [1, 2, 3, 3, 3, 4, 5].into_iter().enumerate() {
        let own = ApiToken {
            created_at: NOW - Duration::MINUTE * age,
            ..token(node.alice.id, &format!("t{n}"))
        };
        store(&node, &own).await;
    }
    let mine = format!("owner_id={}&", node.alice.id);
    for (uri, filter, who) in [
        (ALL, mine.as_str(), "admin"),
        (URI, "state=active&", "alice"),
    ] {
        let whole = node.read(&format!("{uri}?{filter}"), who).await;
        let expected = whole["items"].as_array().expect("items");
        assert_eq!(expected.len(), 7, "{uri}");
        let mut seen = Vec::new();
        let mut after = String::new();
        for page in 1.. {
            let address = format!("{uri}?{filter}limit=2{after}");
            let answer = node.read(&address, who).await;
            seen.extend(answer["items"].as_array().expect("items").clone());
            let Some(next) = answer["next"].as_str() else {
                assert_eq!(page, 4, "{uri}");
                break;
            };
            assert_eq!(names(&answer).len(), 2, "{uri}");
            after = format!("&after={next}");
        }
        assert_eq!(&seen, expected, "{uri}");
    }
}

#[tokio::test]
async fn must_not_accept_the_page_token_of_the_other_list() {
    let (node, _) = recorded().await;
    several(&node).await;
    for (from, who, to, other) in [(ALL, "admin", URI, "alice"), (URI, "alice", ALL, "admin")] {
        let first = node.read(&format!("{from}?limit=1"), who).await;
        let next = first["next"].as_str().expect("more pages");
        let uri = format!("{to}?after={next}");
        let (status, body) = node.call(Method::GET, &uri, Some(other), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{to}: {body}");
        assert_eq!(body["error"]["code"], "invalid_page_token", "{to}");
    }
}

#[tokio::test]
async fn must_not_guess_what_a_malformed_query_means() {
    let (node, _) = recorded().await;
    several(&node).await;
    for (query, code) in [
        ("limit=0", "invalid_query"),
        ("limit=-1", "invalid_query"),
        ("limit=many", "invalid_query"),
        ("state=gone", "invalid_query"),
        ("after=garbage", "invalid_page_token"),
        ("after=", "invalid_page_token"),
        ("unheard_of=1", "invalid_query"),
    ] {
        for (uri, who) in [(ALL, "admin"), (URI, "alice")] {
            let uri = format!("{uri}?{query}");
            let (status, body) = node.call(Method::GET, &uri, Some(who), None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert_eq!(body["error"]["code"], code, "{uri}");
        }
    }
    for query in [
        "owner_id=alice",
        "kind=other",
        "never_used=maybe",
        "expiring_before=tomorrow",
        "project_id=1",
        // A filter that matches nothing does not hide a mistake in another one.
        "kind=robot&owner_id=alice",
        "kind=robot&expiring_before=tomorrow",
    ] {
        let uri = format!("{ALL}?{query}");
        let (status, body) = node.call(Method::GET, &uri, Some("admin"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "invalid_query", "{uri}");
    }
    let uri = format!("{ALL}?kind=robot&after=garbage");
    let (_, body) = node.call(Method::GET, &uri, Some("admin"), None).await;
    assert_eq!(body["error"]["code"], "invalid_page_token", "{body}");
}

#[tokio::test]
async fn a_limit_above_the_maximum_is_clamped() {
    let (node, _) = recorded().await;
    for n in 0..1001 {
        store(&node, &token(node.alice.id, &format!("t{n}"))).await;
    }
    for (uri, who) in [(ALL, "admin"), (URI, "alice")] {
        for (query, expected) in [("", 100), ("?limit=99999999999", 1000)] {
            let page = node.read(&format!("{uri}{query}"), who).await;
            assert_eq!(names(&page).len(), expected, "{uri}{query}");
            assert!(page["next"].is_string(), "{uri}{query}");
        }
    }
}

/// `owner_id` is a filter of the administrators' list. Here it is an unknown parameter, and the
/// owner is always the caller.
#[tokio::test]
async fn must_not_list_the_tokens_of_another_user_under_me() {
    let (node, _) = recorded().await;
    let (bob, _) = several(&node).await;
    let own = ["plain", "unused", "endless", "expiring-now"];
    assert_eq!(names(&node.read(URI, "alice").await), own);

    let uri = format!("{URI}?owner_id={}", bob.id);
    let (status, body) = node.call(Method::GET, &uri, Some("alice"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "invalid_query");
    assert!(!body.to_string().contains("expiring-next"), "{body}");
}

#[tokio::test]
async fn a_list_over_a_store_that_is_down_is_a_503() {
    let (node, _) = recorded().await;
    node.store.set_unavailable(true);
    let one = format!("{ALL}/{}", ApiTokenId::generate());
    for (uri, who) in [(ALL, "admin"), (URI, "alice"), (one.as_str(), "admin")] {
        let (status, body) = node.call(Method::GET, uri, Some(who), None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "store_unavailable", "{uri}");
    }
}

/// The entity tag of a GET that is answered with 200.
async fn tag_of(node: &Node, uri: &str) -> String {
    let request = Request::builder()
        .uri(uri)
        .header("authorization", "Bearer admin")
        .body(Body::empty())
        .expect("request");
    let response = node
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    let tag = response.headers().get("etag").expect("an entity tag");
    tag.to_str().expect("text").to_owned()
}

#[tokio::test]
async fn one_token_is_read_like_a_listed_one_and_its_tag_moves_with_an_edit_only() {
    let (node, clock) = recorded().await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;
    let uri = format!("{ALL}/{}", ci.id);
    assert_eq!(node.read(&uri, "admin").await, item(&node, &ci, "active"));

    let tag = tag_of(&node, &uri).await;
    assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");
    // A use and an expiry are no edits.
    TokenRepo::touch_last_used(&node.store, ci.id, NOW)
        .await
        .expect("use");
    clock.advance(std::time::Duration::from_hours(48));
    assert_eq!(node.read(&uri, "admin").await["state"], "expired");
    assert_eq!(tag_of(&node, &uri).await, tag);

    TokenRepo::revoke(&node.store, ci.id, NOW)
        .await
        .expect("revoked");
    assert_ne!(tag_of(&node, &uri).await, tag);
}

#[tokio::test]
async fn one_token_is_read_by_administrators_only() {
    let (node, _) = recorded().await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;
    let uri = format!("{ALL}/{}", ci.id);
    for (who, expected) in [(None, 401), (Some("reader"), 403), (Some("alice"), 403)] {
        let (status, body) = node.call(Method::GET, &uri, who, None).await;
        assert_eq!(status.as_u16(), expected, "{who:?}: {body}");
    }
    for (id, status, code) in [
        (
            ApiTokenId::generate().to_string(),
            404,
            "api_token_not_found",
        ),
        ("not-an-id".to_owned(), 400, "invalid_path"),
    ] {
        let uri = format!("{ALL}/{id}");
        let (answered, body) = node.call(Method::GET, &uri, Some("admin"), None).await;
        assert_eq!(answered.as_u16(), status, "{body}");
        assert_eq!(body["error"]["code"], code);
    }
}
