//! `GET /api/v1/idp-group-mappings`.

use http::{Method, StatusCode};
use rustryx_core::identity::{IdpGroupMapping, IdpProvider};
use rustryx_core::ids::IdpGroupMappingId;
use rustryx_core::ports::IdpMappingRepo;
use rustryx_testkit::builtin_role_id;
use serde_json::json;

use super::node;

#[tokio::test]
async fn the_mappings_of_one_provider_are_listed() {
    let node = node().await;
    let role_id = builtin_role_id("nx-developer").expect("builtin");
    let mut pages = Vec::new();
    for (provider, label, group) in [
        (IdpProvider::Oidc, "oidc", "/dev"),
        (IdpProvider::Ldap, "ldap", "cn=dev,dc=example"),
    ] {
        let mapping = IdpGroupMapping {
            id: IdpGroupMappingId::generate(),
            provider,
            external_group: group.to_owned(),
            role_id,
            priority: 7,
        };
        IdpMappingRepo::upsert(&node.store, &mapping)
            .await
            .expect("mapping");
        pages.push(json!({
            "items": [{
                "id": mapping.id.to_string(),
                "provider": label,
                "external_group": group,
                "role_id": role_id.to_string(),
                "priority": 7,
            }],
            "next": null,
        }));
    }
    // Without a provider the answer is the one for `oidc`, not both.
    for (query, page) in [("", 0), ("?provider=oidc", 0), ("?provider=ldap", 1)] {
        let uri = format!("/api/v1/idp-group-mappings{query}");
        assert_eq!(node.read(&uri, "admin").await, pages[page], "{query}");
    }
}

#[tokio::test]
async fn an_unknown_provider_is_a_bad_request() {
    let uri = "/api/v1/idp-group-mappings?provider=saml";
    let (status, body) = node()
        .await
        .call(Method::GET, uri, Some("admin"), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_query");
    assert_eq!(body["error"]["message"], "Unknown provider");
}
