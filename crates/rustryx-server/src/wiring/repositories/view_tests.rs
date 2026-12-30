//! The view of a repository whose blob store row is gone. Only the settings name the store, so
//! only an administrator, who gets the settings, meets the failure.

use std::sync::Arc;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_api::ApiError;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{Action, Principal, ROLE_NX_ADMIN};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{Decision, RbacChecker, ResourceRef, SystemClock};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use serde_json::Value;

use super::RepositoryViews;
use crate::wiring::visibility::Sight;

/// Everyone may browse, only `nx-admin` is an administrator.
struct Browsers;

#[async_trait]
impl RbacChecker for Browsers {
    async fn check(
        &self,
        _: &Principal,
        action: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(if action == Action::Browse {
            Decision::Allow
        } else {
            Decision::Deny
        })
    }

    async fn is_admin(&self, principal: &Principal) -> Result<bool, AuthError> {
        Ok(principal.has_role(ROLE_NX_ADMIN))
    }

    async fn can_see_repository(
        &self,
        _: &Principal,
        _: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }
}

/// The view of a proxy in a node that holds no blob store.
async fn view_without_a_store(principal: &Principal) -> Result<Value, ApiError> {
    let views = RepositoryViews {
        blob_stores: Arc::new(MemStore::with_builtin_roles()),
        rbac: Arc::new(Browsers),
        clock: Arc::new(SystemClock),
        base_url: None,
        fallback_scheme: "http",
        anonymous_enabled: false,
        upstreams: None,
    };
    let proxy = repository("raw-proxy", RepoFormat::Raw, RepoType::Proxy);
    let view = views
        .view(
            principal,
            &proxy,
            Sight::Whole,
            "http://node.example.test",
            None,
        )
        .await?;
    Ok(serde_json::to_value(view).expect("json"))
}

#[tokio::test]
async fn must_not_look_up_the_blob_store_for_a_caller_who_gets_no_settings() {
    let view = view_without_a_store(&principal_with_roles(&[]))
        .await
        .expect("view");
    assert_eq!(view["name"], "raw-proxy");
    assert_eq!(view["permissions"]["browse"], true);
    assert!(view.get("blob_store").is_none(), "{view}");
    assert!(view.get("proxy").is_none(), "{view}");
}

#[tokio::test]
async fn a_missing_blob_store_is_reported_to_an_administrator() {
    let error = view_without_a_store(&principal_with_roles(&[ROLE_NX_ADMIN]))
        .await
        .expect_err("the store is missing");
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

/// The status of the upstream is for everyone who sees the proxy. It tells how the upstream is
/// and not where it is: the address is a setting, and settings are for administrators.
#[tokio::test]
async fn a_caller_without_the_settings_reads_the_state_of_the_upstream_and_not_its_address() {
    let view = view_without_a_store(&principal_with_roles(&[]))
        .await
        .expect("view");
    let expected = serde_json::json!({
        "state": "unknown",
        "blocked_until": null,
        "last_error_code": null,
        "last_checked_at": null,
        "circuit": "closed",
    });
    assert_eq!(view["upstream"], expected);
    let host = url::Url::parse(rustryx_testkit::fixtures::PROXY_REMOTE_URL).expect("url");
    let host = host.host_str().expect("host").to_owned();
    assert!(!view.to_string().contains(&host), "{view}");
}
