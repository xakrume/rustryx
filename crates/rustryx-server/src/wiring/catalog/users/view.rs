//! What an account looks like in an answer: `UserView` of the contract, and its entity tag.
//!
//! A view never holds the password hash: it is built field by field, and the hash is not one of
//! them.

use std::collections::HashMap;

use axum::Json;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode};
use rustryx_api::ApiError;
use rustryx_core::identity::{ROLE_NX_ADMIN, RoleOrigin, RoleRef, User, UserSource};
use rustryx_core::ids::UserId;
use rustryx_core::ports::UserState;
use serde_json::{Value, json};

use super::not_found;
use crate::wiring::catalog::{CatalogApi, source_name, stamp};
use crate::wiring::if_match;

/// `read_only_reason` of an account that an identity provider owns.
const EXTERNAL_REASON: &str = "Profile fields come from the identity provider.";

/// An account with the role rows it holds.
pub(super) struct Account {
    pub(super) user: User,
    pub(super) roles: Vec<(RoleRef, RoleOrigin)>,
}

impl Account {
    fn manual(&self) -> impl Iterator<Item = &RoleRef> {
        let manual = self
            .roles
            .iter()
            .filter(|(_, origin)| *origin == RoleOrigin::Manual);
        manual.map(|(role, _)| role)
    }

    /// The writable state: what the entity tag is made of and what a write expects to find.
    pub(super) fn state(&self) -> UserState {
        UserState::of(&self.user, self.manual().map(|role| role.id))
    }

    /// The names of the manual roles, in the order of the store.
    pub(super) fn manual_names(&self) -> Vec<&str> {
        self.manual().map(|role| role.name.as_str()).collect()
    }

    /// True when the account holds `nx-admin` through a manual row.
    pub(super) fn is_manual_admin(&self) -> bool {
        self.manual().any(|role| role.name == ROLE_NX_ADMIN)
    }

    pub(super) fn is_external(&self) -> bool {
        self.user.source != UserSource::Local
    }
}

/// The account as it is stored now, or 404.
pub(super) async fn load(api: &CatalogApi, id: UserId) -> Result<Account, ApiError> {
    let user = api.users.get(id).await?.ok_or_else(not_found)?;
    let roles = api.users.roles_of(id).await?;
    Ok(Account { user, roles })
}

/// The entity tag: the writable state, so neither the sessions nor the tokens are in it.
pub(super) fn tag(state: &UserState) -> String {
    let roles: Vec<String> = state.manual_roles.iter().map(ToString::to_string).collect();
    let profile = &state.profile;
    let writable = json!([profile.display_name, profile.email, profile.enabled, roles]);
    if_match::content_tag(writable.to_string().as_bytes())
}

const fn origin_name(origin: RoleOrigin) -> &'static str {
    match origin {
        RoleOrigin::Manual => "manual",
        RoleOrigin::Oidc => "oidc",
        RoleOrigin::Ldap => "ldap",
    }
}

/// `UserView` of the contract. `groups` of a role stays empty and `last_login_at` and
/// `groups_seen` stay null: nothing stores them.
pub(super) fn user_view(account: &Account, active_tokens: u64) -> Value {
    let user = &account.user;
    let roles: Vec<Value> = account
        .roles
        .iter()
        .map(|(role, origin)| {
            json!({
                "role": { "id": role.id, "name": role.name },
                "origin": origin_name(*origin),
                "groups": [],
            })
        })
        .collect();
    let (editable, reason): (&[&str], Option<&str>) = if account.is_external() {
        (&["enabled", "roles"], Some(EXTERNAL_REASON))
    } else {
        (
            &["display_name", "email", "enabled", "roles", "password"],
            None,
        )
    };
    json!({
        "id": user.id,
        "username": user.username,
        "source": source_name(user.source),
        "issuer": user.issuer,
        "subject": user.subject,
        "email": user.email,
        "display_name": user.display_name,
        "enabled": user.enabled,
        "created_at": stamp(user.created_at),
        "last_login_at": null,
        "roles": roles,
        "groups_seen": null,
        "token_count": active_tokens,
        "tokens_valid_after": user.tokens_valid_after.map(stamp),
        "editable_fields": editable,
        "read_only_reason": reason,
    })
}

/// The views of one page, with the roles and the token counts read for all of them at once.
pub(super) async fn page_views(api: &CatalogApi, users: Vec<User>) -> Result<Vec<Value>, ApiError> {
    let ids: Vec<UserId> = users.iter().map(|user| user.id).collect();
    let mut roles = api.users.roles_of_many(&ids).await?;
    let tokens: HashMap<UserId, u64> = api.tokens.count_active(&ids, api.clock.now()).await?;
    Ok(users
        .into_iter()
        .map(|user| {
            let active = tokens.get(&user.id).copied().unwrap_or(0);
            let roles = roles.remove(&user.id).unwrap_or_default();
            user_view(&Account { user, roles }, active)
        })
        .collect())
}

/// The account as it is stored now, with its entity tag. An answer never shows what was sent.
pub(super) async fn respond(
    api: &CatalogApi,
    id: UserId,
    status: StatusCode,
) -> Result<Response, ApiError> {
    let account = load(api, id).await?;
    let etag = tag(&account.state());
    let counts = api.tokens.count_active(&[id], api.clock.now()).await?;
    let active = counts.get(&id).copied().unwrap_or(0);
    let mut response = (status, Json(user_view(&account, active))).into_response();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(ETAG, value);
    }
    Ok(response)
}
