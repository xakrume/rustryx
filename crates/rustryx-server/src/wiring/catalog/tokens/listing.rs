//! The two lists of personal tokens: the caller's own and, for administrators, all of them. Both
//! are one paged query of the store, newest first.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, ApiQuery, Authorized, InteractiveGrant, RequestPrincipal};
use rustryx_core::ids::{ProjectId, UserId};
use rustryx_core::ports::{PageRequest, TokenFilter, TokenState};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::token_view;
use crate::wiring::assets::page_limit;
use crate::wiring::catalog::CatalogApi;
use crate::wiring::repositories::invalid_page_token;

/// `default` and `maximum` of the parameter `Limit` of the contract.
const LIMIT_DEFAULT: u32 = 100;
const LIMIT_MAX: u32 = 1000;

/// Parameters of `GET /api/v1/me/tokens`. The owner is not one of them: it is the caller.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OwnQuery {
    limit: Option<u64>,
    after: Option<String>,
    state: Option<StateParam>,
}

/// Parameters of `GET /api/v1/api-tokens`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EveryQuery {
    limit: Option<u64>,
    after: Option<String>,
    owner_id: Option<UserId>,
    kind: Option<KindParam>,
    state: Option<StateParam>,
    never_used: Option<bool>,
    expiring_before: Option<String>,
    project_id: Option<ProjectId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum KindParam {
    Personal,
    Robot,
    Service,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StateParam {
    Active,
    Expired,
    Revoked,
    Disabled,
}

/// What a request selects.
enum Selection {
    Tokens(TokenFilter),
    /// The request is valid and asks for something no personal token is: another kind, a project,
    /// or the state `disabled`, which only robots have. The store is not asked.
    Nothing,
}

impl Selection {
    /// `filter`, narrowed to a state.
    fn in_state(filter: TokenFilter, state: Option<StateParam>) -> Self {
        let state = match state {
            None => return Self::Tokens(filter),
            Some(StateParam::Active) => TokenState::Active,
            Some(StateParam::Expired) => TokenState::Expired,
            Some(StateParam::Revoked) => TokenState::Revoked,
            Some(StateParam::Disabled) => return Self::Nothing,
        };
        Self::Tokens(TokenFilter {
            state: Some(state),
            ..filter
        })
    }
}

impl EveryQuery {
    fn selection(&self) -> Result<Selection, ApiError> {
        let filter = TokenFilter {
            owner: self.owner_id,
            state: None,
            // `false` asks for no restriction: the contract has no filter for used tokens.
            never_used: self.never_used.unwrap_or(false),
            expiring_before: self.expiring_before.as_deref().map(instant).transpose()?,
        };
        let personal = self.kind.is_none_or(|kind| kind == KindParam::Personal);
        if !personal || self.project_id.is_some() {
            return Ok(Selection::Nothing);
        }
        Ok(Selection::in_state(filter, self.state))
    }
}

fn instant(text: &str) -> Result<OffsetDateTime, ApiError> {
    OffsetDateTime::parse(text, &Rfc3339).map_err(|_| {
        ApiError::bad_request(
            "invalid_query",
            "expiring_before must be a date and time of RFC 3339",
        )
    })
}

/// A page token names the list it was issued for, so the other one refuses it. It carries a
/// position only: the owner and the filters are applied on every request.
#[derive(Debug, Clone, Copy)]
enum Listing {
    Own,
    Every,
}

impl Listing {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Own => "me.",
            Self::Every => "all.",
        }
    }

    /// The token of the store in `after`.
    fn position(self, after: Option<&str>) -> Result<Option<String>, ApiError> {
        after
            .map(|after| {
                after
                    .strip_prefix(self.prefix())
                    .map(str::to_owned)
                    .ok_or_else(invalid_page_token)
            })
            .transpose()
    }

    async fn page(
        self,
        api: &CatalogApi,
        request: PageRequest,
        selection: Selection,
    ) -> Result<Json<Value>, ApiError> {
        let Selection::Tokens(filter) = selection else {
            return Ok(Json(json!({ "items": [], "next": null })));
        };
        // One instant for the filter and for the state that is shown.
        let now = api.clock.now();
        let page = api.tokens.list_owned(&filter, now, &request).await?;
        let items: Vec<Value> = page
            .items
            .iter()
            .map(|item| token_view(&item.token, &item.owner, now))
            .collect();
        let next = page.next.map(|next| format!("{}{next}", self.prefix()));
        Ok(Json(json!({ "items": items, "next": next })))
    }

    fn request(self, limit: Option<u64>, after: Option<&str>) -> Result<PageRequest, ApiError> {
        Ok(PageRequest {
            limit: page_limit(limit, LIMIT_DEFAULT, LIMIT_MAX)?,
            after: self.position(after)?,
        })
    }
}

pub(super) async fn my_tokens(
    _proof: Authorized<InteractiveGrant>,
    State(api): State<CatalogApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<OwnQuery>,
) -> Result<Json<Value>, ApiError> {
    let request = Listing::Own.request(query.limit, query.after.as_deref())?;
    // Without an owner the filter would select the tokens of everyone.
    let selection = match principal.user_id {
        None => Selection::Nothing,
        Some(owner) => {
            let own = TokenFilter {
                owner: Some(owner),
                ..TokenFilter::default()
            };
            Selection::in_state(own, query.state)
        }
    };
    Listing::Own.page(&api, request, selection).await
}

pub(super) async fn every_token(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiQuery(query): ApiQuery<EveryQuery>,
) -> Result<Json<Value>, ApiError> {
    let request = Listing::Every.request(query.limit, query.after.as_deref())?;
    let selection = query.selection()?;
    Listing::Every.page(&api, request, selection).await
}
