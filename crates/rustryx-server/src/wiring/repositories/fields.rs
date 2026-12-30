//! Checks of single settings that creating and changing a repository share.

use std::sync::Arc;

use rustryx_api::{ApiError, ErrorDetails, FieldError};
use rustryx_core::ids::{CleanupPolicyId, RoutingRuleId};
use rustryx_core::model::{RepoFormat, RepoType, UpstreamAuth};
use rustryx_core::ports::{CleanupPolicyRepo, RoutingRuleRepo};
use rustryx_core::secret::Secret;
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;

/// The bounds of the contract (`ProxyConfigInput`, `UpstreamAuthInput`, `RepositoryPatch`).
const MAX_AGE_SECS: u64 = 31_536_000;
const MAX_NEGATIVE_TTL_SECS: u64 = 86_400;
const MAX_CONCURRENT_UPSTREAM: u64 = 256;
pub(super) const MAX_URL_LEN: usize = 2048;
const MAX_USERNAME_LEN: usize = 256;
const MAX_PASSWORD_LEN: usize = 4096;
const MAX_CLEANUP_POLICIES: usize = 16;

/// The problems found in a request body. All of them are reported at once.
#[derive(Default)]
pub(super) struct Faults(Vec<FieldError>);

impl Faults {
    /// `field` is a JSON pointer into the body. `message` must not repeat a value: a body can
    /// hold a password.
    pub(super) fn add(&mut self, field: impl Into<String>, code: &'static str, message: &str) {
        self.0.push(FieldError::new(field, code, message));
    }

    pub(super) fn wrong_type(&mut self, field: impl Into<String>, expected: &str) {
        self.add(field, "invalid_type", &format!("Expected {expected}"));
    }

    pub(super) fn unknown(&mut self, field: impl Into<String>) {
        self.add(field, "unknown_field", "There is no such field");
    }

    /// The value of `field` as a `T`. The reason of a mismatch is not taken from the parser, whose
    /// message repeats the value.
    pub(super) fn parse<T: DeserializeOwned>(
        &mut self,
        field: impl Into<String>,
        value: &Value,
        expected: &str,
    ) -> Option<T> {
        let parsed = T::deserialize(value).ok();
        if parsed.is_none() {
            self.wrong_type(field, expected);
        }
        parsed
    }

    /// 400 with every problem, when there is one.
    pub(super) fn into_result(self) -> Result<(), ApiError> {
        if self.0.is_empty() {
            return Ok(());
        }
        Err(invalid("The request is not valid")
            .with_details(ErrorDetails::new().with_fields(self.0)))
    }
}

pub(super) fn invalid(message: &str) -> ApiError {
    ApiError::bad_request("invalid_input", message)
}

/// The column is a signed 64 bit number.
pub(super) fn check_quota(bytes: Option<u64>, faults: &mut Faults) {
    if bytes.is_some_and(|bytes| i64::try_from(bytes).is_err()) {
        faults.add("/quota_bytes", "out_of_range", "The number is too large");
    }
}

/// The numbers of a proxy.
#[derive(Clone, Copy)]
pub(super) enum ProxyNumber {
    ContentMaxAge,
    MetadataMaxAge,
    NegativeTtl,
    Concurrency,
}

impl ProxyNumber {
    pub(super) fn named(name: &str) -> Option<Self> {
        match name {
            "content_max_age_secs" => Some(Self::ContentMaxAge),
            "metadata_max_age_secs" => Some(Self::MetadataMaxAge),
            "negative_cache_ttl_secs" => Some(Self::NegativeTtl),
            "max_concurrent_upstream" => Some(Self::Concurrency),
            _ => None,
        }
    }

    const fn pointer(self) -> &'static str {
        match self {
            Self::ContentMaxAge => "/proxy/content_max_age_secs",
            Self::MetadataMaxAge => "/proxy/metadata_max_age_secs",
            Self::NegativeTtl => "/proxy/negative_cache_ttl_secs",
            Self::Concurrency => "/proxy/max_concurrent_upstream",
        }
    }

    const fn bounds(self) -> (u64, u64) {
        match self {
            Self::ContentMaxAge | Self::MetadataMaxAge => (0, MAX_AGE_SECS),
            Self::NegativeTtl => (0, MAX_NEGATIVE_TTL_SECS),
            Self::Concurrency => (1, MAX_CONCURRENT_UPSTREAM),
        }
    }

    /// The value when it is within the bounds, otherwise a fault.
    pub(super) fn checked(self, value: Option<u64>, faults: &mut Faults) -> Option<u64> {
        let (low, high) = self.bounds();
        let valid = value.filter(|value| (low..=high).contains(value));
        if valid.is_none() {
            let message = format!("Expected a whole number from {low} to {high}");
            faults.add(self.pointer(), "out_of_range", &message);
        }
        valid
    }
}

/// The upstream has to pass the filter that also guards every request to it.
pub(super) fn check_upstream(policy: &UpstreamUrlPolicy, raw: &str) -> Result<(), ApiError> {
    if raw.len() > MAX_URL_LEN {
        let mut faults = Faults::default();
        faults.add("/proxy/remote_url", "too_long", "At most 2048 characters");
        return faults.into_result();
    }
    let url = Url::parse(raw).map_err(|_| rejected("invalid_url"))?;
    policy
        .check_url(&url)
        .map_err(|rejection| rejected(rejection.label()))
}

fn rejected(rule: &str) -> ApiError {
    ApiError::bad_request("upstream_url_rejected", "The upstream URL is not allowed")
        .with_details(ErrorDetails::new().with_rule(rule))
}

/// The credentials a body asks for at the pointer `at`. `null` means none. Without a password
/// the stored one stays, and where nothing is stored (`stored` is `None`) that is a fault.
///
/// The body is read by hand and not by a deserializer: its error message repeats a value of the
/// wrong type, and that value can be the password.
pub(super) fn auth_of(
    at: &str,
    body: &Value,
    stored: Option<&UpstreamAuth>,
    faults: &mut Faults,
) -> Option<UpstreamAuth> {
    if body.is_null() {
        return None;
    }
    let Some(object) = body.as_object() else {
        faults.wrong_type(at, "an object or null");
        return None;
    };
    for key in object.keys() {
        if key != "username" && key != "password" {
            faults.unknown(at);
        }
    }
    let username = text(object.get("username"), MAX_USERNAME_LEN);
    if username.is_none() {
        let message = "Expected 1 to 256 characters";
        faults.add(format!("{at}/username"), "required", message);
    }
    let password = match object.get("password") {
        None => {
            let kept = stored.map(|auth| auth.password.clone());
            if kept.is_none() {
                let message = "There is no stored password to keep";
                faults.add(format!("{at}/password"), "required", message);
            }
            kept
        }
        given => {
            let given = text(given, MAX_PASSWORD_LEN).map(Secret::new);
            if given.is_none() {
                let message = "Expected 1 to 4096 characters";
                faults.add(format!("{at}/password"), "invalid_password", message);
            }
            given
        }
    };
    Some(UpstreamAuth {
        username: username?.to_owned(),
        password: password?,
    })
}

fn text(value: Option<&Value>, longest: usize) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| (1..=longest).contains(&text.chars().count()))
}

/// The objects a repository refers to by id.
#[derive(Clone, Default)]
pub(super) struct References {
    /// Without it no cleanup policy is known, so none can be attached.
    pub(super) cleanup_policies: Option<Arc<dyn CleanupPolicyRepo>>,
    /// Without it no routing rule is known, so none can be attached.
    pub(super) routing_rules: Option<Arc<dyn RoutingRuleRepo>>,
}

impl References {
    /// Checks the policies in `ids`. Those in `attached` are there already: an edit of something
    /// else does not fail over a policy that is gone by now.
    pub(super) async fn check_policies(
        &self,
        format: RepoFormat,
        ids: &[CleanupPolicyId],
        attached: &[CleanupPolicyId],
        faults: &mut Faults,
    ) -> Result<(), ApiError> {
        if ids.len() > MAX_CLEANUP_POLICIES {
            faults.add("/cleanup_policy_ids", "too_many", "At most 16 policies");
            return Ok(());
        }
        for (index, id) in ids.iter().enumerate() {
            if attached.contains(id) {
                continue;
            }
            let policy = match &self.cleanup_policies {
                Some(policies) => policies.get(*id).await?,
                None => None,
            };
            let pointer = format!("/cleanup_policy_ids/{index}");
            match policy {
                None => faults.add(pointer, "unknown_policy", "The policy does not exist"),
                Some(policy) if policy.format.is_some_and(|other| other != format) => {
                    faults.add(pointer, "format_mismatch", "The policy has another format");
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    pub(super) async fn check_rule(
        &self,
        repo_type: RepoType,
        id: RoutingRuleId,
        faults: &mut Faults,
    ) -> Result<(), ApiError> {
        if repo_type == RepoType::Hosted {
            let message = "A hosted repository has no routing rule";
            faults.add("/routing_rule_id", "not_proxy", message);
            return Ok(());
        }
        let rule = match &self.routing_rules {
            Some(rules) => rules.get(id).await?,
            None => None,
        };
        if rule.is_none() {
            let message = "The routing rule does not exist";
            faults.add("/routing_rule_id", "unknown_rule", message);
        }
        Ok(())
    }
}
