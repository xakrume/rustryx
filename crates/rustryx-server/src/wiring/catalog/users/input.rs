//! The bodies of the writes: `UserCreate`, `UserPatch`, `UserRolesRequest` and
//! `PasswordResetRequest` of the contract.
//!
//! A body is read field by field and not into a struct, for three reasons: in a merge patch an
//! absent field and `null` differ, all problems are reported at once with a pointer to each, and
//! the message of a deserializer repeats the value it refuses, which here can be a password. No
//! message of this file repeats a value.

use rustryx_api::{ApiError, ErrorDetails, FieldError};
use rustryx_core::Secret;
use rustryx_core::ids::RoleId;
use rustryx_core::ports::UserProfile;
use serde_json::{Map, Value};

use crate::wiring::account_security::AccountKeeper;

/// `maxLength` of `username` in `UserCreate`.
const MAX_USERNAME_CHARS: usize = 128;
/// `maxLength` of `display_name`.
const MAX_DISPLAY_NAME_CHARS: usize = 256;
/// `maxLength` of `email`.
const MAX_EMAIL_CHARS: usize = 320;
/// The longest local part of an address (RFC 5321, section 4.5.3.1.1).
const MAX_EMAIL_LOCAL_BYTES: usize = 64;
/// `maxItems` of `role_ids`.
const MAX_ROLES: usize = 64;

/// The problems of a body, each with a JSON pointer to its field.
#[derive(Default)]
pub(in crate::wiring::catalog) struct Faults(Vec<FieldError>);

impl Faults {
    pub(in crate::wiring::catalog) fn add(
        &mut self,
        field: impl Into<String>,
        code: &'static str,
        message: &str,
    ) {
        self.0.push(FieldError::new(field, code, message));
    }

    pub(in crate::wiring::catalog) fn wrong_type(&mut self, field: &str, expected: &str) {
        self.add(field, "invalid_type", &format!("Expected {expected}"));
    }

    /// 400 `invalid_input` with every problem, when there is one.
    pub(in crate::wiring::catalog) fn into_result(self) -> Result<(), ApiError> {
        if self.0.is_empty() {
            return Ok(());
        }
        Err(invalid("The request has invalid fields")
            .with_details(ErrorDetails::new().with_fields(self.0)))
    }
}

pub(in crate::wiring::catalog) fn invalid(message: &'static str) -> ApiError {
    ApiError::bad_request("invalid_input", message)
}

/// 400 `invalid_input` for one field.
pub(in crate::wiring::catalog) fn invalid_field(
    field: &str,
    code: &'static str,
    message: &str,
) -> ApiError {
    let mut faults = Faults::default();
    faults.add(field, code, message);
    faults.into_result().err().unwrap_or_else(|| invalid(""))
}

/// The fields of a body. Every one that is not in `known` is a problem: the contract closes its
/// bodies, and a misspelt field must not look like a change that was made.
pub(in crate::wiring::catalog) fn fields<'a>(
    body: &'a Value,
    known: &[&str],
    faults: &mut Faults,
) -> Result<&'a Map<String, Value>, ApiError> {
    let Some(fields) = body.as_object() else {
        return Err(invalid("The body must be a JSON object"));
    };
    for name in fields.keys().filter(|name| !known.contains(&name.as_str())) {
        faults.add(
            format!("/{name}"),
            "unknown_field",
            "There is no such field",
        );
    }
    Ok(fields)
}

/// The text of a field, or `None` with a problem when the value is something else.
pub(in crate::wiring::catalog) fn text<'a>(
    value: &'a Value,
    field: &str,
    faults: &mut Faults,
) -> Option<&'a str> {
    let text = value.as_str();
    if text.is_none() {
        faults.wrong_type(field, "a text");
    }
    text
}

fn username_problem(name: &str) -> Option<(&'static str, &'static str)> {
    let mut letters = name.chars();
    let first = letters.next();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-');
    if first.is_none() {
        Some(("required", "Enter a username"))
    } else if name.chars().count() > MAX_USERNAME_CHARS {
        Some(("too_long", "The username may have at most 128 characters"))
    } else if !first.is_some_and(|c| c.is_ascii_alphanumeric()) || !letters.all(plain) {
        Some((
            "invalid_characters",
            "The username starts with a letter or a digit and may hold letters, digits and . _ @ -",
        ))
    } else {
        None
    }
}

fn display_name_problem(name: &str) -> Option<(&'static str, &'static str)> {
    if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        Some((
            "too_long",
            "The display name may have at most 256 characters",
        ))
    } else if name.chars().any(char::is_control) {
        Some((
            "invalid_characters",
            "The display name must not hold control characters",
        ))
    } else {
        None
    }
}

/// One `@` with a local part before it and a host name after it. Whether the address exists is
/// not something a syntax can tell, so nothing stricter is asked.
fn is_address(text: &str) -> bool {
    let Some((local, domain)) = text.rsplit_once('@') else {
        return false;
    };
    let plain = |c: char| !c.is_whitespace() && !c.is_control() && c != '@';
    let label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_alphanumeric() || c == '-')
    };
    !local.is_empty()
        && local.len() <= MAX_EMAIL_LOCAL_BYTES
        && local.chars().all(plain)
        && domain.split('.').all(label)
}

fn email_problem(address: &str) -> Option<(&'static str, &'static str)> {
    if address.chars().count() > MAX_EMAIL_CHARS {
        Some((
            "too_long",
            "The e-mail address may have at most 320 characters",
        ))
    } else if !is_address(address) {
        Some(("invalid_format", "Enter an e-mail address like name@host"))
    } else {
        None
    }
}

/// A checked text field: the text when the rule of the field holds.
pub(in crate::wiring::catalog) fn checked(
    value: &Value,
    field: &str,
    problem_of: fn(&str) -> Option<(&'static str, &'static str)>,
    faults: &mut Faults,
) -> Option<String> {
    let text = text(value, field, faults)?;
    if let Some((code, message)) = problem_of(text) {
        faults.add(field, code, message);
        return None;
    }
    Some(text.to_owned())
}

/// A password an administrator sets, under the rules of a password change.
fn password(
    fields: &Map<String, Value>,
    accounts: &dyn AccountKeeper,
    faults: &mut Faults,
) -> Option<Secret> {
    let field = "/password";
    let Some(value) = fields.get("password") else {
        faults.add(field, "required", "Enter a password");
        return None;
    };
    let password = Secret::new(text(value, field, faults)?);
    match accounts.check_new_password(&password) {
        Ok(()) => Some(password),
        Err(refusal) => {
            faults.add(field, refusal.code, refusal.message);
            None
        }
    }
}

/// `role_ids`: a list of at most 64 role ids, each once.
fn roles(value: &Value, faults: &mut Faults) -> Vec<RoleId> {
    let field = "/role_ids";
    let Some(items) = value.as_array() else {
        faults.wrong_type(field, "a list of role ids");
        return Vec::new();
    };
    if items.len() > MAX_ROLES {
        faults.add(field, "too_many", "A user may have at most 64 manual roles");
        return Vec::new();
    }
    let mut ids = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match serde_json::from_value::<RoleId>(item.clone()) {
            Ok(id) if !ids.contains(&id) => ids.push(id),
            Ok(_) => {}
            Err(_) => faults.wrong_type(&format!("{field}/{index}"), "a role id"),
        }
    }
    ids
}

/// `UserCreate` of the contract.
pub(super) struct NewAccount {
    pub(super) username: String,
    pub(super) display_name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) password: Secret,
    pub(super) role_ids: Vec<RoleId>,
}

impl NewAccount {
    pub(super) fn parse(body: &Value, accounts: &dyn AccountKeeper) -> Result<Self, ApiError> {
        const KNOWN: [&str; 5] = ["username", "display_name", "email", "password", "role_ids"];
        let mut faults = Faults::default();
        let fields = fields(body, &KNOWN, &mut faults)?;
        let username = if let Some(value) = fields.get("username") {
            checked(value, "/username", username_problem, &mut faults)
        } else {
            faults.add("/username", "required", "Enter a username");
            None
        };
        let display_name = fields
            .get("display_name")
            .and_then(|value| checked(value, "/display_name", display_name_problem, &mut faults))
            .filter(|name| !name.is_empty());
        let email = fields
            .get("email")
            .and_then(|value| checked(value, "/email", email_problem, &mut faults));
        let password = password(fields, accounts, &mut faults);
        let role_ids = fields
            .get("role_ids")
            .map(|value| roles(value, &mut faults))
            .unwrap_or_default();
        faults.into_result()?;
        match (username, password) {
            (Some(username), Some(password)) => Ok(Self {
                username,
                display_name,
                email,
                password,
                role_ids,
            }),
            // Unreachable: a missing one is a fault, and the faults were answered above.
            _ => Err(invalid("The request has invalid fields")),
        }
    }
}

/// What a merge patch (RFC 7396) says about a text: an absent field keeps it, `null` clears it.
#[derive(Default)]
enum Text {
    #[default]
    Kept,
    Cleared,
    Set(String),
}

impl Text {
    /// The text of a field that is in the patch. A value that breaks the rule of the field is a
    /// problem, and the patch is refused as a whole.
    fn read(
        value: &Value,
        field: &str,
        problem_of: fn(&str) -> Option<(&'static str, &'static str)>,
        faults: &mut Faults,
    ) -> Self {
        if value.is_null() {
            return Self::Cleared;
        }
        checked(value, field, problem_of, faults).map_or(Self::Kept, Self::Set)
    }

    fn applied_to(self, current: &Option<String>) -> Option<String> {
        match self {
            Self::Kept => current.clone(),
            Self::Cleared => None,
            Self::Set(text) => Some(text),
        }
    }
}

/// `UserPatch` of the contract. An empty display name clears it, as `null` does.
#[derive(Default)]
pub(super) struct ProfilePatch {
    display_name: Text,
    email: Text,
    /// A field of the profile is in the patch, whatever its value.
    names_profile: bool,
    enabled: Option<bool>,
}

impl ProfilePatch {
    pub(super) fn parse(body: &Value) -> Result<Self, ApiError> {
        const KNOWN: [&str; 3] = ["display_name", "email", "enabled"];
        let mut faults = Faults::default();
        let fields = fields(body, &KNOWN, &mut faults)?;
        let mut patch = Self::default();
        if let Some(value) = fields.get("display_name") {
            let name = Text::read(value, "/display_name", display_name_problem, &mut faults);
            patch.display_name = match name {
                Text::Set(name) if name.is_empty() => Text::Cleared,
                other => other,
            };
        }
        if let Some(value) = fields.get("email") {
            patch.email = Text::read(value, "/email", email_problem, &mut faults);
        }
        patch.names_profile = fields.contains_key("display_name") || fields.contains_key("email");
        if let Some(value) = fields.get("enabled") {
            patch.enabled = value.as_bool();
            if patch.enabled.is_none() {
                faults.wrong_type("/enabled", "true or false");
            }
        }
        faults.into_result()?;
        Ok(patch)
    }

    /// True when the patch names a field an identity provider owns for its accounts, whatever
    /// value it gives it.
    pub(super) const fn names_profile(&self) -> bool {
        self.names_profile
    }

    /// `current` with the patch applied.
    pub(super) fn applied_to(self, current: &UserProfile) -> UserProfile {
        UserProfile {
            display_name: self.display_name.applied_to(&current.display_name),
            email: self.email.applied_to(&current.email),
            enabled: self.enabled.unwrap_or(current.enabled),
        }
    }
}

/// `UserRolesRequest` of the contract: the complete set of manual roles.
pub(super) fn role_ids(body: &Value) -> Result<Vec<RoleId>, ApiError> {
    let mut faults = Faults::default();
    let fields = fields(body, &["role_ids"], &mut faults)?;
    let ids = if let Some(value) = fields.get("role_ids") {
        roles(value, &mut faults)
    } else {
        faults.add("/role_ids", "required", "Send the complete list of roles");
        Vec::new()
    };
    faults.into_result()?;
    Ok(ids)
}

/// `PasswordResetRequest` of the contract.
pub(super) fn new_password(body: &Value, accounts: &dyn AccountKeeper) -> Result<Secret, ApiError> {
    let mut faults = Faults::default();
    let fields = fields(body, &["password"], &mut faults)?;
    let password = password(fields, accounts, &mut faults);
    faults.into_result()?;
    password.ok_or_else(|| invalid("The request has invalid fields"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::wiring::account_security::doubles::NotedAccounts;

    /// A refusal is formatted into log lines and failed assertions before it becomes an answer:
    /// it must not repeat the value it refuses, which can be a password.
    #[test]
    fn must_not_repeat_a_refused_value_in_the_debug_output_of_a_refusal() {
        const SECRET: &str = "Zebra-Quartz-91-secret";
        let keeper = NotedAccounts::default();
        let accounts = [
            json!({ "username": "bob", "password": "Qz9-secret" }),
            json!({ "username": "bob", "password": [SECRET] }),
            json!({ "username": format!("{SECRET} x"), "password": SECRET }),
            json!({ "username": "bob", "pasword": SECRET }),
            json!({ "username": "bob", "password": SECRET, "email": SECRET }),
            json!([SECRET]),
        ];
        for body in accounts {
            let refusal = NewAccount::parse(&body, &keeper).err();
            let shown = format!("{refusal:?}");
            assert!(refusal.is_some(), "{body} is refused");
            assert!(!shown.contains("secret"), "{shown}");
        }
        let reset = json!({ "password": "Qz9-secret", "old": SECRET });
        let shown = format!("{:?}", new_password(&reset, &keeper).err());
        assert!(
            shown.contains("too_short") && !shown.contains("secret"),
            "{shown}"
        );
    }

    #[test]
    fn a_username_follows_the_pattern_of_the_contract() {
        for name in ["a", "A1", "ada.lovelace", "ada@example.org", "0-_."] {
            assert_eq!(username_problem(name), None, "{name}");
        }
        assert_eq!(username_problem("").map(|p| p.0), Some("required"));
        for name in [
            ".ada", "-ada", "_a", "@a", "a b", "a/b", "ad\u{e4}", "a\n", "a%",
        ] {
            let problem = username_problem(name).map(|p| p.0);
            assert_eq!(problem, Some("invalid_characters"), "{name:?}");
        }
        assert_eq!(username_problem(&"a".repeat(128)), None);
        let long = username_problem(&"a".repeat(129)).map(|p| p.0);
        assert_eq!(long, Some("too_long"));
    }

    #[test]
    fn an_address_has_a_local_part_and_a_host_name() {
        for address in [
            "ada@example.org",
            "ada.lovelace+tag@mail.example.org",
            "root@localhost",
            "a@b-c.d",
            "ada@b\u{fc}cher.example",
        ] {
            assert_eq!(email_problem(address), None, "{address}");
        }
        for address in [
            "",
            "ada",
            "@example.org",
            "ada@",
            "ada@@example.org",
            "ada @example.org",
            "ada@exa mple.org",
            "ada@.org",
            "ada@example.",
            "ada@-example.org",
            "ada@example-.org",
            "ada@exam_ple.org",
            "ada\n@example.org",
            "ada@example.org\0",
        ] {
            let problem = email_problem(address).map(|p| p.0);
            assert_eq!(problem, Some("invalid_format"), "{address:?}");
        }
        let local = "a".repeat(MAX_EMAIL_LOCAL_BYTES);
        assert_eq!(email_problem(&format!("{local}@example.org")), None);
        let problem = email_problem(&format!("a{local}@example.org"));
        assert_eq!(problem.map(|p| p.0), Some("invalid_format"));
        let long = format!("a@{}.org", "b".repeat(MAX_EMAIL_CHARS));
        assert_eq!(email_problem(&long).map(|p| p.0), Some("too_long"));
    }

    #[test]
    fn a_display_name_is_bounded_and_printable() {
        assert_eq!(display_name_problem("Ada Lovelace"), None);
        assert_eq!(display_name_problem(&"a".repeat(256)), None);
        let long = display_name_problem(&"a".repeat(257)).map(|p| p.0);
        assert_eq!(long, Some("too_long"));
        for name in ["a\0", "a\nb", "a\u{7}"] {
            let problem = display_name_problem(name).map(|p| p.0);
            assert_eq!(problem, Some("invalid_characters"), "{name:?}");
        }
    }
}
