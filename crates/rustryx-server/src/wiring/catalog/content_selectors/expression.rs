//! Expressions: compiled with the engine that authorizes requests, and explained when they are
//! wrong.

use rustryx_api::{ApiError, CompileIssue, ErrorDetails, FieldError};
use rustryx_rbac::{Program, RestrictedEngine, SelectorCompileError, SelectorEngine};

/// `maxLength` of `expression` in the requests of the helpers. A stored expression has the
/// smaller limit of the engine, which the helpers report as a result.
const MAX_REQUEST_CHARS: usize = 4096;

/// The engine of the authorizer: the composition root builds it with these limits too.
pub(super) fn engine() -> RestrictedEngine {
    RestrictedEngine::default()
}

pub(super) fn compile(expression: &str) -> Result<Program, SelectorCompileError> {
    engine().compile(expression)
}

/// `SelectorCompileIssue` of the contract.
pub(super) fn issue(error: &SelectorCompileError) -> CompileIssue {
    CompileIssue::new(error.kind(), error.summary(), error.offset())
}

/// 400 `invalid_selector`: `compile_errors` for the editor of the expression, `fields` for a form
/// that knows nothing about selectors.
pub(super) fn refusal(error: &SelectorCompileError) -> ApiError {
    let field = FieldError::new("/expression", error.kind(), error.to_string());
    ApiError::bad_request("invalid_selector", "The expression does not compile").with_details(
        ErrorDetails::new()
            .with_fields(vec![field])
            .with_compile_errors(vec![issue(error)]),
    )
}

/// 400 `invalid_input` for one field of a request.
pub(super) fn invalid_field(field: &str, code: &'static str, message: &str) -> ApiError {
    ApiError::bad_request("invalid_input", message)
        .with_details(ErrorDetails::new().with_fields(vec![FieldError::new(field, code, message)]))
}

/// The limit of the helpers on the text they are asked about.
pub(super) fn check_request(expression: &str) -> Result<(), ApiError> {
    if expression.chars().count() > MAX_REQUEST_CHARS {
        return Err(invalid_field(
            "/expression",
            "too_long",
            "The expression may have at most 4096 characters",
        ));
    }
    Ok(())
}
