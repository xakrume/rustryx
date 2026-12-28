//! The lifetime of an issued token: never longer than the credential it was obtained with. The
//! clock stands between two seconds, while a token counts whole ones.

use rustryx_core::identity::{AuthMethod, UserSource};
use rustryx_testkit::{FixedClock, MemStore};
use time::macros::datetime;

use super::*;
use crate::token::HmacTokenCodec;

const NOW: OffsetDateTime = datetime!(2026-12-01 10:20:30.123456 UTC);
/// The second [`NOW`] is in, which is when a token says it was issued.
const ISSUED: OffsetDateTime = datetime!(2026-12-01 10:20:30 UTC);

fn service() -> OciTokenService {
    let store = Arc::new(MemStore::with_builtin_roles());
    let rbac = rustryx_rbac::Rbac::new(
        store.clone(),
        store.clone(),
        &rustryx_rbac::RbacConfig::default(),
    );
    let codec = Arc::new(HmacTokenCodec::new(&[7; 32], "rustryx", "rustryx").unwrap());
    OciTokenService::new(
        store,
        Arc::new(rbac),
        codec.clone(),
        codec,
        Arc::new(FixedClock::new(NOW)),
        TokenServiceConfig::default(),
    )
}

fn alice(expires_at: Option<OffsetDateTime>) -> Principal {
    let mut principal = Principal::new("alice", UserSource::Local, AuthMethod::ApiToken);
    principal.expires_at = expires_at;
    principal
}

/// `expires_in` of the answer and `exp` of the token.
async fn issued_to(principal: &Principal) -> (u64, OffsetDateTime) {
    let service = service();
    let issued = service
        .issue(principal, &TokenRequest::default())
        .await
        .expect("a token");
    let claims = service.verify(&issued.token).expect("claims");
    assert_eq!(issued.issued_at, ISSUED);
    assert_eq!(claims.issued_at, ISSUED);
    let lifetime = time::Duration::try_from(Duration::from_secs(issued.expires_in)).unwrap();
    assert_eq!(issued.issued_at + lifetime, claims.expires_at);
    (issued.expires_in, claims.expires_at)
}

#[tokio::test]
async fn a_token_lives_for_the_configured_time() {
    let whole = datetime!(2026-12-01 10:25:30 UTC);
    assert_eq!(issued_to(&alice(None)).await, (300, whole));
    let later = NOW + time::Duration::hours(1);
    assert_eq!(issued_to(&alice(Some(later))).await, (300, whole));
}

#[tokio::test]
async fn a_token_ends_with_the_credential_it_was_obtained_with() {
    let end = datetime!(2026-12-01 10:21:30 UTC);
    assert_eq!(issued_to(&alice(Some(end))).await, (60, end));
    // The token ends in the second of the credential, never after it.
    let between = datetime!(2026-12-01 10:21:30.9 UTC);
    assert_eq!(issued_to(&alice(Some(between))).await, (60, end));
    let next_second = datetime!(2026-12-01 10:20:31 UTC);
    assert_eq!(issued_to(&alice(Some(next_second))).await, (1, next_second));
}

#[tokio::test]
async fn must_not_issue_a_token_to_a_credential_that_has_expired() {
    for expires_at in [
        NOW - time::Duration::hours(1),
        NOW,
        // Still good, but a token that ends in this second would be refused from the start.
        datetime!(2026-12-01 10:20:30.9 UTC),
    ] {
        let refused = service()
            .issue(&alice(Some(expires_at)), &TokenRequest::default())
            .await;
        assert_eq!(refused, Err(TokenRequestError::Expired), "{expires_at}");
    }
}
