//! The issue time below one second, against a cut that is stored in microseconds.
//!
//! The clock of these tests stands at a fraction with nanoseconds, because that is what the wall
//! clock returns and what no store keeps.

use serde_json::json;
use time::macros::datetime;

use super::tests::{Env, KID, authenticate, claims_for, env, issue, sign};
use super::*;

const NOW: OffsetDateTime = datetime!(2026-01-01 10:00:00.400000789 UTC);

fn millis(count: i64) -> time::Duration {
    time::Duration::milliseconds(count)
}

/// Ends the sessions of the account the way the password change and the sign-out do.
async fn cut_now(env: &Env) {
    let cut = whole_microseconds(env.clock.now());
    UserRepo::set_tokens_valid_after(&env.store, env.user.id, cut)
        .await
        .unwrap();
}

async fn is_accepted(env: &Env, token: &IssuedJwt) -> bool {
    match authenticate(env, token.token.expose()).await {
        Ok(principal) => principal.is_some(),
        Err(AuthError::TokenRevoked) => false,
        Err(other) => unreachable!("neither accepted nor revoked: {other:?}"),
    }
}

async fn is_live(env: &Env, token: &IssuedJwt) -> Result<bool, AuthError> {
    env.service
        .is_live(env.user.id, &token.tid, token.issued_at)
        .await
}

#[test]
fn the_cut_is_shortened_to_whole_microseconds_and_never_rounded_up() {
    let cut = whole_microseconds(datetime!(2026-01-01 10:00:00.400000999 UTC));
    assert_eq!(cut, datetime!(2026-01-01 10:00:00.400000 UTC));
    assert_eq!(whole_microseconds(cut), cut);
}

#[tokio::test]
async fn a_token_issued_right_after_the_cut_works_and_one_from_earlier_in_that_second_does_not() {
    let env = env().await;
    env.clock.set(NOW - millis(300));
    let earlier = issue(&env);
    assert!(is_accepted(&env, &earlier).await);
    env.clock.set(NOW);
    cut_now(&env).await;
    let reissued = issue(&env);
    env.clock.set(NOW + millis(300));
    let later = issue(&env);

    assert_eq!(
        earlier.issued_at.unix_timestamp(),
        later.issued_at.unix_timestamp(),
        "all three share one second"
    );
    assert!(!is_accepted(&env, &earlier).await);
    assert!(is_accepted(&env, &reissued).await);
    assert!(is_accepted(&env, &later).await);
}

#[tokio::test]
async fn the_issue_time_is_reported_in_microseconds_and_iat_stays_in_seconds() {
    let env = env().await;
    env.clock.set(NOW);
    let issued = issue(&env);
    let micros = datetime!(2026-01-01 10:00:00.400000 UTC);
    assert_eq!(issued.issued_at, micros);
    assert_eq!(
        issued.expires_at,
        datetime!(2026-01-01 10:10:00 UTC),
        "`exp` is counted from `iat`"
    );
    let verified = env.service.verify(issued.token.expose()).await.unwrap();
    assert_eq!(verified.issued_at, micros);
    let claims = env.service.verify_signature(issued.token.expose()).unwrap();
    assert_eq!(claims.iat, NOW.unix_timestamp());
}

#[tokio::test]
async fn a_token_without_the_claim_is_compared_by_its_second() {
    let env = env().await;
    env.clock.set(NOW);
    let old_format = sign(1, Some(KID), &claims_for(&env));
    let verified = env.service.verify(&old_format).await.unwrap();
    assert_eq!(verified.issued_at, datetime!(2026-01-01 10:00:00 UTC));

    cut_now(&env).await;
    let error = authenticate(&env, &old_format).await.unwrap_err();
    assert!(matches!(error, AuthError::TokenRevoked), "{error:?}");
}

#[tokio::test]
async fn must_not_accept_a_microsecond_claim_outside_its_second() {
    let env = env().await;
    env.clock.set(NOW);
    let second = NOW.unix_timestamp() * 1_000_000;
    let mut claims = claims_for(&env);
    for (micros, accepted) in [
        (second, true),
        (second + 999_999, true),
        (second - 1, false),
        (second + 1_000_000, false),
        (0, false),
        (i64::MAX, false),
        (i64::MIN, false),
    ] {
        claims["iat_us"] = json!(micros);
        let outcome = authenticate(&env, &sign(1, Some(KID), &claims)).await;
        if accepted {
            assert!(outcome.unwrap().is_some(), "{micros}");
        } else {
            let error = outcome.unwrap_err();
            assert!(
                matches!(error, AuthError::InvalidToken(_)),
                "{micros}: {error:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_token_is_live_until_the_cut_passes_it() {
    let env = env().await;
    env.clock.set(NOW - millis(300));
    let earlier = issue(&env);
    assert!(is_live(&env, &earlier).await.unwrap());
    env.clock.set(NOW);
    cut_now(&env).await;
    let reissued = issue(&env);
    assert!(!is_live(&env, &earlier).await.unwrap());
    assert!(is_live(&env, &reissued).await.unwrap());
}

#[tokio::test]
async fn a_revoked_token_and_the_token_of_a_disabled_or_deleted_account_are_not_live() {
    let env = env().await;
    let revoked = issue(&env);
    let other = issue(&env);
    let until = revoked.expires_at;
    env.service.revoke(&revoked.tid, until).await.unwrap();
    assert!(!is_live(&env, &revoked).await.unwrap());
    assert!(is_live(&env, &other).await.unwrap());

    UserRepo::set_enabled(&env.store, env.user.id, false)
        .await
        .unwrap();
    assert!(!is_live(&env, &other).await.unwrap());
    UserRepo::delete(&env.store, env.user.id).await.unwrap();
    assert!(!is_live(&env, &other).await.unwrap());
}

#[tokio::test]
async fn a_store_that_cannot_be_read_is_an_error_and_not_an_answer() {
    let env = env().await;
    let issued = issue(&env);
    env.revoked.set_unavailable(true);
    let error = is_live(&env, &issued).await.unwrap_err();
    assert!(matches!(error, AuthError::ProviderUnavailable(_)));
    env.revoked.set_unavailable(false);
    env.store.set_unavailable(true);
    let error = is_live(&env, &issued).await.unwrap_err();
    assert!(matches!(error, AuthError::ProviderUnavailable(_)));
}
