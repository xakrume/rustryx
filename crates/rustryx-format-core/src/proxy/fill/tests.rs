//! Tests of the pieces of a fill that need no upstream: how statuses and failures are read.

use super::*;

#[test]
fn status_classification() {
    assert!(matches!(
        classify_status(StatusCode::OK, false),
        StatusClass::Success
    ));
    for code in [404u16, 410] {
        assert!(matches!(
            classify_status(StatusCode::from_u16(code).unwrap(), false),
            StatusClass::Missing
        ));
    }
    assert!(matches!(
        classify_status(StatusCode::FORBIDDEN, true),
        StatusClass::Missing
    ));
    for (code, kind) in [
        (401u16, UpstreamFailureKind::Rejected),
        (403, UpstreamFailureKind::Rejected),
        (500, UpstreamFailureKind::BadStatus),
        (503, UpstreamFailureKind::BadStatus),
        (206, UpstreamFailureKind::BadStatus),
        (304, UpstreamFailureKind::BadStatus),
        (400, UpstreamFailureKind::BadStatus),
        (204, UpstreamFailureKind::BadStatus),
    ] {
        match classify_status(StatusCode::from_u16(code).unwrap(), false) {
            StatusClass::Failure(FillFailure::Upstream { kind: got, .. }) => {
                assert_eq!(got, kind, "{code}");
            }
            _ => panic!("{code} must be a failure"),
        }
    }
    // 401 stays a failure even when 403 is configured as a miss.
    assert!(matches!(
        classify_status(StatusCode::UNAUTHORIZED, true),
        StatusClass::Failure(_)
    ));
}

#[test]
fn must_not_turn_upstream_auth_failures_into_client_auth_errors() {
    let error = FillFailure::Upstream {
        kind: UpstreamFailureKind::Rejected,
        detail: "401".into(),
    }
    .into_error();
    assert_eq!(error.status(), StatusCode::BAD_GATEWAY);
}

#[test]
fn failures_map_to_errors() {
    assert_eq!(
        FillFailure::Overloaded.into_error().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(FillFailure::Overloaded.into_error().retry_after().is_some());
    let blocked = failure_from_upstream(&UpstreamError::ManualBlock).into_error();
    assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked.code(), "unavailable");
    assert!(blocked.retry_after().is_none(), "nobody knows when");
    assert_eq!(
        FillFailure::TooLarge { limit: 1 }.into_error().status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        FillFailure::Quota.into_error().status(),
        StatusCode::INSUFFICIENT_STORAGE
    );
    assert_eq!(
        FillFailure::Storage("x".into()).into_error().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        FillFailure::Shutdown.into_error().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        FillFailure::NotCached.into_error().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[test]
fn a_policy_refusal_of_a_fill_reaches_the_client_as_its_own_error() {
    use rustryx_core::error::PolicyViolation;
    let error = FillFailure::Policy(PolicyViolation::ReadOnly).into_error();
    assert!(matches!(
        error,
        FormatError::Policy(PolicyViolation::ReadOnly)
    ));
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn the_existing_copy_remembers_what_a_comparison_needs() {
    let asset = rustryx_core::model::Asset::new(
        AssetId::generate(),
        rustryx_core::ids::RepositoryId::generate(),
        "a/b",
        BlobId::generate(),
        "text/plain",
        7,
        rustryx_core::model::Checksums {
            sha1: "1".into(),
            sha256: "abc".into(),
            md5: "2".into(),
        },
        time::OffsetDateTime::UNIX_EPOCH,
    );
    let copy = ExistingCopy::of(&asset);
    assert_eq!(
        (
            copy.asset_id,
            copy.blob_id,
            copy.size_bytes,
            copy.sha256.as_str()
        ),
        (asset.id, asset.blob_id, 7, "abc")
    );
}

#[test]
fn declared_length_parsing() {
    let mut h = HeaderMap::new();
    assert_eq!(declared_length(&h), None);
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("123"));
    assert_eq!(declared_length(&h), Some(123));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("x"));
    assert_eq!(declared_length(&h), None);
}

#[test]
fn upstream_errors_map_to_failures() {
    assert!(matches!(
        failure_from_upstream(&UpstreamError::Overloaded),
        FillFailure::Overloaded
    ));
    assert!(matches!(
        failure_from_upstream(&UpstreamError::CircuitOpen),
        FillFailure::Upstream {
            kind: UpstreamFailureKind::CircuitOpen,
            ..
        }
    ));
}

#[tokio::test]
async fn tee_body_ends_cleanly_only_after_eof() {
    use crate::stream::read_bounded;
    let (tx, rx) = mpsc::channel(4);
    tx.send(TeeMsg::Data(Bytes::from_static(b"ab")))
        .await
        .unwrap();
    tx.send(TeeMsg::Data(Bytes::from_static(b"cd")))
        .await
        .unwrap();
    tx.send(TeeMsg::Eof).await.unwrap();
    let bytes = read_bounded(tee_body(rx), 100).await.unwrap();
    assert_eq!(&bytes[..], b"abcd");
}

#[tokio::test]
async fn must_not_end_a_tee_stream_cleanly_when_the_fill_aborts() {
    use crate::stream::read_bounded;
    let (tx, rx) = mpsc::channel(4);
    tx.send(TeeMsg::Data(Bytes::from_static(b"ab")))
        .await
        .unwrap();
    drop(tx); // the fill died without Eof
    assert!(read_bounded(tee_body(rx), 100).await.is_err());
}
