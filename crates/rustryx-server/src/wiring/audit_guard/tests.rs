use std::sync::Mutex;

use rustryx_core::audit::AuditKind;
use rustryx_testkit::MemAuditSink;

use super::*;

/// A copy receiver that keeps what it got.
#[derive(Default)]
struct Collecting(Mutex<Vec<AuditEvent>>);

#[async_trait]
impl AuditCopy for Collecting {
    async fn write(&self, event: &AuditEvent) -> Result<(), String> {
        self.0.lock().expect("lock").push(event.clone());
        Ok(())
    }
}

/// A copy receiver that never answers: an unreachable collector.
struct Hanging;

#[async_trait]
impl AuditCopy for Hanging {
    async fn write(&self, _event: &AuditEvent) -> Result<(), String> {
        std::future::pending().await
    }
}

/// A copy receiver that refuses every write.
struct Failing;

#[async_trait]
impl AuditCopy for Failing {
    async fn write(&self, _event: &AuditEvent) -> Result<(), String> {
        Err("collector down".into())
    }
}

fn leaky_event() -> AuditEvent {
    let mut event = AuditEvent::new(
        AuditKind::ConfigChange,
        "alice",
        "repository.update",
        "success",
    );
    event.target = Some("https://bob:hunter2@upstream.example/simple?token=s3cr3t".into());
    event.detail = serde_json::json!({
        "password": "hunter2",
        "nested": { "authorization": "Bearer abcdefghijklmnop", "note": "ok" },
        "headers": ["Authorization: Bearer abcdefghijklmnop"],
        "client_secret_set": true,
        "token_count": 3,
    });
    event
}

fn assert_clean(event: &AuditEvent) {
    let text = serde_json::to_string(event).expect("json");
    for secret in ["hunter2", "s3cr3t", "abcdefghijklmnop"] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
}

#[tokio::test]
async fn stores_and_copies_the_event_without_its_secrets() {
    let primary = MemAuditSink::new();
    let copy = Arc::new(Collecting::default());
    let sink = GuardedAuditSink::with_copy(
        Arc::new(primary.clone()),
        copy.clone(),
        8,
        Duration::from_secs(1),
    )
    .expect("sink");

    sink.record(leaky_event()).await.expect("recorded");

    let stored = primary.events();
    assert_eq!(stored.len(), 1);
    assert_clean(&stored[0]);
    assert_eq!(stored[0].detail["password"], REDACTED);
    assert_eq!(stored[0].detail["nested"]["note"], "ok");
    // Only text can be a secret: flags and counts keep their values.
    assert_eq!(stored[0].detail["client_secret_set"], true);
    assert_eq!(stored[0].detail["token_count"], 3);
    assert_eq!(stored[0].actor_name, "alice");
    assert_eq!(stored[0].action, "repository.update");

    for _ in 0..100 {
        if !copy.0.lock().expect("lock").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let copied = copy.0.lock().expect("lock").clone();
    assert_eq!(copied.len(), 1, "the copy arrives");
    assert_clean(&copied[0]);
}

#[tokio::test]
async fn an_unreachable_copy_receiver_does_not_block_recording() {
    let primary = MemAuditSink::new();
    let sink = GuardedAuditSink::with_copy(
        Arc::new(primary.clone()),
        Arc::new(Hanging),
        4,
        Duration::from_secs(3600),
    )
    .expect("sink");

    let all = async {
        for _ in 0..64 {
            sink.record(leaky_event()).await.expect("recorded");
        }
    };
    tokio::time::timeout(Duration::from_secs(2), all)
        .await
        .expect("a hanging copy receiver must not hold the audit write");

    assert_eq!(primary.events().len(), 64, "every row reached the database");
    assert!(
        sink.dropped_copies() > 0,
        "copies beyond the queue are dropped"
    );
}

#[tokio::test]
async fn a_failing_copy_receiver_does_not_fail_recording() {
    let primary = MemAuditSink::new();
    let sink = GuardedAuditSink::with_copy(
        Arc::new(primary.clone()),
        Arc::new(Failing),
        4,
        Duration::from_secs(1),
    )
    .expect("sink");

    for _ in 0..16 {
        sink.record(leaky_event()).await.expect("recorded");
    }
    assert_eq!(primary.events().len(), 16);
}

#[tokio::test]
async fn the_copy_survives_a_failing_database() {
    struct Down;
    #[async_trait]
    impl AuditSink for Down {
        async fn record(&self, _event: AuditEvent) -> Result<(), StoreError> {
            Err(StoreError::Unavailable("db down".into()))
        }
    }
    let copy = Arc::new(Collecting::default());
    let sink = GuardedAuditSink::with_copy(Arc::new(Down), copy.clone(), 8, Duration::from_secs(1))
        .expect("sink");

    assert!(
        sink.record(leaky_event()).await.is_err(),
        "the database error is returned"
    );
    for _ in 0..100 {
        if !copy.0.lock().expect("lock").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(copy.0.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn a_hung_database_fails_the_write_instead_of_parking_it() {
    struct Hung;
    #[async_trait]
    impl AuditSink for Hung {
        async fn record(&self, _event: AuditEvent) -> Result<(), StoreError> {
            std::future::pending().await
        }
    }
    let sink = GuardedAuditSink::with_copy(
        Arc::new(Hung),
        Arc::new(Collecting::default()),
        8,
        Duration::from_secs(1),
    )
    .expect("sink")
    .with_primary_timeout(Duration::from_millis(50));

    let result = tokio::time::timeout(Duration::from_secs(2), sink.record(leaky_event()))
        .await
        .expect("the write ends");
    assert!(
        matches!(result, Err(StoreError::Unavailable(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn everything_under_a_secret_name_is_redacted_but_flags_and_counts_at_the_name_stay() {
    let primary = MemAuditSink::new();
    let sink = GuardedAuditSink::with_copy(
        Arc::new(primary.clone()),
        Arc::new(Collecting::default()),
        8,
        Duration::from_secs(1),
    )
    .expect("sink");
    let mut event = leaky_event();
    event.detail = serde_json::json!({
        "passwords": ["hunter2", 1234],
        "token": { "value": "s3cr3t", "pin": 9876 },
        "secret_set": true,
        "Bearer abcdefghijklmnop": "key that is itself a credential",
    });

    sink.record(event).await.expect("recorded");

    let stored = primary.events().pop().expect("row");
    assert_clean(&stored);
    let text = serde_json::to_string(&stored.detail).expect("json");
    assert!(!text.contains("1234") && !text.contains("9876"), "{text}");
    assert_eq!(stored.detail["secret_set"], true);
}
