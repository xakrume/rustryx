use super::*;
use crate::wiring::store_health::{StoreReport, StoreState};
use time::macros::datetime;

const CHECKED_AT: OffsetDateTime = datetime!(2026-12-06 05:59:50 UTC);

fn report(state: StoreState) -> StoreReport {
    StoreReport {
        state,
        checked_at: (state != StoreState::Unknown).then_some(CHECKED_AT),
        last_error_code: None,
    }
}

fn store(name: &str, state: StoreState) -> StoreFacts {
    StoreFacts {
        name: name.to_owned(),
        health: report(state),
        quota_bytes: None,
        blob_count: None,
        used_bytes: None,
    }
}

fn open() -> ReadOnlyState {
    ReadOnlyState::default()
}

fn facts<'a>(
    stores: &'a [StoreFacts],
    scheduler: SchedulerView,
    frozen: &'a ReadOnlyState,
    sealing: bool,
) -> Facts<'a> {
    Facts {
        now: datetime!(2026-12-06 06:00 UTC),
        node: "rustryx",
        processors: Some(4),
        sealing_key_configured: sealing,
        stores: Some(stores),
        scheduler,
        frozen,
        usage: quiet_usage(),
    }
}

fn quiet_usage() -> UsageView {
    UsageView {
        known: true,
        components: 0,
        component_peak_30d: 0,
        requests_today: 0,
        request_peak_30d: 0,
        component_warn_at: None,
        request_warn_at: None,
    }
}

fn idle() -> SchedulerView {
    SchedulerView {
        known: true,
        enabled: 0,
        running: 0,
        failed: 0,
    }
}

#[test]
fn a_development_node_with_one_store_warns_about_the_key_and_shows_the_rest() {
    let stores = [StoreFacts {
        name: "default".into(),
        health: report(StoreState::Ok),
        quota_bytes: None,
        blob_count: None,
        used_bytes: None,
    }];
    let frozen = open();
    let body = document(facts(&stores, idle(), &frozen, false));
    assert_eq!(body["status"], "warning");
    assert_eq!(body["node"], "rustryx");
    assert_eq!(body["readiness"]["status"], "ready");
    assert_eq!(body["readiness"]["advisories"][0]["status"], "ok");
    let checks = body["checks"].as_array().expect("checks");
    assert_eq!(checks[0]["message"], "4 processors");
    assert_eq!(checks[1]["id"], "encryption_key");
    assert_eq!(checks[1]["status"], "warning");
    assert!(
        checks[1]["message"]
            .as_str()
            .expect("message")
            .contains("this process")
    );
    assert!(checks[1].get("key").is_none());
    assert_eq!(checks[2]["status"], "ok");
    assert_eq!(checks[3]["message"], "default has no hard quota.");
    assert_eq!(checks[4]["message"], "No tasks are scheduled.");
    assert_eq!(checks[5]["status"], "ok");
}

#[test]
fn a_missing_store_list_and_a_failed_run_are_not_reported_as_healthy() {
    let frozen = ReadOnlyState {
        enabled: true,
        reason: "backup".into(),
        ..ReadOnlyState::default()
    };
    let body = document(Facts {
        now: datetime!(2026-12-06 06:00 UTC),
        node: "rustryx",
        processors: None,
        sealing_key_configured: true,
        stores: None,
        scheduler: SchedulerView {
            known: true,
            enabled: 2,
            running: 0,
            failed: 1,
        },
        frozen: &frozen,
        usage: quiet_usage(),
    });
    assert_eq!(body["status"], "warning");
    assert_eq!(body["readiness"]["advisories"][0]["status"], "degraded");
    let checks = body["checks"].as_array().expect("checks");
    assert_eq!(checks[0]["status"], "unknown");
    assert_eq!(checks[1]["status"], "ok");
    assert_eq!(checks[2]["status"], "unknown");
    assert_eq!(checks[3]["status"], "unknown");
    assert_eq!(checks[4]["status"], "warning");
    assert_eq!(checks[5]["message"], "backup");
}

#[test]
fn an_unreadable_scheduler_is_unknown() {
    let stores = [StoreFacts {
        name: "default".into(),
        health: report(StoreState::Ok),
        quota_bytes: Some(10),
        blob_count: None,
        used_bytes: None,
    }];
    let frozen = open();
    let body = document(facts(
        &stores,
        SchedulerView {
            known: false,
            enabled: 0,
            running: 0,
            failed: 0,
        },
        &frozen,
        true,
    ));
    assert_eq!(body["status"], "unknown");
    assert_eq!(body["readiness"]["status"], "not_ready");
    assert_eq!(body["readiness"]["checks"][0]["status"], "fail");
    assert_eq!(body["checks"][3]["status"], "unknown");
    assert_eq!(body["checks"][4]["status"], "unknown");
}

#[test]
fn a_catalog_over_the_warning_line_does_not_become_an_error() {
    let stores = [StoreFacts {
        name: "default".into(),
        health: report(StoreState::Ok),
        quota_bytes: None,
        blob_count: None,
        used_bytes: None,
    }];
    let frozen = open();
    let mut body_facts = facts(&stores, idle(), &frozen, true);
    body_facts.usage = UsageView {
        known: true,
        components: 40,
        component_peak_30d: 41,
        requests_today: 9,
        request_peak_30d: 12,
        component_warn_at: Some(10),
        request_warn_at: Some(100),
    };
    let body = document(body_facts);
    assert_eq!(body["status"], "warning");
    let checks = body["checks"].as_array().expect("checks");
    assert!(checks.iter().all(|check| check["status"] != "error"));
    let catalog = checks
        .iter()
        .find(|check| check["id"] == "catalog_size")
        .expect("catalog");
    assert_eq!(catalog["status"], "warning");
    assert_eq!(
        catalog["message"].as_str().expect("message"),
        "40 components. 30-day peak 41."
    );
    let requests = checks
        .iter()
        .find(|check| check["id"] == "requests_per_day")
        .expect("requests");
    assert_eq!(requests["status"], "ok");
}

#[test]
fn catalogued_bytes_over_the_store_quota_warn_and_do_not_stop_reads() {
    let stores = [StoreFacts {
        name: "default".into(),
        health: report(StoreState::Ok),
        quota_bytes: Some(10),
        blob_count: Some(2),
        used_bytes: Some(25),
    }];
    let frozen = open();
    let body = document(facts(&stores, idle(), &frozen, true));
    assert_eq!(body["status"], "warning");
    let quota = body["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "blob_store_quota")
        .expect("quota");
    assert_eq!(quota["status"], "warning");
    assert_eq!(
        quota["message"].as_str().expect("message"),
        "default: 2 blobs, 25 bytes used, 0 bytes free of 10."
    );
    assert!(quota["status"] != "error");
}

/// Writes stop at the limit, so the usage seldom gets above it.
#[test]
fn a_store_exactly_at_its_quota_warns_and_one_byte_below_does_not() {
    for (used, expected) in [(9, "ok"), (10, "warning")] {
        let stores = [StoreFacts {
            quota_bytes: Some(10),
            blob_count: Some(1),
            used_bytes: Some(used),
            ..store("default", StoreState::Ok)
        }];
        let body = document(facts(&stores, idle(), &open(), true));
        let quota = body["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|check| check["id"] == "blob_store_quota")
            .expect("quota");
        assert_eq!(quota["status"], expected, "{used} bytes used");
    }
}

/// The health check, the overall status and the advisory for stores in these states.
fn store_verdict(stores: &[StoreFacts]) -> (Value, Value, Value) {
    let body = document(facts(stores, idle(), &open(), true));
    let health = body["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "blob_store_health")
        .expect("health")
        .clone();
    let advisory = body["readiness"]["advisories"][0]["status"].clone();
    assert_eq!(body["readiness"]["status"], "ready", "a store is no gate");
    (health, body["status"].clone(), advisory)
}

#[test]
fn must_not_report_a_store_that_fails_its_check_as_healthy() {
    let (health, overall, advisory) = store_verdict(&[
        store("default", StoreState::Ok),
        store("archive", StoreState::Unreachable),
    ]);
    assert_eq!(health["status"], "error");
    assert_eq!(health["severity"], "critical");
    assert_eq!(health["message"], "Did not pass the health check: archive.");
    assert!(health["fix_hint"].is_string());
    assert_eq!(overall, "error");
    assert_eq!(advisory, "degraded");
}

#[test]
fn must_not_report_a_store_that_was_not_checked_as_healthy() {
    let (health, overall, advisory) = store_verdict(&[
        store("default", StoreState::Ok),
        store("archive", StoreState::Unknown),
    ]);
    assert_eq!(health["status"], "unknown");
    assert_eq!(health["message"], "Could not be checked: archive.");
    assert_eq!(overall, "unknown");
    assert_eq!(advisory, "degraded");
}

#[test]
fn a_failing_store_does_not_hide_one_that_was_not_checked() {
    let (health, ..) = store_verdict(&[
        store("cold", StoreState::Unreachable),
        store("archive", StoreState::Unknown),
    ]);
    assert_eq!(health["status"], "error");
    assert_eq!(
        health["message"],
        "Did not pass the health check: cold. Could not be checked: archive."
    );
}

#[test]
fn stores_that_pass_their_check_are_ok() {
    let (one, overall, advisory) = store_verdict(&[store("default", StoreState::Ok)]);
    assert_eq!(one["status"], "ok");
    assert_eq!(one["message"], "default passed its health check.");
    assert_eq!(overall, "ok");
    assert_eq!(advisory, "ok");

    let (two, ..) = store_verdict(&[
        store("default", StoreState::Ok),
        store("archive", StoreState::Ok),
    ]);
    assert_eq!(two["message"], "2 blob stores passed their health check.");
}
