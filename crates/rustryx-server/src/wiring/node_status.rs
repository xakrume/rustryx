//! What an administrator sees on the node status page.
//!
//! The numbers come from this process and from the metadata store. A check that could not be
//! read is `unknown`, never `ok`. The sealing key itself is never part of the answer.

use rustryx_core::settings::ReadOnlyState;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::Row;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// One configured blob store, as far as the status page needs it.
#[derive(Debug, Clone)]
pub struct StoreQuota {
    /// Store name.
    pub name: String,
    /// Hard quota, when one is set.
    pub quota_bytes: Option<u64>,
    /// Blobs in the metadata catalog. `None` when the count could not be read.
    pub blob_count: Option<u64>,
    /// Sum of catalogued blob sizes. `None` when the sum could not be read.
    pub used_bytes: Option<u64>,
}

/// Whether the scheduler could be read, and what it is doing.
#[derive(Debug, Clone, Copy)]
pub struct SchedulerView {
    /// The task tables answered.
    pub known: bool,
    /// Enabled definitions.
    pub enabled: u64,
    /// Runs in `running`.
    pub running: u64,
    /// Runs in `failed`.
    pub failed: u64,
}

/// Inputs of one status document. Callers gather them; this module only formats them.
pub struct Facts<'a> {
    /// Clock of the node.
    pub now: OffsetDateTime,
    /// Host name, or `local` when the host has none.
    pub node: &'a str,
    /// `available_parallelism`, absent when the OS would not say.
    pub processors: Option<usize>,
    /// `database.sealing_key` is configured. The key is not included.
    pub sealing_key_configured: bool,
    /// Blob stores, or `None` when the list could not be read.
    pub stores: Option<&'a [StoreQuota]>,
    /// Scheduler counts.
    pub scheduler: SchedulerView,
    /// The write freeze.
    pub frozen: &'a ReadOnlyState,
    /// Catalog size and download counts. A warning threshold never refuses a write.
    pub usage: UsageView,
}

/// Catalog size and download counts over the last 30 UTC days.
#[derive(Debug, Clone, Copy)]
pub struct UsageView {
    /// The sample tables answered.
    pub known: bool,
    /// Components right now.
    pub components: u64,
    /// Highest daily catalog sample in 30 days.
    pub component_peak_30d: u64,
    /// Downloads recorded today.
    pub requests_today: u64,
    /// Busiest download day in 30 days.
    pub request_peak_30d: u64,
    /// Warn when the catalog is larger than this. Absent means no warning.
    pub component_warn_at: Option<u64>,
    /// Warn when today's downloads pass this. Absent means no warning.
    pub request_warn_at: Option<u64>,
}

/// Enabled definitions and runs that are still running or have failed.
///
/// # Errors
/// A store error becomes an unknown scheduler. The status page still renders.
pub async fn scheduler(pool: &PgPool) -> SchedulerView {
    let row = sqlx::query(
        "SELECT \
           (SELECT count(*) FROM task_definitions WHERE enabled) AS enabled, \
           (SELECT count(*) FROM task_runs WHERE status = 'running') AS running, \
           (SELECT count(*) FROM task_runs WHERE status = 'failed') AS failed",
    )
    .fetch_one(pool)
    .await;
    let Ok(row) = row else {
        return unknown_scheduler();
    };
    let Some(enabled) = nonneg(&row, "enabled") else {
        return unknown_scheduler();
    };
    let Some(running) = nonneg(&row, "running") else {
        return unknown_scheduler();
    };
    let Some(failed) = nonneg(&row, "failed") else {
        return unknown_scheduler();
    };
    SchedulerView {
        known: true,
        enabled,
        running,
        failed,
    }
}

fn unknown_scheduler() -> SchedulerView {
    SchedulerView {
        known: false,
        enabled: 0,
        running: 0,
        failed: 0,
    }
}

/// The status document. Overall status is the worst check.
#[must_use]
pub fn document(facts: Facts<'_>) -> Value {
    let checks = vec![
        processors(facts.processors),
        encryption_key(facts.sealing_key_configured),
        storage(facts.stores),
        quota(facts.stores),
        scheduler_check(facts.scheduler),
        read_only(facts.frozen),
        catalog_size(facts.usage),
        requests_per_day(facts.usage),
    ];
    let storage_ready = matches!(facts.stores, Some(stores) if !stores.is_empty());
    let probes_known = facts.scheduler.known && facts.usage.known;
    json!({
        "status": worst(&checks),
        "generated_at": stamp(facts.now),
        "node": facts.node,
        "checks": checks,
        "readiness": {
            "status": if probes_known { "ready" } else { "not_ready" },
            "checks": [{
                "name": "database",
                "status": if probes_known { "ok" } else { "unknown" }
            }],
            "advisories": [{
                "name": "blob_stores",
                "status": if storage_ready { "ok" } else { "degraded" }
            }]
        }
    })
}

/// Host name from `/etc/hostname`, otherwise `local`. Call once at startup.
#[must_use]
pub fn node_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "local".to_owned())
}

fn processors(count: Option<usize>) -> Value {
    match count {
        Some(count) => check(
            "processors",
            "Processors",
            "ok",
            "info",
            format!("{count} processors"),
            None,
            None,
        ),
        None => check(
            "processors",
            "Processors",
            "unknown",
            "info",
            "The processor count could not be read.",
            None,
            None,
        ),
    }
}

fn encryption_key(configured: bool) -> Value {
    if configured {
        check(
            "encryption_key",
            "Encryption key",
            "ok",
            "info",
            "Stored secrets are sealed with the configured key.",
            None,
            None,
        )
    } else {
        check(
            "encryption_key",
            "Encryption key",
            "warning",
            "warning",
            "Stored secrets use a key that exists only in this process.",
            Some("Set database.sealing_key before storing secrets that must survive a restart."),
            None,
        )
    }
}

fn storage(stores: Option<&[StoreQuota]>) -> Value {
    match stores {
        None => check(
            "blob_store_health",
            "Blob stores",
            "unknown",
            "warning",
            "Blob stores could not be listed.",
            None,
            Some("/admin/blob-stores"),
        ),
        Some([]) => check(
            "blob_store_health",
            "Blob stores",
            "warning",
            "warning",
            "No blob store is configured.",
            Some("Create a blob store."),
            Some("/admin/blob-stores"),
        ),
        Some(stores) => check(
            "blob_store_health",
            "Blob stores",
            "ok",
            "info",
            format!("{} blob stores are configured.", stores.len()),
            None,
            Some("/admin/blob-stores"),
        ),
    }
}

fn quota(stores: Option<&[StoreQuota]>) -> Value {
    let Some(stores) = stores else {
        return check(
            "blob_store_quota",
            "Blob store quota",
            "unknown",
            "warning",
            "Quota could not be read.",
            None,
            Some("/admin/blob-stores"),
        );
    };
    if stores.is_empty() {
        return check(
            "blob_store_quota",
            "Blob store quota",
            "ok",
            "info",
            "No blob store has a hard quota.",
            None,
            Some("/admin/blob-stores"),
        );
    }
    let unmeasured = stores.iter().any(|store| store.used_bytes.is_none());
    if unmeasured {
        let limited = stores
            .iter()
            .filter(|store| store.quota_bytes.is_some())
            .count();
        let (status, message) = if limited == 0 {
            let message = match stores {
                [store] => format!("{} has no hard quota.", store.name),
                _ => "No blob store has a hard quota.".to_owned(),
            };
            ("ok", message)
        } else if limited == 1 {
            let name = stores
                .iter()
                .find(|store| store.quota_bytes.is_some())
                .map(|store| store.name.as_str())
                .unwrap_or("A store");
            (
                "unknown",
                format!("{name} has a hard quota. Usage has not been measured."),
            )
        } else {
            (
                "unknown",
                format!("{limited} stores have a hard quota. Usage has not been measured."),
            )
        };
        return check(
            "blob_store_quota",
            "Blob store quota",
            status,
            "info",
            message,
            None,
            Some("/admin/blob-stores"),
        );
    }
    let over = stores.iter().any(|store| {
        matches!((store.used_bytes, store.quota_bytes), (Some(used), Some(limit)) if used > limit)
    });
    let message = stores.iter().map(quota_line).collect::<Vec<_>>().join(" ");
    check(
        "blob_store_quota",
        "Blob store quota",
        if over { "warning" } else { "ok" },
        if over { "warning" } else { "info" },
        message,
        over.then_some("Catalogued bytes are above a store quota. Reads are still served."),
        Some("/admin/blob-stores"),
    )
}

fn quota_line(store: &StoreQuota) -> String {
    let blobs = store.blob_count.unwrap_or(0);
    let used = store.used_bytes.unwrap_or(0);
    match store.quota_bytes {
        Some(limit) => {
            let free = limit.saturating_sub(used);
            format!(
                "{name}: {blobs} blobs, {used} bytes used, {free} bytes free of {limit}.",
                name = store.name
            )
        }
        None => format!(
            "{name}: {blobs} blobs, {used} bytes used. No hard quota.",
            name = store.name
        ),
    }
}

/// Fills blob counts from the catalog. A failed query leaves the counts unset.
pub async fn measure_stores(pool: &PgPool, stores: &mut [StoreQuota]) {
    let rows = sqlx::query(
        "SELECT s.name, count(b.id) AS blobs, COALESCE(SUM(b.size_bytes), 0)::bigint AS used \
         FROM blob_stores s \
         LEFT JOIN blobs b ON b.blob_store_id = s.id \
         GROUP BY s.name",
    )
    .fetch_all(pool)
    .await;
    let Ok(rows) = rows else {
        return;
    };
    for row in rows {
        let Ok(name) = row.try_get::<String, _>("name") else {
            continue;
        };
        let Some(blobs) = nonneg(&row, "blobs") else {
            continue;
        };
        let Some(used) = nonneg(&row, "used") else {
            continue;
        };
        if let Some(store) = stores.iter_mut().find(|store| store.name == name) {
            store.blob_count = Some(blobs);
            store.used_bytes = Some(used);
        }
    }
}

fn scheduler_check(view: SchedulerView) -> Value {
    if !view.known {
        return check(
            "background_jobs",
            "Scheduler",
            "unknown",
            "warning",
            "The scheduler could not be read.",
            None,
            Some("/admin/tasks"),
        );
    }
    if view.failed > 0 {
        return check(
            "background_jobs",
            "Scheduler",
            "warning",
            "warning",
            format!("{} task runs failed.", view.failed),
            Some("Open the failed run and read its log."),
            Some("/admin/tasks"),
        );
    }
    let message = if view.enabled == 0 {
        "No tasks are scheduled.".to_owned()
    } else {
        format!("{} tasks enabled, {} running.", view.enabled, view.running)
    };
    check(
        "background_jobs",
        "Scheduler",
        "ok",
        "info",
        message,
        None,
        Some("/admin/tasks"),
    )
}

fn read_only(state: &ReadOnlyState) -> Value {
    if state.enabled {
        let message = if state.reason.is_empty() {
            "Writes are refused. Reads of stored artifacts still succeed.".to_owned()
        } else {
            state.reason.clone()
        };
        check(
            "read_only_mode",
            "Read only mode",
            "warning",
            "warning",
            message,
            None,
            None,
        )
    } else {
        check(
            "read_only_mode",
            "Read only mode",
            "ok",
            "info",
            "The system accepts writes.",
            None,
            None,
        )
    }
}

fn check(
    id: &str,
    title: &str,
    status: &str,
    severity: &str,
    message: impl Into<String>,
    fix_hint: Option<&str>,
    link: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "title": title,
        "status": status,
        "severity": severity,
        "message": message.into(),
        "fix_hint": fix_hint,
        "since": Value::Null,
        "link": link,
    })
}

fn worst(checks: &[Value]) -> &'static str {
    let mut unknown = false;
    let mut warning = false;
    for check in checks {
        match check.get("status").and_then(Value::as_str) {
            Some("error") => return "error",
            Some("warning") => warning = true,
            Some("unknown") => unknown = true,
            _ => {}
        }
    }
    if warning {
        "warning"
    } else if unknown {
        "unknown"
    } else {
        "ok"
    }
}

fn catalog_size(usage: UsageView) -> Value {
    if !usage.known {
        return check(
            "catalog_size",
            "Catalog",
            "unknown",
            "info",
            "Catalog size could not be read.",
            None,
            None,
        );
    }
    let over = usage
        .component_warn_at
        .is_some_and(|limit| usage.components > limit);
    let message = format!(
        "{} components. 30-day peak {}.",
        usage.components, usage.component_peak_30d
    );
    check(
        "catalog_size",
        "Catalog",
        if over { "warning" } else { "ok" },
        if over { "warning" } else { "info" },
        message,
        over.then_some("The catalog is above its warning threshold. Writes are still accepted."),
        None,
    )
}

fn requests_per_day(usage: UsageView) -> Value {
    if !usage.known {
        return check(
            "requests_per_day",
            "Requests",
            "unknown",
            "info",
            "Request counts could not be read.",
            None,
            None,
        );
    }
    let over = usage
        .request_warn_at
        .is_some_and(|limit| usage.requests_today > limit);
    let message = format!(
        "{} downloads today. 30-day peak {}.",
        usage.requests_today, usage.request_peak_30d
    );
    check(
        "requests_per_day",
        "Requests",
        if over { "warning" } else { "ok" },
        if over { "warning" } else { "info" },
        message,
        over.then_some(
            "Today's downloads are above the warning threshold. Writes are still accepted.",
        ),
        None,
    )
}

/// Records today's catalog size and reads the 30-day peaks.
///
/// Today's row keeps the highest count seen, so a later smaller catalog does not erase the
/// day's peak. A missing table leaves the check unknown.
pub async fn usage(pool: &PgPool) -> UsageView {
    let row = sqlx::query(
        "WITH today AS ( \
             SELECT (now() AT TIME ZONE 'UTC')::date AS day \
         ), \
         counted AS ( \
             SELECT (SELECT count(*) FROM components) AS components \
         ), \
         recorded AS ( \
             INSERT INTO catalog_daily (day, components) \
             SELECT today.day, counted.components FROM today, counted \
             ON CONFLICT (day) DO UPDATE \
             SET components = GREATEST(catalog_daily.components, EXCLUDED.components) \
             RETURNING components \
         ), \
         peak AS ( \
             SELECT COALESCE(MAX(components), 0) AS component_peak \
             FROM catalog_daily \
             WHERE day >= (SELECT day FROM today) - 29 \
         ), \
         requests AS ( \
             SELECT COALESCE(SUM(count), 0)::bigint AS requests_today \
             FROM asset_downloads_daily \
             WHERE day = (SELECT day FROM today) \
         ), \
         request_peak AS ( \
             SELECT COALESCE(MAX(daily), 0)::bigint AS request_peak \
             FROM ( \
                 SELECT SUM(count) AS daily \
                 FROM asset_downloads_daily \
                 WHERE day >= (SELECT day FROM today) - 29 \
                 GROUP BY day \
             ) days \
         ) \
         SELECT counted.components AS components, \
                GREATEST(peak.component_peak, recorded.components) AS component_peak, \
                requests.requests_today, request_peak.request_peak \
         FROM recorded, counted, peak, requests, request_peak",
    )
    .fetch_one(pool)
    .await;
    let Ok(row) = row else {
        return unknown_usage();
    };
    let Some(components) = nonneg(&row, "components") else {
        return unknown_usage();
    };
    let Some(component_peak_30d) = nonneg(&row, "component_peak") else {
        return unknown_usage();
    };
    let Some(requests_today) = nonneg(&row, "requests_today") else {
        return unknown_usage();
    };
    let Some(request_peak_30d) = nonneg(&row, "request_peak") else {
        return unknown_usage();
    };
    UsageView {
        known: true,
        components,
        component_peak_30d,
        requests_today,
        request_peak_30d,
        component_warn_at: None,
        request_warn_at: None,
    }
}

fn unknown_usage() -> UsageView {
    UsageView {
        known: false,
        components: 0,
        component_peak_30d: 0,
        requests_today: 0,
        request_peak_30d: 0,
        component_warn_at: None,
        request_warn_at: None,
    }
}

fn nonneg(row: &sqlx::postgres::PgRow, column: &str) -> Option<u64> {
    let value = row.try_get::<i64, _>(column).ok()?;
    Some(value.max(0) as u64)
}

fn stamp(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn open() -> ReadOnlyState {
        ReadOnlyState::default()
    }

    fn facts<'a>(
        stores: &'a [StoreQuota],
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
        let stores = [StoreQuota {
            name: "default".into(),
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
        let stores = [StoreQuota {
            name: "default".into(),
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
        assert_eq!(body["readiness"]["checks"][0]["status"], "unknown");
        assert_eq!(body["checks"][3]["status"], "unknown");
        assert_eq!(body["checks"][4]["status"], "unknown");
    }

    #[test]
    fn a_catalog_over_the_warning_line_does_not_become_an_error() {
        let stores = [StoreQuota {
            name: "default".into(),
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
        let stores = [StoreQuota {
            name: "default".into(),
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
}
