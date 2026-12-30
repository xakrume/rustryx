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

mod stores;
#[cfg(test)]
mod tests;

pub use stores::{StoreFacts, read_stores};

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
    pub stores: Option<&'a [StoreFacts]>,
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
        stores::health(facts.stores),
        stores::quota(facts.stores),
        scheduler_check(facts.scheduler),
        read_only(facts.frozen),
        catalog_size(facts.usage),
        requests_per_day(facts.usage),
    ];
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
                "status": if probes_known { "ok" } else { "fail" }
            }],
            "advisories": [{
                "name": "blob_stores",
                "status": if stores::all_ok(facts.stores) { "ok" } else { "degraded" }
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
    Some(value.max(0).cast_unsigned())
}

fn stamp(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_default()
}
