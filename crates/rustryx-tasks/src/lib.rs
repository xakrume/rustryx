//! Task handlers, the handler registry and the five-field cron parser.
//!
//! Core holds the definition and run types. This crate owns the code that decides when a
//! cron schedule fires and which handler runs a kind. The composition root in
//! `rustryx-server` registers the built-in handlers and drives the scheduler.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod cron;
mod handler;

pub use cron::{Cron, CronError, next_after as next_cron};
pub use handler::{HandlerError, HandlerSuccess, Registry, RunContext, TaskHandler};

use rustryx_core::tasks::Schedule;
use time::OffsetDateTime;

/// The time of the following fire. `Once` and `Manual` have none after they fire.
/// An invalid cron expression also has none: the caller logs the parse error.
#[must_use]
pub fn next_after(schedule: &Schedule, now: OffsetDateTime) -> Option<OffsetDateTime> {
    match schedule {
        Schedule::Every { secs } => {
            let step = i64::from((*secs).max(1));
            now.checked_add(time::Duration::seconds(step))
        }
        Schedule::Cron { expr } => match Cron::parse(expr) {
            Ok(cron) => cron.next_after(now),
            Err(_) => None,
        },
        Schedule::Manual | Schedule::Once { .. } => None,
    }
}

/// The first fire of `schedule` at or after `now`. `Manual` has none.
#[must_use]
pub fn first_fire(schedule: &Schedule, now: OffsetDateTime) -> Option<OffsetDateTime> {
    match schedule {
        Schedule::Manual => None,
        Schedule::Once { at } => Some(*at),
        Schedule::Every { .. } => Some(now),
        Schedule::Cron { expr } => {
            let cron = Cron::parse(expr).ok()?;
            let minute = now.replace_second(0).ok()?.replace_nanosecond(0).ok()?;
            if minute == now && cron.matches(now) {
                Some(minute)
            } else {
                cron.next_after(now)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rustryx_core::tasks::Schedule;
    use time::macros::datetime;

    use super::{first_fire, next_after};

    #[test]
    fn cron_gets_the_following_minute() {
        let schedule = Schedule::Cron {
            expr: "0 * * * *".into(),
        };
        let now = datetime!(2026-12-24 10:00:20 UTC);
        assert_eq!(
            next_after(&schedule, now),
            Some(datetime!(2026-12-24 11:00 UTC))
        );
        assert_eq!(
            first_fire(&schedule, datetime!(2026-12-24 10:00:20 UTC)),
            Some(datetime!(2026-12-24 11:00 UTC))
        );
    }

    #[test]
    fn interval_starts_now_and_then_waits() {
        let schedule = Schedule::Every { secs: 3600 };
        let now = datetime!(2026-12-24 10:00 UTC);
        assert_eq!(first_fire(&schedule, now), Some(now));
        assert_eq!(
            next_after(&schedule, now),
            Some(datetime!(2026-12-24 11:00 UTC))
        );
    }
}
