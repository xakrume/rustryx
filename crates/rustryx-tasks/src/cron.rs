//! Five-field cron in UTC: minute, hour, day of month, month, day of week.
//!
//! Supported atoms are `*`, a number, a range `a-b`, a step `*/n` or `a-b/n`, and a
//! comma-separated list of those. Day of week is `0` to `7` with both `0` and `7` as Sunday.
//! When both the day of month and the day of week are restricted, a timestamp matches if
//! either field matches, which is the usual crontab rule.

use time::{Duration, OffsetDateTime};

/// Why an expression was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronError {
    /// Short reason, safe to log.
    pub reason: String,
}

impl CronError {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for CronError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for CronError {}

/// A parsed five-field expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    dows: u8,
    days_restricted: bool,
    dows_restricted: bool,
}

impl Cron {
    /// Parses `expr`.
    ///
    /// # Errors
    /// The expression is not five fields, or a field is out of range.
    pub fn parse(expr: &str) -> Result<Self, CronError> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(CronError::new("a cron expression has five fields"));
        }
        let minutes = parse_field(fields[0], 0, 59)?;
        let hours = parse_field(fields[1], 0, 23)?;
        let days = parse_field(fields[2], 1, 31)?;
        let months = parse_field(fields[3], 1, 12)?;
        let dows_raw = parse_field(fields[4], 0, 7)?;
        let mut dows = 0_u8;
        for day in 0..=7 {
            if dows_raw & (1_u64 << day) != 0 {
                let bit = if day == 7 { 0 } else { day };
                dows |= 1 << bit;
            }
        }
        Ok(Self {
            minutes,
            hours: u32::try_from(hours).unwrap_or(0),
            days: u32::try_from(days).unwrap_or(0),
            months: u16::try_from(months).unwrap_or(0),
            dows,
            days_restricted: !fields[2].starts_with('*'),
            dows_restricted: !fields[4].starts_with('*'),
        })
    }

    /// Whether `at` (UTC, seconds ignored) matches.
    #[must_use]
    pub fn matches(&self, at: OffsetDateTime) -> bool {
        let minute = u32::from(at.minute());
        let hour = u32::from(at.hour());
        let day = u32::from(at.day());
        let month = u32::from(u8::from(at.month()));
        let dow = at.weekday().number_days_from_sunday();
        if self.minutes & (1_u64 << minute) == 0 {
            return false;
        }
        if self.hours & (1_u32 << hour) == 0 {
            return false;
        }
        if self.months & (1_u16 << month) == 0 {
            return false;
        }
        let day_ok = self.days & (1_u32 << day) != 0;
        let dow_ok = self.dows & (1_u8 << dow) != 0;
        match (self.days_restricted, self.dows_restricted) {
            (false, false) => true,
            (true, false) => day_ok,
            (false, true) => dow_ok,
            (true, true) => day_ok || dow_ok,
        }
    }

    /// The first matching minute strictly after `after`.
    ///
    /// Looks at most four years ahead, which covers 29 February.
    #[must_use]
    pub fn next_after(&self, after: OffsetDateTime) -> Option<OffsetDateTime> {
        let mut cursor = after
            .replace_second(0)
            .ok()?
            .replace_millisecond(0)
            .ok()?
            .replace_microsecond(0)
            .ok()?
            .replace_nanosecond(0)
            .ok()?
            .checked_add(Duration::minutes(1))?;
        for _ in 0..(4 * 366 * 24 * 60) {
            if self.matches(cursor) {
                return Some(cursor);
            }
            cursor = cursor.checked_add(Duration::minutes(1))?;
        }
        None
    }
}

/// The next fire of `expr` strictly after `after`.
///
/// # Errors
/// `expr` is not a valid five-field expression.
pub fn next_after(expr: &str, after: OffsetDateTime) -> Result<Option<OffsetDateTime>, CronError> {
    Ok(Cron::parse(expr)?.next_after(after))
}

fn parse_field(raw: &str, min: u8, max: u8) -> Result<u64, CronError> {
    if raw.is_empty() {
        return Err(CronError::new("a cron field is empty"));
    }
    let mut bits = 0_u64;
    for atom in raw.split(',') {
        bits |= parse_atom(atom, min, max)?;
    }
    if bits == 0 {
        return Err(CronError::new("a cron field matches nothing"));
    }
    Ok(bits)
}

fn parse_atom(atom: &str, min: u8, max: u8) -> Result<u64, CronError> {
    let (range, step) = match atom.split_once('/') {
        Some((range, step)) => {
            let step: u8 = step
                .parse()
                .map_err(|_| CronError::new("a cron step is not a number"))?;
            if step == 0 {
                return Err(CronError::new("a cron step is at least 1"));
            }
            (range, step)
        }
        None => (atom, 1),
    };
    let (start, end) = if range == "*" {
        (min, max)
    } else if let Some((from, to)) = range.split_once('-') {
        (parse_bound(from, min, max)?, parse_bound(to, min, max)?)
    } else {
        let value = parse_bound(range, min, max)?;
        if atom.contains('/') {
            (value, max)
        } else {
            (value, value)
        }
    };
    if start > end {
        return Err(CronError::new("a cron range is reversed"));
    }
    let mut bits = 0_u64;
    let mut value = start;
    while value <= end {
        bits |= 1_u64 << value;
        match value.checked_add(step) {
            Some(next) => value = next,
            None => break,
        }
    }
    Ok(bits)
}

fn parse_bound(raw: &str, min: u8, max: u8) -> Result<u8, CronError> {
    let value: u8 = raw
        .parse()
        .map_err(|_| CronError::new("a cron field is not a number"))?;
    if value < min || value > max {
        return Err(CronError::new("a cron field is out of range"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::Cron;

    #[test]
    fn hourly_at_minute_zero_fires_on_the_hour() {
        let cron = Cron::parse("0 * * * *").unwrap();
        let at = datetime!(2026-12-24 10:00 UTC);
        assert!(cron.matches(at));
        assert!(!cron.matches(datetime!(2026-12-24 10:01 UTC)));
        assert_eq!(
            cron.next_after(datetime!(2026-12-24 10:00:15 UTC)),
            Some(datetime!(2026-12-24 11:00 UTC))
        );
    }

    #[test]
    fn daily_half_past_midnight() {
        let cron = Cron::parse("30 0 * * *").unwrap();
        assert_eq!(
            cron.next_after(datetime!(2026-12-24 00:30 UTC)),
            Some(datetime!(2026-12-25 00:30 UTC))
        );
        assert_eq!(
            cron.next_after(datetime!(2026-12-24 00:29 UTC)),
            Some(datetime!(2026-12-24 00:30 UTC))
        );
    }

    #[test]
    fn lists_ranges_and_steps() {
        let cron = Cron::parse("0,30 1-3/1 * * *").unwrap();
        assert!(cron.matches(datetime!(2026-12-24 01:00 UTC)));
        assert!(cron.matches(datetime!(2026-12-24 03:30 UTC)));
        assert!(!cron.matches(datetime!(2026-12-24 04:00 UTC)));
        let stepped = Cron::parse("*/15 * * * *").unwrap();
        assert!(stepped.matches(datetime!(2026-12-24 10:45 UTC)));
        assert!(!stepped.matches(datetime!(2026-12-24 10:10 UTC)));
    }

    #[test]
    fn sunday_is_zero_or_seven() {
        let zero = Cron::parse("0 0 * * 0").unwrap();
        let seven = Cron::parse("0 0 * * 7").unwrap();
        // 2026-12-27 is a Sunday.
        let sunday = datetime!(2026-12-27 00:00 UTC);
        assert!(zero.matches(sunday));
        assert!(seven.matches(sunday));
        assert!(!zero.matches(datetime!(2026-12-28 00:00 UTC)));
    }

    #[test]
    fn a_star_step_day_field_stays_unrestricted() {
        // Cronie: a day field that starts with `*` is unrestricted, so Monday wins alone.
        let cron = Cron::parse("0 0 */2 * 1").unwrap();
        // 2026-12-28 is a Monday and an even day of month; 2026-12-29 is Tuesday the 29th.
        assert!(cron.matches(datetime!(2026-12-28 00:00 UTC)));
        assert!(!cron.matches(datetime!(2026-12-29 00:00 UTC)));
    }

    #[test]
    fn rejects_wrong_arity_and_range() {
        assert!(Cron::parse("* * * *").is_err());
        assert!(Cron::parse("60 * * * *").is_err());
        assert!(Cron::parse("0 0 0 * *").is_err());
        assert!(Cron::parse("0 0 * * * *").is_err());
    }
}
