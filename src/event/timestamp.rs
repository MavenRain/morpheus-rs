//! Temporal primitives for security events.
//!
//! All timestamps are represented as seconds since the Unix epoch.
//! This avoids pulling in `chrono` while providing sufficient
//! precision for temporal correlation windowing.

use std::fmt;

/// Seconds since the Unix epoch (1970-01-01 00:00:00 UTC).
///
/// This is the canonical timestamp representation throughout the
/// pipeline.  Parsers convert format-specific timestamps into
/// `EpochSeconds` during ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochSeconds(i64);

impl EpochSeconds {
    /// Create a new timestamp from raw epoch seconds.
    #[must_use]
    pub fn new(secs: i64) -> Self {
        Self(secs)
    }

    /// The raw epoch seconds value.
    #[must_use]
    pub fn value(self) -> i64 {
        self.0
    }

    /// Compute the duration from `earlier` to `self`.
    ///
    /// Returns zero if `earlier` is after `self`.
    #[must_use]
    pub fn duration_since(self, earlier: Self) -> DurationSeconds {
        DurationSeconds(std::cmp::max(0, self.0 - earlier.0))
    }
}

impl fmt::Display for EpochSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.0)
    }
}

/// A non-negative duration in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurationSeconds(i64);

impl DurationSeconds {
    /// Create a duration from a number of seconds.
    #[must_use]
    pub fn new(secs: i64) -> Self {
        Self(secs)
    }

    /// The raw seconds value.
    #[must_use]
    pub fn value(self) -> i64 {
        self.0
    }
}

impl fmt::Display for DurationSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.0)
    }
}

/// Parse a subset of ISO 8601 timestamps into [`EpochSeconds`].
///
/// Supports formats:
/// - `YYYY-MM-DDThh:mm:ssZ`
/// - `YYYY-MM-DDThh:mm:ss+00:00`
/// - `YYYY-MM-DD hh:mm:ss`
///
/// # Errors
///
/// Returns [`crate::error::Error::TimestampParse`] if the string
/// does not match any supported format.
pub fn parse_iso8601(s: &str) -> Result<EpochSeconds, crate::error::Error> {
    let cleaned = s
        .trim()
        .replace('Z', "")
        .replace('T', " ");

    let without_tz = cleaned
        .find('+')
        .or_else(|| {
            // handle negative offset but not the date dash
            cleaned.rfind('-').filter(|&i| i > 10)
        })
        .map_or_else(|| cleaned.as_str(), |i| &cleaned[..i])
        .trim();

    parse_datetime_str(without_tz)
}

fn parse_datetime_str(s: &str) -> Result<EpochSeconds, crate::error::Error> {
    let parts: Vec<&str> = s.split(' ').collect();
    match parts.as_slice() {
        [date, time] => {
            let date_secs = parse_date_str(date)?;
            let time_secs = parse_time_str(time)?;
            Ok(EpochSeconds(date_secs + time_secs))
        }
        [date] => {
            let date_secs = parse_date_str(date)?;
            Ok(EpochSeconds(date_secs))
        }
        _ => Err(crate::error::Error::TimestampParse(
            crate::error::ParseDetail::new(format!("invalid datetime: {s}")),
        )),
    }
}

fn parse_date_str(s: &str) -> Result<i64, crate::error::Error> {
    let parts: Vec<&str> = s.split('-').collect();
    match parts.as_slice() {
        [y, m, d] => {
            let year = parse_int(y)?;
            let month = parse_int(m)?;
            let day = parse_int(d)?;
            Ok(days_since_epoch(year, month, day) * 86400)
        }
        _ => Err(crate::error::Error::TimestampParse(
            crate::error::ParseDetail::new(format!("invalid date: {s}")),
        )),
    }
}

fn parse_time_str(s: &str) -> Result<i64, crate::error::Error> {
    let parts: Vec<&str> = s.split(':').collect();
    match parts.as_slice() {
        [h, m, sec_str] => {
            let hour = parse_int(h)?;
            let minute = parse_int(m)?;
            let whole_sec = sec_str
                .split('.')
                .next()
                .map_or_else(
                    || Err(crate::error::Error::TimestampParse(
                        crate::error::ParseDetail::new(format!("invalid seconds: {sec_str}")),
                    )),
                    parse_int,
                )?;
            Ok(hour * 3600 + minute * 60 + whole_sec)
        }
        _ => Err(crate::error::Error::TimestampParse(
            crate::error::ParseDetail::new(format!("invalid time: {s}")),
        )),
    }
}

fn parse_int(s: &str) -> Result<i64, crate::error::Error> {
    s.parse::<i64>().map_err(|_| {
        crate::error::Error::TimestampParse(
            crate::error::ParseDetail::new(format!("not an integer: {s}")),
        )
    })
}

/// Days from 1970-01-01 to the given date (proleptic Gregorian).
fn days_since_epoch(year: i64, month: i64, day: i64) -> i64 {
    // Adjust for months Jan/Feb being in the "previous year"
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_seconds_ordering() {
        let earlier = EpochSeconds::new(100);
        let later = EpochSeconds::new(200);
        assert!(earlier < later);
    }

    #[test]
    fn duration_since_positive() {
        let earlier = EpochSeconds::new(100);
        let later = EpochSeconds::new(300);
        let dur = later.duration_since(earlier);
        assert_eq!(dur.value(), 200);
    }

    #[test]
    fn duration_since_saturates_at_zero() {
        let earlier = EpochSeconds::new(300);
        let later = EpochSeconds::new(100);
        let dur = later.duration_since(earlier);
        assert_eq!(dur.value(), 0);
    }

    #[test]
    fn parse_iso8601_with_z_suffix() {
        let result = parse_iso8601("2024-01-15T12:00:00Z");
        assert!(result.is_ok());
        let ts = result.unwrap_or(EpochSeconds::new(0));
        // 2024-01-15 12:00:00 UTC = 1705320000
        assert_eq!(ts.value(), 1_705_320_000);
    }

    #[test]
    fn parse_iso8601_with_offset() {
        let result = parse_iso8601("2024-01-15T12:00:00+00:00");
        assert!(result.is_ok());
    }

    #[test]
    fn parse_iso8601_space_separated() {
        let result = parse_iso8601("2024-01-15 12:00:00");
        assert!(result.is_ok());
    }

    #[test]
    fn days_since_epoch_known_date() {
        // 1970-01-01 should be day 0
        assert_eq!(days_since_epoch(1970, 1, 1), 0);
        // 1970-01-02 should be day 1
        assert_eq!(days_since_epoch(1970, 1, 2), 1);
    }
}
