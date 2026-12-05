//! Times as the PHP package stores them in its timestamp columns: whole
//! seconds in UTC with no offset, `Y-m-d H:i:s`, as Laravel writes them
//! with `app.timezone` at its default, UTC.
//!
//! On SQLite times are text. Laravel for Rust binds a timestamp there as RFC
//! 3339 (`2026-12-01T10:00:00.123456+00:00`), which neither matches what
//! the PHP package writes nor compares in order with it as text. A civil
//! time binds as `Y-m-d H:i:s`, so every time Keyring writes or compares
//! goes through here. On PostgreSQL and MySQL both bind as the column's
//! own type.

use laravel::time::Timestamp;
use laravel::time::civil::DateTime;
use laravel::time::tz::Offset;

/// Now, as a timestamp column stores it.
pub(crate) fn now() -> DateTime {
    stored(laravel::now().timestamp())
}

/// A time as a timestamp column stores it.
pub(crate) fn stored(time: Timestamp) -> DateTime {
    Offset::UTC.to_datetime(whole_seconds(time))
}

/// A time in whole seconds, since the columns keep no fraction.
pub(crate) fn whole_seconds(time: Timestamp) -> Timestamp {
    Timestamp::from_second(time.as_second()).unwrap_or(time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_whole_seconds_in_utc() {
        let time = Timestamp::from_millisecond(1_764_583_200_750).unwrap();

        assert_eq!(stored(time).to_string(), "2025-12-01T10:00:00");
    }
}
