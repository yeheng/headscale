//! The datetimes the original writes into its database.
//!
//! SQLite has no datetime type: the Go original's driver
//! (`github.com/glebarez/go-sqlite`, the `modernc` one headscale uses through
//! `glebarez/sqlite`) writes a `time.Time` as
//! `2006-01-02 15:04:05.999999999-07:00` — a space instead of the `T` of
//! RFC 3339, up to nine fractional digits with trailing zeros removed, and a
//! numeric offset that is never `Z` (`sqlite.go:342-355`). It reads nine
//! layouts back, all parsed in UTC when they carry no offset, and it also
//! accepts Go's own `time.Time.String()` form (`sqlite.go:292-340`).
//!
//! PostgreSQL keeps a real `timestamptz`, so there the value is an instant and
//! the text form is irrelevant.
//!
//! A value read from SQLite keeps its original text: writing it back writes the
//! same bytes, so a row the port only reads and writes again stays exactly as
//! the original left it. A value the port creates itself is formatted the way
//! the original's driver formats one.

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Write as _;

/// A datetime as the original's database holds it.
///
/// The instant is always known. `text` is the exact text a SQLite column held,
/// when the value came from one; it is written back unchanged.
#[derive(Clone, Debug)]
pub struct GoTime {
    instant: DateTime<FixedOffset>,
    text: Option<String>,
}

/// Two datetimes are the same when they name the same instant.
///
/// The text is how a value is written back, not what it is: the seed's
/// `2026-12-04 11:49:03.370821+08:00` and the `timestamptz` PostgreSQL holds for
/// it are one value with two storage forms, and so are a value a test builds
/// and the row it is read back from. A caller that cares about the bytes asks
/// for [`GoTime::to_sqlite_text`].
impl PartialEq for GoTime {
    fn eq(&self, other: &Self) -> bool {
        self.instant == other.instant
    }
}

impl Eq for GoTime {}

impl GoTime {
    /// The instant, with the offset it was read with.
    #[must_use]
    pub const fn instant(&self) -> DateTime<FixedOffset> {
        self.instant
    }

    /// The instant in UTC.
    #[must_use]
    pub fn utc(&self) -> DateTime<Utc> {
        self.instant.with_timezone(&Utc)
    }

    /// The exact text the SQLite column held, when the value came from one.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    /// Whether the instant is Go's zero time (`0001-01-01T00:00:00Z`).
    ///
    /// The original writes a zero `time.Time` as `0001-01-01 00:00:00+00:00`,
    /// which a migration (`202605221435-clear-zero-time-node-expiry`) clears
    /// from `nodes.expiry`. The comparison is on the instant, so a zero time
    /// that reached the database with another offset still counts.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.instant.naive_utc() == zero_time()
    }

    /// A value from an instant, formatted the way the original's SQLite driver
    /// formats one, in the offset given.
    #[must_use]
    pub fn from_instant(instant: DateTime<FixedOffset>) -> Self {
        Self {
            text: Some(format_go_time(instant)),
            instant,
        }
    }

    /// A value from an instant in UTC.
    #[must_use]
    pub fn from_utc(instant: DateTime<Utc>) -> Self {
        Self::from_instant(instant.fixed_offset())
    }

    /// A value from the text a SQLite column holds.
    ///
    /// `None` when the text is not one of the layouts the original's driver
    /// reads: the port must not guess, it reports the column as unreadable.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        parse_go_time(text).map(|instant| Self {
            instant,
            text: Some(text.to_owned()),
        })
    }

    /// Go's zero `time.Time`, `0001-01-01T00:00:00Z`, which the original
    /// reads as "no time" for a field it never set.
    #[must_use]
    pub fn zero() -> Self {
        Self::from_utc(
            DateTime::<Utc>::from_naive_utc_and_offset(
                chrono::NaiveDate::from_ymd_opt(1, 1, 1).expect("a date").and_hms_opt(0, 0, 0).expect("a time"),
                Utc,
            ),
        )
    }

    /// `time.Now()`, in the machine's own zone, which is the offset the
    /// original's driver writes for a timestamp gorm sets by itself
    /// (`created_at`, `updated_at`).
    #[must_use]
    pub fn now_local() -> Self {
        Self::from_instant(chrono::Local::now().fixed_offset())
    }

    /// `time.Now().UTC()`, in UTC.
    #[must_use]
    pub fn now_utc() -> Self {
        Self::from_utc(Utc::now())
    }

    /// `revokedNow()` (`hscontrol/db/credential.go:18-20`): UTC, truncated to
    /// the microsecond, so the text and the instant agree on SQLite.
    #[must_use]
    pub fn now_utc_micros() -> Self {
        let now = Utc::now();
        let micros = now.timestamp_subsec_micros();
        let truncated = now.with_nanosecond(micros * 1_000).unwrap_or(now);
        Self::from_utc(truncated)
    }

    /// The text to write into a SQLite column: the text it was read with, or
    /// the driver's own format for a value the port created.
    #[must_use]
    pub fn to_sqlite_text(&self) -> String {
        self.text
            .clone()
            .unwrap_or_else(|| format_go_time(self.instant))
    }
}

impl Serialize for GoTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_sqlite_text())
    }
}

impl<'de> Deserialize<'de> for GoTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("not a Go datetime: {text:?}")))
    }
}

/// Go's zero time, `0001-01-01T00:00:00Z`, as a naive UTC datetime.
fn zero_time() -> NaiveDateTime {
    // The year 1 is inside `chrono`'s range, so the zero time needs no
    // special case; `expect` here would be a bug in `chrono`, not in the port.
    NaiveDateTime::new(
        NaiveDate::from_ymd_opt(1, 1, 1).unwrap_or(NaiveDate::MIN),
        NaiveTime::MIN,
    )
}

/// Formats an instant the way the original's SQLite driver does:
/// `2006-01-02 15:04:05.999999999-07:00`.
///
/// The fractional part is written only when it is not zero, and trailing zeros
/// are removed, which is what Go's `.999999999` does. The offset is always
/// numeric, `+00:00` for UTC and never `Z`.
#[must_use]
pub fn format_go_time(instant: DateTime<FixedOffset>) -> String {
    let naive = instant.naive_local();
    let mut text = naive.format("%Y-%m-%d %H:%M:%S").to_string();

    let nanos = naive.and_utc().timestamp_subsec_nanos();
    if nanos != 0 {
        let fraction = format!("{nanos:09}");
        let trimmed = fraction.trim_end_matches('0');
        text.push('.');
        text.push_str(trimmed);
    }

    let offset = instant.offset().local_minus_utc();
    let sign = if offset < 0 { '-' } else { '+' };
    let total = offset.abs();
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    // Go's `-07:00` writes seconds too when the offset has them; no headscale
    // deployment uses one, and the column round-trips through `parse`.
    if total % 60 == 0 {
        write!(text, "{sign}{hours:02}:{minutes:02}").expect("writing to a String cannot fail");
    } else {
        write!(text, "{sign}{hours:02}:{minutes:02}:{:02}", total % 60)
            .expect("writing to a String cannot fail");
    }

    text
}

/// Parses the text a SQLite column holds into an instant.
///
/// The layouts are the ones the original's driver reads
/// (`go-sqlite/sqlite.go:295-305`), all in UTC when they carry no offset, plus
/// Go's `time.Time.String()` form and a trailing `Z`.
#[must_use]
pub fn parse_go_time(text: &str) -> Option<DateTime<FixedOffset>> {
    let trimmed = text.trim();

    // Go's `time.Time.String()`: "2006-01-02 15:04:05.999999999 -0700 MST",
    // optionally followed by a monotonic reading (" m=+0.000000001").
    if let Some(parsed) = parse_go_string_form(trimmed) {
        return Some(parsed);
    }

    let body = trimmed.strip_suffix('Z').unwrap_or(trimmed);

    // The driver's layouts, with either separator and an optional fraction.
    let (date_part, rest) = split_date(body)?;
    let date = NaiveDate::parse_from_str(date_part, "%Y-%m-%d").ok()?;
    if rest.is_empty() {
        // "2006-01-02": midnight UTC.
        return Some(utc_fixed(date.and_time(NaiveTime::MIN)));
    }

    let (time_part, offset) = split_offset(rest)?;
    let time = parse_time(time_part)?;
    let naive = NaiveDateTime::new(date, time);

    Some(match offset {
        Some(offset) => offset.from_local_datetime(&naive).single()?,
        // `time.ParseInLocation(f, ts, time.UTC)`: no offset means UTC.
        None => utc_fixed(naive),
    })
}

/// Splits "2006-01-02" from the rest, with either `T` or a space between them.
/// A date on its own is midnight UTC, which the caller reads from an empty rest.
fn split_date(body: &str) -> Option<(&str, &str)> {
    if body.len() < 10 {
        return None;
    }
    let (date, rest) = body.split_at(10);
    if rest.is_empty() {
        return Some((date, rest));
    }
    let rest = rest.strip_prefix('T').or_else(|| rest.strip_prefix(' '))?;
    Some((date, rest))
}

/// Splits the offset off a time: `15:04:05.999999999-07:00`, `15:04:05` or
/// `15:04`. A time without an offset is read in UTC, as the original's driver
/// reads it.
fn split_offset(rest: &str) -> Option<(&str, Option<FixedOffset>)> {
    // An offset starts at a `+` or `-`; the time itself never contains one.
    match rest.find(['+', '-']) {
        Some(index) => {
            let (time, offset) = rest.split_at(index);
            Some((time, Some(parse_offset(offset)?)))
        }
        None => Some((rest, None)),
    }
}

/// Parses `-07:00`, `-0700`, `-07` and `-07:00:00`.
fn parse_offset(text: &str) -> Option<FixedOffset> {
    let (sign, rest) = match text.as_bytes().first()? {
        b'+' => (1_i32, &text[1..]),
        b'-' => (-1_i32, &text[1..]),
        _ => return None,
    };

    let (hours, minutes, seconds) = if let Some((h, m)) = rest.split_once(':') {
        match m.split_once(':') {
            Some((m, s)) => (h, m, s),
            None => (h, m, "00"),
        }
    } else if rest.len() == 4 {
        (&rest[0..2], &rest[2..4], "00")
    } else if rest.len() == 2 {
        (rest, "00", "00")
    } else {
        return None;
    };

    let hours: i32 = hours.parse().ok()?;
    let minutes: i32 = minutes.parse().ok()?;
    let seconds: i32 = seconds.parse().ok()?;
    let total = sign * (hours * 3600 + minutes * 60 + seconds);

    FixedOffset::east_opt(total)
}

/// Parses `15:04`, `15:04:05` and `15:04:05.999999999`.
fn parse_time(text: &str) -> Option<NaiveTime> {
    let (clock, fraction) = match text.split_once('.') {
        Some((clock, fraction)) => (clock, Some(fraction)),
        None => (text, None),
    };

    let parts: Vec<&str> = clock.split(':').collect();
    let (hour, minute, second) = match parts.as_slice() {
        [h, m] => (*h, *m, "0"),
        [h, m, s] => (*h, *m, *s),
        _ => return None,
    };

    let hour: u32 = hour.parse().ok()?;
    let minute: u32 = minute.parse().ok()?;
    let second: u32 = second.parse().ok()?;

    let nanos: u32 = match fraction {
        Some(fraction) => {
            if fraction.is_empty() || fraction.len() > 9 {
                return None;
            }
            let padded = format!("{fraction:0<9}");
            padded.parse().ok()?
        }
        None => 0,
    };

    NaiveTime::from_hms_nano_opt(hour, minute, second, nanos)
}

/// Parses Go's `time.Time.String()` form.
fn parse_go_string_form(text: &str) -> Option<DateTime<FixedOffset>> {
    // Drop a monotonic reading: " m=+0.000000001".
    let text = match text.find(" m=") {
        Some(index) => text[..index].trim_end(),
        None => text,
    };

    // "2006-01-02 15:04:05.999999999 -0700 MST"
    let mut parts = text.rsplitn(3, ' ');
    let _zone = parts.next()?;
    let offset = parts.next()?;
    let rest = parts.next()?;

    let (date, time) = rest.split_once(' ')?;
    let date = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    let time = parse_time(time)?;
    let offset = parse_offset(offset)?;

    offset
        .from_local_datetime(&NaiveDateTime::new(date, time))
        .single()
}

fn utc_fixed(naive: NaiveDateTime) -> DateTime<FixedOffset> {
    Utc.from_utc_datetime(&naive).fixed_offset()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_the_way_the_originals_driver_does() {
        // A local time with a microsecond fraction: the seed database's
        // `nodes.created_at`.
        let instant = parse_go_time("2026-12-04 11:49:03.370705+08:00").expect("parses");
        assert_eq!(format_go_time(instant), "2026-12-04 11:49:03.370705+08:00");

        // UTC keeps a numeric offset, never `Z`.
        let utc = parse_go_time("2026-12-04 03:49:02.317603+00:00").expect("parses");
        assert_eq!(format_go_time(utc), "2026-12-04 03:49:02.317603+00:00");
    }

    #[test]
    fn omits_a_zero_fraction_and_trims_trailing_zeros() {
        let whole = parse_go_time("2026-12-04 11:49:03+08:00").expect("parses");
        assert_eq!(format_go_time(whole), "2026-12-04 11:49:03+08:00");

        let trailing = parse_go_time("2026-12-04 11:49:03.370000+08:00").expect("parses");
        assert_eq!(format_go_time(trailing), "2026-12-04 11:49:03.37+08:00");

        let nanos = parse_go_time("2026-12-04 11:49:03.000000001+08:00").expect("parses");
        assert_eq!(format_go_time(nanos), "2026-12-04 11:49:03.000000001+08:00");
    }

    #[test]
    fn reads_every_layout_the_driver_reads() {
        let expected = parse_go_time("2026-12-04 03:49:02+00:00").expect("parses");

        for text in [
            "2026-12-04 03:49:02+00:00",
            "2026-12-04T03:49:02+00:00",
            "2026-12-04 03:49:02",
            "2026-12-04T03:49:02",
            "2026-12-04 03:49:02Z",
            "2026-12-04T03:49:02Z",
        ] {
            assert_eq!(parse_go_time(text), Some(expected), "{text}");
        }

        // The minute layouts carry no seconds, and the date layout no time.
        let minute = parse_go_time("2026-12-04 03:49:00+00:00").expect("parses");
        for text in ["2026-12-04 03:49", "2026-12-04T03:49"] {
            assert_eq!(parse_go_time(text), Some(minute), "{text}");
        }

        assert_eq!(
            parse_go_time("2026-12-04"),
            parse_go_time("2026-12-04 00:00:00+00:00")
        );
    }

    #[test]
    fn reads_go_string_form_with_a_monotonic_reading() {
        let expected = parse_go_time("2026-12-04 03:49:02+00:00").expect("parses");
        assert_eq!(
            parse_go_time("2026-12-04 03:49:02 +0000 UTC m=+0.000000001"),
            Some(expected)
        );
    }

    #[test]
    fn keeps_the_text_it_was_read_with() {
        let value = GoTime::parse("2026-12-04 11:49:03.370705+08:00").expect("parses");
        assert_eq!(value.to_sqlite_text(), "2026-12-04 11:49:03.370705+08:00");
        assert_eq!(value.text(), Some("2026-12-04 11:49:03.370705+08:00"));
    }

    #[test]
    fn refuses_text_the_driver_would_not_read() {
        for text in [
            "",
            "not a time",
            "2026-13-04 03:49:02",
            "2026-12-04 25:00:00",
        ] {
            assert_eq!(parse_go_time(text), None, "{text:?}");
        }
    }
}
