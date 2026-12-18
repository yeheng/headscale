//! Go's `time.Time` on the wire.
//!
//! Go writes a `time.Time` as RFC 3339 with nanosecond precision and the
//! trailing zeros of the fraction trimmed (`time.RFC3339Nano`): Go's
//! `time.Time.MarshalJSON` uses that layout
//! (`tailscale.com/tailcfg/tailcfg.go`, `Node.Created`, `MapResponse.ControlTime`).
//!
//! `chrono`'s `SecondsFormat::Nanos` always writes nine digits, so
//! `2026-12-04T07:09:40.088547Z` would come out as
//! `2026-12-04T07:09:40.088547000Z`. The golden corpus holds the Go form, so
//! the trailing zeros are trimmed here.

use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};

/// A UTC time, the way Go writes it.
///
/// `tailcfg.Node.Created` is `nv.CreatedAt().UTC()`
/// (`hscontrol/types/node.go:1594`).
#[must_use]
pub fn go_utc(time: DateTime<Utc>) -> String {
    trim_fraction(&time.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

/// A time with its offset, the way Go writes it.
///
/// `MapResponse.ControlTime` is the server's `time.Now()`, which carries the
/// server's time zone offset (`hscontrol/mapper/builder.go:52`). The caller
/// hands over the clock *with* its offset: `Local::now().fixed_offset()` in
/// the server, a time read from the golden corpus in the tests, so that a
/// test does not depend on the machine's zone.
#[must_use]
pub fn go_local(time: DateTime<FixedOffset>) -> String {
    trim_fraction(&time.to_rfc3339_opts(SecondsFormat::Nanos, false))
}

/// The Go zero time, `0001-01-01T00:00:00Z`.
///
/// `tailcfg.RegisterRequest.Expiry` is a `time.Time` with no json tag, so it
/// is always written; a client that does not want an expiry sends the zero
/// time.
pub const GO_ZERO_TIME: &str = "0001-01-01T00:00:00Z";

/// Whether a time string is Go's zero time.
#[must_use]
pub fn is_zero_time(text: &str) -> bool {
    text.is_empty() || text == GO_ZERO_TIME || text.starts_with("0001-01-01T00:00:00")
}

/// Drops the trailing zeros of the fractional part, as Go's `RFC3339Nano` does.
///
/// A time without a fraction loses the dot as well.
fn trim_fraction(text: &str) -> String {
    let Some(dot) = text.find('.') else {
        return text.to_owned();
    };
    // The fraction ends at the zone: `Z`, or an offset with either sign.
    let end = text[dot + 1..]
        .find(['Z', '+', '-'])
        .map_or(text.len(), |offset| dot + 1 + offset);
    let fraction = &text[dot + 1..end];
    let trimmed = fraction.trim_end_matches('0');
    if trimmed.is_empty() {
        let mut out = String::with_capacity(text.len());
        out.push_str(&text[..dot]);
        out.push_str(&text[end..]);
        return out;
    }
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..=dot]);
    out.push_str(trimmed);
    out.push_str(&text[end..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_trailing_zeros_of_the_fraction_go_away() {
        let time: DateTime<Utc> = "2026-12-04T07:09:40.088547Z".parse().unwrap();
        assert_eq!(go_utc(time), "2026-12-04T07:09:40.088547Z");
    }

    #[test]
    fn a_whole_second_has_no_fraction_at_all() {
        let time: DateTime<Utc> = "2026-12-04T07:09:40Z".parse().unwrap();
        assert_eq!(go_utc(time), "2026-12-04T07:09:40Z");
    }

    #[test]
    fn the_nanoseconds_are_kept_when_they_are_not_zero() {
        let time: DateTime<Utc> = "2026-12-04T07:09:40.088547123Z".parse().unwrap();
        assert_eq!(go_utc(time), "2026-12-04T07:09:40.088547123Z");
    }

    #[test]
    fn a_local_time_keeps_its_offset() {
        let time: DateTime<FixedOffset> = "2026-12-04T15:09:41.903425+08:00"
            .parse()
            .expect("a time with an offset");
        assert_eq!(go_local(time), "2026-12-04T15:09:41.903425+08:00");
    }

    #[test]
    fn a_negative_offset_survives_the_trim() {
        let time: DateTime<FixedOffset> = "2026-12-04T07:09:40.000000-05:00"
            .parse()
            .expect("a time with a negative offset");
        assert_eq!(go_local(time), "2026-12-04T07:09:40-05:00");
    }

    #[test]
    fn the_zero_time_is_recognised() {
        assert!(is_zero_time(GO_ZERO_TIME));
        assert!(is_zero_time(""));
        assert!(!is_zero_time("2026-12-04T07:09:40.088547Z"));
    }
}
