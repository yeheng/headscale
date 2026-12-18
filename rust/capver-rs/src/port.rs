//! The Rust port of `hscontrol/capver/`.
//!
//! `TailscaleLatestMajorMinor` (`hscontrol/capver/capver.go:87`) is the only export the
//! bridge could carry: the others take or return `tailcfg.CapabilityVersion`, which stays
//! in Go until the control-protocol types exist in Rust (ADR-009, ADR-016).

#![forbid(unsafe_code)]

/// Every version `tailscaleToCapVer` lists, in the order `capver_generated.go` has them
/// (`hscontrol/capver/capver_generated.go`). The generated table is the source of truth:
/// regenerate this list when it changes, and `table_entries_have_major_and_minor` fails
/// if an entry ever stops having both parts.
const TAILSCALE_VERSIONS: [&str; 41] = [
    "v1.24", "v1.26", "v1.28", "v1.30", "v1.32", "v1.34", "v1.36", "v1.38", "v1.40", "v1.42",
    "v1.44", "v1.46", "v1.48", "v1.50", "v1.52", "v1.54", "v1.56", "v1.58", "v1.60", "v1.62",
    "v1.64", "v1.66", "v1.68", "v1.70", "v1.72", "v1.74", "v1.76", "v1.78", "v1.80", "v1.82",
    "v1.84", "v1.86", "v1.88", "v1.90", "v1.92", "v1.94", "v1.96", "v1.98", "v1.102", "v1.104",
    "v1.106",
];

/// Port of `TailscaleLatestMajorMinor` (`hscontrol/capver/capver.go:87`).
///
/// `None` is Go's `nil` slice, which is what `n <= 0` answers.
pub fn tailscale_latest_major_minor(n: i64, strip_v: bool) -> Result<Option<Vec<String>>, String> {
    if n <= 0 {
        return Ok(None);
    }

    let mut majors: Vec<String> = Vec::new();

    for version in TAILSCALE_VERSIONS {
        let version = if strip_v {
            version.strip_prefix('v').unwrap_or(version)
        } else {
            version
        };

        let mut parts = version.split('.');
        // INFALLIBLE: the table is a constant and `table_entries_have_major_and_minor`
        // proves every entry has both parts; Go would index out of range here.
        let major = parts.next().unwrap_or_default();
        let minor = parts.next().unwrap_or_default();
        let key = format!("{major}.{minor}");

        if !majors.contains(&key) {
            majors.push(key);
        }
    }

    // cmpver orders versions numerically, so v1.102 sorts after v1.98 rather than
    // lexically before it.
    majors.sort_by(|a, b| cmpver_compare(a, b));

    // A count that does not fit `usize` is larger than any list this returns.
    let wanted = usize::try_from(n).unwrap_or(usize::MAX);
    if wanted >= majors.len() {
        return Ok(Some(majors));
    }

    Ok(Some(majors[majors.len() - wanted..].to_vec()))
}

/// `tailscale.com/util/cmpver.Compare`: alternating non-numeric and numeric fields,
/// compared lexicographically and numerically.
fn cmpver_compare(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    let (mut left, mut right) = (a, b);

    while !left.is_empty() || !right.is_empty() {
        // The non-numeric character run, lexicographically.
        let (text_left, rest_left) = split_prefix(left, |c| !c.is_ascii_digit());
        let (text_right, rest_right) = split_prefix(right, |c| !c.is_ascii_digit());

        match text_left.cmp(text_right) {
            Ordering::Equal => {}
            other => return other,
        }

        // The numeric character run, numerically; an empty run is zero.
        let (digits_left, rest_left) = split_prefix(rest_left, |c| c.is_ascii_digit());
        let (digits_right, rest_right) = split_prefix(rest_right, |c| c.is_ascii_digit());

        match compare_digits(digits_left, digits_right) {
            Ordering::Equal => {}
            other => return other,
        }

        left = rest_left;
        right = rest_right;
    }

    Ordering::Equal
}

/// Splits `s` at the first character `keep` rejects.
fn split_prefix(s: &str, keep: impl Fn(char) -> bool) -> (&str, &str) {
    match s.char_indices().find(|(_, c)| !keep(*c)) {
        Some((index, _)) => (&s[..index], &s[index..]),
        None => (s, ""),
    }
}

/// Compares two runs of ASCII digits by value, with no limit on their length.
fn compare_digits(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');

    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => a.cmp(b),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn table_entries_have_major_and_minor() {
        for version in TAILSCALE_VERSIONS {
            assert!(
                version.split('.').take(2).count() == 2,
                "{version} has no minor part"
            );
        }
    }

    #[test]
    fn the_seven_latest_keep_the_v_prefix() {
        let got = tailscale_latest_major_minor(7, false).expect("no error");
        assert_eq!(
            got,
            Some(vec![
                "v1.92".to_string(),
                "v1.94".to_string(),
                "v1.96".to_string(),
                "v1.98".to_string(),
                "v1.102".to_string(),
                "v1.104".to_string(),
                "v1.106".to_string(),
            ])
        );
    }

    #[test]
    fn strip_v_removes_the_prefix() {
        let got = tailscale_latest_major_minor(2, true).expect("no error");
        assert_eq!(got, Some(vec!["1.104".to_string(), "1.106".to_string()]));
    }

    #[test]
    fn nothing_or_less_is_nil() {
        assert_eq!(tailscale_latest_major_minor(0, false), Ok(None));
        assert_eq!(tailscale_latest_major_minor(-1, true), Ok(None));
        assert_eq!(tailscale_latest_major_minor(i64::MIN, false), Ok(None));
    }

    #[test]
    fn more_than_the_table_holds_is_everything() {
        let all = tailscale_latest_major_minor(1000, false).expect("no error");
        let exactly = tailscale_latest_major_minor(41, false).expect("no error");
        assert_eq!(all, exactly);
        assert_eq!(all.map(|v| v.len()), Some(41));
    }

    #[test]
    fn one_is_the_newest() {
        let got = tailscale_latest_major_minor(1, false).expect("no error");
        assert_eq!(got, Some(vec!["v1.106".to_string()]));
    }

    #[test]
    fn versions_sort_numerically() {
        assert_eq!(cmpver_compare("v1.98", "v1.102"), Ordering::Less);
        assert_eq!(cmpver_compare("v1.102", "v1.98"), Ordering::Greater);
        assert_eq!(cmpver_compare("v1.98", "v1.98"), Ordering::Equal);
    }

    #[test]
    fn cmpver_follows_debian_conventions() {
        // "12" is less than "12.0": the empty numeric run counts as zero.
        assert_eq!(cmpver_compare("12", "12.0"), Ordering::Less);
        // Leading zeros do not change a number.
        assert_eq!(cmpver_compare("1.02", "1.2"), Ordering::Equal);
        // Non-numeric runs compare lexicographically.
        assert_eq!(cmpver_compare("v1.2", "1.2"), Ordering::Greater);
    }

    #[test]
    fn digits_longer_than_a_machine_word_compare_by_value() {
        assert_eq!(
            compare_digits("99999999999999999999999", "99999999999999999999998"),
            Ordering::Greater
        );
        assert_eq!(compare_digits("", "0"), Ordering::Equal);
    }
}
