//! The encodings the original's columns hold.
//!
//! Four kinds of column in the original's schema are not plain text or
//! numbers, and each has an exact form the port has to reproduce:
//!
//! - **Addresses** (`ipv4`, `ipv6`, `last_control_address`, the elements of
//!   `endpoints`): Go's `netip.Addr` / `netip.AddrPort` text, written through
//!   `TextSerialiser` and `encoding/json`.
//! - **Prefixes** (the elements of `approved_routes`, `auto_approved_routes`,
//!   `host_info`'s `RoutableIPs`): Go's `netip.Prefix` text, which is **not
//!   masked** — `10.0.0.5/24` stays `10.0.0.5/24`
//!   (`hscontrol/types/node.go`, `netip.go:1485-1505`).
//! - **String lists** (`tags`, `scopes`, `endpoints`, `approved_routes`,
//!   `auto_approved_routes`): a JSON array, where a **nil** slice is SQL `NULL`
//!   and an **empty** one is `[]` — never the text `null` (gorm's
//!   `JSONSerializer`, `schema/serializer.go:104-113`).
//! - **Datetimes**: see [`crate::time`].
//!
//! Everything written here goes through [`tailcfg_rs::go_json`], because Go's
//! `encoding/json` escapes `<`, `>` and `&` and the port's columns are compared
//! as bytes.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::error::{DbError, Result};

/// An IP address as Go's `netip.Addr` holds it: an address and an optional
/// zone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GoAddr {
    addr: IpAddr,
    zone: Option<String>,
}

impl GoAddr {
    /// An address without a zone.
    #[must_use]
    pub const fn new(addr: IpAddr) -> Self {
        Self { addr, zone: None }
    }

    /// An address with a zone, as a link-local address has.
    #[must_use]
    pub fn with_zone(addr: IpAddr, zone: impl Into<String>) -> Self {
        Self {
            addr,
            zone: Some(zone.into()),
        }
    }

    /// The address.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The zone, when the address has one.
    #[must_use]
    pub fn zone(&self) -> Option<&str> {
        self.zone.as_deref()
    }

    /// Whether the address is IPv4.
    #[must_use]
    pub const fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// Whether the address is IPv6.
    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        self.addr.is_ipv6()
    }

    /// `netip.Addr.Parse` (`net/netip/netip.go`): an address, optionally with a
    /// `%zone`. Brackets are **not** accepted, as Go's `ParseAddr` does not
    /// accept them.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }

        let (address, zone) = match text.split_once('%') {
            Some((address, zone)) => (address, Some(zone.to_owned())),
            None => (text, None),
        };

        if zone.as_deref().is_some_and(str::is_empty) {
            return None;
        }

        let addr = IpAddr::from_str(address).ok()?;
        Some(Self { addr, zone })
    }
}

impl fmt::Display for GoAddr {
    /// `netip.Addr.String()`: the address, then `%zone` when there is one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.addr)?;
        if let Some(zone) = &self.zone {
            write!(f, "%{zone}")?;
        }
        Ok(())
    }
}

/// An address and a port as Go's `netip.AddrPort` holds it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GoAddrPort {
    addr: GoAddr,
    port: u16,
}

impl GoAddrPort {
    /// An address and port.
    #[must_use]
    pub const fn new(addr: GoAddr, port: u16) -> Self {
        Self { addr, port }
    }

    /// The address.
    #[must_use]
    pub const fn addr(&self) -> &GoAddr {
        &self.addr
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// `netip.ParseAddrPort` (`net/netip/netip.go`): `1.2.3.4:41641`,
    /// `[fd7a:115c:a1e0::1]:41641`, `[fe80::1%eth0]:41641`. An IPv6 address has
    /// to be in brackets.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, port) = text.rsplit_once(':')?;
        let port = port.parse::<u16>().ok()?;

        let address = if let Some(inner) = address.strip_prefix('[') {
            inner.strip_suffix(']')?
        } else {
            // Without brackets only an IPv4 address is a valid AddrPort.
            if address.contains(':') {
                return None;
            }
            address
        };

        let addr = GoAddr::parse(address)?;
        Some(Self { addr, port })
    }
}

impl fmt::Display for GoAddrPort {
    /// `netip.AddrPort.String()`: an IPv6 address is in brackets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.addr.is_ipv6() {
            write!(f, "[{}]:{}", self.addr, self.port)
        } else {
            write!(f, "{}:{}", self.addr, self.port)
        }
    }
}

/// A prefix as Go's `netip.Prefix` holds it: an address and a bit count, with
/// the address **not** masked.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GoPrefix {
    addr: GoAddr,
    bits: u8,
}

impl GoPrefix {
    /// A prefix. `None` when the bit count does not fit the address, or when
    /// the address has a zone, which Go's `netip.Prefix` does not allow.
    #[must_use]
    pub fn new(addr: GoAddr, bits: u8) -> Option<Self> {
        if addr.zone().is_some() {
            return None;
        }
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return None;
        }
        Some(Self { addr, bits })
    }

    /// The address, which is the one that was stored, not the masked network.
    #[must_use]
    pub const fn addr(&self) -> &GoAddr {
        &self.addr
    }

    /// The bit count.
    #[must_use]
    pub const fn bits(&self) -> u8 {
        self.bits
    }

    /// `netip.ParsePrefix`: `10.0.0.5/24`, `fd7a:115c:a1e0::/48`. A zone is
    /// refused, as Go's `ParsePrefix` refuses it.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, bits) = text.split_once('/')?;
        let bits = bits.parse::<u8>().ok()?;
        let addr = GoAddr::parse(address)?;
        Self::new(addr, bits)
    }
}

impl fmt::Display for GoPrefix {
    /// `netip.Prefix.String()`: the unmasked address, a slash and the bits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

/// Encodes a JSON list column: `None` (a nil slice) is SQL `NULL`, `Some` is a
/// JSON array, and an empty list is `[]`.
///
/// # Errors
///
/// [`DbError::Other`] when an element cannot be serialized as JSON.
pub fn encode_json_list<T: serde::Serialize>(values: Option<&[T]>) -> Result<Option<String>> {
    values
        .map(|values| {
            tailcfg_rs::go_json::to_string(values)
                .map_err(|error| DbError::Other(format!("encoding a JSON list column: {error}")))
        })
        .transpose()
}

/// Decodes a JSON list column.
///
/// SQL `NULL`, the empty string and the text `null` are all "no list", which is
/// what the original's migrations treat them as (`hscontrol/db/db.go:598,747`);
/// anything else has to be a JSON array of the element type, or the column is
/// [`DbError::UnreadableColumn`].
///
/// # Errors
///
/// [`DbError::UnreadableColumn`] when the column holds text that is not a JSON
/// array of the element type.
pub fn decode_json_list<T: serde::de::DeserializeOwned>(
    text: Option<&str>,
    column: &str,
) -> Result<Option<Vec<T>>> {
    let Some(text) = text else {
        return Ok(None);
    };
    if text.is_empty() || text == "null" {
        return Ok(None);
    }

    serde_json::from_str::<Vec<T>>(text)
        .map(Some)
        .map_err(|error| DbError::unreadable(column, text, format!("not a JSON list: {error}")))
}

/// Encodes the elements of a text list as a JSON array of strings, which is how
/// Go writes `[]netip.AddrPort`, `[]netip.Prefix` and `[]string`.
///
/// # Errors
///
/// [`DbError::Other`] when an element cannot be written as a JSON string.
pub fn encode_text_list<T: fmt::Display>(values: Option<&[T]>) -> Result<Option<String>> {
    let Some(values) = values else {
        return Ok(None);
    };
    let strings: Vec<String> = values.iter().map(ToString::to_string).collect();
    encode_json_list(Some(&strings))
}

/// Decodes a JSON array of strings into typed elements.
///
/// # Errors
///
/// [`DbError::UnreadableColumn`] when the column holds text that is not a JSON
/// array of strings, or when an element is not what `parse` accepts.
pub fn decode_text_list<T>(
    text: Option<&str>,
    column: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<Vec<T>>> {
    let Some(strings) = decode_json_list::<String>(text, column)? else {
        return Ok(None);
    };

    let mut out = Vec::with_capacity(strings.len());
    for string in strings {
        let value = parse(&string).ok_or_else(|| {
            DbError::unreadable(
                column,
                &string,
                "not an element the original's column holds",
            )
        })?;
        out.push(value);
    }

    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_format_like_netip() {
        assert_eq!(
            GoAddr::parse("100.64.0.1").expect("parses").to_string(),
            "100.64.0.1"
        );
        assert_eq!(
            GoAddr::parse("fd7a:115c:a1e0::1")
                .expect("parses")
                .to_string(),
            "fd7a:115c:a1e0::1"
        );
        assert_eq!(
            GoAddr::parse("fe80::1%eth0").expect("parses").to_string(),
            "fe80::1%eth0"
        );
        // Go's ParseAddr does not take brackets.
        assert_eq!(GoAddr::parse("[fd7a::1]"), None);
        assert_eq!(GoAddr::parse(""), None);
        assert_eq!(GoAddr::parse("1.2.3.4.5"), None);
    }

    #[test]
    fn addr_ports_format_like_netip() {
        assert_eq!(
            GoAddrPort::parse("192.0.2.1:41641")
                .expect("parses")
                .to_string(),
            "192.0.2.1:41641"
        );
        assert_eq!(
            GoAddrPort::parse("[fd7a:115c:a1e0::1]:41641")
                .expect("parses")
                .to_string(),
            "[fd7a:115c:a1e0::1]:41641"
        );
        assert_eq!(
            GoAddrPort::parse("[fe80::1%eth0]:41641")
                .expect("parses")
                .to_string(),
            "[fe80::1%eth0]:41641"
        );
        // An IPv6 address without brackets is not an AddrPort.
        assert_eq!(GoAddrPort::parse("fd7a::1:41641"), None);
        assert_eq!(GoAddrPort::parse("192.0.2.1"), None);
    }

    #[test]
    fn prefixes_keep_the_unmasked_address() {
        let prefix = GoPrefix::parse("10.0.0.5/24").expect("parses");
        assert_eq!(prefix.to_string(), "10.0.0.5/24");
        assert_eq!(prefix.bits(), 24);

        assert_eq!(
            GoPrefix::parse("fd7a:115c:a1e0::/48")
                .expect("parses")
                .to_string(),
            "fd7a:115c:a1e0::/48"
        );
        // Out of range for the family, and zones are refused.
        assert_eq!(GoPrefix::parse("10.0.0.0/33"), None);
        assert_eq!(GoPrefix::parse("fe80::1%eth0/64"), None);
        assert_eq!(GoPrefix::parse("10.0.0.0"), None);
    }

    #[test]
    fn a_nil_list_is_null_and_an_empty_one_is_an_array() {
        assert_eq!(encode_json_list::<String>(None), Ok(None));
        assert_eq!(
            encode_json_list(Some(&[] as &[String])),
            Ok(Some("[]".to_owned()))
        );
        assert_eq!(
            encode_json_list(Some(&["tag:server".to_owned(), "tag:web".to_owned()])),
            Ok(Some(r#"["tag:server","tag:web"]"#.to_owned()))
        );
    }

    #[test]
    fn lists_round_trip() {
        let tags = vec!["tag:server".to_owned()];
        let text = encode_json_list(Some(&tags))
            .expect("encodes")
            .expect("a list");
        assert_eq!(
            decode_json_list::<String>(Some(&text), "nodes.tags"),
            Ok(Some(tags))
        );
    }

    #[test]
    fn null_empty_and_null_text_are_no_list() {
        for text in [None, Some(""), Some("null")] {
            assert_eq!(
                decode_json_list::<String>(text, "nodes.tags"),
                Ok(None),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_list_that_is_not_a_list_is_reported() {
        let error = decode_json_list::<String>(Some(r#"{"a":1}"#), "nodes.tags")
            .expect_err("an object is not a list");
        assert!(matches!(error, DbError::UnreadableColumn { .. }));
        assert!(error.to_string().contains("nodes.tags"));
    }

    #[test]
    fn text_lists_decode_element_by_element() {
        let text = r#"["10.0.0.0/8","192.168.0.0/24"]"#;
        let routes = decode_text_list(Some(text), "nodes.approved_routes", GoPrefix::parse)
            .expect("decodes");
        assert_eq!(
            routes
                .expect("a list")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<String>>(),
            ["10.0.0.0/8", "192.168.0.0/24"]
        );

        // An element the column cannot hold is reported, not skipped.
        let bad = r#"["10.0.0.0/8","not a prefix"]"#;
        let error = decode_text_list(Some(bad), "nodes.approved_routes", GoPrefix::parse)
            .expect_err("refuses");
        assert!(matches!(error, DbError::UnreadableColumn { .. }));
    }

    #[test]
    fn go_json_escapes_what_go_escapes() {
        // Go's `encoding/json` writes `<`, `>` and `&` as escapes, and the
        // columns are compared as bytes, so the port escapes them too.
        let tags = vec!["tag:<a&b>".to_owned()];
        assert_eq!(
            encode_json_list(Some(&tags)),
            Ok(Some(r#"["tag:\u003ca\u0026b\u003e"]"#.to_owned()))
        );
    }
}
