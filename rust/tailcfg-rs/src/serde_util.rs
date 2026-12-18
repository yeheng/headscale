//! The small pieces every wire type needs: Go's presence rules, Go's
//! `[]byte` encoding, Go's `opt.Bool` and Go's `RawMessage`.

use std::collections::BTreeMap;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `tailcfg.NodeCapMap`: the capabilities of a node, with their values.
///
/// A capability may have no value at all; the empty list then means "the
/// capability is on".
pub type CapMap = BTreeMap<String, Vec<RawMessage>>;

/// `tailcfg.PeerCapMap`: the capabilities a peer grants, with their values.
pub type PeerCapMap = BTreeMap<String, Vec<RawMessage>>;

/// Go's `omitempty` on a `bool`: `false` is dropped.
#[must_use]
pub fn is_false(value: &bool) -> bool {
    !*value
}

/// Go's `omitempty` and `omitzero` on an integer: `0` is dropped.
#[must_use]
pub fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

/// Go's `omitempty` and `omitzero` on an unsigned integer: `0` is dropped.
#[must_use]
pub fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Go's `omitempty` and `omitzero` on a float: `0` is dropped.
#[must_use]
pub fn is_zero_f64(value: &f64) -> bool {
    *value == 0.0
}

/// Writes a float the way Go's `encoding/json` writes it.
///
/// Go uses the shortest representation that reads back as the same float, in
/// fixed notation, unless the magnitude is below `1e-6` or at least `1e21`,
/// when it switches to the exponent notation. `30.0` is therefore `30` and
/// not `30.0`, which is what `serde_json` writes on its own.
pub fn serialize_f64<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    let text = go_float(*value).map_err(serde::ser::Error::custom)?;
    let raw = serde_json::value::RawValue::from_string(text).map_err(serde::ser::Error::custom)?;
    raw.serialize(serializer)
}

/// Writes a map of floats the way Go writes it.
///
/// The values are floats, and Go writes a float that is a whole number
/// without its fraction.
pub fn serialize_f64_map<S: Serializer>(
    value: &Option<BTreeMap<String, f64>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let Some(entries) = value else {
        return serializer.serialize_none();
    };
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(Some(entries.len()))?;
    for (key, seconds) in entries {
        let text = go_float(*seconds).map_err(serde::ser::Error::custom)?;
        let raw =
            serde_json::value::RawValue::from_string(text).map_err(serde::ser::Error::custom)?;
        map.serialize_entry(key, &raw)?;
    }
    map.end()
}

/// The text Go's `encoding/json` writes for a float.
///
/// `Err` is Go's `UnsupportedValueError`: JSON has no NaN and no infinity.
pub fn go_float(value: f64) -> Result<String, String> {
    if value.is_nan() {
        return Err("unsupported value: NaN".to_owned());
    }
    if value.is_infinite() {
        return Err("unsupported value: Inf".to_owned());
    }

    let magnitude = value.abs();
    if magnitude != 0.0 && !(1e-6..1e21).contains(&magnitude) {
        // Go switches to the exponent notation and writes at least two
        // exponent digits, then drops the zero of "e-07".
        let text = format!("{value:e}");
        let Some((mantissa, exponent)) = text.split_once('e') else {
            return Ok(text);
        };
        let exponent: i32 = exponent.parse().unwrap_or(0);
        let mut out = String::with_capacity(text.len() + 2);
        out.push_str(mantissa);
        out.push('e');
        if exponent < 0 {
            out.push('-');
            let digits = exponent.unsigned_abs();
            if digits < 10 {
                out.push_str(&digits.to_string());
            } else {
                out.push_str(&format!("{digits:02}"));
            }
        } else {
            out.push('+');
            out.push_str(&format!("{:02}", exponent.unsigned_abs()));
        }
        return Ok(out);
    }

    // Rust's Display writes the shortest representation that reads back as
    // the same float, in fixed notation, which is Go's "f" format.
    Ok(format!("{value}"))
}

/// Go's `omitempty` on a slice: a nil slice *and* an empty one are dropped.
///
/// `omitempty` never produces `[]`; only `omitzero` does.
#[must_use]
pub fn is_none_or_empty<T>(value: &Option<Vec<T>>) -> bool {
    match value {
        None => true,
        Some(items) => items.is_empty(),
    }
}

/// Go's `omitempty` on a map: a nil map *and* an empty one are dropped.
#[must_use]
pub fn is_none_or_empty_map<K, V>(value: &Option<BTreeMap<K, V>>) -> bool {
    match value {
        None => true,
        Some(entries) => entries.is_empty(),
    }
}

/// Go's `omitempty` on a `[]byte`: a nil slice *and* an empty one are dropped.
#[must_use]
pub fn is_none_or_empty_bytes(value: &Option<Bytes>) -> bool {
    match value {
        None => true,
        Some(bytes) => bytes.is_empty(),
    }
}

/// A Go `[]byte` on the wire: the bytes, base64 encoded.
///
/// Go's `encoding/json` writes a `[]byte` as a base64 string (`null` for a nil
/// slice, `""` for an empty one) and drops it under `omitempty` when it is
/// empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bytes(Vec<u8>);

impl Bytes {
    /// The bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The bytes, base64 encoded, the way Go writes them.
    #[must_use]
    pub fn to_wire(&self) -> String {
        base64_encode(&self.0)
    }
}

impl From<Vec<u8>> for Bytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<Bytes> for Vec<u8> {
    fn from(bytes: Bytes) -> Self {
        bytes.0
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64_encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;

        impl Visitor<'_> for BytesVisitor {
            type Value = Bytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a base64 encoded byte string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                base64_decode(value)
                    .map(Bytes)
                    .ok_or_else(|| E::custom("not valid base64"))
            }
        }

        deserializer.deserialize_str(BytesVisitor)
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes bytes the way Go's `encoding/base64.StdEncoding` does.
#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let word = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64[(word >> 18) as usize & 0x3f] as char);
        out.push(BASE64[(word >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(BASE64[(word >> 6) as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64[word as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes a base64 string the way Go's `encoding/base64.StdEncoding` does.
///
/// `None` is Go's error: a wrong length or a character outside the alphabet.
#[must_use]
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index == bytes.len() / 4 - 1;
        let mut word = 0u32;
        let mut padding = 0usize;
        for (position, byte) in chunk.iter().enumerate() {
            let value = match byte {
                b'=' => {
                    if !last || position < 2 {
                        return None;
                    }
                    padding += 1;
                    0
                }
                other => {
                    if padding > 0 {
                        return None;
                    }
                    base64_value(*other)?
                }
            };
            word = (word << 6) | u32::from(value);
        }
        out.push((word >> 16) as u8);
        if padding < 2 {
            out.push((word >> 8) as u8);
        }
        if padding < 1 {
            out.push(word as u8);
        }
    }
    Some(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Go's `opt.Bool` (`tailscale.com/types/opt`): a boolean that may be unset.
///
/// The Go type is a string that holds `""` (unset), `"true"`, `"false"` or
/// `"unset"`. On the wire it is `true`, `false` or `null`; the empty string is
/// dropped by both `omitempty` and `omitzero`, so it is modelled here by the
/// absence of the value, not by a variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OptBool {
    /// `true`.
    True,
    /// `false`.
    False,
    /// Go's `ExplicitlyUnset`: the JSON value `null`.
    Null,
}

impl OptBool {
    /// The boolean, if it is one.
    #[must_use]
    pub const fn get(self) -> Option<bool> {
        match self {
            Self::True => Some(true),
            Self::False => Some(false),
            Self::Null => None,
        }
    }
}

impl Serialize for OptBool {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::True => serializer.serialize_bool(true),
            Self::False => serializer.serialize_bool(false),
            Self::Null => serializer.serialize_unit(),
        }
    }
}

impl<'de> Deserialize<'de> for OptBool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OptBoolVisitor;

        impl<'de> Visitor<'de> for OptBoolVisitor {
            type Value = OptBool;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("true, false or null")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(if value { OptBool::True } else { OptBool::False })
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptBool::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptBool::Null)
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                d.deserialize_any(OptBoolVisitor)
            }
        }

        deserializer.deserialize_option(OptBoolVisitor)
    }
}

/// Go's `tailcfg.RawMessage`: a raw JSON value, kept as it was written.
///
/// Go keeps the bytes of the JSON value and writes them back unchanged; an
/// empty `RawMessage` is written as `null` (`tailcfg/tailcfg.go:343-352`).
#[derive(Clone, Debug)]
pub struct RawMessage(Option<Box<serde_json::value::RawValue>>);

impl PartialEq for RawMessage {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl RawMessage {
    /// The empty raw message, which Go writes as `null`.
    #[must_use]
    pub fn null() -> Self {
        Self(None)
    }

    /// A raw message holding the given JSON text.
    ///
    /// `Err` is what Go's `json.RawMessage` would report: the text is not
    /// valid JSON.
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        if text.is_empty() {
            return Ok(Self::null());
        }
        let raw: Box<serde_json::value::RawValue> =
            serde_json::value::RawValue::from_string(text.to_owned())?;
        Ok(Self(Some(raw)))
    }

    /// A raw message holding a JSON value.
    #[must_use]
    pub fn from_value(value: &serde_json::Value) -> Self {
        match serde_json::value::RawValue::from_string(value.to_string()) {
            Ok(raw) => Self(Some(raw)),
            // A `serde_json::Value` always renders as valid JSON.
            Err(_) => Self::null(),
        }
    }

    /// The raw JSON text, or `""` for the empty raw message.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref().map_or("", |raw| raw.get())
    }

    /// Whether this is the empty raw message.
    #[must_use]
    pub fn is_null(&self) -> bool {
        self.0.is_none()
    }
}

impl Serialize for RawMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            None => serializer.serialize_unit(),
            Some(raw) => raw.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RawMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: Box<serde_json::value::RawValue> = Box::deserialize(deserializer)?;
        Ok(Self(Some(raw)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_go() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar".to_vec());
        assert_eq!(base64_decode("Zg==").unwrap(), b"f".to_vec());
        assert_eq!(base64_decode("Zg="), None);
        assert_eq!(base64_decode("Zg!="), None);
    }

    #[test]
    fn bytes_are_base64_on_the_wire() {
        let bytes = Bytes::from(vec![1, 2, 3]);
        assert_eq!(serde_json::to_string(&bytes).unwrap(), "\"AQID\"");
        let parsed: Bytes = serde_json::from_str("\"AQID\"").unwrap();
        assert_eq!(parsed.as_slice(), &[1, 2, 3]);
    }

    #[test]
    fn opt_bool_marshals_like_go() {
        assert_eq!(serde_json::to_string(&OptBool::True).unwrap(), "true");
        assert_eq!(serde_json::to_string(&OptBool::False).unwrap(), "false");
        assert_eq!(serde_json::to_string(&OptBool::Null).unwrap(), "null");
        assert_eq!(
            serde_json::from_str::<OptBool>("null").unwrap(),
            OptBool::Null
        );
        assert_eq!(
            serde_json::from_str::<OptBool>("false").unwrap(),
            OptBool::False
        );
    }

    #[test]
    fn raw_message_keeps_the_json_it_was_given() {
        let raw = RawMessage::from_json("false").unwrap();
        assert_eq!(serde_json::to_string(&raw).unwrap(), "false");
        assert_eq!(raw.as_str(), "false");
        let null = RawMessage::null();
        assert_eq!(serde_json::to_string(&null).unwrap(), "null");
        assert!(RawMessage::from_json("not json").is_err());
    }

    #[test]
    fn presence_helpers_follow_go() {
        assert!(is_none_or_empty(&None::<Vec<u8>>));
        assert!(is_none_or_empty(&Some(Vec::<u8>::new())));
        assert!(!is_none_or_empty(&Some(vec![1u8])));
        assert!(is_zero_i64(&0));
        assert!(is_false(&false));
        assert!(is_zero_f64(&0.0));
    }

    #[test]
    fn floats_are_written_the_way_go_writes_them() {
        // Go writes 30, not 30.0.
        assert_eq!(go_float(30.0).unwrap(), "30");
        assert_eq!(go_float(0.5).unwrap(), "0.5");
        assert_eq!(go_float(-1.25).unwrap(), "-1.25");
        assert_eq!(go_float(0.0).unwrap(), "0");
        assert_eq!(go_float(-0.0).unwrap(), "-0");
        assert_eq!(go_float(1e20).unwrap(), "100000000000000000000");
        // Go switches to the exponent notation outside [1e-6, 1e21).
        assert_eq!(go_float(1e21).unwrap(), "1e+21");
        assert_eq!(go_float(1.5e21).unwrap(), "1.5e+21");
        assert_eq!(go_float(1e-7).unwrap(), "1e-7");
        assert_eq!(go_float(1e-5).unwrap(), "0.00001");
        // JSON has neither NaN nor an infinity.
        assert!(go_float(f64::NAN).is_err());
        assert!(go_float(f64::INFINITY).is_err());
    }

    #[test]
    fn a_float_is_written_as_a_number() {
        let mut out = Vec::new();
        let mut serializer = serde_json::Serializer::new(&mut out);
        serialize_f64(&30.0, &mut serializer).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "30");
    }
}
